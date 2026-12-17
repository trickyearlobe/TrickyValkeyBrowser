// Package web serves the browser UI.
package web

import (
	"context"
	"embed"
	"errors"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/trickyearlobe/TrickyValkeyBrowser/internal/access"
	"github.com/trickyearlobe/TrickyValkeyBrowser/internal/auth"
	"github.com/trickyearlobe/TrickyValkeyBrowser/internal/render"
	"github.com/trickyearlobe/TrickyValkeyBrowser/internal/store"
)

//go:embed templates/*.html static/*
var assets embed.FS

// Reader is the subset of the store the UI needs.
type Reader interface {
	Ping(ctx context.Context) error
	Scan(ctx context.Context, match string, cursor uint64, want int, keep func(string) bool) (store.Page, error)
	Get(ctx context.Context, key string) (store.Value, error)
}

// Server is the HTTP handler for the UI.
type Server struct {
	title    string
	auth     auth.Authenticator
	policy   access.Policy
	store    Reader
	log      *slog.Logger
	pageSize int
	tmpl     *template.Template
	mux      *http.ServeMux
	// scans limits concurrent key scans so the browser cannot load the server heavily.
	scans chan struct{}
}

// MaxConcurrentScans bounds simultaneous SCAN-based page loads across all users.
const MaxConcurrentScans = 4

// Config configures a Server.
type Config struct {
	Title    string
	Auth     auth.Authenticator
	Policy   access.Policy
	Store    Reader
	Log      *slog.Logger
	PageSize int
}

// New builds the server.
func New(cfg Config) (*Server, error) {
	s := &Server{title: cfg.Title, auth: cfg.Auth, policy: cfg.Policy, store: cfg.Store, log: cfg.Log, pageSize: cfg.PageSize,
		scans: make(chan struct{}, MaxConcurrentScans)}
	if s.title == "" {
		s.title = "TrickyValkeyBrowser"
	}
	if s.pageSize <= 0 {
		s.pageSize = 100
	}
	funcs := template.FuncMap{
		"key":    render.DisplayKey,
		"inline": func(s string) string { return render.Inline([]byte(s)) },
		"keyURL": func(k string) string { return "/key?k=" + url.QueryEscape(k) },
		"ttl":    formatTTL,
		"bytes":  formatBytes,
	}
	t, err := template.New("").Funcs(funcs).ParseFS(assets, "templates/*.html")
	if err != nil {
		return nil, err
	}
	s.tmpl = t
	static, _ := fs.Sub(assets, "static")
	mux := http.NewServeMux()
	cfg.Auth.Register(mux)
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /readyz", s.ready)
	mux.HandleFunc("GET /{$}", s.withUser(s.index))
	mux.HandleFunc("GET /keys", s.withUser(s.keys))
	mux.HandleFunc("GET /key", s.withUser(s.key))
	s.mux = mux
	return s, nil
}

// ServeHTTP adds security headers to every response.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	if !strings.HasPrefix(r.URL.Path, "/static/") {
		h.Set("Cache-Control", "no-store")
	}
	s.mux.ServeHTTP(w, r)
}

type pageData struct {
	Title     string
	User      auth.User
	CanLogout bool
	Patterns  []string
	Data      any
}

func (s *Server) withUser(next func(http.ResponseWriter, *http.Request, auth.User, []string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, ok := s.auth.User(r)
		if !ok {
			http.Redirect(w, r, s.auth.LoginURL(r.URL.RequestURI()), http.StatusFound)
			return
		}
		patterns := s.policy.PatternsFor(u.Groups)
		if len(patterns) == 0 {
			s.log.Warn("no access", "event", "denied", "user", u.Display(), "groups", u.Groups, "path", r.URL.Path)
			s.page(w, http.StatusForbidden, "error", u, nil, "Your account has no access to any keys. Ask an administrator to add one of your groups.")
			return
		}
		next(w, r, u, patterns)
	}
}

func (s *Server) page(w http.ResponseWriter, status int, name string, u auth.User, patterns []string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, isNone := s.auth.(auth.None)
	if err := s.tmpl.ExecuteTemplate(w, name+".html", pageData{Title: s.title, User: u, CanLogout: !isNone, Patterns: patterns, Data: data}); err != nil {
		s.log.Error("template", "name", name, "err", err)
	}
}

func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		http.Error(w, "valkey unavailable", http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) index(w http.ResponseWriter, r *http.Request, u auth.User, patterns []string) {
	s.page(w, http.StatusOK, "index", u, patterns, nil)
}

type keysData struct {
	Pattern, Query string
	Keys           []string
	Next           string
	Scanned        int
	Done           bool
}

func (s *Server) keys(w http.ResponseWriter, r *http.Request, u auth.User, patterns []string) {
	q := r.URL.Query()
	pattern := q.Get("p")
	if !slices.Contains(patterns, pattern) {
		s.log.Warn("pattern not permitted", "event", "denied", "user", u.Display(), "pattern", pattern)
		s.page(w, http.StatusForbidden, "error", u, patterns, "That key pattern is not available to you.")
		return
	}
	search := q.Get("q")
	cursor, _ := strconv.ParseUint(q.Get("cursor"), 10, 64)
	select {
	case s.scans <- struct{}{}:
		defer func() { <-s.scans }()
	case <-time.After(5 * time.Second):
		s.page(w, http.StatusServiceUnavailable, "error", u, patterns, "The server is busy listing keys for other people. Try again in a moment.")
		return
	case <-r.Context().Done():
		return
	}
	page, err := s.store.Scan(r.Context(), access.ServerPattern(pattern), cursor, s.pageSize, func(k string) bool {
		return access.Allowed(patterns, k) && strings.Contains(k, search)
	})
	if err != nil {
		s.log.Error("scan", "user", u.Display(), "pattern", pattern, "err", err)
		s.page(w, http.StatusBadGateway, "error", u, patterns, "Could not list keys. The error has been logged.")
		return
	}
	s.log.Info("list keys", "event", "list_keys", "user", u.Display(), "pattern", pattern, "q", search, "returned", len(page.Keys))
	d := keysData{Pattern: pattern, Query: search, Keys: page.Keys, Scanned: page.Scanned, Done: page.Cursor == 0}
	if page.Cursor != 0 {
		v := url.Values{"p": {pattern}, "cursor": {strconv.FormatUint(page.Cursor, 10)}}
		if search != "" {
			v.Set("q", search)
		}
		d.Next = "/keys?" + v.Encode()
	}
	s.page(w, http.StatusOK, "keys", u, patterns, d)
}

type keyData struct {
	V          store.Value
	Rendered   render.Result
	StripHints bool
	ToggleURL  string
	ListURL    string
}

func (s *Server) key(w http.ResponseWriter, r *http.Request, u auth.User, patterns []string) {
	q := r.URL.Query()
	k := q.Get("k")
	if !access.Allowed(patterns, k) {
		s.log.Warn("key not permitted", "event", "denied", "user", u.Display(), "key", k)
		s.page(w, http.StatusForbidden, "error", u, patterns, "That key is not available to you.")
		return
	}
	v, err := s.store.Get(r.Context(), k)
	if errors.Is(err, store.ErrNotFound) {
		s.page(w, http.StatusNotFound, "error", u, patterns, "Key not found. It may have expired.")
		return
	}
	if err != nil {
		s.log.Error("get", "user", u.Display(), "key", k, "err", err)
		s.page(w, http.StatusBadGateway, "error", u, patterns, "Could not read this key. The error has been logged.")
		return
	}
	s.log.Info("view key", "event", "view_key", "user", u.Display(), "key", k, "type", v.Type)
	strip := q.Get("hints") == "hide"
	d := keyData{V: v, StripHints: strip}
	if v.Type == "string" {
		d.Rendered = render.Value(v.Raw, strip)
	}
	toggle := url.Values{"k": {k}}
	if !strip {
		toggle.Set("hints", "hide")
	}
	d.ToggleURL = "/key?" + toggle.Encode()
	for _, p := range patterns {
		if access.Match(p, k) {
			d.ListURL = "/keys?" + url.Values{"p": {p}}.Encode()
			break
		}
	}
	s.page(w, http.StatusOK, "key", u, patterns, d)
}

func formatTTL(d time.Duration) string {
	if d < 0 {
		return "no expiry"
	}
	return d.Round(time.Second).String()
}

func formatBytes(n int64) string {
	if n < 0 {
		return "unknown"
	}
	const unit = 1024
	if n < unit {
		return strconv.FormatInt(n, 10) + " B"
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return strconv.FormatFloat(float64(n)/float64(div), 'f', 1, 64) + " " + string("KMGTPE"[exp]) + "iB"
}
