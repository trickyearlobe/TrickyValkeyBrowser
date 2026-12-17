// Package auth provides OpenID Connect login (authorization code flow with PKCE)
// and encrypted, stateless session cookies.
package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	// Purposes bound into sealed values (independent of cookie names).
	sessionPurpose = "tvb_session"
	loginPurpose   = "tvb_login"

	loginTTL = 10 * time.Minute

	// maxCookieBytes keeps cookies under the ~4 KB browsers accept, with room
	// for the name and attributes.
	maxCookieBytes = 3800
)

// Authenticator resolves the current user for a request.
type Authenticator interface {
	// User returns the signed-in user, or ok=false if there is none.
	User(r *http.Request) (u User, ok bool)
	// Register adds login/callback/logout handlers to mux.
	Register(mux *http.ServeMux)
	// LoginURL is where an unauthenticated browser is sent.
	LoginURL(next string) string
}

// ---- no authentication ----------------------------------------------------------

// None treats every request as the anonymous user. Use only on trusted networks.
type None struct{}

func (None) User(*http.Request) (User, bool) {
	return User{Anonymous: true, Subject: "anonymous"}, true
}
func (None) Register(*http.ServeMux) {}
func (None) LoginURL(string) string  { return "/" }

// ---- OpenID Connect -------------------------------------------------------------

// OIDCConfig configures the OIDC authenticator.
type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	// PublicURL is the externally visible base URL of this application, e.g.
	// https://browser.example.com. The redirect URI is PublicURL + "/auth/callback".
	PublicURL string
	// AllowInsecureHTTP permits an http:// PublicURL (cookies are then not Secure).
	AllowInsecureHTTP bool
	Scopes            []string
	GroupsClaim       string
	SessionTTL        time.Duration
	SessionKey        []byte
	// RelevantGroups, if set, filters a user's groups before they are stored in
	// the session cookie (e.g. to the groups an access policy mentions), keeping
	// the cookie small for users who belong to many groups.
	RelevantGroups func([]string) []string
}

// OIDC authenticates users against an OpenID Connect provider.
type OIDC struct {
	cfg           OIDCConfig
	oauth         oauth2.Config
	verifier      *oidc.IDTokenVerifier
	provider      *oidc.Provider
	codec         *Codec
	secure        bool
	publicOrigin  string
	sessionCookie string
	loginCookie   string
	endSession    string
	log           *slog.Logger
}

// NewOIDC performs provider discovery and returns a ready authenticator.
func NewOIDC(ctx context.Context, cfg OIDCConfig, log *slog.Logger) (*OIDC, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" || cfg.PublicURL == "" {
		return nil, errors.New("OIDC needs issuer, client ID and public URL")
	}
	pub, err := url.Parse(cfg.PublicURL)
	if err != nil || pub.Host == "" || (pub.Scheme != "https" && pub.Scheme != "http") {
		return nil, fmt.Errorf("invalid public URL %q", cfg.PublicURL)
	}
	secure := pub.Scheme == "https"
	if !secure && !cfg.AllowInsecureHTTP {
		return nil, fmt.Errorf("public URL %q is not https: session cookies would not be Secure (set the insecure-HTTP opt-out only for local testing)", cfg.PublicURL)
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = time.Hour
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}
	codec, err := NewCodec(cfg.SessionKey)
	if err != nil {
		return nil, err
	}
	provider, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery for %s: %w", cfg.Issuer, err)
	}
	var meta struct {
		EndSession string `json:"end_session_endpoint"`
	}
	_ = provider.Claims(&meta)
	// __Host- cookies must be Secure, host-only and Path=/; they cannot be set
	// or overwritten by sibling subdomains.
	prefix := ""
	if secure {
		prefix = "__Host-"
	}
	base := strings.TrimRight(cfg.PublicURL, "/")
	a := &OIDC{
		cfg: cfg,
		oauth: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  base + "/auth/callback",
			Scopes:       cfg.Scopes,
		},
		verifier:      provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		provider:      provider,
		codec:         codec,
		secure:        secure,
		publicOrigin:  pub.Scheme + "://" + pub.Host,
		sessionCookie: prefix + "tvb_session",
		loginCookie:   prefix + "tvb_login",
		endSession:    meta.EndSession,
		log:           log,
	}
	return a, nil
}

type loginState struct {
	State    string    `json:"s"`
	Nonce    string    `json:"n"`
	Verifier string    `json:"v"`
	Next     string    `json:"r"`
	Expires  time.Time `json:"e"`
}

func (a *OIDC) LoginURL(next string) string {
	return "/auth/login?next=" + url.QueryEscape(next)
}

func (a *OIDC) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /auth/login", a.login)
	mux.HandleFunc("GET /auth/callback", a.callback)
	mux.HandleFunc("POST /auth/logout", a.logout)
	mux.HandleFunc("GET /auth/signed-out", a.signedOut)
}

func (a *OIDC) User(r *http.Request) (User, bool) {
	c, err := r.Cookie(a.sessionCookie)
	if err != nil {
		return User{}, false
	}
	var u User
	if err := a.codec.Open(sessionPurpose, c.Value, &u); err != nil || time.Now().After(u.Expires) {
		return User{}, false
	}
	return u, true
}

func (a *OIDC) login(w http.ResponseWriter, r *http.Request) {
	st := loginState{
		State:    randomString(),
		Nonce:    randomString(),
		Verifier: oauth2.GenerateVerifier(),
		Next:     safeNext(r.URL.Query().Get("next")),
		Expires:  time.Now().Add(loginTTL),
	}
	v, err := a.codec.Seal(loginPurpose, st)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	a.setCookie(w, a.loginCookie, v, loginTTL)
	http.Redirect(w, r, a.oauth.AuthCodeURL(st.State, oidc.Nonce(st.Nonce), oauth2.S256ChallengeOption(st.Verifier)), http.StatusFound)
}

func (a *OIDC) callback(w http.ResponseWriter, r *http.Request) {
	fail := func(reason string, err error) {
		a.log.Warn("login failed", "event", "login_failed", "reason", reason, "err", err,
			"remote", r.RemoteAddr, "forwarded_for", r.Header.Get("X-Forwarded-For"))
		http.Error(w, "login failed: "+reason, http.StatusUnauthorized)
	}
	c, err := r.Cookie(a.loginCookie)
	if err != nil {
		fail("no login in progress", err)
		return
	}
	a.clearCookie(w, a.loginCookie)
	var st loginState
	if err := a.codec.Open(loginPurpose, c.Value, &st); err != nil || time.Now().After(st.Expires) {
		fail("login expired", err)
		return
	}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		fail("provider returned "+e, errors.New(q.Get("error_description")))
		return
	}
	if q.Get("state") == "" || q.Get("state") != st.State {
		fail("state mismatch", nil)
		return
	}
	tok, err := a.oauth.Exchange(r.Context(), q.Get("code"), oauth2.VerifierOption(st.Verifier))
	if err != nil {
		fail("code exchange", err)
		return
	}
	rawID, ok := tok.Extra("id_token").(string)
	if !ok {
		fail("no id_token", nil)
		return
	}
	idt, err := a.verifier.Verify(r.Context(), rawID)
	if err != nil {
		fail("id_token invalid", err)
		return
	}
	if idt.Nonce != st.Nonce {
		fail("nonce mismatch", nil)
		return
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		fail("claims", err)
		return
	}
	if _, present := claims[a.cfg.GroupsClaim]; !present {
		// Some providers only release groups from the userinfo endpoint.
		if ui, err := a.provider.UserInfo(r.Context(), oauth2.StaticTokenSource(tok)); err == nil {
			// OIDC Core 5.3.2: userinfo must describe the same subject.
			if ui.Subject != idt.Subject {
				fail("userinfo subject mismatch", nil)
				return
			}
			var extra map[string]any
			if ui.Claims(&extra) == nil {
				for k, v := range extra {
					if _, exists := claims[k]; !exists {
						claims[k] = v
					}
				}
			}
		}
	}
	groups := stringList(claims[a.cfg.GroupsClaim])
	if a.cfg.RelevantGroups != nil {
		groups = a.cfg.RelevantGroups(groups)
	}
	u := User{
		Subject: idt.Subject,
		Name:    firstString(claims, "preferred_username", "name"),
		Email:   firstString(claims, "email"),
		Groups:  groups,
		Expires: time.Now().Add(a.cfg.SessionTTL),
	}
	v, err := a.codec.Seal(sessionPurpose, u)
	if err != nil {
		fail("session", err)
		return
	}
	if len(v) > maxCookieBytes {
		fail("session too large for a cookie", fmt.Errorf("%d bytes for %d groups", len(v), len(u.Groups)))
		return
	}
	a.setCookie(w, a.sessionCookie, v, a.cfg.SessionTTL)
	a.log.Info("login", "event", "login", "user", u.Display(), "sub", u.Subject, "groups", u.Groups,
		"remote", r.RemoteAddr, "forwarded_for", r.Header.Get("X-Forwarded-For"))
	http.Redirect(w, r, st.Next, http.StatusFound)
}

// logout clears the local session. Sessions are stateless, so a copy of the
// cookie stays valid until it expires (see SessionTTL).
func (a *OIDC) logout(w http.ResponseWriter, r *http.Request) {
	if !a.sameOrigin(r) {
		http.Error(w, "cross-site request refused", http.StatusForbidden)
		return
	}
	if u, ok := a.User(r); ok {
		a.log.Info("logout", "event", "logout", "user", u.Display())
	}
	a.clearCookie(w, a.sessionCookie)
	http.Redirect(w, r, "/auth/signed-out", http.StatusSeeOther)
}

var signedOutPage = template.Must(template.New("").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
{{if .}}<meta http-equiv="refresh" content="0;url={{.}}">{{end}}
<title>Signed out</title><link rel="stylesheet" href="/static/style.css"></head>
<body><main><h1>Signed out</h1>
{{if .}}<p><a href="{{.}}">Continue to sign out of your identity provider</a></p>{{end}}
<p><a href="/">Sign in again</a></p></main></body></html>`))

// signedOut continues to the provider's end-session endpoint. It is a separate
// GET page (rather than a redirect from the logout POST) so that a strict CSP
// form-action does not block the cross-origin hop.
func (a *OIDC) signedOut(w http.ResponseWriter, r *http.Request) {
	target := ""
	if a.endSession != "" {
		if u, err := url.Parse(a.endSession); err == nil {
			q := u.Query()
			q.Set("client_id", a.cfg.ClientID)
			q.Set("post_logout_redirect_uri", strings.TrimRight(a.cfg.PublicURL, "/")+"/")
			u.RawQuery = q.Encode()
			target = u.String()
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = signedOutPage.Execute(w, template.URL(target))
}

// sameOrigin rejects cross-site form posts using Fetch Metadata and Origin.
func (a *OIDC) sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != a.publicOrigin {
		return false
	}
	return true
}

func (a *OIDC) setCookie(w http.ResponseWriter, name, value string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: int(ttl.Seconds()),
		HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteLaxMode,
	})
}

func (a *OIDC) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteLaxMode,
	})
}

// safeNext only allows local paths, preventing open redirects. It rejects any
// control character, backslash or scheme/host, and rebuilds the target from
// the parsed path and query.
func safeNext(next string) string {
	if next == "" {
		return "/"
	}
	for i := 0; i < len(next); i++ {
		if c := next[i]; c < 0x20 || c == 0x7f || c == '\\' {
			return "/"
		}
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Opaque != "" || u.User != nil {
		return "/"
	}
	p := u.EscapedPath()
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return "/"
	}
	if u.RawQuery != "" {
		p += "?" + u.RawQuery
	}
	return p
}

func randomString() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func firstString(claims map[string]any, names ...string) string {
	for _, n := range names {
		if s, ok := claims[n].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func stringList(v any) []string {
	switch t := v.(type) {
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
