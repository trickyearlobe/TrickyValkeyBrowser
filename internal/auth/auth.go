// Package auth provides OpenID Connect login (authorization code flow with PKCE)
// and encrypted, stateless session cookies.
package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	sessionCookie = "tvb_session"
	loginCookie   = "tvb_login"
	loginTTL      = 10 * time.Minute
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
	PublicURL   string
	Scopes      []string
	GroupsClaim string
	SessionTTL  time.Duration
	SessionKey  []byte
}

// OIDC authenticates users against an OpenID Connect provider.
type OIDC struct {
	cfg        OIDCConfig
	oauth      oauth2.Config
	verifier   *oidc.IDTokenVerifier
	provider   *oidc.Provider
	codec      *Codec
	secure     bool
	endSession string
	log        *slog.Logger
}

// NewOIDC performs provider discovery and returns a ready authenticator.
func NewOIDC(ctx context.Context, cfg OIDCConfig, log *slog.Logger) (*OIDC, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" || cfg.PublicURL == "" {
		return nil, errors.New("OIDC needs issuer, client ID and public URL")
	}
	pub, err := url.Parse(cfg.PublicURL)
	if err != nil || pub.Scheme == "" || pub.Host == "" {
		return nil, fmt.Errorf("invalid public URL %q", cfg.PublicURL)
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 8 * time.Hour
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
	a := &OIDC{
		cfg: cfg,
		oauth: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  strings.TrimRight(cfg.PublicURL, "/") + "/auth/callback",
			Scopes:       cfg.Scopes,
		},
		verifier:   provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		provider:   provider,
		codec:      codec,
		secure:     pub.Scheme == "https",
		endSession: meta.EndSession,
		log:        log,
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
}

func (a *OIDC) User(r *http.Request) (User, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return User{}, false
	}
	var u User
	if err := a.codec.Open(sessionCookie, c.Value, &u); err != nil || time.Now().After(u.Expires) {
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
	v, err := a.codec.Seal(loginCookie, st)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	a.setCookie(w, loginCookie, v, loginTTL)
	http.Redirect(w, r, a.oauth.AuthCodeURL(st.State, oidc.Nonce(st.Nonce), oauth2.S256ChallengeOption(st.Verifier)), http.StatusFound)
}

func (a *OIDC) callback(w http.ResponseWriter, r *http.Request) {
	fail := func(reason string, err error) {
		a.log.Warn("login failed", "event", "login_failed", "reason", reason, "err", err, "remote", r.RemoteAddr)
		http.Error(w, "login failed: "+reason, http.StatusUnauthorized)
	}
	c, err := r.Cookie(loginCookie)
	if err != nil {
		fail("no login in progress", err)
		return
	}
	a.clearCookie(w, loginCookie)
	var st loginState
	if err := a.codec.Open(loginCookie, c.Value, &st); err != nil || time.Now().After(st.Expires) {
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
	u := User{
		Subject: idt.Subject,
		Name:    firstString(claims, "preferred_username", "name"),
		Email:   firstString(claims, "email"),
		Groups:  stringList(claims[a.cfg.GroupsClaim]),
		Expires: time.Now().Add(a.cfg.SessionTTL),
	}
	v, err := a.codec.Seal(sessionCookie, u)
	if err != nil {
		fail("session", err)
		return
	}
	a.setCookie(w, sessionCookie, v, a.cfg.SessionTTL)
	a.log.Info("login", "event", "login", "user", u.Display(), "sub", u.Subject, "groups", u.Groups)
	http.Redirect(w, r, st.Next, http.StatusFound)
}

func (a *OIDC) logout(w http.ResponseWriter, r *http.Request) {
	if u, ok := a.User(r); ok {
		a.log.Info("logout", "event", "logout", "user", u.Display())
	}
	a.clearCookie(w, sessionCookie)
	target := "/"
	if a.endSession != "" {
		target = a.endSession
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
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

// safeNext only allows local absolute paths, preventing open redirects.
func safeNext(next string) string {
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, `/\`) {
		return "/"
	}
	return next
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
