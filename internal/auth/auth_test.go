package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// fakeProvider is a minimal OpenID Connect provider for tests.
type fakeProvider struct {
	srv      *httptest.Server
	key      *rsa.PrivateKey
	clientID string
	groups   []string
	// tamper, when set, mutates the ID token claims before signing.
	tamper func(map[string]any)

	mu    sync.Mutex
	codes map[string]pending
}

type pending struct {
	nonce, challenge, redirect string
}

func newFakeProvider(t *testing.T) *fakeProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeProvider{key: key, clientID: "tvb", groups: []string{"orders-team"}, codes: map[string]pending{}}
	mux := http.NewServeMux()
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	iss := p.srv.URL
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                iss,
			"authorization_endpoint":                iss + "/authorize",
			"token_endpoint":                        iss + "/token",
			"jwks_uri":                              iss + "/jwks",
			"end_session_endpoint":                  iss + "/logout",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
			http.Error(w, "PKCE required", 400)
			return
		}
		code := randomString()
		p.mu.Lock()
		p.codes[code] = pending{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri")}
		p.mu.Unlock()
		u, _ := url.Parse(q.Get("redirect_uri"))
		v := u.Query()
		v.Set("code", code)
		v.Set("state", q.Get("state"))
		u.RawQuery = v.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		p.mu.Lock()
		pd, ok := p.codes[r.PostForm.Get("code")]
		delete(p.codes, r.PostForm.Get("code"))
		p.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != pd.challenge || r.PostForm.Get("redirect_uri") != pd.redirect {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
			return
		}
		claims := map[string]any{
			"iss": iss, "aud": p.clientID, "sub": "user-1", "nonce": pd.nonce,
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
			"email": "dev@example.com", "groups": p.groups,
		}
		if p.tamper != nil {
			p.tamper(claims)
		}
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
		idt, _ := jwt.Signed(signer).Claims(claims).Serialize()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600, "id_token": idt})
	})
	return p
}

// app wires an OIDC authenticator into a test server with one protected page.
func newApp(t *testing.T, p *fakeProvider) (*httptest.Server, *OIDC) {
	t.Helper()
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	a, err := NewOIDC(context.Background(), OIDCConfig{
		Issuer: p.srv.URL, ClientID: p.clientID, ClientSecret: "s3cret", PublicURL: srv.URL,
		SessionKey: []byte(strings.Repeat("k", 32)),
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	a.Register(mux)
	mux.HandleFunc("/protected", func(w http.ResponseWriter, r *http.Request) {
		u, ok := a.User(r)
		if !ok {
			http.Redirect(w, r, a.LoginURL(r.URL.RequestURI()), http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "hello "+u.Display()+" "+strings.Join(u.Groups, ","))
	})
	return srv, a
}

func browser(t *testing.T) *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar}
}

func get(t *testing.T, c *http.Client, u string) (int, string) {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestLoginFlow(t *testing.T) {
	p := newFakeProvider(t)
	srv, _ := newApp(t, p)
	c := browser(t)
	code, body := get(t, c, srv.URL+"/protected?x=1")
	if code != 200 || body != "hello dev@example.com orders-team" {
		t.Fatalf("got %d %q", code, body)
	}
	// Session persists.
	if code, body = get(t, c, srv.URL+"/protected"); code != 200 || !strings.HasPrefix(body, "hello ") {
		t.Fatalf("second request: %d %q", code, body)
	}
	// Logout clears the session and redirects to the provider's end-session endpoint.
	nc := &http.Client{Jar: c.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := nc.Post(srv.URL+"/auth/logout", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if loc := resp.Header.Get("Location"); loc != p.srv.URL+"/logout" {
		t.Fatalf("logout location %q", loc)
	}
	resp, err = nc.Get(srv.URL + "/protected")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("after logout want redirect to login, got %d", resp.StatusCode)
	}
}

func TestRejectsBadTokens(t *testing.T) {
	cases := map[string]func(map[string]any){
		"wrong nonce":    func(c map[string]any) { c["nonce"] = "evil" },
		"wrong audience": func(c map[string]any) { c["aud"] = "someone-else" },
		"expired":        func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() },
		"wrong issuer":   func(c map[string]any) { c["iss"] = "https://evil.example" },
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			p := newFakeProvider(t)
			p.tamper = tamper
			srv, _ := newApp(t, p)
			if code, _ := get(t, browser(t), srv.URL+"/protected"); code != http.StatusUnauthorized {
				t.Fatalf("want 401, got %d", code)
			}
		})
	}
}

func TestCallbackWithoutLoginOrBadState(t *testing.T) {
	p := newFakeProvider(t)
	srv, _ := newApp(t, p)
	if code, _ := get(t, browser(t), srv.URL+"/auth/callback?code=x&state=y"); code != http.StatusUnauthorized {
		t.Fatalf("callback without login cookie: %d", code)
	}
	// Start a login, then come back with a different state.
	c := browser(t)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Get(srv.URL + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if code, _ := get(t, c, srv.URL+"/auth/callback?code=x&state=forged"); code != http.StatusUnauthorized {
		t.Fatalf("forged state: %d", code)
	}
}

func TestForgedSessionCookie(t *testing.T) {
	p := newFakeProvider(t)
	srv, a := newApp(t, p)
	other, _ := NewCodec([]byte(strings.Repeat("x", 32)))
	forged, _ := other.Seal(sessionCookie, User{Subject: "admin", Groups: []string{"admins"}, Expires: time.Now().Add(time.Hour)})
	req := httptest.NewRequest("GET", srv.URL+"/protected", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: forged})
	if _, ok := a.User(req); ok {
		t.Fatal("session sealed with another key must be rejected")
	}
	// A login-state cookie must not be usable as a session (purpose binding).
	own, _ := a.codec.Seal(loginCookie, User{Subject: "admin", Expires: time.Now().Add(time.Hour)})
	req = httptest.NewRequest("GET", srv.URL+"/protected", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: own})
	if _, ok := a.User(req); ok {
		t.Fatal("cookie sealed for another purpose must be rejected")
	}
	expired, _ := a.codec.Seal(sessionCookie, User{Subject: "u", Expires: time.Now().Add(-time.Minute)})
	req = httptest.NewRequest("GET", srv.URL+"/protected", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: expired})
	if _, ok := a.User(req); ok {
		t.Fatal("expired session must be rejected")
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"":                     "/",
		"/keys?p=1":            "/keys?p=1",
		"//evil.example/":      "/",
		`/\evil.example`:       "/",
		"https://evil.example": "/",
		"relative":             "/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStringList(t *testing.T) {
	if got := stringList([]any{"a", 1, "b"}); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("got %v", got)
	}
	if got := stringList("solo"); len(got) != 1 {
		t.Errorf("got %v", got)
	}
	if got := stringList(nil); got != nil {
		t.Errorf("got %v", got)
	}
}
