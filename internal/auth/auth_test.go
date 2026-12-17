package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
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
	// groupsViaUserinfo moves the groups claim from the ID token to /userinfo,
	// which reports userinfoSub as its subject.
	groupsViaUserinfo bool
	userinfoSub       string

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
			"userinfo_endpoint":                     iss + "/userinfo",
			"jwks_uri":                              iss + "/jwks",
			"end_session_endpoint":                  iss + "/logout",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"sub": p.userinfoSub, "groups": p.groups})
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
		if p.groupsViaUserinfo {
			delete(claims, "groups")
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
func newApp(t *testing.T, p *fakeProvider, mods ...func(*OIDCConfig)) (*httptest.Server, *OIDC) {
	t.Helper()
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	cfg := OIDCConfig{
		Issuer: p.srv.URL, ClientID: p.clientID, ClientSecret: "s3cret", PublicURL: srv.URL,
		AllowInsecureHTTP: true, SessionKey: []byte(strings.Repeat("k", 32)),
	}
	for _, m := range mods {
		m(&cfg)
	}
	a, err := NewOIDC(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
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
	// Logout clears the session, then a signed-out page continues to the provider.
	nc := &http.Client{Jar: c.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := nc.Post(srv.URL+"/auth/logout", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if loc := resp.Header.Get("Location"); loc != "/auth/signed-out" {
		t.Fatalf("logout location %q", loc)
	}
	_, page := get(t, nc, srv.URL+"/auth/signed-out")
	for _, want := range []string{p.srv.URL + "/logout?", "client_id=tvb", "post_logout_redirect_uri=" + url.QueryEscape(srv.URL+"/")} {
		if !strings.Contains(strings.ReplaceAll(page, "&amp;", "&"), want) {
			t.Fatalf("signed-out page missing %q:\n%s", want, page)
		}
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

func TestCrossSiteLogoutRefused(t *testing.T) {
	p := newFakeProvider(t)
	srv, _ := newApp(t, p)
	for name, hdr := range map[string][2]string{
		"fetch metadata": {"Sec-Fetch-Site", "cross-site"},
		"origin":         {"Origin", "https://evil.example"},
	} {
		req, _ := http.NewRequest("POST", srv.URL+"/auth/logout", nil)
		req.Header.Set(hdr[0], hdr[1])
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: want 403, got %d", name, resp.StatusCode)
		}
	}
}

func TestGroupsFromUserinfo(t *testing.T) {
	p := newFakeProvider(t)
	p.groupsViaUserinfo, p.userinfoSub = true, "user-1"
	srv, _ := newApp(t, p)
	if code, body := get(t, browser(t), srv.URL+"/protected"); code != 200 || !strings.HasSuffix(body, "orders-team") {
		t.Fatalf("got %d %q", code, body)
	}
	p2 := newFakeProvider(t)
	p2.groupsViaUserinfo, p2.userinfoSub = true, "someone-else"
	srv2, _ := newApp(t, p2)
	if code, _ := get(t, browser(t), srv2.URL+"/protected"); code != http.StatusUnauthorized {
		t.Fatalf("userinfo with a different sub must be rejected, got %d", code)
	}
}

func TestManyGroups(t *testing.T) {
	p := newFakeProvider(t)
	for i := 0; i < 120; i++ {
		p.groups = append(p.groups, fmt.Sprintf("%08x-1111-2222-3333-444455556666", i))
	}
	// Without filtering the cookie would be too big: refuse clearly instead of looping.
	srv, _ := newApp(t, p)
	if code, body := get(t, browser(t), srv.URL+"/protected"); code != http.StatusUnauthorized || !strings.Contains(body, "too large") {
		t.Fatalf("want clear refusal, got %d %q", code, body)
	}
	// With the policy filter, only relevant groups are kept and login works.
	srv2, _ := newApp(t, p, func(c *OIDCConfig) {
		c.RelevantGroups = func(g []string) []string {
			var out []string
			for _, x := range g {
				if x == "orders-team" {
					out = append(out, x)
				}
			}
			return out
		}
	})
	if code, body := get(t, browser(t), srv2.URL+"/protected"); code != 200 || body != "hello dev@example.com orders-team" {
		t.Fatalf("got %d %q", code, body)
	}
}

func TestInsecurePublicURLRefused(t *testing.T) {
	p := newFakeProvider(t)
	_, err := NewOIDC(context.Background(), OIDCConfig{
		Issuer: p.srv.URL, ClientID: "tvb", PublicURL: "http://keys.example.com",
		SessionKey: []byte(strings.Repeat("k", 32)),
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil || !strings.Contains(err.Error(), "not https") {
		t.Fatalf("want refusal, got %v", err)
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
	forged, _ := other.Seal(sessionPurpose, User{Subject: "admin", Groups: []string{"admins"}, Expires: time.Now().Add(time.Hour)})
	req := httptest.NewRequest("GET", srv.URL+"/protected", nil)
	req.AddCookie(&http.Cookie{Name: a.sessionCookie, Value: forged})
	if _, ok := a.User(req); ok {
		t.Fatal("session sealed with another key must be rejected")
	}
	// A login-state cookie must not be usable as a session (purpose binding).
	own, _ := a.codec.Seal(loginPurpose, User{Subject: "admin", Expires: time.Now().Add(time.Hour)})
	req = httptest.NewRequest("GET", srv.URL+"/protected", nil)
	req.AddCookie(&http.Cookie{Name: a.sessionCookie, Value: own})
	if _, ok := a.User(req); ok {
		t.Fatal("cookie sealed for another purpose must be rejected")
	}
	expired, _ := a.codec.Seal(sessionPurpose, User{Subject: "u", Expires: time.Now().Add(-time.Minute)})
	req = httptest.NewRequest("GET", srv.URL+"/protected", nil)
	req.AddCookie(&http.Cookie{Name: a.sessionCookie, Value: expired})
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
		"/%09/evil.example":    "/%09/evil.example", // stays encoded: a local path
		"/\t/evil.example":     "/",
		"/\n/evil.example":     "/",
		"/ok/\\evil":           "/",
		"/keys?p=a%2Fb&q=1":    "/keys?p=a%2Fb&q=1",
		"/a b":                 "/a%20b",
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

// The full login flow must never end on another site, whatever "next" says.
func TestOpenRedirectThroughLogin(t *testing.T) {
	p := newFakeProvider(t)
	srv, _ := newApp(t, p)
	for _, next := range []string{"/%09/evil.example/phish", "//evil.example", "/%5C%5Cevil.example", "https://evil.example", "/%0A/evil.example"} {
		c := browser(t)
		var last *http.Response
		c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if req.URL.Host != "" && req.URL.Host != strings.TrimPrefix(srv.URL, "http://") && req.URL.Host != strings.TrimPrefix(p.srv.URL, "http://") {
				return fmt.Errorf("redirected off-site to %s", req.URL)
			}
			last = req.Response
			return nil
		}
		resp, err := c.Get(srv.URL + "/auth/login?next=" + next)
		if err != nil {
			t.Fatalf("next=%s: %v", next, err)
		}
		resp.Body.Close()
		if loc := last.Header.Get("Location"); strings.ContainsAny(loc, "\t\n\\") || strings.HasPrefix(loc, "//") {
			t.Fatalf("next=%s: unsafe final Location %q", next, loc)
		}
	}
}
