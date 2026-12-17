package web

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/trickyearlobe/TrickyValkeyBrowser/internal/access"
	"github.com/trickyearlobe/TrickyValkeyBrowser/internal/auth"
	"github.com/trickyearlobe/TrickyValkeyBrowser/internal/store"
)

type fakeStore struct {
	err   error
	data  map[string]string
	gets  []string
	scans []string
}

func (f *fakeStore) Ping(context.Context) error { return nil }

func (f *fakeStore) Scan(_ context.Context, match string, _ uint64, _ int, keep func(string) bool) (store.Page, error) {
	f.scans = append(f.scans, match)
	var p store.Page
	for k := range f.data {
		p.Scanned++
		if keep(k) {
			p.Keys = append(p.Keys, k)
		}
	}
	return p, nil
}

func (f *fakeStore) Get(_ context.Context, k string) (store.Value, error) {
	f.gets = append(f.gets, k)
	if f.err != nil {
		return store.Value{}, f.err
	}
	v, ok := f.data[k]
	if !ok {
		return store.Value{}, store.ErrNotFound
	}
	return store.Value{Key: k, Type: "string", Raw: []byte(v), Length: int64(len(v)), TTL: time.Minute, Memory: 64}, nil
}

// fixedAuth signs every request in as a user with the given groups.
type fixedAuth struct{ groups []string }

func (a fixedAuth) User(*http.Request) (auth.User, bool) {
	return auth.User{Subject: "u1", Email: "dev@example.com", Groups: a.groups}, true
}
func (fixedAuth) Register(*http.ServeMux) {}
func (fixedAuth) LoginURL(string) string  { return "/auth/login" }

func newTestServer(t *testing.T, groups []string) (*Server, *fakeStore) {
	t.Helper()
	pol, err := access.Parse("orders-team=orders:*;admins=*")
	if err != nil {
		t.Fatal(err)
	}
	fs := &fakeStore{data: map[string]string{
		"orders:1": `{"@class":"com.example.Order","id":1}`,
		"orders:2": "<b>not html</b>",
		"secret:1": "nope",
	}}
	s, err := New(Config{Auth: fixedAuth{groups}, Policy: pol, Store: fs, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return s, fs
}

func do(s http.Handler, path string) (*httptest.ResponseRecorder, string) {
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	return rec, rec.Body.String()
}

func TestScopedAccess(t *testing.T) {
	s, fs := newTestServer(t, []string{"orders-team"})

	rec, body := do(s, "/keys?p=orders:*")
	if rec.Code != 200 || !strings.Contains(body, "orders:1") || strings.Contains(body, "secret:1") {
		t.Fatalf("list: %d %s", rec.Code, body)
	}
	if rec, _ := do(s, "/keys?p=*"); rec.Code != http.StatusForbidden {
		t.Fatalf("unlisted pattern must be refused, got %d", rec.Code)
	}
	if rec, _ := do(s, "/key?k=secret:1"); rec.Code != http.StatusForbidden {
		t.Fatalf("out-of-scope key must be refused, got %d", rec.Code)
	}
	for _, k := range fs.gets {
		if k == "secret:1" {
			t.Fatal("out-of-scope key must not even be read from the store")
		}
	}
}

func TestAdminSeesAll(t *testing.T) {
	s, _ := newTestServer(t, []string{"admins"})
	if rec, body := do(s, "/keys?p=*"); rec.Code != 200 || !strings.Contains(body, "secret:1") {
		t.Fatalf("admin list: %d", rec.Code)
	}
}

func TestNoGroupsNoAccess(t *testing.T) {
	s, _ := newTestServer(t, []string{"someone-else"})
	if rec, body := do(s, "/"); rec.Code != http.StatusForbidden || !strings.Contains(body, "no access") {
		t.Fatalf("got %d", rec.Code)
	}
}

func TestValueRenderingAndEscaping(t *testing.T) {
	s, _ := newTestServer(t, []string{"orders-team"})
	rec, body := do(s, "/key?k=orders:2")
	if rec.Code != 200 || strings.Contains(body, "<b>not html</b>") || !strings.Contains(body, "&lt;b&gt;not html&lt;/b&gt;") {
		t.Fatalf("value must be HTML-escaped: %s", body)
	}
	_, body = do(s, "/key?k=orders:1&hints=hide")
	if strings.Contains(body, "@class") || !strings.Contains(body, "Show Jackson type hints") {
		t.Fatalf("hints should be hidden: %s", body)
	}
	if rec, _ := do(s, "/key?k=orders:missing"); rec.Code != http.StatusNotFound {
		t.Fatalf("missing key: %d", rec.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	s, _ := newTestServer(t, []string{"orders-team"})
	rec, _ := do(s, "/")
	for h, want := range map[string]string{
		"Content-Security-Policy": "default-src 'none'",
		"Cache-Control":           "no-store",
		"X-Frame-Options":         "DENY",
		"Referrer-Policy":         "no-referrer",
	} {
		if !strings.Contains(rec.Header().Get(h), want) {
			t.Errorf("%s = %q, want %q", h, rec.Header().Get(h), want)
		}
	}
}

func TestUnauthenticatedRedirects(t *testing.T) {
	pol, _ := access.Parse("*=x:*")
	s, err := New(Config{Auth: noUser{}, Policy: pol, Store: &fakeStore{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := do(s, "/keys?p=x:*")
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "/auth/login") {
		t.Fatalf("got %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if rec, _ := do(s, "/healthz"); rec.Code != 200 {
		t.Fatalf("healthz must not need auth: %d", rec.Code)
	}
}

type noUser struct{}

func (noUser) User(*http.Request) (auth.User, bool) { return auth.User{}, false }
func (noUser) Register(*http.ServeMux)              {}
func (noUser) LoginURL(next string) string          { return "/auth/login?next=" + next }

func TestErrorsAreGeneric(t *testing.T) {
	s, fs := newTestServer(t, []string{"orders-team"})
	fs.err = errors.New("NOPERM User browser has no permissions to run the 'get' command")
	rec, body := do(s, "/key?k=orders:1")
	if rec.Code != http.StatusBadGateway || strings.Contains(body, "NOPERM") || strings.Contains(body, "browser") && strings.Contains(body, "permissions") {
		t.Fatalf("internal error text leaked: %d %s", rec.Code, body)
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "form-action 'self'") {
		t.Error("CSP must restrict form-action")
	}
}
