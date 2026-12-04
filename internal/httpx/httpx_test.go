package httpx

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNormalizeEmail(t *testing.T) {
	valid := map[string]string{
		"  Max@Example.COM ": "max@example.com",
		"a.b+tag@mail.co.uk": "a.b+tag@mail.co.uk",
	}
	for in, want := range valid {
		got, ok := NormalizeEmail(in)
		if !ok || got != want {
			t.Errorf("NormalizeEmail(%q) = %q %v, want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"plain", "@example.com", "a..b@example.com", ".a@example.com", "a@localhost", "a@b.c", "a.@example.com"} {
		if _, ok := NormalizeEmail(in); ok {
			t.Errorf("%q must be rejected", in)
		}
	}
}

func TestFormats(t *testing.T) {
	if !IsCipher("v1.aGVsbG8=.d29ybGQ=") || IsCipher("v2.a.b") || IsCipher("v1.a") {
		t.Error("cipher format check is wrong")
	}
	if !IsSealed("s1.a.b.c") || IsSealed("s1.a.b") || !IsSealed("s2.a.k.b.c") || IsSealed("s2.a.b.c") || IsSealed("s1.a.k.b.c") {
		t.Error("sealed format check is wrong")
	}
	if !IsPublicKey("aGVsbG8=") || !IsPublicKey("h1.aGVsbG8=.d29ybGQ=") || IsPublicKey("h1.aGVsbG8=") || IsPublicKey("h2.a.b") || !IsHybridPublicKey("h1.a.b") || IsHybridPublicKey("aGVsbG8=") {
		t.Error("public key format check is wrong")
	}
	if !IsUUID("0b9e7a3a-5e0f-4c4a-9a8e-1f2d3c4b5a69") || IsUUID("not-a-uuid") {
		t.Error("uuid check is wrong")
	}
	if !IsCode(" 123456 ") || IsCode("12345a") {
		t.Error("code check is wrong")
	}
	if !(KDF{Alg: "argon2id", MemoryKiB: 65536, Iterations: 3, Parallelism: 1}).Valid() || (KDF{Alg: "argon2id", MemoryKiB: 1024, Iterations: 3, Parallelism: 1}).Valid() {
		t.Error("kdf validation is wrong")
	}
}

func TestTimeMatchesJavaScriptISOString(t *testing.T) {
	ts := time.Date(2026, 11, 29, 10, 2, 3, 456_789_000, time.FixedZone("EET", 2*3600))
	b, _ := json.Marshal(TimeOf(ts))
	if string(b) != `"2026-11-29T08:02:03.456Z"` {
		t.Errorf("got %s", b)
	}
}

func TestRateLimiter(t *testing.T) {
	l := NewRateLimiter(time.Minute)
	now := time.Unix(1_000, 0)
	l.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if !l.Allow("k", 3) {
			t.Fatalf("request %d must pass", i)
		}
	}
	if l.Allow("k", 3) {
		t.Error("fourth request must be limited")
	}
	now = now.Add(time.Minute)
	if !l.Allow("k", 3) {
		t.Error("limit must reset after the window")
	}
}

type denyAll struct{}

func (denyAll) Authenticate(_ context.Context, _ *http.Request) (string, string, error) {
	return "", "", ErrUnauthorized
}

func TestRouterErrorsAndAuth(t *testing.T) {
	rt := NewRouter(denyAll{}, nil)
	rt.Handle("GET /api/secret", func(w http.ResponseWriter, r *http.Request) error { return nil })
	rt.Handle("POST /api/fail", func(w http.ResponseWriter, r *http.Request) error { return Fail(409, "conflict_code") }, Public())
	h := Chain(rt.Mux(), ResolveIP(false), SecurityHeaders)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/secret", nil))
	if rec.Code != 401 || !strings.Contains(rec.Body.String(), `"unauthorized"`) {
		t.Errorf("unauthenticated request: %d %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Error("security headers missing")
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/fail", strings.NewReader("{}")))
	if rec.Code != 409 || rec.Body.String() != `{"error":"conflict_code"}` {
		t.Errorf("error response: %d %s", rec.Code, rec.Body)
	}
}

func TestCORSAllowsExtensions(t *testing.T) {
	h := CORS([]string{"app://passtuck"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	cases := map[string]bool{
		"app://passtuck": true,
		"moz-extension://4b1c2e1a-0000-4000-8000-1": true,
		"chrome-extension://abcdefghijklmnop":       true,
		"chrome-extension://":                       false,
		"chrome-extension://x/evil":                 false,
		"https://evil.example":                      false,
	}
	for origin, want := range cases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodOptions, "/api/auth/prelogin", nil)
		req.Header.Set("Origin", origin)
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get("Access-Control-Allow-Origin") == origin; got != want {
			t.Errorf("%s: allowed=%v, want %v", origin, got, want)
		}
	}
}

func TestResolveIPUsesTheProxyAddedHop(t *testing.T) {
	var got string
	h := ResolveIP(true)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = ClientIP(r) }))
	cases := []struct {
		name   string
		header []string
		want   string
	}{
		{"single hop", []string{"198.51.100.7"}, "198.51.100.7"},
		{"spoofed first hop", []string{"10.0.0.1, 198.51.100.7"}, "198.51.100.7"},
		{"repeated header", []string{"10.0.0.1", "198.51.100.7"}, "198.51.100.7"},
		{"no header", nil, "192.0.2.1"},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "192.0.2.1:1234"
		for _, v := range c.header {
			req.Header.Add("X-Forwarded-For", v)
		}
		h.ServeHTTP(httptest.NewRecorder(), req)
		if got != c.want {
			t.Errorf("%s: client IP %q, want %q", c.name, got, c.want)
		}
	}
}
