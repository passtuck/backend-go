package api

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/passtuck/backend-go/internal/config"
	"github.com/passtuck/backend-go/internal/httpx"
)

func captchaServer(t *testing.T, verifyURL string) *Server {
	t.Helper()
	return &Server{
		Deps:       Deps{Config: config.Config{TurnstileKey: "secret", TurnstileSite: "site"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))},
		captchaURL: verifyURL,
	}
}

func fakeTurnstile(t *testing.T, status int, body string) string {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.PostForm.Get("secret") != "secret" || r.PostForm.Get("remoteip") != "203.0.113.7" {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	t.Cleanup(ts.Close)
	return ts.URL
}

func captchaCode(err error) string {
	var e *httpx.Error
	if errors.As(err, &e) {
		return e.Code
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func TestVerifyCaptcha(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name   string
		status int
		body   string
		token  string
		want   string
	}{
		{"ok", 200, `{"success":true,"action":"signup"}`, "tok", ""},
		{"rejected", 200, `{"success":false,"error-codes":["invalid-input-response"]}`, "tok", "captcha_failed"},
		{"wrong action", 200, `{"success":true,"action":"login"}`, "tok", "captcha_failed"},
		{"empty token", 200, `{"success":true,"action":"signup"}`, "", "captcha_failed"},
		{"provider error", 500, `oops`, "tok", "captcha_unavailable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := captchaServer(t, fakeTurnstile(t, c.status, c.body))
			if got := captchaCode(s.verifyCaptcha(ctx, c.token, "203.0.113.7")); got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestVerifyCaptchaDisabled(t *testing.T) {
	s := captchaServer(t, "http://127.0.0.1:1")
	s.Config.TurnstileKey = ""
	if err := s.verifyCaptcha(context.Background(), "", ""); err != nil {
		t.Fatalf("disabled captcha must pass, got %v", err)
	}
}

func TestVerifyCaptchaUnreachable(t *testing.T) {
	s := captchaServer(t, "http://127.0.0.1:1")
	if got := captchaCode(s.verifyCaptcha(context.Background(), "tok", "203.0.113.7")); got != "captcha_unavailable" {
		t.Fatalf("got %q", got)
	}
}

func TestCaptchaConfigHidesSiteKeyWithoutSecret(t *testing.T) {
	e := newEnvWith(t, func(c *config.Config) { c.TurnstileSite = "site-only" })
	r := e.expect(e.call("GET", "/api/auth/captcha", "", nil), 200, "captcha config")
	if r.body["siteKey"] != "" {
		t.Fatalf("siteKey leaked without secret: %v", r.body["siteKey"])
	}
}
