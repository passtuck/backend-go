package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/passtuck/backend-go/internal/httpx"
)

const (
	turnstileVerifyURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	captchaAction      = "signup"
)

var (
	errCaptchaFailed      = httpx.Fail(400, "captcha_failed")
	errCaptchaUnavailable = httpx.Fail(503, "captcha_unavailable")
	captchaClient         = &http.Client{Timeout: 8 * time.Second}
)

func (s *Server) captchaEnabled() bool {
	return s.Config.TurnstileKey != "" && s.Config.TurnstileSite != ""
}

func (s *Server) captchaConfig(w http.ResponseWriter, r *http.Request) error {
	site := ""
	if s.captchaEnabled() {
		site = s.Config.TurnstileSite
	}
	return reply(w, 200, map[string]string{"siteKey": site})
}

func (s *Server) verifyCaptcha(ctx context.Context, token, ip string) error {
	if !s.captchaEnabled() {
		return nil
	}
	if token == "" || len(token) > 2048 {
		return errCaptchaFailed
	}
	form := url.Values{"secret": {s.Config.TurnstileKey}, "response": {token}}
	if ip != "" {
		form.Set("remoteip", ip)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.captchaURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := captchaClient.Do(req)
	if err != nil {
		s.Log.Warn("turnstile unreachable", "err", err)
		return errCaptchaUnavailable
	}
	defer res.Body.Close()
	var out struct {
		Success bool     `json:"success"`
		Action  string   `json:"action"`
		Errors  []string `json:"error-codes"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(http.MaxBytesReader(nil, res.Body, 64<<10)).Decode(&out) != nil {
		s.Log.Warn("turnstile bad response", "status", res.StatusCode)
		return errCaptchaUnavailable
	}
	if !out.Success || out.Action != captchaAction {
		s.Log.Info("turnstile rejected", "errors", out.Errors, "action", out.Action)
		return errCaptchaFailed
	}
	return nil
}
