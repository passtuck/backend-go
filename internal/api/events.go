package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"

	"github.com/passtuck/backend-go/internal/httpx"
)

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)

var quietCodes = map[string]bool{"totp_required": true, "bad_request": true, "invalid_request": true}

func (s *Server) track(kind string, h httpx.HandlerFunc) httpx.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		var email string
		if r.Body != nil && r.Method == http.MethodPost {
			raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			r.Body = io.NopCloser(bytes.NewReader(raw))
			var b struct {
				Email string `json:"email"`
			}
			if json.Unmarshal(raw, &b) == nil {
				email, _ = httpx.NormalizeEmail(b.Email)
			}
		}
		err := h(w, r)
		result := "ok"
		if err != nil {
			var he *httpx.Error
			if !errors.As(err, &he) {
				return err
			}
			if quietCodes[he.Code] || he.Status == 400 {
				return err
			}
			result = he.Code
		}
		device := ""
		if id := r.PathValue("id"); uuidRe.MatchString(id) && (kind == "unlock" || kind == "unlock.remove") {
			device = id
		}
		s.recordEvent(context.WithoutCancel(r.Context()), r, me(r), email, device, kind, result, nil)
		return err
	}
}

func (s *Server) recordEvent(ctx context.Context, r *http.Request, userID, email, device, kind, result string, details map[string]any) {
	if details == nil {
		details = map[string]any{}
	}
	raw, _ := json.Marshal(details)
	ua := r.UserAgent()
	if len(ua) > 400 {
		ua = ua[:400]
	}
	_, err := s.DB.Exec(ctx, `
		INSERT INTO user_events (user_id, email, kind, result, ip, user_agent, details)
		VALUES (COALESCE(NULLIF($1, '')::uuid, (SELECT id FROM users WHERE email = NULLIF($2, '')), (SELECT user_id FROM unlock_devices WHERE id = NULLIF($3, '')::uuid)),
		        COALESCE(NULLIF($2, ''), (SELECT email FROM users WHERE id = NULLIF($1, '')::uuid), ''), $4, $5, NULLIF($6, ''), NULLIF($7, ''), $8)`,
		userID, email, device, kind, result, httpx.ClientIP(r), ua, raw)
	if err != nil {
		s.Log.Error("record user event", "kind", kind, "err", err)
	}
}

func (s *Server) PruneEvents(ctx context.Context) error {
	_, err := s.DB.Exec(ctx, `DELETE FROM user_events WHERE at < now() - interval '180 days'`)
	return err
}
