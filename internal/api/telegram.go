package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/security"
	"github.com/passtuck/backend-go/internal/telegram"
)

func (s *Server) telegramRoutes(r *httpx.Router) {
	r.Handle("GET /api/telegram", s.telegramStatus)
	r.Handle("POST /api/telegram/link", s.track("telegram.code", s.telegramCode), httpx.Limit(10))
	r.Handle("DELETE /api/telegram", s.track("telegram.unlink", s.telegramUnlink), httpx.Limit(10))
	r.Handle("POST /api/auth/telegram/prelogin", s.telegramPrelogin, httpx.Public(), httpx.Limit(30))
	r.Handle("POST /api/auth/telegram/login", s.track("login.telegram", s.telegramLogin), httpx.Public(), httpx.Limit(10))
}

func (s *Server) telegramStatus(w http.ResponseWriter, r *http.Request) error {
	bot := s.Telegram.Username()
	out := map[string]any{"available": bot != "", "bot": bot, "linked": false}
	var username string
	var phone *string
	var at time.Time
	err := s.DB.QueryRow(r.Context(), `
		SELECT t.username, c.phone, t.linked_at FROM telegram_links t
		LEFT JOIN telegram_contacts c ON c.tg_user_id = t.tg_user_id
		WHERE t.user_id = $1`, me(r)).Scan(&username, &phone, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return reply(w, 200, out)
	}
	if err != nil {
		return err
	}
	out["linked"] = true
	out["username"] = username
	out["linkedAt"] = httpx.TimeOf(at)
	if phone != nil {
		out["phone"] = telegram.MaskPhone(*phone)
	}
	return reply(w, 200, out)
}

func (s *Server) telegramCode(w http.ResponseWriter, r *http.Request) error {
	bot := s.Telegram.Username()
	if bot == "" {
		return httpx.Fail(503, "telegram_unavailable")
	}
	ctx := r.Context()
	code := telegram.NewCode()
	expires := time.Now().Add(telegram.CodeTTL)
	if _, err := s.DB.Exec(ctx, `DELETE FROM telegram_link_codes WHERE user_id = $1 OR expires_at < now()`, me(r)); err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `INSERT INTO telegram_link_codes (code_hash, user_id, expires_at) VALUES ($1, $2, $3)`, security.HashToken(code), me(r), expires); err != nil {
		return err
	}
	return reply(w, 200, map[string]any{
		"code":      code[:4] + "-" + code[4:],
		"url":       "https://t.me/" + bot + "?start=link_" + code,
		"bot":       bot,
		"expiresAt": httpx.TimeOf(expires),
	})
}

func (s *Server) telegramUnlink(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	s.Telegram.Notify(ctx, me(r), "Telegram відв’язано від акаунта Passtuck у застосунку. Щоб підключити знову, натисніть /start.")
	if _, err := s.DB.Exec(ctx, `DELETE FROM telegram_links WHERE user_id = $1`, me(r)); err != nil {
		return err
	}
	return ok(w)
}

type telegramUser struct {
	id, email, salt, authHash, protectedKey, publicKey, protectedPrivateKey string
	kdf                                                                     json.RawMessage
	locale, totpSecret, secretKeyID                                         *string
	totpPolicy                                                              string
	lastStep                                                                *int64
	knownIP                                                                 bool
}

func (s *Server) telegramAccount(r *http.Request, initData string) (*telegramUser, error) {
	tgID, err := s.Telegram.VerifyInitData(initData)
	if err != nil {
		return nil, httpx.Fail(401, "telegram_invalid")
	}
	var u telegramUser
	err = s.DB.QueryRow(r.Context(), `
		SELECT u.id, u.email, u.kdf_salt, u.kdf_params, u.auth_hash, u.protected_key, u.public_key, u.protected_private_key, u.locale,
		       u.totp_secret, u.totp_last_step, u.totp_policy, u.secret_key_id,
		       EXISTS (SELECT 1 FROM user_ips i WHERE i.user_id = u.id AND i.ip = $2 AND i.seen_at > now() - interval '90 days')
		FROM telegram_links t JOIN users u ON u.id = t.user_id WHERE t.tg_user_id = $1`, tgID, httpx.ClientIP(r)).
		Scan(&u.id, &u.email, &u.salt, &u.kdf, &u.authHash, &u.protectedKey, &u.publicKey, &u.protectedPrivateKey, &u.locale,
			&u.totpSecret, &u.lastStep, &u.totpPolicy, &u.secretKeyID, &u.knownIP)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.Fail(404, "telegram_not_linked")
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *Server) telegramPrelogin(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		InitData string `json:"initData"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	u, err := s.telegramAccount(r, b.InitData)
	if err != nil {
		return err
	}
	return reply(w, 200, map[string]any{"email": u.email, "salt": u.salt, "kdf": u.kdf, "secretKeyId": u.secretKeyID})
}

const telegramLoginNotice = "✅ Ви увійшли в Passtuck через Telegram.\n\n" +
	"Щоб наступного разу відкривати сховище лише за PIN-кодом, у Passtuck відкрийте «Налаштування» → «Пароль і автентифікація» → «Розблокування» → «PIN-код».\n\n" +
	"Якщо це були не ви — відв’яжіть Telegram і змініть майстер-пароль."

func (s *Server) telegramLogin(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		InitData    string  `json:"initData"`
		AuthHash    string  `json:"authHash"`
		TOTP        *string `json:"totp"`
		SecretKeyID *string `json:"secretKeyId"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsB64(b.AuthHash)); err != nil {
		return err
	}
	u, err := s.telegramAccount(r, b.InitData)
	if err != nil {
		return err
	}
	failKey := u.email + "|" + httpx.ClientIP(r)
	if s.loginFails.Exceeded(u.email, maxLoginFails) || s.loginFails.Exceeded(failKey, maxLoginFails) {
		security.BurnTime(b.AuthHash)
		return httpx.ErrRateLimited
	}
	if u.secretKeyID != nil && b.SecretKeyID == nil {
		security.BurnTime(b.AuthHash)
		s.loginFails.Allow(failKey, maxLoginFails)
		return httpx.Fail(401, "app_outdated")
	}
	if !security.VerifySecret(b.AuthHash, u.authHash) {
		s.loginFails.Allow(failKey, maxLoginFails)
		return httpx.Fail(401, "invalid_credentials")
	}
	ctx := r.Context()
	if u.totpSecret, err = s.openTOTP(u.id, u.totpSecret); err != nil {
		return err
	}
	if err := s.secondFactor(ctx, u.email, u.id, u.totpSecret, u.lastStep, u.totpPolicy, u.knownIP, str(b.TOTP)); err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `
		INSERT INTO user_ips (user_id, ip) VALUES ($1, $2) ON CONFLICT (user_id, ip) DO UPDATE SET seen_at = now()`,
		u.id, httpx.ClientIP(r)); err != nil {
		return err
	}
	token, err := s.Sessions.Open(ctx, s.DB, r, u.id, "telegram", nil)
	if isBanned(err) {
		return s.banLogin(w, r, u.id, map[string]any{
			"userId": u.id, "email": u.email, "protectedKey": u.protectedKey, "publicKey": u.publicKey,
			"protectedPrivateKey": u.protectedPrivateKey, "locale": u.locale,
		})
	}
	if err != nil {
		return err
	}
	s.Telegram.Notify(ctx, u.id, telegramLoginNotice)
	return reply(w, 200, map[string]any{
		"token":               token,
		"userId":              u.id,
		"email":               u.email,
		"protectedKey":        u.protectedKey,
		"publicKey":           u.publicKey,
		"protectedPrivateKey": u.protectedPrivateKey,
		"locale":              u.locale,
	})
}
