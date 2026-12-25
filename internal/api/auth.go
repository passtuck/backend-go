package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/permissions"
	"github.com/passtuck/backend-go/internal/plans"
	"github.com/passtuck/backend-go/internal/security"
	"github.com/passtuck/backend-go/internal/sessions"
	"github.com/skip2/go-qrcode"
)

var (
	defaultKDF  = json.RawMessage(`{"alg":"argon2id","memoryKiB":65536,"iterations":3,"parallelism":1}`)
	sixDigitsRe = regexp.MustCompile(`^\s*\d{6}\s*$`)
)

func validLocale(l *string) bool { return l == nil || *l == "uk" || *l == "en" || *l == "ru" }

func (s *Server) authRoutes(r *httpx.Router) {
	r.Handle("POST /api/auth/prelogin", s.prelogin, httpx.Public(), httpx.Limit(30))
	r.Handle("GET /api/auth/captcha", s.captchaConfig, httpx.Public(), httpx.Limit(60))
	r.Handle("POST /api/auth/register", s.track("register", s.register), httpx.Public(), httpx.Limit(10))
	r.Handle("POST /api/auth/login", s.track("login", s.login), httpx.Public(), httpx.Limit(10))
	r.Handle("GET /api/me", s.me)
	r.Handle("GET /api/me/credentials", s.credentials, httpx.Limit(60), httpx.BannedBackup())
	r.Handle("POST /api/me/credentials", s.checkCredentials, httpx.Limit(10), httpx.BannedBackup())
	r.Handle("PUT /api/me/secret-key", s.track("secret_key.set", s.setSecretKey), httpx.Limit(10))
	r.Handle("PUT /api/me/totp-policy", s.track("2fa.policy", s.setTotpPolicy))
	r.Handle("PUT /api/me/locale", s.setLocale)
	r.Handle("PUT /api/me/theme", s.setTheme)
	r.Handle("POST /api/auth/password", s.track("password.change", s.changePassword), httpx.Limit(10))
	r.Handle("POST /api/2fa/setup", s.setup2fa, httpx.Limit(10))
	r.Handle("POST /api/2fa/enable", s.track("2fa.enable", s.enable2fa), httpx.Limit(10))
	r.Handle("POST /api/2fa/disable", s.track("2fa.disable", s.disable2fa), httpx.Limit(10))
}

func (s *Server) prelogin(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		Email string `json:"email"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	email, valid := httpx.NormalizeEmail(b.Email)
	if !valid {
		return httpx.ErrInvalidRequest
	}
	var (
		salt  string
		kdf   json.RawMessage
		keyID *string
	)
	err := s.DB.QueryRow(r.Context(), `SELECT kdf_salt, kdf_params, secret_key_id FROM users WHERE email = $1`, email).Scan(&salt, &kdf, &keyID)
	if err == nil {
		return reply(w, 200, map[string]any{"salt": salt, "kdf": kdf, "secretKeyId": keyID})
	}
	if err != pgx.ErrNoRows {
		return err
	}
	return reply(w, 200, map[string]any{"salt": base64.StdEncoding.EncodeToString(s.preloginMAC(email)[:16]), "kdf": defaultKDF, "secretKeyId": s.decoySecretKeyID(email)})
}

func (s *Server) preloginMAC(text string) []byte {
	mac := hmac.New(sha256.New, []byte(s.PreloginSecret))
	mac.Write([]byte(text))
	return mac.Sum(nil)
}

type registerBody struct {
	UserID              string    `json:"userId"`
	Email               string    `json:"email"`
	Salt                string    `json:"salt"`
	KDF                 httpx.KDF `json:"kdf"`
	AuthHash            string    `json:"authHash"`
	ProtectedKey        string    `json:"protectedKey"`
	PublicKey           string    `json:"publicKey"`
	ProtectedPrivateKey string    `json:"protectedPrivateKey"`
	Locale              *string   `json:"locale"`
	Captcha             string    `json:"captcha"`
	From                string    `json:"from"`
	Org                 struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		OrgKey string `json:"orgKey"`
	} `json:"org"`
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) error {
	var b registerBody
	if err := decode(r, &b); err != nil {
		return err
	}
	email, validEmail := httpx.NormalizeEmail(b.Email)
	orgName := strings.TrimSpace(b.Org.Name)
	if err := httpx.Require(httpx.IsUUID(b.UserID) && validEmail && httpx.IsB64(b.Salt) && b.KDF.Valid() && httpx.IsB64(b.AuthHash) &&
		httpx.IsSmallCipher(b.ProtectedKey) && httpx.IsPublicKey(b.PublicKey) && httpx.IsSmallCipher(b.ProtectedPrivateKey) &&
		httpx.IsUUID(b.Org.ID) && orgName != "" && len([]rune(orgName)) <= 100 && httpx.IsSealed(b.Org.OrgKey) && validLocale(b.Locale)); err != nil {
		return err
	}
	if err := s.verifyCaptcha(r.Context(), b.Captcha, httpx.ClientIP(r)); err != nil {
		return err
	}
	stored, err := security.HashSecret(b.AuthHash)
	if err != nil {
		return err
	}
	kdf, _ := json.Marshal(b.KDF)
	var joined []string
	err = s.DB.Tx(r.Context(), func(tx pgx.Tx) error {
		ctx := r.Context()
		if _, err := tx.Exec(ctx, `
			INSERT INTO users (id, email, kdf_salt, kdf_params, auth_hash, protected_key, public_key, protected_private_key, locale)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			b.UserID, email, b.Salt, kdf, stored, b.ProtectedKey, b.PublicKey, b.ProtectedPrivateKey, b.Locale); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO orgs (id, name) VALUES ($1, $2)`, b.Org.ID, orgName); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO org_members (org_id, user_id, role, status, org_key) VALUES ($1, $2, 'owner', 'active', $3)`,
			b.Org.ID, b.UserID, b.Org.OrgKey); err != nil {
			return err
		}
		if err := permissions.SeedRoles(ctx, tx, b.Org.ID); err != nil {
			return err
		}
		var err error
		if joined, err = claimEmailInvites(ctx, tx, b.UserID, email); err != nil {
			return err
		}
		return countSignup(ctx, tx, b.From)
	})
	if err != nil {
		if isUnique(err) {
			return httpx.Fail(409, "email_taken")
		}
		return err
	}
	for _, orgID := range joined {
		s.Hub.Org(orgID)
	}
	return reply(w, 201, httpx.OK)
}

var signupPage = regexp.MustCompile(`^[a-z0-9][a-z0-9/-]{0,99}(~[a-z]{1,12})?$`)

func countSignup(ctx context.Context, tx pgx.Tx, page string) error {
	if !signupPage.MatchString(page) {
		page = ""
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO signup_pages (day, page, count) VALUES (current_date, $1, 1)
		ON CONFLICT (day, page) DO UPDATE SET count = signup_pages.count + 1`, page)
	return err
}

func claimEmailInvites(ctx context.Context, tx pgx.Tx, userID, email string) ([]string, error) {
	rows, err := tx.Query(ctx, `
		UPDATE invites SET accepted_by = $1, accepted_at = now()
		WHERE email = $2 AND accepted_at IS NULL AND expires_at > now() RETURNING org_id, role_id`, userID, email)
	if err != nil {
		return nil, err
	}
	type claim struct {
		org  string
		role *string
	}
	claims, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (claim, error) {
		var c claim
		err := row.Scan(&c.org, &c.role)
		return c, err
	})
	if err != nil {
		return nil, err
	}
	var orgs []string
	for _, c := range claims {
		if plans.CheckSeat(ctx, tx, c.org) != nil {
			continue
		}
		roleID := str(c.role)
		if roleID == "" {
			if roleID, err = permissions.PresetRole(ctx, tx, c.org, "member"); err != nil {
				return nil, err
			}
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO org_members (org_id, user_id, role, role_id, status) VALUES ($1, $2, 'member', $3, 'pending')
			ON CONFLICT (org_id, user_id) DO NOTHING`, c.org, userID, roleID); err != nil {
			return nil, err
		}
		orgs = append(orgs, c.org)
	}
	return orgs, nil
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		Email       string  `json:"email"`
		AuthHash    string  `json:"authHash"`
		TOTP        *string `json:"totp"`
		SecretKeyID *string `json:"secretKeyId"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	email, validEmail := httpx.NormalizeEmail(b.Email)
	if err := httpx.Require(validEmail && httpx.IsB64(b.AuthHash)); err != nil {
		return err
	}
	ctx := r.Context()
	failKey := email + "|" + httpx.ClientIP(r)
	if s.loginFails.Exceeded(email, maxLoginFails) || s.loginFails.Exceeded(failKey, maxLoginFails) {
		security.BurnTime(b.AuthHash)
		return httpx.ErrRateLimited
	}
	var u struct {
		id, authHash, protectedKey, publicKey, protectedPrivateKey, policy string
		totpSecret, locale, secretKeyID                                    *string
		lastStep                                                           *int64
		knownIP                                                            bool
	}
	err := s.DB.QueryRow(ctx, `
		SELECT id, auth_hash, protected_key, public_key, protected_private_key, totp_secret, totp_last_step, locale, totp_policy, secret_key_id,
		       EXISTS (SELECT 1 FROM user_ips i WHERE i.user_id = users.id AND i.ip = $2 AND i.seen_at > now() - interval '90 days')
		FROM users WHERE email = $1`, email, httpx.ClientIP(r)).
		Scan(&u.id, &u.authHash, &u.protectedKey, &u.publicKey, &u.protectedPrivateKey, &u.totpSecret, &u.lastStep, &u.locale, &u.policy, &u.secretKeyID, &u.knownIP)
	if err == pgx.ErrNoRows {
		security.BurnTime(b.AuthHash)
		s.loginFails.Allow(failKey, maxLoginFails)
		if b.SecretKeyID == nil && s.decoySecretKeyID(email) != nil {
			return httpx.Fail(401, "app_outdated")
		}
		return httpx.Fail(401, "invalid_credentials")
	}
	if err != nil {
		return err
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
	if u.totpSecret, err = s.openTOTP(u.id, u.totpSecret); err != nil {
		return err
	}
	if err := s.secondFactor(ctx, email, u.id, u.totpSecret, u.lastStep, u.policy, u.knownIP, str(b.TOTP)); err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `
		INSERT INTO user_ips (user_id, ip) VALUES ($1, $2) ON CONFLICT (user_id, ip) DO UPDATE SET seen_at = now()`,
		u.id, httpx.ClientIP(r)); err != nil {
		return err
	}
	out := map[string]any{
		"userId":              u.id,
		"protectedKey":        u.protectedKey,
		"publicKey":           u.publicKey,
		"protectedPrivateKey": u.protectedPrivateKey,
		"locale":              u.locale,
	}
	token, err := s.Sessions.Open(ctx, s.DB, r, u.id, "password", nil)
	if isBanned(err) {
		return s.banLogin(w, r, u.id, out)
	}
	if err != nil {
		return err
	}
	out["token"] = token
	return reply(w, 200, out)
}

func (s *Server) secondFactor(ctx context.Context, email, userID string, secret *string, lastStep *int64, policy string, knownIP bool, code string) error {
	if secret == nil || (policy == "new_ip" && knownIP && code == "") {
		return nil
	}
	if code == "" {
		return httpx.Fail(401, "totp_required")
	}
	var err error
	if sixDigitsRe.MatchString(code) {
		err = s.consumeTOTP(ctx, userID, *secret, code, lastStep)
	} else if used, uerr := useBackupCode(ctx, s.DB, userID, code); uerr != nil {
		return uerr
	} else if !used {
		err = httpx.Fail(401, "invalid_totp")
	}
	if e, ok := httpx.AsError(err); ok && e.Status == 401 {
		s.loginFails.Allow(email, maxLoginFails)
	}
	return err
}

func (s *Server) consumeTOTP(ctx context.Context, userID, secret, code string, lastStep *int64) error {
	step, valid := security.CheckTOTP(secret, code, lastStep)
	if !valid {
		return httpx.Fail(401, "invalid_totp")
	}
	tag, err := s.DB.Exec(ctx, `
		UPDATE users SET totp_last_step = $1 WHERE id = $2 AND (totp_last_step IS NULL OR totp_last_step < $1)`, step, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return httpx.Fail(401, "invalid_totp")
	}
	return nil
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) error {
	var (
		email, policy, pub   string
		tfa, secretKey       bool
		locale, theme        *string
		avatarAt, recoveryAt *time.Time
		backupLeft           int
	)
	err := s.DB.QueryRow(r.Context(), `
		SELECT email, public_key, totp_secret IS NOT NULL, locale, theme, avatar_updated_at, totp_policy, recovery_created_at, secret_key_id IS NOT NULL,
		       (SELECT count(*)::int FROM totp_backup_codes c WHERE c.user_id = users.id AND c.used_at IS NULL)
		FROM users WHERE id = $1`, me(r)).Scan(&email, &pub, &tfa, &locale, &theme, &avatarAt, &policy, &recoveryAt, &secretKey, &backupLeft)
	if err == pgx.ErrNoRows {
		return httpx.ErrUnauthorized
	}
	if err != nil {
		return err
	}
	return reply(w, 200, map[string]any{
		"userId":            me(r),
		"email":             email,
		"publicKey":         pub,
		"twoFactorEnabled":  tfa,
		"locale":            locale,
		"theme":             theme,
		"avatarVersion":     httpx.Millis(avatarAt),
		"totpPolicy":        policy,
		"recoveryCreatedAt": httpx.NullTime(recoveryAt),
		"backupCodesLeft":   backupLeft,
		"secretKey":         secretKey,
		"secretKeyOffered":  secretKey || !s.Config.SecretKeyOff,
	})
}

func (s *Server) setTotpPolicy(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		Policy string `json:"policy"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.OneOf(b.Policy, "always", "new_ip")); err != nil {
		return err
	}
	if _, err := s.DB.Exec(r.Context(), `UPDATE users SET totp_policy = $1 WHERE id = $2`, b.Policy, me(r)); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) setLocale(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		Locale string `json:"locale"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.OneOf(b.Locale, "uk", "en", "ru")); err != nil {
		return err
	}
	if _, err := s.DB.Exec(r.Context(), `UPDATE users SET locale = $1 WHERE id = $2`, b.Locale, me(r)); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) setTheme(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		Theme string `json:"theme"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.OneOf(b.Theme, "system", "light", "dark")); err != nil {
		return err
	}
	if _, err := s.DB.Exec(r.Context(), `UPDATE users SET theme = $1 WHERE id = $2`, b.Theme, me(r)); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		AuthHash     string    `json:"authHash"`
		NewAuthHash  string    `json:"newAuthHash"`
		Salt         string    `json:"salt"`
		KDF          httpx.KDF `json:"kdf"`
		ProtectedKey string    `json:"protectedKey"`
		SecretKeyID  *string   `json:"secretKeyId"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsB64(b.AuthHash) && httpx.IsB64(b.NewAuthHash) && httpx.IsB64(b.Salt) && b.KDF.Valid() && httpx.IsSmallCipher(b.ProtectedKey) && validSecretKeyID(b.SecretKeyID)); err != nil {
		return err
	}
	ctx := r.Context()
	if err := s.checkPassword(r, b.AuthHash, "invalid_password"); err != nil {
		return err
	}
	stored, err := security.HashSecret(b.NewAuthHash)
	if err != nil {
		return err
	}
	kdf, _ := json.Marshal(b.KDF)
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE users SET kdf_salt = $1, kdf_params = $2, auth_hash = $3, protected_key = $4
			WHERE id = $5 AND secret_key_id IS NOT DISTINCT FROM $6`,
			b.Salt, kdf, stored, b.ProtectedKey, me(r), b.SecretKeyID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return httpx.Fail(409, "secret_key_changed")
		}
		if _, err := tx.Exec(ctx, `DELETE FROM unlock_devices WHERE user_id = $1`, me(r)); err != nil {
			return err
		}
		_, err = s.Sessions.Revoke(ctx, tx, me(r), sessions.RevokeOpts{Except: httpx.SessionID(r)})
		return err
	})
	if err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) checkPassword(r *http.Request, authHash, code string) error {
	var stored string
	err := s.DB.QueryRow(r.Context(), `SELECT auth_hash FROM users WHERE id = $1`, me(r)).Scan(&stored)
	if err == pgx.ErrNoRows {
		return httpx.ErrUnauthorized
	}
	if err != nil {
		return err
	}
	return s.verifyPassword(r, authHash, stored, code)
}

func (s *Server) verifyPassword(r *http.Request, authHash, stored, code string) error {
	failKey := "session|" + me(r) + "|" + httpx.SessionID(r)
	if s.loginFails.Exceeded(failKey, maxLoginFails) {
		return httpx.ErrRateLimited
	}
	if !security.VerifySecret(authHash, stored) {
		s.loginFails.Allow(failKey, maxLoginFails)
		return httpx.Fail(401, code)
	}
	return nil
}

func (s *Server) setup2fa(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var (
		email  string
		secret *string
	)
	if err := s.DB.QueryRow(ctx, `SELECT email, totp_secret FROM users WHERE id = $1`, me(r)).Scan(&email, &secret); err != nil {
		return err
	}
	if secret != nil {
		return httpx.Fail(409, "totp_already_enabled")
	}
	pending := security.NewTOTPSecret()
	stored, err := s.sealTOTP(me(r), pending)
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `UPDATE users SET totp_pending = $1 WHERE id = $2`, stored, me(r)); err != nil {
		return err
	}
	uri := security.TOTPURI(email, s.Config.AppName, pending)
	png, err := qrcode.Encode(uri, qrcode.Medium, 220)
	if err != nil {
		return err
	}
	return reply(w, 200, map[string]any{
		"otpauth": uri,
		"secret":  pending,
		"qr":      "data:image/png;base64," + base64.StdEncoding.EncodeToString(png),
	})
}

func (s *Server) enable2fa(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		Code string `json:"code"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsCode(b.Code)); err != nil {
		return err
	}
	ctx := r.Context()
	var pending *string
	if err := s.DB.QueryRow(ctx, `SELECT totp_pending FROM users WHERE id = $1`, me(r)).Scan(&pending); err != nil {
		return err
	}
	if pending == nil {
		return httpx.Fail(400, "totp_not_pending")
	}
	pending, err := s.openTOTP(me(r), pending)
	if err != nil {
		return err
	}
	step, valid := security.CheckTOTP(*pending, b.Code, nil)
	if !valid {
		return httpx.Fail(400, "invalid_totp")
	}
	var codes []string
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE users SET totp_secret = totp_pending, totp_pending = NULL, totp_last_step = $1 WHERE id = $2`, step, me(r)); err != nil {
			return err
		}
		var err error
		codes, err = issueBackupCodes(ctx, tx, me(r))
		return err
	})
	if err != nil {
		return err
	}
	return reply(w, 200, map[string]any{"ok": true, "backupCodes": codes})
}

func (s *Server) disable2fa(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		AuthHash string `json:"authHash"`
		Code     string `json:"code"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsB64(b.AuthHash) && httpx.IsCode(b.Code)); err != nil {
		return err
	}
	ctx := r.Context()
	var (
		stored   string
		secret   *string
		lastStep *int64
	)
	if err := s.DB.QueryRow(ctx, `SELECT auth_hash, totp_secret, totp_last_step FROM users WHERE id = $1`, me(r)).Scan(&stored, &secret, &lastStep); err != nil {
		return err
	}
	if secret == nil {
		return httpx.Fail(400, "totp_not_enabled")
	}
	if !security.VerifySecret(b.AuthHash, stored) {
		return httpx.Fail(401, "invalid_credentials")
	}
	var enforced bool
	if err := s.DB.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM org_members m JOIN orgs o ON o.id = m.org_id
		WHERE m.user_id = $1 AND m.status <> 'removed' AND o.require_2fa)`, me(r)).Scan(&enforced); err != nil {
		return err
	}
	if enforced {
		return httpx.Fail(409, "twofa_enforced")
	}
	secret, err := s.openTOTP(me(r), secret)
	if err != nil {
		return err
	}
	if err := s.consumeTOTP(ctx, me(r), *secret, b.Code, lastStep); err != nil {
		return err
	}
	for _, q := range []string{
		`UPDATE users SET totp_secret = NULL, totp_pending = NULL WHERE id = $1`,
		`DELETE FROM unlock_devices WHERE user_id = $1 AND method = 'totp'`,
		`DELETE FROM totp_backup_codes WHERE user_id = $1`,
	} {
		if _, err := s.DB.Exec(ctx, q, me(r)); err != nil {
			return err
		}
	}
	return ok(w)
}
