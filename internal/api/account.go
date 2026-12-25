package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/access"
	"github.com/passtuck/backend-go/internal/database"
	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/permissions"
	"github.com/passtuck/backend-go/internal/security"
	"github.com/passtuck/backend-go/internal/sessions"
)

const (
	codeAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	backupCodes  = 10
)

var (
	nonAlnum = regexp.MustCompile(`[^a-z0-9]`)
	prefixRe = regexp.MustCompile(`^[0-9A-F]{5}$`)
)

func normalizeCode(code string) string { return nonAlnum.ReplaceAllString(strings.ToLower(code), "") }

func hashCode(code string) string {
	sum := sha256.Sum256([]byte(normalizeCode(code)))
	return hex.EncodeToString(sum[:])
}

func newBackupCode() string {
	buf := make([]byte, 10)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	out := make([]byte, 10)
	for i, b := range buf {
		out[i] = codeAlphabet[int(b)%len(codeAlphabet)]
	}
	return string(out[:5]) + "-" + string(out[5:])
}

func issueBackupCodes(ctx context.Context, q database.Querier, userID string) ([]string, error) {
	codes := make([]string, backupCodes)
	if _, err := q.Exec(ctx, `DELETE FROM totp_backup_codes WHERE user_id = $1`, userID); err != nil {
		return nil, err
	}
	for i := range codes {
		codes[i] = newBackupCode()
		if _, err := q.Exec(ctx, `INSERT INTO totp_backup_codes (user_id, code_hash) VALUES ($1, $2)`, userID, hashCode(codes[i])); err != nil {
			return nil, err
		}
	}
	return codes, nil
}

func useBackupCode(ctx context.Context, q database.Querier, userID, code string) (bool, error) {
	if len(normalizeCode(code)) != 10 {
		return false, nil
	}
	tag, err := q.Exec(ctx, `UPDATE totp_backup_codes SET used_at = now() WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL`, userID, hashCode(code))
	return tag.RowsAffected() == 1, err
}

func (s *Server) accountRoutes(r *httpx.Router) {
	r.Handle("GET /api/sessions", s.listSessions)
	r.Handle("DELETE /api/sessions/{id}", s.track("session.revoke", s.revokeSession))
	r.Handle("PUT /api/sessions/{id}/label", s.labelSession)
	r.Handle("POST /api/sessions/revoke-others", s.track("session.revoke_others", s.revokeOtherSessions))
	r.Handle("POST /api/auth/logout", s.track("logout", s.logout), httpx.Banned())
	r.Handle("POST /api/2fa/backup-codes", s.track("2fa.backup_codes", s.regenerateBackupCodes), httpx.Limit(10))
	r.Handle("PUT /api/me/keys", s.track("keys.upgrade", s.upgradeKeys), httpx.Limit(10))
	r.Handle("PUT /api/me/recovery", s.track("recovery.set", s.setRecovery), httpx.Limit(10))
	r.Handle("POST /api/auth/recover/start", s.track("recovery.start", s.recoverStart), httpx.Public(), httpx.Limit(5))
	r.Handle("POST /api/auth/recover/complete", s.track("recovery.complete", s.recoverComplete), httpx.Public(), httpx.Limit(5))
	r.Handle("POST /api/orgs/{orgId}/vault-dump", s.vaultDump, httpx.Limit(10), httpx.BannedBackup())
	r.Handle("GET /api/breach/{prefix}", s.breachRange)
	r.Handle("GET /api/orgs/{orgId}/favorites", s.listFavorites, httpx.BannedBackup())
	r.Handle("PUT /api/items/{id}/favorite", s.setFavorite)
}

func (s *Server) upgradeKeys(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		PublicKey           string `json:"publicKey"`
		ProtectedPrivateKey string `json:"protectedPrivateKey"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsHybridPublicKey(b.PublicKey) && httpx.IsSmallCipher(b.ProtectedPrivateKey)); err != nil {
		return err
	}
	ecKey := strings.SplitN(b.PublicKey, ".", 3)[1]
	tag, err := s.DB.Exec(r.Context(), `
		UPDATE users SET public_key = $2, protected_private_key = $3
		WHERE id = $1 AND public_key = $4`, me(r), b.PublicKey, b.ProtectedPrivateKey, ecKey)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return httpx.Fail(409, "keys_conflict")
	}
	return ok(w)
}

type sessionView struct {
	ID         string     `json:"id"`
	Kind       string     `json:"kind"`
	IP         *string    `json:"ip"`
	UserAgent  *string    `json:"userAgent"`
	CreatedAt  httpx.Time `json:"createdAt"`
	LastSeenAt httpx.Time `json:"lastSeenAt"`
	Current    bool       `json:"current"`
	Label      *string    `json:"label"`
}

func (s *Server) listSessions(w http.ResponseWriter, r *http.Request) error {
	rows, err := s.DB.Query(r.Context(), `
		SELECT id, kind, ip, user_agent, created_at, last_seen_at, label FROM sessions
		WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now() AND (CASE WHEN kind = 'extension' THEN last_seen_at > now() - interval '30 days' ELSE last_seen_at > now() - make_interval(secs => $2) END)
		ORDER BY last_seen_at DESC`, me(r), s.Sessions.IdleSeconds())
	if err != nil {
		return err
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (sessionView, error) {
		var v sessionView
		var created, seen time.Time
		err := row.Scan(&v.ID, &v.Kind, &v.IP, &v.UserAgent, &created, &seen, &v.Label)
		v.CreatedAt, v.LastSeenAt = httpx.TimeOf(created), httpx.TimeOf(seen)
		v.Current = v.ID == httpx.SessionID(r)
		return v, err
	})
	if err != nil {
		return err
	}
	return reply(w, 200, list)
}

const maxSessionLabel = 40

func (s *Server) labelSession(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var b struct {
		Label string `json:"label"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	label := strings.TrimSpace(b.Label)
	if err := httpx.Require(len([]rune(label)) <= maxSessionLabel && !strings.ContainsFunc(label, unicode.IsControl)); err != nil {
		return err
	}
	found, err := s.Sessions.Label(r.Context(), me(r), id, label)
	if err != nil {
		return err
	}
	if !found {
		return httpx.ErrNotFound
	}
	return ok(w)
}

func (s *Server) revokeSession(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	if id == httpx.SessionID(r) {
		return httpx.Fail(400, "current_session")
	}
	n, err := s.Sessions.Revoke(r.Context(), s.DB, me(r), sessions.RevokeOpts{ID: id, Devices: true})
	if err != nil {
		return err
	}
	if n == 0 {
		return httpx.ErrNotFound
	}
	return ok(w)
}

func (s *Server) revokeOtherSessions(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		KeepDevice *string `json:"keepDevice"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.OptionalUUID(b.KeepDevice)); err != nil {
		return err
	}
	n, err := s.Sessions.Revoke(r.Context(), s.DB, me(r), sessions.RevokeOpts{Except: httpx.SessionID(r), Devices: true, KeepDevice: str(b.KeepDevice)})
	if err != nil {
		return err
	}
	return reply(w, 200, map[string]any{"ok": true, "count": n})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) error {
	if _, err := s.Sessions.Revoke(r.Context(), s.DB, me(r), sessions.RevokeOpts{ID: httpx.SessionID(r)}); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) regenerateBackupCodes(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		AuthHash string `json:"authHash"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsB64(b.AuthHash)); err != nil {
		return err
	}
	ctx := r.Context()
	var (
		stored string
		secret *string
	)
	if err := s.DB.QueryRow(ctx, `SELECT auth_hash, totp_secret FROM users WHERE id = $1`, me(r)).Scan(&stored, &secret); err != nil {
		return err
	}
	if secret == nil {
		return httpx.Fail(400, "totp_not_enabled")
	}
	if !security.VerifySecret(b.AuthHash, stored) {
		return httpx.Fail(401, "invalid_password")
	}
	var codes []string
	err := s.DB.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		codes, err = issueBackupCodes(ctx, tx, me(r))
		return err
	})
	if err != nil {
		return err
	}
	return reply(w, 200, map[string]any{"codes": codes})
}

func (s *Server) setRecovery(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		AuthHash     string `json:"authHash"`
		RecoveryAuth string `json:"recoveryAuth"`
		RecoveryKey  string `json:"recoveryKey"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsB64(b.AuthHash) && httpx.IsB64(b.RecoveryAuth) && httpx.IsSmallCipher(b.RecoveryKey)); err != nil {
		return err
	}
	ctx := r.Context()
	if err := s.checkPassword(r, b.AuthHash, "invalid_password"); err != nil {
		return err
	}
	hashed, err := security.HashSecret(b.RecoveryAuth)
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `UPDATE users SET recovery_key = $2, recovery_auth = $3, recovery_created_at = now() WHERE id = $1`,
		me(r), b.RecoveryKey, hashed); err != nil {
		return err
	}
	return ok(w)
}

type recoveryAccount struct {
	id, key              string
	secretKeyID, wrapped *string
}

func (s *Server) recoveryUser(ctx context.Context, email, recoveryAuth string) (*recoveryAccount, error) {
	var (
		u        recoveryAccount
		key, mac *string
	)
	err := s.DB.QueryRow(ctx, `SELECT id, recovery_key, recovery_auth, secret_key_id, protected_secret_key FROM users WHERE email = $1`, email).
		Scan(&u.id, &key, &mac, &u.secretKeyID, &u.wrapped)
	if err != nil && err != pgx.ErrNoRows {
		return nil, err
	}
	if err == pgx.ErrNoRows || mac == nil || key == nil {
		security.BurnTime(recoveryAuth)
		return nil, httpx.Fail(401, "invalid_recovery")
	}
	if !security.VerifySecret(recoveryAuth, *mac) {
		return nil, httpx.Fail(401, "invalid_recovery")
	}
	u.key = *key
	return &u, nil
}

func (s *Server) recoverStart(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		Email        string `json:"email"`
		RecoveryAuth string `json:"recoveryAuth"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	email, valid := httpx.NormalizeEmail(b.Email)
	if err := httpx.Require(valid && httpx.IsB64(b.RecoveryAuth)); err != nil {
		return err
	}
	u, err := s.recoveryUser(r.Context(), email, b.RecoveryAuth)
	if err != nil {
		return err
	}
	return reply(w, 200, map[string]any{"recoveryKey": u.key, "secretKeyId": u.secretKeyID, "protectedSecretKey": u.wrapped})
}

func (s *Server) recoverComplete(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		Email           string    `json:"email"`
		SecretKeyID     *string   `json:"secretKeyId"`
		RecoveryAuth    string    `json:"recoveryAuth"`
		Salt            string    `json:"salt"`
		KDF             httpx.KDF `json:"kdf"`
		AuthHash        string    `json:"authHash"`
		ProtectedKey    string    `json:"protectedKey"`
		NewRecoveryAuth string    `json:"newRecoveryAuth"`
		NewRecoveryKey  string    `json:"newRecoveryKey"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	email, valid := httpx.NormalizeEmail(b.Email)
	if err := httpx.Require(valid && httpx.IsB64(b.RecoveryAuth) && httpx.IsB64(b.Salt) && b.KDF.Valid() && httpx.IsB64(b.AuthHash) &&
		httpx.IsSmallCipher(b.ProtectedKey) && httpx.IsB64(b.NewRecoveryAuth) && httpx.IsSmallCipher(b.NewRecoveryKey) && validSecretKeyID(b.SecretKeyID)); err != nil {
		return err
	}
	ctx := r.Context()
	u, err := s.recoveryUser(ctx, email, b.RecoveryAuth)
	if err != nil {
		return err
	}
	userID := u.id
	auth, err := security.HashSecret(b.AuthHash)
	if err != nil {
		return err
	}
	recovery, err := security.HashSecret(b.NewRecoveryAuth)
	if err != nil {
		return err
	}
	kdf, _ := json.Marshal(b.KDF)
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE users SET kdf_salt = $2, kdf_params = $3, auth_hash = $4, protected_key = $5,
			  recovery_key = $6, recovery_auth = $7, recovery_created_at = now(),
			  secret_key_id = $8, protected_secret_key = CASE WHEN $8::text IS NULL THEN NULL ELSE protected_secret_key END
			WHERE id = $1 AND ($8::text IS NULL OR secret_key_id = $8)`, userID, b.Salt, kdf, auth, b.ProtectedKey, b.NewRecoveryKey, recovery, b.SecretKeyID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return httpx.Fail(409, "secret_key_changed")
		}
		if _, err := tx.Exec(ctx, `DELETE FROM unlock_devices WHERE user_id = $1`, userID); err != nil {
			return err
		}
		_, err = s.Sessions.Revoke(ctx, tx, userID, sessions.RevokeOpts{})
		return err
	})
	if err != nil {
		return err
	}
	return ok(w)
}

type dumpItem struct {
	ID          string      `json:"id"`
	ProjectID   string      `json:"projectId"`
	Meta        string      `json:"meta"`
	Secret      string      `json:"secret"`
	RotateAfter *httpx.Time `json:"rotateAfter"`
	CreatedAt   httpx.Time  `json:"createdAt"`
	UpdatedAt   httpx.Time  `json:"updatedAt"`
}

func (s *Server) vaultDump(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	var b struct {
		Purpose string `json:"purpose"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.OneOf(b.Purpose, "export", "audit")); err != nil {
		return err
	}
	ctx := r.Context()
	m, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{})
	if err != nil {
		return err
	}
	grants, err := permissions.LoadGrants(ctx, s.DB, orgID)
	if err != nil {
		return err
	}
	refs, err := permissions.LoadProjects(ctx, s.DB, orgID)
	if err != nil {
		return err
	}
	rows, err := s.DB.Query(ctx, `
		SELECT i.id, i.project_id, i.meta, i.secret, i.rotate_after, i.created_at, i.updated_at
		FROM items i JOIN projects p ON p.id = i.project_id
		JOIN project_keys pk ON pk.project_id = p.id AND pk.user_id = $2
		WHERE p.org_id = $1 AND p.deleted_at IS NULL AND i.deleted_at IS NULL
		ORDER BY i.created_at`, orgID, me(r))
	if err != nil {
		return err
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (dumpItem, error) {
		var (
			it               dumpItem
			rotate           *time.Time
			created, updated time.Time
		)
		err := row.Scan(&it.ID, &it.ProjectID, &it.Meta, &it.Secret, &rotate, &created, &updated)
		it.RotateAfter, it.CreatedAt, it.UpdatedAt = httpx.NullTime(rotate), httpx.TimeOf(created), httpx.TimeOf(updated)
		return it, err
	})
	if err != nil {
		return err
	}
	items := make([]dumpItem, 0, len(all))
	for _, it := range all {
		if ref, found := refs[it.ProjectID]; found && permissions.ProjectPerms(m.Member, grants, ref).Has("view") {
			items = append(items, it)
		}
	}
	action := "org.audit"
	if b.Purpose == "export" {
		action = "org.export"
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: orgID, Action: action, Details: map[string]any{"count": len(items)}}); err != nil {
		return err
	}
	return reply(w, 200, map[string]any{"items": items})
}

func (s *Server) breachRange(w http.ResponseWriter, r *http.Request) error {
	prefix := strings.ToUpper(r.PathValue("prefix"))
	if !prefixRe.MatchString(prefix) {
		return httpx.ErrInvalidRequest
	}
	body, err := s.Breach.Range(r.Context(), prefix)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "private, max-age=3600")
	w.WriteHeader(200)
	_, _ = w.Write(body)
	return nil
}

func (s *Server) listFavorites(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{}); err != nil {
		return err
	}
	rows, err := s.DB.Query(ctx, `
		SELECT f.item_id FROM favorites f JOIN items i ON i.id = f.item_id JOIN projects p ON p.id = i.project_id
		WHERE f.user_id = $1 AND p.org_id = $2 AND i.deleted_at IS NULL AND p.deleted_at IS NULL
		ORDER BY f.created_at`, me(r), orgID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if ids == nil {
		ids = []string{}
	}
	return reply(w, 200, ids)
}

func (s *Server) setFavorite(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var b struct {
		On *bool `json:"on"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(b.On != nil); err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := s.Guard.Item(ctx, id, me(r), "view", false); err != nil {
		return err
	}
	if *b.On {
		_, err = s.DB.Exec(ctx, `INSERT INTO favorites (user_id, item_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, me(r), id)
	} else {
		_, err = s.DB.Exec(ctx, `DELETE FROM favorites WHERE user_id = $1 AND item_id = $2`, me(r), id)
	}
	if err != nil {
		return err
	}
	s.Hub.User(me(r), "favorites")
	return ok(w)
}
