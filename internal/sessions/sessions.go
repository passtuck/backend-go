package sessions

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/database"
	"github.com/passtuck/backend-go/internal/events"
	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/security"
)

const touchInterval = time.Minute

const ExtensionKind = "extension"

const BanKind = "ban"

const banTTL = 2 * time.Hour

const (
	ScopeBan       = "ban"
	ScopeBanBackup = "ban-backup"
)

type seen struct {
	at    time.Time
	scope string
}

const extensionTTL = 365 * 24 * time.Hour

type Service struct {
	db      *database.DB
	signer  *security.Signer
	hub     *events.Hub
	idle    time.Duration
	mu      sync.Mutex
	touched map[string]seen
}

func New(db *database.DB, signer *security.Signer, hub *events.Hub, idle time.Duration) *Service {
	return &Service{db: db, signer: signer, hub: hub, idle: idle, touched: map[string]seen{}}
}

func (s *Service) IdleSeconds() float64 { return s.idle.Seconds() }

func NewUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func (s *Service) Open(ctx context.Context, q database.Querier, r *http.Request, userID, kind string, unlockDevice *string) (string, error) {
	id := NewUUID()
	token, expires, err := s.signer.Sign(userID, id)
	if kind == ExtensionKind {
		token, expires, err = s.signer.SignFor(userID, id, extensionTTL)
	}
	if err != nil {
		return "", err
	}
	ua := r.UserAgent()
	if len(ua) > 400 {
		ua = ua[:400]
	}
	tag, err := q.Exec(ctx, `
		INSERT INTO sessions (id, user_id, kind, ip, user_agent, unlock_device, expires_at, label)
		SELECT $1, $2, $3, $4, $5, $6, $7, (SELECT d.label FROM unlock_devices d WHERE d.id = $6) FROM users WHERE id = $2 AND banned_at IS NULL`,
		id, userID, kind, httpx.ClientIP(r), ua, unlockDevice, expires)
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() != 1 {
		return "", httpx.Fail(403, "banned")
	}
	if unlockDevice != nil {
		tag, err := q.Exec(ctx, `UPDATE unlock_devices SET session_id = $2 WHERE id = $1`, *unlockDevice, id)
		if err != nil {
			return "", err
		}
		if tag.RowsAffected() != 1 {
			if _, err := q.Exec(ctx, `DELETE FROM sessions WHERE id = $1`, id); err != nil {
				return "", err
			}
			return "", httpx.Fail(401, "unlock_revoked")
		}
	}
	s.mark(id, "")
	return token, nil
}

func (s *Service) OpenBan(ctx context.Context, q database.Querier, r *http.Request, userID string) (string, error) {
	id := NewUUID()
	token, expires, err := s.signer.SignFor(userID, id, banTTL)
	if err != nil {
		return "", err
	}
	ua := r.UserAgent()
	if len(ua) > 400 {
		ua = ua[:400]
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO sessions (id, user_id, kind, ip, user_agent, expires_at) VALUES ($1, $2, $3, $4, $5, $6)`,
		id, userID, BanKind, httpx.ClientIP(r), ua, expires); err != nil {
		return "", err
	}
	return token, nil
}

func (s *Service) ForgetUser(ctx context.Context, userID string) error {
	rows, err := s.db.Query(ctx, `SELECT id::text FROM sessions WHERE user_id = $1 AND revoked_at IS NULL`, userID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	s.forget(ids...)
	return nil
}

func (s *Service) Scope(sessionID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.touched[sessionID].scope
}

func (s *Service) mark(id, scope string) {
	s.mu.Lock()
	s.touched[id] = seen{at: time.Now(), scope: scope}
	s.mu.Unlock()
}

func (s *Service) forget(ids ...string) {
	s.mu.Lock()
	for _, id := range ids {
		delete(s.touched, id)
	}
	s.mu.Unlock()
}

func (s *Service) Authenticate(ctx context.Context, r *http.Request) (string, string, error) {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return "", "", httpx.ErrUnauthorized
	}
	claims, err := s.signer.Verify(header[len("Bearer "):])
	if err != nil {
		return "", "", httpx.ErrUnauthorized
	}
	s.mu.Lock()
	last, ok := s.touched[claims.SessionID]
	s.mu.Unlock()
	if !ok || time.Since(last.at) > touchInterval {
		var kind string
		var backup *bool
		err := s.db.QueryRow(ctx, `
			UPDATE sessions SET last_seen_at = now(), ip = $3
			WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > now()
			  AND (CASE WHEN kind = 'extension' THEN last_seen_at > now() - interval '30 days' ELSE last_seen_at > now() - make_interval(secs => $4) END)
			RETURNING kind, (SELECT b.allow_backup FROM bans b WHERE b.user_id = sessions.user_id AND b.status <> 'lifted' ORDER BY b.created_at DESC LIMIT 1)`,
			claims.SessionID, claims.UserID, httpx.ClientIP(r), s.idle.Seconds()).Scan(&kind, &backup)
		if err == pgx.ErrNoRows {
			s.forget(claims.SessionID)
			return "", "", httpx.ErrUnauthorized
		}
		if err != nil {
			return "", "", err
		}
		scope := ""
		if kind == BanKind {
			scope = ScopeBan
			if backup != nil && *backup {
				scope = ScopeBanBackup
			}
		}
		s.mark(claims.SessionID, scope)
	}
	return claims.UserID, claims.SessionID, nil
}

func (s *Service) Touch(ctx context.Context, sessionID string) {
	s.mu.Lock()
	last, ok := s.touched[sessionID]
	s.mu.Unlock()
	if ok && time.Since(last.at) < touchInterval {
		return
	}
	if _, err := s.db.Exec(ctx, `UPDATE sessions SET last_seen_at = now() WHERE id = $1 AND revoked_at IS NULL`, sessionID); err == nil && ok {
		s.mark(sessionID, last.scope)
	}
}

func (s *Service) Label(ctx context.Context, userID, id, label string) (bool, error) {
	var found bool
	err := s.db.QueryRow(ctx, `
		WITH marked AS (
			UPDATE sessions SET label = $3 WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND kind <> $4
			RETURNING id, unlock_device
		), device AS (
			UPDATE unlock_devices d SET label = $3 FROM marked m
			WHERE d.user_id = $2 AND (d.session_id = m.id OR d.id = m.unlock_device)
		)
		SELECT EXISTS (SELECT 1 FROM marked)`, id, userID, nullable(label), BanKind).Scan(&found)
	if err == nil && found {
		s.hub.User(userID, "sessions")
	}
	return found, err
}

type RevokeOpts struct {
	ID         string
	Except     string
	Devices    bool
	KeepDevice string
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func (s *Service) Revoke(ctx context.Context, q database.Querier, userID string, opts RevokeOpts) (int, error) {
	rows, err := q.Query(ctx, `
		UPDATE sessions SET revoked_at = now(), client_key = NULL
		WHERE user_id = $1 AND revoked_at IS NULL AND ($2::uuid IS NULL OR id = $2) AND ($3::uuid IS NULL OR id <> $3)
		RETURNING id, unlock_device`, userID, nullable(opts.ID), nullable(opts.Except))
	if err != nil {
		return 0, err
	}
	type revoked struct {
		id     string
		device *string
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (revoked, error) {
		var v revoked
		err := row.Scan(&v.id, &v.device)
		return v, err
	})
	if err != nil {
		return 0, err
	}
	ids := make([]string, 0, len(list))
	devices := []string{}
	for _, v := range list {
		ids = append(ids, v.id)
		if v.device != nil {
			devices = append(devices, *v.device)
		}
	}
	s.forget(ids...)
	switch {
	case opts.Devices && opts.ID == "":
		_, err = q.Exec(ctx, `
			DELETE FROM unlock_devices d
			WHERE d.user_id = $1 AND ($2::uuid IS NULL OR d.id <> $2)
			  AND ($3::uuid IS NULL OR (d.session_id IS DISTINCT FROM $3
			       AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.id = $3 AND s.unlock_device = d.id)))`,
			userID, nullable(opts.KeepDevice), nullable(opts.Except))
	case opts.Devices && len(ids) > 0:
		_, err = q.Exec(ctx, `
			DELETE FROM unlock_devices
			WHERE user_id = $1 AND (session_id = ANY($2::uuid[]) OR id = ANY($3::uuid[])) AND ($4::uuid IS NULL OR id <> $4)`,
			userID, ids, devices, nullable(opts.KeepDevice))
	}
	if err != nil {
		return 0, err
	}
	if len(ids) > 0 {
		s.hub.User(userID, "sessions")
	}
	return len(ids), nil
}

func (s *Service) Cleanup(ctx context.Context) error {
	rows, err := s.db.Query(ctx, `
		DELETE FROM sessions WHERE expires_at < now() - interval '7 days' OR revoked_at < now() - interval '7 days' RETURNING id`)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	s.forget(ids...)
	return nil
}
