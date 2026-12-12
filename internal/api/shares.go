package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/database"
	"github.com/passtuck/backend-go/internal/httpx"
)

var shareTTLs = []int{3600, 86400, 7 * 86400}

const shareStoreLimit = 100 * 1024 * 1024

func (s *Server) shareRoutes(r *httpx.Router) {
	r.Handle("POST /api/shares", s.createShare, httpx.Public(), httpx.Limit(30), httpx.Body(64*1024))
	r.Handle("GET /api/shares/{id}", s.shareInfo, httpx.Public(), httpx.Limit(60))
	r.Handle("POST /api/shares/{id}/open", s.openShare, httpx.Public(), httpx.Limit(30))
}

func (s *Server) createShare(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		Cipher string `json:"cipher"`
		TTL    int    `json:"ttl"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsSmallCipher(b.Cipher) && slices.Contains(shareTTLs, b.TTL)); err != nil {
		return err
	}
	var id string
	var expires time.Time
	err := s.DB.QueryRow(r.Context(), `
		INSERT INTO shares (cipher, expires_at) SELECT $1, now() + make_interval(secs => $2)
		WHERE (SELECT coalesce(sum(length(cipher)), 0) FROM shares WHERE expires_at > now()) < $3
		RETURNING id, expires_at`,
		b.Cipher, b.TTL, shareStoreLimit).Scan(&id, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.ErrRateLimited
	}
	if err != nil {
		return err
	}
	return reply(w, 200, map[string]any{"id": id, "expiresAt": httpx.TimeOf(expires)})
}

func (s *Server) shareInfo(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var expires time.Time
	err = s.DB.QueryRow(r.Context(), `SELECT expires_at FROM shares WHERE id = $1 AND expires_at > now()`, id).Scan(&expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.ErrNotFound
	} else if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	return reply(w, 200, map[string]any{"expiresAt": httpx.TimeOf(expires)})
}

func (s *Server) openShare(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var cipher string
	err = s.DB.QueryRow(r.Context(), `DELETE FROM shares WHERE id = $1 AND expires_at > now() RETURNING cipher`, id).Scan(&cipher)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.ErrNotFound
	} else if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	return reply(w, 200, map[string]any{"cipher": cipher})
}

func PurgeShares(ctx context.Context, db *database.DB) error {
	_, err := db.Exec(ctx, `DELETE FROM shares WHERE expires_at <= now()`)
	return err
}
