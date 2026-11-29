package api

import (
	"encoding/base64"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/access"
	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/icons"
)

const maxAvatarBytes = 256 * 1024

var avatarTypes = map[string]bool{"image/png": true, "image/jpeg": true, "image/webp": true}

func (s *Server) profileRoutes(r *httpx.Router) {
	r.Handle("PUT /api/me/avatar", s.uploadAvatar, httpx.Limit(20), httpx.Body(512*1024))
	r.Handle("DELETE /api/me/avatar", s.deleteAvatar)
	r.Handle("GET /api/avatars/{userId}", s.getAvatar)
	r.Handle("PUT /api/orgs/{orgId}/avatar", s.uploadOrgAvatar, httpx.Limit(20), httpx.Body(512*1024))
	r.Handle("DELETE /api/orgs/{orgId}/avatar", s.deleteOrgAvatar)
	r.Handle("GET /api/orgs/{orgId}/avatar", s.getOrgAvatar)
}

func parseImage(r *http.Request) ([]byte, string, error) {
	var b struct {
		Image string `json:"image"`
	}
	if err := decode(r, &b); err != nil {
		return nil, "", err
	}
	if len(b.Image) > 400_000 || !httpx.IsB64Any(b.Image) {
		return nil, "", httpx.ErrInvalidRequest
	}
	data, err := base64.StdEncoding.DecodeString(b.Image)
	if err != nil {
		return nil, "", httpx.Fail(400, "invalid_image")
	}
	kind := icons.SniffImage(data)
	if len(data) > maxAvatarBytes || !avatarTypes[kind] {
		return nil, "", httpx.Fail(400, "invalid_image")
	}
	return data, kind, nil
}

func writeImage(w http.ResponseWriter, kind string, data []byte) error {
	h := w.Header()
	h.Set("Content-Type", kind)
	h.Set("Cache-Control", "private, max-age=31536000, immutable")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.WriteHeader(200)
	_, _ = w.Write(data)
	return nil
}

func (s *Server) uploadAvatar(w http.ResponseWriter, r *http.Request) error {
	data, kind, err := parseImage(r)
	if err != nil {
		return err
	}
	var at time.Time
	if err := s.DB.QueryRow(r.Context(), `
		UPDATE users SET avatar = $1, avatar_type = $2, avatar_updated_at = now() WHERE id = $3 RETURNING avatar_updated_at`,
		data, kind, me(r)).Scan(&at); err != nil {
		return err
	}
	return reply(w, 200, map[string]any{"avatarVersion": at.UnixMilli()})
}

func (s *Server) deleteAvatar(w http.ResponseWriter, r *http.Request) error {
	if _, err := s.DB.Exec(r.Context(), `UPDATE users SET avatar = NULL, avatar_type = NULL, avatar_updated_at = NULL WHERE id = $1`, me(r)); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) getAvatar(w http.ResponseWriter, r *http.Request) error {
	userID, err := pathID(r, "userId")
	if err != nil {
		return err
	}
	ctx := r.Context()
	if userID != me(r) {
		var shared bool
		if err := s.DB.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM org_members a JOIN org_members b ON a.org_id = b.org_id
			WHERE a.user_id = $1 AND b.user_id = $2 AND a.status <> 'removed' AND b.status <> 'removed')`, me(r), userID).Scan(&shared); err != nil {
			return err
		}
		if !shared {
			return httpx.ErrNotFound
		}
	}
	var (
		data []byte
		kind *string
	)
	err = s.DB.QueryRow(ctx, `SELECT avatar, avatar_type FROM users WHERE id = $1`, userID).Scan(&data, &kind)
	if err == pgx.ErrNoRows || (err == nil && (data == nil || kind == nil)) {
		return httpx.ErrNotFound
	}
	if err != nil {
		return err
	}
	return writeImage(w, *kind, data)
}

func (s *Server) uploadOrgAvatar(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{Perm: "team.settings"}); err != nil {
		return err
	}
	data, kind, err := parseImage(r)
	if err != nil {
		return err
	}
	var at time.Time
	if err := s.DB.QueryRow(ctx, `
		UPDATE orgs SET avatar = $1, avatar_type = $2, avatar_updated_at = now() WHERE id = $3 RETURNING avatar_updated_at`,
		data, kind, orgID).Scan(&at); err != nil {
		return err
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: orgID, Action: "org.updated", Details: map[string]any{"avatar": true}}); err != nil {
		return err
	}
	return reply(w, 200, map[string]any{"avatarVersion": at.UnixMilli()})
}

func (s *Server) deleteOrgAvatar(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{Perm: "team.settings"}); err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `UPDATE orgs SET avatar = NULL, avatar_type = NULL, avatar_updated_at = NULL WHERE id = $1`, orgID); err != nil {
		return err
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: orgID, Action: "org.updated", Details: map[string]any{"avatar": false}}); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) getOrgAvatar(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	var (
		data []byte
		kind *string
	)
	err = s.DB.QueryRow(r.Context(), `
		SELECT o.avatar, o.avatar_type FROM orgs o JOIN org_members m ON m.org_id = o.id
		WHERE o.id = $1 AND m.user_id = $2 AND m.status <> 'removed'`, orgID, me(r)).Scan(&data, &kind)
	if err == pgx.ErrNoRows || (err == nil && (data == nil || kind == nil)) {
		return httpx.ErrNotFound
	}
	if err != nil {
		return err
	}
	return writeImage(w, *kind, data)
}
