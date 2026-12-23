package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/access"
	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/plans"
	"github.com/passtuck/backend-go/internal/security"
)

var itemTypes = []string{"login", "hosting", "ssh", "ftp", "database", "domain", "cms", "social", "card", "note"}

func (s *Server) requestRoutes(r *httpx.Router) {
	r.Handle("POST /api/projects/{id}/requests", s.createRequest)
	r.Handle("GET /api/projects/{id}/requests", s.listRequests)
	r.Handle("POST /api/requests/{id}/close", s.closeRequest)
	r.Handle("POST /api/requests/{id}/open", s.openRequest, httpx.Public(), httpx.Limit(30))
	r.Handle("POST /api/requests/{id}/submit", s.submitRequest, httpx.Public(), httpx.Limit(10), httpx.Body(6*1024*1024))
}

func (s *Server) createRequest(w http.ResponseWriter, r *http.Request) error {
	projectID, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var b struct {
		ID                  string   `json:"id"`
		Message             string   `json:"message"`
		Templates           []string `json:"templates"`
		PublicKey           string   `json:"publicKey"`
		ProtectedPrivateKey string   `json:"protectedPrivateKey"`
		ExpiresInHours      int      `json:"expiresInHours"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	valid := httpx.IsUUID(b.ID) && len([]rune(b.Message)) <= 2000 && len(b.Templates) >= 1 && len(b.Templates) <= 20 &&
		httpx.IsPublicKey(b.PublicKey) && httpx.IsSmallCipher(b.ProtectedPrivateKey) && b.ExpiresInHours >= 1 && b.ExpiresInHours <= 24*30
	for _, t := range b.Templates {
		valid = valid && slices.Contains(itemTypes, t)
	}
	if err := httpx.Require(valid); err != nil {
		return err
	}
	ctx := r.Context()
	p, err := s.Guard.Project(ctx, projectID, me(r), access.ProjectOpts{Perm: "create"})
	if err != nil {
		return err
	}
	if err := plans.CheckRequest(ctx, s.DB, p.OrgID); err != nil {
		return err
	}
	token := security.NewToken()
	expires := time.Now().Add(time.Duration(b.ExpiresInHours) * time.Hour)
	templates, _ := json.Marshal(b.Templates)
	if _, err := s.DB.Exec(ctx, `
		INSERT INTO requests (id, org_id, project_id, token_hash, message, templates, public_key, protected_private_key, created_by, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		b.ID, p.OrgID, projectID, security.HashToken(token), b.Message, templates, b.PublicKey, b.ProtectedPrivateKey, me(r), expires); err != nil {
		return err
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: p.OrgID, ProjectID: &projectID, Action: "request.created", Details: map[string]any{"requestId": b.ID}}); err != nil {
		return err
	}
	return reply(w, 201, map[string]any{"token": token, "expiresAt": httpx.TimeOf(expires)})
}

func (s *Server) listRequests(w http.ResponseWriter, r *http.Request) error {
	projectID, err := pathID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := s.Guard.Project(ctx, projectID, me(r), access.ProjectOpts{Perm: "create"}); err != nil {
		return err
	}
	rows, err := s.DB.Query(ctx, `
		SELECT r.id, r.message, r.templates, r.status, r.expires_at, r.created_at, r.submitted_at, r.submission,
		       r.protected_private_key, u.email
		FROM requests r LEFT JOIN users u ON u.id = r.created_by
		WHERE r.project_id = $1 ORDER BY r.created_at DESC`, projectID)
	if err != nil {
		return err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var (
			id, message, status, ppk string
			templates                json.RawMessage
			expires, created         time.Time
			submittedAt              *time.Time
			submission, createdBy    *string
		)
		err := row.Scan(&id, &message, &templates, &status, &expires, &created, &submittedAt, &submission, &ppk, &createdBy)
		return map[string]any{
			"id": id, "message": message, "templates": templates, "status": status,
			"expiresAt": httpx.TimeOf(expires), "createdAt": httpx.TimeOf(created), "submittedAt": httpx.NullTime(submittedAt),
			"submission": submission, "protectedPrivateKey": ppk, "createdBy": createdBy,
			"expired": status == "open" && !expires.After(time.Now()),
		}, err
	})
	if err != nil {
		return err
	}
	return reply(w, 200, list(out))
}

func (s *Server) closeRequest(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var b struct {
		Status string `json:"status"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.OneOf(b.Status, "imported", "cancelled")); err != nil {
		return err
	}
	ctx := r.Context()
	var projectID, status string
	if err := s.DB.QueryRow(ctx, `SELECT project_id, status FROM requests WHERE id = $1`, id).Scan(&projectID, &status); err == pgx.ErrNoRows {
		return httpx.ErrNotFound
	} else if err != nil {
		return err
	}
	p, err := s.Guard.Project(ctx, projectID, me(r), access.ProjectOpts{Perm: "create"})
	if err != nil {
		return err
	}
	if b.Status == "imported" && status != "submitted" {
		return httpx.Fail(409, "not_submitted")
	}
	if _, err := s.DB.Exec(ctx, `
		UPDATE requests SET status = $2, submission = CASE WHEN $2 = 'cancelled' THEN NULL ELSE submission END WHERE id = $1`, id, b.Status); err != nil {
		return err
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: p.OrgID, ProjectID: &projectID, Action: "request." + b.Status, Details: map[string]any{"requestId": id}}); err != nil {
		return err
	}
	return ok(w)
}

type openedRequest struct {
	orgID, projectID, orgName, message, publicKey string
	templates                                     json.RawMessage
	expiresAt                                     time.Time
}

func (s *Server) findOpenRequest(ctx context.Context, id, token string) (*openedRequest, error) {
	var (
		o      openedRequest
		status string
	)
	err := s.DB.QueryRow(ctx, `
		SELECT r.org_id, r.project_id, o.name, r.message, r.templates, r.public_key, r.expires_at, r.status
		FROM requests r JOIN orgs o ON o.id = r.org_id WHERE r.id = $1 AND r.token_hash = $2`, id, security.HashToken(token)).
		Scan(&o.orgID, &o.projectID, &o.orgName, &o.message, &o.templates, &o.publicKey, &o.expiresAt, &status)
	if err == pgx.ErrNoRows || (err == nil && (status != "open" || !o.expiresAt.After(time.Now()))) {
		return nil, httpx.Fail(404, "request_invalid")
	}
	if err != nil {
		return nil, err
	}
	return &o, nil
}

func (s *Server) openRequest(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var b struct {
		Token string `json:"token"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsToken(b.Token)); err != nil {
		return err
	}
	o, err := s.findOpenRequest(r.Context(), id, b.Token)
	if err != nil {
		return err
	}
	return reply(w, 200, map[string]any{
		"orgName": o.orgName, "message": o.message, "templates": o.templates, "publicKey": o.publicKey, "expiresAt": httpx.TimeOf(o.expiresAt),
	})
}

func (s *Server) submitRequest(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var b struct {
		Token      string `json:"token"`
		Submission string `json:"submission"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsToken(b.Token) && httpx.IsSealed(b.Submission)); err != nil {
		return err
	}
	ctx := r.Context()
	o, err := s.findOpenRequest(ctx, id, b.Token)
	if err != nil {
		return err
	}
	tag, err := s.DB.Exec(ctx, `UPDATE requests SET status = 'submitted', submission = $2, submitted_at = now() WHERE id = $1 AND status = 'open'`, id, b.Submission)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return httpx.Fail(404, "request_invalid")
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: o.orgID, ProjectID: &o.projectID, Action: "request.submitted", Details: map[string]any{"requestId": id}}); err != nil {
		return err
	}
	return ok(w)
}
