package api

import (
	"context"
	"encoding/json"
	"net/http"

	"time"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/access"
	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/permissions"
	"github.com/passtuck/backend-go/internal/plans"
)

type proposal struct {
	OrgID         string
	ProjectID     string
	ItemID        *string
	Kind          string
	Payload       map[string]any
	BaseUpdatedAt *time.Time
}

func (s *Server) propose(w http.ResponseWriter, r *http.Request, status int, p proposal) error {
	ctx := r.Context()
	var changeID string
	err := s.DB.Tx(ctx, func(tx pgx.Tx) error {
		if p.ItemID != nil {
			var one int
			err := tx.QueryRow(ctx, `SELECT 1 FROM pending_changes WHERE item_id = $1 AND status = 'pending' LIMIT 1 FOR UPDATE`, *p.ItemID).Scan(&one)
			if err == nil {
				return httpx.Fail(409, "change_pending")
			}
			if err != pgx.ErrNoRows {
				return err
			}
		}
		if p.Kind == "project.delete" {
			var busy bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pending_changes WHERE project_id = $1 AND kind = 'project.delete' AND status = 'pending')`, p.ProjectID).Scan(&busy); err != nil {
				return err
			}
			if busy {
				return httpx.Fail(409, "change_pending")
			}
		}
		payload, err := json.Marshal(p.Payload)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO pending_changes (org_id, project_id, item_id, kind, payload, base_updated_at, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
			p.OrgID, p.ProjectID, p.ItemID, p.Kind, payload, p.BaseUpdatedAt, me(r)).Scan(&changeID); err != nil {
			return err
		}
		details := map[string]any{"kind": p.Kind, "changeId": changeID}
		if label, ok := p.Payload["label"].(*string); ok && label != nil {
			details["label"] = *label
		}
		return s.Guard.Log(r, tx, access.Entry{OrgID: p.OrgID, ProjectID: &p.ProjectID, ItemID: p.ItemID, Action: "change.requested", Details: details})
	})
	if err != nil {
		return err
	}
	return reply(w, status, map[string]any{"ok": true, "pending": true, "changeId": changeID})
}

func (s *Server) changeRoutes(r *httpx.Router) {
	r.Handle("GET /api/orgs/{orgId}/changes", s.listChanges)
	r.Handle("POST /api/changes/{id}/approve", s.approveChange)
	r.Handle("POST /api/changes/{id}/reject", s.rejectChange)
	r.Handle("DELETE /api/changes/{id}", s.cancelChange)
}

func (s *Server) listChanges(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	ctx := r.Context()
	m, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{})
	if err != nil {
		return err
	}
	approver := m.Member.CanApprove()
	grants, err := permissions.LoadGrants(ctx, s.DB, orgID)
	if err != nil {
		return err
	}
	refs, err := permissions.LoadProjects(ctx, s.DB, orgID)
	if err != nil {
		return err
	}
	rows, err := s.DB.Query(ctx, `
		SELECT c.id, c.kind, c.project_id, c.item_id, c.payload, c.status, c.comment, c.created_at, c.decided_at, c.base_updated_at,
		       c.created_by, a.email, d.email, i.meta, i.updated_at, i.project_id
		FROM pending_changes c
		LEFT JOIN users a ON a.id = c.created_by
		LEFT JOIN users d ON d.id = c.decided_by
		LEFT JOIN items i ON i.id = c.item_id
		WHERE c.org_id = $1 AND (c.status = 'pending' OR c.decided_at > now() - interval '30 days')
		ORDER BY c.status <> 'pending', COALESCE(c.decided_at, c.created_at) DESC
		LIMIT 300`, orgID)
	if err != nil {
		return err
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var (
			id, kind, projectID, status                           string
			itemID, comment, authorID, author, decidedBy, curMeta *string
			curProject                                            *string
			payload                                               json.RawMessage
			created                                               time.Time
			decided, base, curUpdated                             *time.Time
		)
		if err := row.Scan(&id, &kind, &projectID, &itemID, &payload, &status, &comment, &created, &decided, &base,
			&authorID, &author, &decidedBy, &curMeta, &curUpdated, &curProject); err != nil {
			return nil, err
		}
		if kind == "item.delete" || kind == "project.delete" {
			payload = json.RawMessage(`{}`)
		}
		return map[string]any{
			"id": id, "kind": kind, "projectId": projectID, "itemId": itemID, "payload": payload, "status": status, "comment": comment,
			"createdAt": httpx.TimeOf(created), "decidedAt": httpx.NullTime(decided), "baseUpdatedAt": httpx.NullTime(base),
			"authorId": authorID, "author": author, "decidedBy": decidedBy,
			"currentMeta": curMeta, "currentUpdatedAt": httpx.NullTime(curUpdated), "currentProjectId": curProject,
			"mine": authorID != nil && *authorID == me(r),
		}, nil
	})
	if err != nil {
		return err
	}
	visible := []map[string]any{}
	for _, c := range all {
		if c["mine"].(bool) {
			visible = append(visible, c)
			continue
		}
		if !approver {
			continue
		}
		if ref, found := refs[c["projectId"].(string)]; found && permissions.ProjectPerms(m.Member, grants, ref).Has("view") {
			visible = append(visible, c)
		}
	}
	return reply(w, 200, map[string]any{"canApprove": approver, "changes": visible})
}

type change struct {
	id, orgID, projectID, kind, status string
	itemID, createdBy                  *string
	payload                            map[string]any
}

func loadChange(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, id string, lock bool) (*change, error) {
	sql := `SELECT id, org_id, project_id, item_id, kind, payload, created_by, status FROM pending_changes WHERE id = $1`
	if lock {
		sql += ` FOR UPDATE`
	}
	var (
		c   change
		raw json.RawMessage
	)
	err := q.QueryRow(ctx, sql, id).Scan(&c.id, &c.orgID, &c.projectID, &c.itemID, &c.kind, &raw, &c.createdBy, &c.status)
	if err == pgx.ErrNoRows {
		return nil, httpx.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &c.payload); err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Server) approveChange(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	c, err := loadChange(ctx, s.DB, id, false)
	if err != nil {
		return err
	}
	m, err := s.Guard.Org(ctx, c.orgID, me(r), access.OrgOpts{})
	if err != nil {
		return err
	}
	if !m.Member.CanApprove() {
		return httpx.ErrForbidden
	}
	if _, err := s.Guard.Project(ctx, c.projectID, me(r), access.ProjectOpts{SkipKey: true}); err != nil {
		return err
	}
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		locked, err := loadChange(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if locked.status != "pending" {
			return httpx.Fail(409, "change_decided")
		}
		if err := s.apply(ctx, tx, r, locked); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE pending_changes SET status = 'approved', decided_by = $2, decided_at = now() WHERE id = $1`, id, me(r))
		return err
	})
	if err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) apply(ctx context.Context, tx pgx.Tx, r *http.Request, c *change) error {
	author := c.createdBy
	p := c.payload
	meta := map[string]any{"approvedBy": me(r), "changeId": c.id}
	with := func(extra map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range extra {
			out[k] = v
		}
		for k, v := range meta {
			out[k] = v
		}
		return out
	}
	stale := httpx.Fail(409, "change_stale")
	log := func(projectID string, itemID *string, action string, details map[string]any) error {
		return s.Guard.LogAs(ctx, tx, author, httpx.ClientIP(r), access.Entry{OrgID: c.orgID, ProjectID: &projectID, ItemID: itemID, Action: action, Details: details})
	}
	exec := func(sql string, args ...any) (bool, error) {
		tag, err := tx.Exec(ctx, sql, args...)
		return tag.RowsAffected() > 0, err
	}
	pstr := func(key string) string { v, _ := p[key].(string); return v }
	totp, totpSet := p["hasTotp"].(bool)
	optional := func(m map[string]any, key string) *string {
		if v, ok := m[key].(string); ok {
			return &v
		}
		return nil
	}
	samePasskeys := func() error {
		var tag *string
		if err := tx.QueryRow(ctx, `SELECT passkey_tag FROM items WHERE id = $1 FOR UPDATE`, *c.itemID).Scan(&tag); err != nil && err != pgx.ErrNoRows {
			return err
		}
		if str(tag) != str(optional(p, "passkeyBase")) {
			return errPasskeyChanged
		}
		return nil
	}

	switch c.kind {
	case "item.create":
		if totp {
			if err := plans.CheckTotp(ctx, tx, c.orgID, 1); err != nil {
				return err
			}
		}
		done, err := exec(`INSERT INTO items (id, project_id, meta, secret, created_by, updated_by, has_totp, passkey_tag) VALUES ($1, $2, $3, $4, $5, $5, $6, $7) ON CONFLICT (id) DO NOTHING`,
			*c.itemID, c.projectID, pstr("meta"), pstr("secret"), author, totp, optional(p, "passkeyTag"))
		if err != nil {
			return err
		}
		if !done {
			return stale
		}
		return log(c.projectID, c.itemID, "item.create", with(nil))
	case "item.import":
		items, _ := p["items"].([]any)
		adding := 0
		for _, raw := range items {
			it, _ := raw.(map[string]any)
			if v, _ := it["hasTotp"].(bool); v {
				adding++
			}
		}
		if err := plans.CheckTotp(ctx, tx, c.orgID, adding); err != nil {
			return err
		}
		for _, raw := range items {
			it, _ := raw.(map[string]any)
			id, _ := it["id"].(string)
			m, _ := it["meta"].(string)
			sec, _ := it["secret"].(string)
			flag, _ := it["hasTotp"].(bool)
			if _, err := exec(`INSERT INTO items (id, project_id, meta, secret, created_by, updated_by, has_totp, passkey_tag) VALUES ($1, $2, $3, $4, $5, $5, $6, $7) ON CONFLICT (id) DO NOTHING`,
				id, c.projectID, m, sec, author, flag, optional(it, "passkeyTag")); err != nil {
				return err
			}
		}
		return log(c.projectID, nil, "item.import", with(map[string]any{"count": len(items), "source": p["source"]}))
	case "item.update":
		if err := samePasskeys(); err != nil {
			return err
		}
		rotated, _ := p["rotated"].(bool)
		var flag *bool
		if totpSet {
			flag = &totp
		}
		if totp {
			var had bool
			if err := tx.QueryRow(ctx, `SELECT has_totp FROM items WHERE id = $1`, *c.itemID).Scan(&had); err != nil && err != pgx.ErrNoRows {
				return err
			}
			if !had {
				if err := plans.CheckTotp(ctx, tx, c.orgID, 1); err != nil {
					return err
				}
			}
		}
		done, err := exec(`
			UPDATE items SET meta = $2, secret = $3, updated_by = $4, updated_at = now(),
			  rotate_after = CASE WHEN $5 THEN NULL ELSE rotate_after END,
			  rotate_checked_at = CASE WHEN $5 THEN NULL ELSE rotate_checked_at END,
			  has_totp = COALESCE($7, has_totp), passkey_tag = $8
			WHERE id = $1 AND project_id = $6 AND deleted_at IS NULL`, *c.itemID, pstr("meta"), pstr("secret"), author, rotated, c.projectID, flag, optional(p, "passkeyTag"))
		if err != nil {
			return err
		}
		if !done {
			return stale
		}
		return log(c.projectID, c.itemID, "item.update", with(map[string]any{"rotated": rotated}))
	case "item.move":
		if err := samePasskeys(); err != nil {
			return err
		}
		to := pstr("toProjectId")
		var orgID string
		if err := tx.QueryRow(ctx, `SELECT org_id FROM projects WHERE id = $1 AND deleted_at IS NULL`, to).Scan(&orgID); err != nil && err != pgx.ErrNoRows {
			return err
		}
		if orgID != c.orgID {
			return stale
		}
		done, err := exec(`UPDATE items SET project_id = $2, meta = $3, secret = $4, updated_by = $5, updated_at = now()
			WHERE id = $1 AND project_id = $6 AND deleted_at IS NULL`, *c.itemID, to, pstr("meta"), pstr("secret"), author, c.projectID)
		if err != nil {
			return err
		}
		if !done {
			return stale
		}
		return log(to, c.itemID, "item.move", with(map[string]any{"from": c.projectID}))
	case "item.delete":
		done, err := exec(`UPDATE items SET deleted_at = now(), deleted_by = $2 WHERE id = $1 AND project_id = $3 AND deleted_at IS NULL`, *c.itemID, author, c.projectID)
		if err != nil {
			return err
		}
		if !done {
			return stale
		}
		return log(c.projectID, c.itemID, "item.delete", with(map[string]any{"label": p["label"]}))
	case "project.delete":
		done, err := exec(`UPDATE projects SET deleted_at = now(), deleted_by = $2 WHERE id = $1 AND deleted_at IS NULL`, c.projectID, author)
		if err != nil {
			return err
		}
		if !done {
			return stale
		}
		return log(c.projectID, nil, "project.deleted", with(map[string]any{"label": p["label"]}))
	}
	return stale
}

func (s *Server) rejectChange(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var b struct {
		Comment *string `json:"comment"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	b.Comment = trimmed(b.Comment)
	if err := httpx.Require(b.Comment == nil || len([]rune(*b.Comment)) <= 500); err != nil {
		return err
	}
	var comment *string
	if b.Comment != nil && *b.Comment != "" {
		comment = b.Comment
	}
	ctx := r.Context()
	c, err := loadChange(ctx, s.DB, id, false)
	if err != nil {
		return err
	}
	m, err := s.Guard.Org(ctx, c.orgID, me(r), access.OrgOpts{})
	if err != nil {
		return err
	}
	if !m.Member.CanApprove() {
		return httpx.ErrForbidden
	}
	tag, err := s.DB.Exec(ctx, `
		UPDATE pending_changes SET status = 'rejected', decided_by = $2, decided_at = now(), comment = $3 WHERE id = $1 AND status = 'pending'`,
		id, me(r), comment)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.Fail(409, "change_decided")
	}
	details := map[string]any{"kind": c.kind, "changeId": id, "author": c.createdBy}
	if label, ok := c.payload["label"].(string); ok {
		details["label"] = label
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: c.orgID, ProjectID: &c.projectID, ItemID: c.itemID, Action: "change.rejected", Details: details}); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) cancelChange(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	c, err := loadChange(ctx, s.DB, id, false)
	if err != nil {
		return err
	}
	if c.createdBy == nil || *c.createdBy != me(r) {
		return httpx.ErrForbidden
	}
	tag, err := s.DB.Exec(ctx, `UPDATE pending_changes SET status = 'cancelled', decided_by = $2, decided_at = now() WHERE id = $1 AND status = 'pending'`, id, me(r))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.Fail(409, "change_decided")
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: c.orgID, ProjectID: &c.projectID, ItemID: c.itemID, Action: "change.cancelled", Details: map[string]any{"kind": c.kind, "changeId": id}}); err != nil {
		return err
	}
	return ok(w)
}
