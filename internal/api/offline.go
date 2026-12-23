package api

import (
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/access"
	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/permissions"
)

const (
	maxOfflineEvents = 500
	offlineEventAge  = 60 * 24 * time.Hour
)

type offlineItem struct {
	ID          string      `json:"id"`
	ProjectID   string      `json:"projectId"`
	Meta        *string     `json:"meta,omitempty"`
	Secret      *string     `json:"secret,omitempty"`
	RotateAfter *httpx.Time `json:"rotateAfter"`
	CreatedAt   httpx.Time  `json:"createdAt"`
	UpdatedAt   httpx.Time  `json:"updatedAt"`
	HasTotp     bool        `json:"hasTotp"`
}

type offlineEvent struct {
	ItemID string `json:"itemId"`
	Type   string `json:"type"`
	Action string `json:"action"`
	Field  string `json:"field"`
	At     string `json:"at"`
}

func (s *Server) offlineRoutes(r *httpx.Router) {
	r.Handle("POST /api/orgs/{orgId}/offline", s.offlineCopy, httpx.Limit(120))
	r.Handle("POST /api/orgs/{orgId}/offline/events", s.offlineEvents, httpx.Limit(60))
}

func (s *Server) offlineCopy(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	var b struct {
		Since string `json:"since"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	var since *time.Time
	if b.Since != "" {
		t, err := time.Parse(time.RFC3339, b.Since)
		if err != nil {
			return httpx.ErrInvalidRequest
		}
		since = &t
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
	visible := make([]string, 0, len(refs))
	for id, ref := range refs {
		if permissions.ProjectPerms(m.Member, grants, ref).Has("view") {
			visible = append(visible, id)
		}
	}
	rows, err := s.DB.Query(ctx, `
		SELECT i.id, i.project_id,
		       CASE WHEN $4::timestamptz IS NULL OR i.updated_at >= $4 THEN i.meta END,
		       CASE WHEN $4::timestamptz IS NULL OR i.updated_at >= $4 THEN i.secret END,
		       i.rotate_after, i.created_at, i.updated_at, i.has_totp
		FROM items i JOIN projects p ON p.id = i.project_id
		JOIN project_keys pk ON pk.project_id = p.id AND pk.user_id = $2
		WHERE p.org_id = $1 AND p.id = ANY($3::uuid[]) AND p.deleted_at IS NULL AND i.deleted_at IS NULL
		ORDER BY i.created_at`, orgID, me(r), visible, since)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (offlineItem, error) {
		var (
			it               offlineItem
			rotate           *time.Time
			created, updated time.Time
		)
		err := row.Scan(&it.ID, &it.ProjectID, &it.Meta, &it.Secret, &rotate, &created, &updated, &it.HasTotp)
		it.RotateAfter, it.CreatedAt, it.UpdatedAt = httpx.NullTime(rotate), httpx.TimeOf(created), httpx.TimeOf(updated)
		return it, err
	})
	if err != nil {
		return err
	}
	var logged bool
	if err := s.DB.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM access_log WHERE org_id = $1 AND user_id = $2 AND action = 'org.offline' AND at > now() - interval '1 day')`,
		orgID, me(r)).Scan(&logged); err != nil {
		return err
	}
	if !logged && len(items) > 0 {
		if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: orgID, Action: "org.offline", Details: map[string]any{"count": len(items)}}); err != nil {
			return err
		}
	}
	return reply(w, 200, map[string]any{"items": list(items)})
}

func (e offlineEvent) valid() bool {
	if !httpx.IsUUID(e.ItemID) || (e.Field != "" && (len(e.Field) > 40 || !fieldKeyRe.MatchString(e.Field))) {
		return false
	}
	switch e.Type {
	case "reveal":
		return slices.Contains(revealActions, e.Action)
	case "copy", "open":
		return e.Action == "" && e.Field != ""
	}
	return false
}

func (s *Server) offlineEvents(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	var b struct {
		Events []offlineEvent `json:"events"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(len(b.Events) > 0 && len(b.Events) <= maxOfflineEvents); err != nil {
		return err
	}
	ids := make([]string, 0, len(b.Events))
	for _, e := range b.Events {
		if err := httpx.Require(e.valid()); err != nil {
			return err
		}
		ids = append(ids, e.ItemID)
	}
	ctx := r.Context()
	if _, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{}); err != nil {
		return err
	}
	rows, err := s.DB.Query(ctx, `
		SELECT i.id, i.project_id FROM items i JOIN projects p ON p.id = i.project_id
		WHERE p.org_id = $1 AND i.id = ANY($2::uuid[])`, orgID, ids)
	if err != nil {
		return err
	}
	projects := map[string]string{}
	var id, project string
	if _, err := pgx.ForEachRow(rows, []any{&id, &project}, func() error {
		projects[id] = project
		return nil
	}); err != nil {
		return err
	}
	now := time.Now()
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		for _, e := range b.Events {
			projectID, found := projects[e.ItemID]
			if !found {
				continue
			}
			at, err := time.Parse(time.RFC3339, e.At)
			if err != nil || at.After(now) || at.Before(now.Add(-offlineEventAge)) {
				at = now
			}
			details := map[string]any{"offlineAt": httpx.TimeOf(at)}
			if e.Action != "" {
				details["action"] = e.Action
			}
			if e.Field != "" {
				details["field"] = e.Field
			}
			itemID := e.ItemID
			if err := s.Guard.Log(r, tx, access.Entry{OrgID: orgID, ProjectID: &projectID, ItemID: &itemID, Action: "item." + e.Type, Details: details}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return ok(w)
}
