package api

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/access"
	"github.com/passtuck/backend-go/internal/database"
	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/permissions"
	"github.com/passtuck/backend-go/internal/plans"
)

const TrashDays = 30

var fieldKeyRe = regexp.MustCompile(`^[A-Za-z]+$`)

type keyGrant struct {
	UserID     string `json:"userId"`
	WrappedKey string `json:"wrappedKey"`
}

func validGrants(list []keyGrant, max int) bool {
	if len(list) < 1 || len(list) > max {
		return false
	}
	for _, g := range list {
		if !httpx.IsUUID(g.UserID) || !httpx.IsSealed(g.WrappedKey) {
			return false
		}
	}
	return true
}

func PurgeTrash(ctx context.Context, db *database.DB) error {
	if _, err := db.Exec(ctx, `DELETE FROM items WHERE deleted_at < now() - make_interval(days => $1)`, TrashDays); err != nil {
		return err
	}
	rows, err := db.Query(ctx, `DELETE FROM projects WHERE deleted_at < now() - make_interval(days => $1) RETURNING id`, TrashDays)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(ids) == 0 {
		return err
	}
	_, err = db.Exec(ctx, `DELETE FROM grants WHERE target_kind = 'project' AND target_id = ANY($1::uuid[])`, ids)
	return err
}

func (s *Server) vaultRoutes(r *httpx.Router) {
	r.Handle("GET /api/orgs/{orgId}/tree", s.tree, httpx.BannedBackup())
	r.Handle("POST /api/orgs/{orgId}/clients", s.createClient)
	r.Handle("PUT /api/clients/{id}", s.updateClient)
	r.Handle("DELETE /api/clients/{id}", s.deleteClient)
	r.Handle("POST /api/orgs/{orgId}/projects", s.createProject)
	r.Handle("PUT /api/projects/{id}", s.updateProject)
	r.Handle("DELETE /api/projects/{id}", s.deleteProject)
	r.Handle("POST /api/projects/{id}/restore", s.restoreProject)
	r.Handle("DELETE /api/projects/{id}/purge", s.purgeProject)
	r.Handle("GET /api/orgs/{orgId}/trash", s.trash)
	r.Handle("POST /api/projects/{id}/keys", s.addKeys)
	r.Handle("GET /api/projects/{id}/items", s.listItems)
	r.Handle("POST /api/projects/{id}/items/bulk", s.bulkItems)
	r.Handle("POST /api/projects/{id}/items", s.createItem)
	r.Handle("POST /api/projects/{id}/items/totp", s.flagTotp)
	r.Handle("GET /api/items/{id}/secret", s.revealSecret)
	r.Handle("POST /api/items/{id}/events", s.itemEvent, httpx.Limit(120))
	r.Handle("PUT /api/items/{id}", s.updateItem)
	r.Handle("POST /api/items/{id}/rotation-ok", s.rotationOK)
	r.Handle("PUT /api/items/{id}/move", s.moveItem)
	r.Handle("DELETE /api/items/{id}", s.deleteItem)
	r.Handle("POST /api/items/{id}/restore", s.restoreItem)
	r.Handle("DELETE /api/items/{id}/purge", s.purgeItem)
}

func (s *Server) tree(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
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
		SELECT p.id, p.client_id, p.data, p.restricted, p.created_at, pk.wrapped_key,
		       (SELECT count(*)::int FROM items i WHERE i.project_id = p.id AND i.rotate_after IS NOT NULL AND i.deleted_at IS NULL),
		       (SELECT count(*)::int FROM requests r WHERE r.project_id = p.id AND r.status = 'submitted')
		FROM projects p LEFT JOIN project_keys pk ON pk.project_id = p.id AND pk.user_id = $2
		WHERE p.org_id = $1 AND p.deleted_at IS NULL ORDER BY p.created_at, p.id`, orgID, me(r))
	if err != nil {
		return err
	}
	type projectRow struct {
		ID                string     `json:"id"`
		ClientID          *string    `json:"clientId"`
		Data              string     `json:"data"`
		Restricted        bool       `json:"restricted"`
		CreatedAt         httpx.Time `json:"createdAt"`
		MyKey             *string    `json:"myKey"`
		RotateCount       int        `json:"rotateCount"`
		SubmittedRequests int        `json:"submittedRequests"`
		Perms             []string   `json:"perms"`
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (projectRow, error) {
		var (
			p       projectRow
			created time.Time
		)
		err := row.Scan(&p.ID, &p.ClientID, &p.Data, &p.Restricted, &created, &p.MyKey, &p.RotateCount, &p.SubmittedRequests)
		p.CreatedAt = httpx.TimeOf(created)
		return p, err
	})
	if err != nil {
		return err
	}
	projects := []projectRow{}
	visibleClients := map[string]bool{}
	for _, p := range all {
		perms := permissions.ProjectPerms(m.Member, grants, refs[p.ID])
		if !perms.Has("view") {
			continue
		}
		p.Perms = perms.List()
		if !perms.Has("create") {
			p.SubmittedRequests = 0
		}
		if p.ClientID != nil {
			visibleClients[*p.ClientID] = true
		}
		projects = append(projects, p)
	}
	rows, err = s.DB.Query(ctx, `SELECT id, data, restricted, created_at FROM clients WHERE org_id = $1 ORDER BY created_at, id`, orgID)
	if err != nil {
		return err
	}
	type clientRow struct {
		ID         string     `json:"id"`
		Data       string     `json:"data"`
		Restricted bool       `json:"restricted"`
		CreatedAt  httpx.Time `json:"createdAt"`
		Perms      []string   `json:"perms"`
	}
	allClients, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (clientRow, error) {
		var (
			c       clientRow
			created time.Time
		)
		err := row.Scan(&c.ID, &c.Data, &c.Restricted, &created)
		c.CreatedAt = httpx.TimeOf(created)
		return c, err
	})
	if err != nil {
		return err
	}
	clients := []clientRow{}
	for _, c := range allClients {
		perms := permissions.ClientPerms(m.Member, grants, permissions.ClientRef{ID: c.ID, OrgID: orgID, Restricted: c.Restricted})
		if perms.Has("view") || visibleClients[c.ID] {
			c.Perms = perms.List()
			clients = append(clients, c)
		}
	}
	return reply(w, 200, map[string]any{"clients": clients, "projects": projects})
}

func (s *Server) createClient(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	var b struct {
		ID   string `json:"id"`
		Data string `json:"data"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsUUID(b.ID) && httpx.IsSmallCipher(b.Data)); err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{Perm: "folders.create"}); err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `INSERT INTO clients (id, org_id, data) VALUES ($1, $2, $3)`, b.ID, orgID, b.Data); err != nil {
		return err
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: orgID, Action: "client.created", Details: map[string]any{"clientId": b.ID}}); err != nil {
		return err
	}
	return reply(w, 201, httpx.OK)
}

func (s *Server) clientOrg(ctx context.Context, clientID string) (string, error) {
	var orgID string
	err := s.DB.QueryRow(ctx, `SELECT org_id FROM clients WHERE id = $1`, clientID).Scan(&orgID)
	if err == pgx.ErrNoRows {
		return "", httpx.ErrNotFound
	}
	return orgID, err
}

func (s *Server) updateClient(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var b struct {
		Data string `json:"data"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsSmallCipher(b.Data)); err != nil {
		return err
	}
	ctx := r.Context()
	m, err := s.Guard.Client(ctx, id, me(r), "manage")
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `UPDATE clients SET data = $2, updated_at = now() WHERE id = $1`, id, b.Data); err != nil {
		return err
	}
	s.Hub.Org(m.OrgID)
	return ok(w)
}

func (s *Server) deleteClient(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	lbl, err := labelOf(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	m, err := s.Guard.Client(ctx, id, me(r), "manage")
	if err != nil {
		return err
	}
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM clients WHERE id = $1`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM grants WHERE target_kind = 'client' AND target_id = $1`, id); err != nil {
			return err
		}
		if err := permissions.PruneKeys(ctx, tx, m.OrgID); err != nil {
			return err
		}
		return s.Guard.Log(r, tx, access.Entry{OrgID: m.OrgID, Action: "client.deleted", Details: map[string]any{"clientId": id, "label": lbl}})
	})
	if err != nil {
		return err
	}
	return ok(w)
}

func insertKeys(ctx context.Context, tx pgx.Tx, orgID, projectID string, keys []keyGrant) error {
	want, err := permissions.Entitled(ctx, tx, orgID)
	if err != nil {
		return err
	}
	for _, k := range keys {
		if !want[projectID][k.UserID] {
			return httpx.Fail(400, "not_entitled")
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO project_keys (project_id, user_id, wrapped_key) VALUES ($1, $2, $3)
			ON CONFLICT (project_id, user_id) DO NOTHING`, projectID, k.UserID, k.WrappedKey); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) createProject(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	var b struct {
		ID       string     `json:"id"`
		ClientID *string    `json:"clientId"`
		Data     string     `json:"data"`
		Keys     []keyGrant `json:"keys"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsUUID(b.ID) && httpx.OptionalUUID(b.ClientID) && httpx.IsSmallCipher(b.Data) && validGrants(b.Keys, 500)); err != nil {
		return err
	}
	ctx := r.Context()
	m, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{})
	if err != nil {
		return err
	}
	canCreate := m.Member.Can("folders.create")
	if b.ClientID != nil {
		clientOrg, err := s.clientOrg(ctx, *b.ClientID)
		if err != nil {
			return err
		}
		if clientOrg != orgID {
			return httpx.ErrInvalidRequest
		}
		grants, err := permissions.LoadGrants(ctx, s.DB, orgID)
		if err != nil {
			return err
		}
		c, err := permissions.FindClient(ctx, s.DB, *b.ClientID)
		if err != nil {
			return err
		}
		perms := permissions.ClientPerms(m.Member, grants, *c)
		canCreate = perms.Has("manage") || (perms.Has("view") && m.Member.Can("folders.create"))
	}
	if !canCreate {
		return httpx.ErrForbidden
	}
	if len(b.Keys) != 1 || b.Keys[0].UserID != me(r) {
		return httpx.Fail(400, "creator_key_missing")
	}
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO projects (id, org_id, client_id, data) VALUES ($1, $2, $3, $4)`, b.ID, orgID, b.ClientID, b.Data); err != nil {
			return err
		}
		if !m.Member.FullAccess() {
			if _, err := tx.Exec(ctx, `
				INSERT INTO grants (org_id, target_kind, target_id, subject_kind, subject_id, perms, granted_by)
				VALUES ($1, 'project', $2, 'user', $3, ARRAY['view', 'create', 'edit', 'delete', 'manage'], $3)`, orgID, b.ID, me(r)); err != nil {
				return err
			}
		}
		if err := insertKeys(ctx, tx, orgID, b.ID, b.Keys); err != nil {
			return err
		}
		return s.Guard.Log(r, tx, access.Entry{OrgID: orgID, ProjectID: &b.ID, Action: "project.created"})
	})
	if err != nil {
		return err
	}
	return reply(w, 201, httpx.OK)
}

func (s *Server) updateProject(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var b struct {
		Data     string           `json:"data"`
		ClientID optional[string] `json:"clientId"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsSmallCipher(b.Data) && httpx.OptionalUUID(b.ClientID.Value)); err != nil {
		return err
	}
	ctx := r.Context()
	p, err := s.Guard.Project(ctx, id, me(r), access.ProjectOpts{Perm: "manage"})
	if err != nil {
		return err
	}
	if b.ClientID.Value != nil {
		clientOrg, err := s.clientOrg(ctx, *b.ClientID.Value)
		if err != nil {
			return err
		}
		if clientOrg != p.OrgID {
			return httpx.ErrInvalidRequest
		}
	}
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			UPDATE projects SET data = $2, client_id = CASE WHEN $4 THEN $3::uuid ELSE client_id END, updated_at = now() WHERE id = $1`,
			id, b.Data, b.ClientID.Value, b.ClientID.Set); err != nil {
			return err
		}
		if b.ClientID.Set && str(b.ClientID.Value) != str(p.ClientID) {
			return permissions.PruneKeys(ctx, tx, p.OrgID)
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.Hub.Org(p.OrgID)
	return ok(w)
}

func (s *Server) deleteProject(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	lbl, err := labelOf(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	p, err := s.Guard.Project(ctx, id, me(r), access.ProjectOpts{Perm: "manage", SkipKey: true})
	if err != nil {
		return err
	}
	if p.Gated() {
		return s.propose(w, r, 200, proposal{OrgID: p.OrgID, ProjectID: id, Kind: "project.delete", Payload: map[string]any{"label": lbl}})
	}
	if _, err := s.DB.Exec(ctx, `UPDATE projects SET deleted_at = now(), deleted_by = $2 WHERE id = $1`, id, me(r)); err != nil {
		return err
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: p.OrgID, ProjectID: &id, Action: "project.deleted", Details: map[string]any{"label": lbl}}); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) restoreProject(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	p, err := s.Guard.Project(ctx, id, me(r), access.ProjectOpts{Perm: "manage", SkipKey: true, InTrash: true})
	if err != nil {
		return err
	}
	var totp int
	if err := s.DB.QueryRow(ctx, `SELECT count(*)::int FROM items WHERE project_id = $1 AND has_totp AND deleted_at IS NULL`, id).Scan(&totp); err != nil {
		return err
	}
	if err := plans.CheckTotp(ctx, s.DB, p.OrgID, totp); err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `UPDATE projects SET deleted_at = NULL, deleted_by = NULL WHERE id = $1`, id); err != nil {
		return err
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: p.OrgID, ProjectID: &id, Action: "project.restored"}); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) purgeProject(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	lbl, err := labelOf(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	p, err := s.Guard.Project(ctx, id, me(r), access.ProjectOpts{Perm: "manage", SkipKey: true, InTrash: true})
	if err != nil {
		return err
	}
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM projects WHERE id = $1`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM grants WHERE target_kind = 'project' AND target_id = $1`, id); err != nil {
			return err
		}
		return s.Guard.Log(r, tx, access.Entry{OrgID: p.OrgID, ProjectID: &id, Action: "project.purged", Details: map[string]any{"label": lbl}})
	})
	if err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) trash(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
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
	can := func(projectID, perm string) bool {
		ref, found := refs[projectID]
		return found && permissions.ProjectPerms(m.Member, grants, ref).Has(perm)
	}
	rows, err := s.DB.Query(ctx, `
		SELECT p.id, p.data, p.deleted_at, u.email, pk.wrapped_key,
		       (SELECT count(*)::int FROM items i WHERE i.project_id = p.id AND i.deleted_at IS NULL)
		FROM projects p LEFT JOIN users u ON u.id = p.deleted_by
		LEFT JOIN project_keys pk ON pk.project_id = p.id AND pk.user_id = $2
		WHERE p.org_id = $1 AND p.deleted_at IS NOT NULL ORDER BY p.deleted_at DESC`, orgID, me(r))
	if err != nil {
		return err
	}
	allFolders, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var (
			id, data  string
			deleted   time.Time
			by, myKey *string
			count     int
		)
		err := row.Scan(&id, &data, &deleted, &by, &myKey, &count)
		return map[string]any{"id": id, "data": data, "deletedAt": httpx.TimeOf(deleted), "deletedBy": by, "myKey": myKey, "itemCount": count}, err
	})
	if err != nil {
		return err
	}
	folders := []map[string]any{}
	for _, f := range allFolders {
		if can(f["id"].(string), "manage") {
			folders = append(folders, f)
		}
	}
	rows, err = s.DB.Query(ctx, `
		SELECT i.id, i.project_id, i.meta, i.deleted_at, u.email
		FROM items i JOIN projects p ON p.id = i.project_id LEFT JOIN users u ON u.id = i.deleted_by
		JOIN project_keys pk ON pk.project_id = p.id AND pk.user_id = $2
		WHERE p.org_id = $1 AND p.deleted_at IS NULL AND i.deleted_at IS NOT NULL ORDER BY i.deleted_at DESC`, orgID, me(r))
	if err != nil {
		return err
	}
	allItems, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var (
			id, projectID, meta string
			deleted             time.Time
			by                  *string
		)
		err := row.Scan(&id, &projectID, &meta, &deleted, &by)
		return map[string]any{"id": id, "projectId": projectID, "meta": meta, "deletedAt": httpx.TimeOf(deleted), "deletedBy": by}, err
	})
	if err != nil {
		return err
	}
	items := []map[string]any{}
	for _, it := range allItems {
		if can(it["projectId"].(string), "delete") {
			items = append(items, it)
		}
	}
	return reply(w, 200, map[string]any{"retentionDays": TrashDays, "folders": folders, "items": items})
}

func (s *Server) addKeys(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var b struct {
		Grants []keyGrant `json:"grants"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(validGrants(b.Grants, 500)); err != nil {
		return err
	}
	ctx := r.Context()
	p, err := s.Guard.Project(ctx, id, me(r), access.ProjectOpts{})
	if err != nil {
		return err
	}
	if err := s.DB.Tx(ctx, func(tx pgx.Tx) error { return insertKeys(ctx, tx, p.OrgID, id, b.Grants) }); err != nil {
		return err
	}
	s.Hub.Org(p.OrgID)
	return ok(w)
}

type pendingInfo struct {
	ID   string     `json:"id"`
	Kind string     `json:"kind"`
	By   *string    `json:"by"`
	Mine bool       `json:"mine"`
	At   httpx.Time `json:"at"`
}

func (s *Server) listItems(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := s.Guard.Project(ctx, id, me(r), access.ProjectOpts{}); err != nil {
		return err
	}
	rows, err := s.DB.Query(ctx, `
		SELECT i.id, i.meta, i.rotate_after, i.created_at, i.updated_at, i.has_totp, c.id, c.kind, u.email, c.created_by = $2, c.created_at
		FROM items i
		LEFT JOIN pending_changes c ON c.item_id = i.id AND c.status = 'pending'
		LEFT JOIN users u ON u.id = c.created_by
		WHERE i.project_id = $1 AND i.deleted_at IS NULL ORDER BY i.created_at`, id, me(r))
	if err != nil {
		return err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var (
			itemID, meta             string
			rotate, changeAt         *time.Time
			created, updated         time.Time
			changeID, changeKind, by *string
			mine                     *bool
			hasTotp                  bool
		)
		if err := row.Scan(&itemID, &meta, &rotate, &created, &updated, &hasTotp, &changeID, &changeKind, &by, &mine, &changeAt); err != nil {
			return nil, err
		}
		var pending *pendingInfo
		if changeID != nil {
			pending = &pendingInfo{ID: *changeID, Kind: *changeKind, By: by, Mine: mine != nil && *mine, At: httpx.TimeOf(*changeAt)}
		}
		return map[string]any{
			"id": itemID, "meta": meta, "rotateAfter": httpx.NullTime(rotate),
			"createdAt": httpx.TimeOf(created), "updatedAt": httpx.TimeOf(updated), "pending": pending, "hasTotp": hasTotp,
		}, nil
	})
	if err != nil {
		return err
	}
	return reply(w, 200, list(out))
}

type newItem struct {
	ID         string  `json:"id"`
	Meta       string  `json:"meta"`
	Secret     string  `json:"secret"`
	HasTotp    bool    `json:"hasTotp"`
	PasskeyTag *string `json:"passkeyTag,omitempty"`
}

var passkeyTagRe = regexp.MustCompile(`^[a-f0-9]{16}$`)

func validPasskeyTag(tag *string) bool { return tag == nil || passkeyTagRe.MatchString(*tag) }

func totpCount(items []newItem) int {
	n := 0
	for _, it := range items {
		if it.HasTotp {
			n++
		}
	}
	return n
}

func (s *Server) flagTotp(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var b struct {
		IDs []string `json:"ids"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	valid := len(b.IDs) >= 1 && len(b.IDs) <= 1000
	for _, x := range b.IDs {
		valid = valid && httpx.IsUUID(x)
	}
	if err := httpx.Require(valid); err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := s.Guard.Project(ctx, id, me(r), access.ProjectOpts{}); err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `UPDATE items SET has_totp = true WHERE project_id = $1 AND id = ANY($2::uuid[]) AND NOT has_totp`, id, b.IDs); err != nil {
		return err
	}
	return ok(w)
}

func (it newItem) valid() bool {
	return httpx.IsUUID(it.ID) && httpx.IsSmallCipher(it.Meta) && httpx.IsCipher(it.Secret) && validPasskeyTag(it.PasskeyTag)
}

func (s *Server) bulkItems(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var b struct {
		Items  []newItem `json:"items"`
		Source *string   `json:"source"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	valid := len(b.Items) >= 1 && len(b.Items) <= 500 && (b.Source == nil || len(*b.Source) <= 40)
	for _, it := range b.Items {
		valid = valid && it.valid()
	}
	if err := httpx.Require(valid); err != nil {
		return err
	}
	ctx := r.Context()
	p, err := s.Guard.Project(ctx, id, me(r), access.ProjectOpts{Perm: "create"})
	if err != nil {
		return err
	}
	if err := plans.CheckTotp(ctx, s.DB, p.OrgID, totpCount(b.Items)); err != nil {
		return err
	}
	if p.Gated() {
		return s.propose(w, r, 200, proposal{OrgID: p.OrgID, ProjectID: id, Kind: "item.import", Payload: map[string]any{"items": b.Items, "source": b.Source}})
	}
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		for _, it := range b.Items {
			if _, err := tx.Exec(ctx, `INSERT INTO items (id, project_id, meta, secret, created_by, updated_by, has_totp, passkey_tag) VALUES ($1, $2, $3, $4, $5, $5, $6, $7)`,
				it.ID, id, it.Meta, it.Secret, me(r), it.HasTotp, it.PasskeyTag); err != nil {
				return err
			}
		}
		return s.Guard.Log(r, tx, access.Entry{OrgID: p.OrgID, ProjectID: &id, Action: "item.import", Details: map[string]any{"count": len(b.Items), "source": b.Source}})
	})
	if err != nil {
		return err
	}
	return reply(w, 200, map[string]any{"ok": true, "count": len(b.Items)})
}

func (s *Server) createItem(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var b newItem
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(b.valid()); err != nil {
		return err
	}
	ctx := r.Context()
	p, err := s.Guard.Project(ctx, id, me(r), access.ProjectOpts{Perm: "create"})
	if err != nil {
		return err
	}
	if b.HasTotp {
		if err := plans.CheckTotp(ctx, s.DB, p.OrgID, 1); err != nil {
			return err
		}
	}
	if p.Gated() {
		return s.propose(w, r, 202, proposal{OrgID: p.OrgID, ProjectID: id, ItemID: &b.ID, Kind: "item.create", Payload: map[string]any{"meta": b.Meta, "secret": b.Secret, "hasTotp": b.HasTotp, "passkeyTag": b.PasskeyTag}})
	}
	if _, err := s.DB.Exec(ctx, `INSERT INTO items (id, project_id, meta, secret, created_by, updated_by, has_totp, passkey_tag) VALUES ($1, $2, $3, $4, $5, $5, $6, $7)`,
		b.ID, id, b.Meta, b.Secret, me(r), b.HasTotp, b.PasskeyTag); err != nil {
		return err
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: p.OrgID, ProjectID: &id, ItemID: &b.ID, Action: "item.create"}); err != nil {
		return err
	}
	return reply(w, 201, httpx.OK)
}

var errPasskeyChanged = httpx.Fail(409, "passkey_changed")

var revealActions = []string{"show", "copy", "totp", "notes", "edit", "move", "passkey"}

func (s *Server) revealSecret(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	q := r.URL.Query()
	action, field := q.Get("action"), q.Get("field")
	if err := httpx.Require((action == "" || slices.Contains(revealActions, action)) && (field == "" || (len(field) <= 40 && fieldKeyRe.MatchString(field)))); err != nil {
		return err
	}
	ctx := r.Context()
	p, err := s.Guard.Item(ctx, id, me(r), "view", false)
	if err != nil {
		return err
	}
	var secret string
	if err := s.DB.QueryRow(ctx, `SELECT secret FROM items WHERE id = $1`, id).Scan(&secret); err != nil {
		return err
	}
	details := map[string]any{}
	if action != "" {
		details["action"] = action
		if field != "" {
			details["field"] = field
		}
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: p.OrgID, ProjectID: &p.ProjectID, ItemID: &id, Action: "item.reveal", Details: details}); err != nil {
		return err
	}
	return reply(w, 200, map[string]any{"secret": secret})
}

func (s *Server) itemEvent(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var b struct {
		Action string `json:"action"`
		Field  string `json:"field"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.OneOf(b.Action, "copy", "open") && len(b.Field) <= 40 && fieldKeyRe.MatchString(b.Field)); err != nil {
		return err
	}
	ctx := r.Context()
	p, err := s.Guard.Item(ctx, id, me(r), "view", false)
	if err != nil {
		return err
	}
	action := "item.open"
	if b.Action == "copy" {
		action = "item.copy"
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: p.OrgID, ProjectID: &p.ProjectID, ItemID: &id, Action: action, Details: map[string]any{"field": b.Field}}); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) updateItem(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var b struct {
		Meta        string  `json:"meta"`
		Secret      string  `json:"secret"`
		Rotated     bool    `json:"rotated"`
		HasTotp     *bool   `json:"hasTotp"`
		PasskeyTag  *string `json:"passkeyTag"`
		PasskeyBase *string `json:"passkeyBase"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsSmallCipher(b.Meta) && httpx.IsCipher(b.Secret) && validPasskeyTag(b.PasskeyTag) && validPasskeyTag(b.PasskeyBase)); err != nil {
		return err
	}
	ctx := r.Context()
	p, err := s.Guard.Item(ctx, id, me(r), "edit", false)
	if err != nil {
		return err
	}
	if b.HasTotp != nil && *b.HasTotp {
		var had bool
		if err := s.DB.QueryRow(ctx, `SELECT has_totp FROM items WHERE id = $1`, id).Scan(&had); err != nil {
			return err
		}
		if !had {
			if err := plans.CheckTotp(ctx, s.DB, p.OrgID, 1); err != nil {
				return err
			}
		}
	}
	if p.Gated() {
		var (
			base time.Time
			tag  *string
		)
		if err := s.DB.QueryRow(ctx, `SELECT updated_at, passkey_tag FROM items WHERE id = $1`, id).Scan(&base, &tag); err != nil {
			return err
		}
		if str(tag) != str(b.PasskeyBase) {
			return errPasskeyChanged
		}
		return s.propose(w, r, 200, proposal{
			OrgID: p.OrgID, ProjectID: p.ProjectID, ItemID: &id, Kind: "item.update",
			Payload: map[string]any{"meta": b.Meta, "secret": b.Secret, "rotated": b.Rotated, "hasTotp": b.HasTotp, "passkeyTag": b.PasskeyTag, "passkeyBase": b.PasskeyBase}, BaseUpdatedAt: &base,
		})
	}
	tag, err := s.DB.Exec(ctx, `
		UPDATE items SET meta = $2, secret = $3, updated_by = $4, updated_at = now(),
		  rotate_after = CASE WHEN $5 THEN NULL ELSE rotate_after END,
		  rotate_checked_at = CASE WHEN $5 THEN NULL ELSE rotate_checked_at END,
		  has_totp = COALESCE($6, has_totp), passkey_tag = $7
		WHERE id = $1 AND passkey_tag IS NOT DISTINCT FROM $8`, id, b.Meta, b.Secret, me(r), b.Rotated, b.HasTotp, b.PasskeyTag, b.PasskeyBase)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errPasskeyChanged
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: p.OrgID, ProjectID: &p.ProjectID, ItemID: &id, Action: "item.update", Details: map[string]any{"rotated": b.Rotated}}); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) rotationOK(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	p, err := s.Guard.Item(ctx, id, me(r), "edit", false)
	if err != nil {
		return err
	}
	tag, err := s.DB.Exec(ctx, `
		UPDATE items SET rotate_after = NULL, rotate_checked_at = now(), rotate_checked_by = $2 WHERE id = $1 AND rotate_after IS NOT NULL`, id, me(r))
	if err != nil {
		return err
	}
	if tag.RowsAffected() > 0 {
		if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: p.OrgID, ProjectID: &p.ProjectID, ItemID: &id, Action: "item.checked"}); err != nil {
			return err
		}
	}
	return ok(w)
}

func (s *Server) moveItem(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var b struct {
		ProjectID string `json:"projectId"`
		Meta      string `json:"meta"`
		Secret    string `json:"secret"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsUUID(b.ProjectID) && httpx.IsSmallCipher(b.Meta) && httpx.IsCipher(b.Secret)); err != nil {
		return err
	}
	ctx := r.Context()
	from, err := s.Guard.Item(ctx, id, me(r), "delete", false)
	if err != nil {
		return err
	}
	if from.ProjectID == b.ProjectID {
		return httpx.ErrInvalidRequest
	}
	to, err := s.Guard.Project(ctx, b.ProjectID, me(r), access.ProjectOpts{Perm: "create"})
	if err != nil {
		return err
	}
	if to.OrgID != from.OrgID {
		return httpx.ErrInvalidRequest
	}
	if from.Gated() || to.Gated() {
		var tag *string
		if err := s.DB.QueryRow(ctx, `SELECT passkey_tag FROM items WHERE id = $1`, id).Scan(&tag); err != nil {
			return err
		}
		return s.propose(w, r, 200, proposal{
			OrgID: from.OrgID, ProjectID: from.ProjectID, ItemID: &id, Kind: "item.move",
			Payload: map[string]any{"toProjectId": b.ProjectID, "meta": b.Meta, "secret": b.Secret, "passkeyBase": tag},
		})
	}
	if _, err := s.DB.Exec(ctx, `UPDATE items SET project_id = $2, meta = $3, secret = $4, updated_by = $5, updated_at = now() WHERE id = $1`,
		id, b.ProjectID, b.Meta, b.Secret, me(r)); err != nil {
		return err
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: from.OrgID, ProjectID: &b.ProjectID, ItemID: &id, Action: "item.move", Details: map[string]any{"from": from.ProjectID}}); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) deleteItem(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	lbl, err := labelOf(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	p, err := s.Guard.Item(ctx, id, me(r), "delete", false)
	if err != nil {
		return err
	}
	if p.Gated() {
		return s.propose(w, r, 200, proposal{OrgID: p.OrgID, ProjectID: p.ProjectID, ItemID: &id, Kind: "item.delete", Payload: map[string]any{"label": lbl}})
	}
	if _, err := s.DB.Exec(ctx, `UPDATE items SET deleted_at = now(), deleted_by = $2 WHERE id = $1`, id, me(r)); err != nil {
		return err
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: p.OrgID, ProjectID: &p.ProjectID, ItemID: &id, Action: "item.delete", Details: map[string]any{"label": lbl}}); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) restoreItem(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	p, err := s.Guard.Item(ctx, id, me(r), "delete", true)
	if err != nil {
		return err
	}
	var hasTotp bool
	if err := s.DB.QueryRow(ctx, `SELECT has_totp FROM items WHERE id = $1`, id).Scan(&hasTotp); err != nil {
		return err
	}
	if hasTotp {
		if err := plans.CheckTotp(ctx, s.DB, p.OrgID, 1); err != nil {
			return err
		}
	}
	if _, err := s.DB.Exec(ctx, `UPDATE items SET deleted_at = NULL, deleted_by = NULL WHERE id = $1`, id); err != nil {
		return err
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: p.OrgID, ProjectID: &p.ProjectID, ItemID: &id, Action: "item.restored"}); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) purgeItem(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	lbl, err := labelOf(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	p, err := s.Guard.Item(ctx, id, me(r), "delete", true)
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `DELETE FROM items WHERE id = $1`, id); err != nil {
		return err
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: p.OrgID, ProjectID: &p.ProjectID, ItemID: &id, Action: "item.purged", Details: map[string]any{"label": lbl}}); err != nil {
		return err
	}
	return ok(w)
}
