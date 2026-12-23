package access

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/database"
	"github.com/passtuck/backend-go/internal/events"
	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/permissions"
)

var quietActions = map[string]bool{"item.reveal": true, "item.copy": true, "item.open": true, "org.offline": true}

type Guard struct {
	db  *database.DB
	hub *events.Hub
}

func NewGuard(db *database.DB, hub *events.Hub) *Guard {
	return &Guard{db: db, hub: hub}
}

type Membership struct {
	OrgID           string
	Role            string
	RoleID          *string
	Status          string
	OrgKey          *string
	Member          permissions.Member
	RequireApproval bool
}

func (m Membership) Gated() bool { return m.RequireApproval && !m.Member.CanApprove() }

type OrgOpts struct {
	Perm  string
	Owner bool
}

func (g *Guard) Org(ctx context.Context, orgID, userID string, opts OrgOpts) (*Membership, error) {
	var (
		m          Membership
		require2fa bool
		has2fa     bool
	)
	err := g.db.QueryRow(ctx, `
		SELECT m.role, m.role_id, m.status, m.org_key, o.require_2fa, o.require_approval, u.totp_secret IS NOT NULL
		FROM org_members m JOIN orgs o ON o.id = m.org_id JOIN users u ON u.id = m.user_id
		WHERE m.org_id = $1 AND m.user_id = $2`, orgID, userID).
		Scan(&m.Role, &m.RoleID, &m.Status, &m.OrgKey, &require2fa, &m.RequireApproval, &has2fa)
	if err == pgx.ErrNoRows || (err == nil && m.Status == "removed") {
		return nil, httpx.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if require2fa && !has2fa {
		return nil, httpx.Fail(403, "twofa_required")
	}
	if m.Status != "active" {
		return nil, httpx.Fail(403, "membership_pending")
	}
	members, err := permissions.LoadMembers(ctx, g.db, orgID, &userID)
	if err != nil {
		return nil, err
	}
	if len(members) == 0 {
		return nil, httpx.Fail(403, "membership_pending")
	}
	m.Member = members[0]
	if opts.Owner && !m.Member.Owner {
		return nil, httpx.ErrForbidden
	}
	if opts.Perm != "" && !m.Member.Can(opts.Perm) {
		return nil, httpx.ErrForbidden
	}
	m.OrgID = orgID
	return &m, nil
}

type ProjectOpts struct {
	Perm    string
	SkipKey bool
	InTrash bool
}

type ProjectAccess struct {
	*Membership
	ProjectID string
	ClientID  *string
	Perms     permissions.Set
}

func (g *Guard) Project(ctx context.Context, projectID, userID string, opts ProjectOpts) (*ProjectAccess, error) {
	p, err := permissions.FindProject(ctx, g.db, projectID)
	if err != nil {
		return nil, err
	}
	if p == nil || p.Deleted != opts.InTrash {
		return nil, httpx.ErrNotFound
	}
	m, err := g.Org(ctx, p.OrgID, userID, OrgOpts{})
	if err != nil {
		return nil, err
	}
	grants, err := permissions.LoadGrants(ctx, g.db, p.OrgID)
	if err != nil {
		return nil, err
	}
	perms := permissions.ProjectPerms(m.Member, grants, *p)
	need := opts.Perm
	if need == "" {
		need = "view"
	}
	if !perms.Has(need) {
		if perms.Has("view") {
			return nil, httpx.ErrForbidden
		}
		return nil, httpx.Fail(403, "no_project_access")
	}
	if !opts.SkipKey {
		var ok bool
		if err := g.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM project_keys WHERE project_id = $1 AND user_id = $2)`, projectID, userID).Scan(&ok); err != nil {
			return nil, err
		}
		if !ok {
			return nil, httpx.Fail(403, "no_project_access")
		}
	}
	return &ProjectAccess{Membership: m, ProjectID: projectID, ClientID: p.ClientID, Perms: perms}, nil
}

func (g *Guard) Client(ctx context.Context, clientID, userID, perm string) (*Membership, error) {
	c, err := permissions.FindClient(ctx, g.db, clientID)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, httpx.ErrNotFound
	}
	m, err := g.Org(ctx, c.OrgID, userID, OrgOpts{})
	if err != nil {
		return nil, err
	}
	grants, err := permissions.LoadGrants(ctx, g.db, c.OrgID)
	if err != nil {
		return nil, err
	}
	if !permissions.ClientPerms(m.Member, grants, *c).Has(perm) {
		return nil, httpx.ErrForbidden
	}
	return m, nil
}

func (g *Guard) Item(ctx context.Context, itemID, userID, perm string, inTrash bool) (*ProjectAccess, error) {
	var (
		projectID string
		deleted   bool
	)
	err := g.db.QueryRow(ctx, `SELECT project_id, deleted_at IS NOT NULL FROM items WHERE id = $1`, itemID).Scan(&projectID, &deleted)
	if err == pgx.ErrNoRows || (err == nil && deleted != inTrash) {
		return nil, httpx.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return g.Project(ctx, projectID, userID, ProjectOpts{Perm: perm})
}

type Entry struct {
	OrgID     string
	ProjectID *string
	ItemID    *string
	Action    string
	Details   map[string]any
}

func (g *Guard) LogAs(ctx context.Context, q database.Querier, userID *string, ip string, e Entry) error {
	details := e.Details
	if details == nil {
		details = map[string]any{}
	}
	raw, err := json.Marshal(details)
	if err != nil {
		return err
	}
	var ipValue *string
	if ip != "" {
		ipValue = &ip
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO access_log (org_id, user_id, project_id, item_id, action, details, ip) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		e.OrgID, userID, e.ProjectID, e.ItemID, e.Action, raw, ipValue); err != nil {
		return err
	}
	if !quietActions[e.Action] {
		g.hub.Org(e.OrgID)
	}
	return nil
}

func (g *Guard) Log(r *http.Request, q database.Querier, e Entry) error {
	var userID *string
	if id := httpx.UserID(r); id != "" {
		userID = &id
	}
	return g.LogAs(r.Context(), q, userID, httpx.ClientIP(r), e)
}

func Ptr[T any](v T) *T { return &v }
