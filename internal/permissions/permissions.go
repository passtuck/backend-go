package permissions

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/database"
)

var TeamPerms = []string{
	"members.add",
	"members.remove",
	"members.assign",
	"roles.manage",
	"folders.create",
	"access.manage",
	"log.view",
	"team.settings",
	"changes.approve",
}

var ResPerms = []string{"view", "create", "edit", "delete", "manage"}

var Presets = []struct {
	Name  string
	Perms []string
}{
	{"manager", []string{"members.add", "members.remove", "folders.create", "access.manage", "log.view"}},
	{"member", []string{}},
}

func ValidTeamPerms(perms []string) bool {
	if len(perms) > len(TeamPerms) {
		return false
	}
	for _, p := range perms {
		if !slices.Contains(TeamPerms, p) {
			return false
		}
	}
	return true
}

func ValidResPerms(perms []string) bool {
	if len(perms) > len(ResPerms) {
		return false
	}
	for _, p := range perms {
		if !slices.Contains(ResPerms, p) {
			return false
		}
	}
	return true
}

type Set map[string]struct{}

func (s Set) Has(p string) bool { _, ok := s[p]; return ok }
func (s Set) Add(p ...string) {
	for _, x := range p {
		s[x] = struct{}{}
	}
}

func (s Set) List() []string {
	out := make([]string, 0, len(s))
	for _, p := range ResPerms {
		if s.Has(p) {
			out = append(out, p)
		}
	}
	for p := range s {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

type Member struct {
	UserID string
	Owner  bool
	RoleID *string
	Team   Set
}

func (m Member) Can(perm string) bool { return m.Team.Has(perm) }

func (m Member) FullAccess() bool { return m.Owner || m.Team.Has("access.manage") }

func (m Member) CanApprove() bool { return m.Owner || m.Team.Has("changes.approve") }

type Grant struct {
	TargetKind  string
	TargetID    string
	SubjectKind string
	SubjectID   string
	Perms       []string
}

func (g Grant) appliesTo(m Member) bool {
	return (g.SubjectKind == "user" && g.SubjectID == m.UserID) ||
		(g.SubjectKind == "role" && m.RoleID != nil && g.SubjectID == *m.RoleID)
}

type ProjectRef struct {
	ID         string
	OrgID      string
	ClientID   *string
	Restricted bool
	Deleted    bool
}

type ClientRef struct {
	ID         string
	OrgID      string
	Restricted bool
}

func full() Set {
	s := Set{}
	s.Add(ResPerms...)
	return s
}

func ProjectPerms(m Member, grants []Grant, p ProjectRef) Set {
	if m.FullAccess() {
		return full()
	}
	out := Set{}
	if !p.Restricted {
		out.Add("view")
	}
	for _, g := range grants {
		if !g.appliesTo(m) {
			continue
		}
		hit := (g.TargetKind == "org" && !p.Restricted) ||
			(g.TargetKind == "client" && p.ClientID != nil && g.TargetID == *p.ClientID) ||
			(g.TargetKind == "project" && g.TargetID == p.ID)
		if hit {
			out.Add(g.Perms...)
		}
	}
	if len(out) > 0 {
		out.Add("view")
	}
	return out
}

func ClientPerms(m Member, grants []Grant, c ClientRef) Set {
	if m.FullAccess() {
		return full()
	}
	out := Set{}
	if !c.Restricted {
		out.Add("view")
	}
	for _, g := range grants {
		if !g.appliesTo(m) {
			continue
		}
		if (g.TargetKind == "org" && !c.Restricted) || (g.TargetKind == "client" && g.TargetID == c.ID) {
			out.Add(g.Perms...)
		}
	}
	if len(out) > 0 {
		out.Add("view")
	}
	return out
}

func SeedRoles(ctx context.Context, q database.Querier, orgID string) error {
	for _, p := range Presets {
		if _, err := q.Exec(ctx, `INSERT INTO org_roles (org_id, preset, perms) VALUES ($1, $2, $3)`, orgID, p.Name, p.Perms); err != nil {
			return err
		}
	}
	return nil
}

func PresetRole(ctx context.Context, q database.Querier, orgID, preset string) (string, error) {
	var id string
	err := q.QueryRow(ctx, `SELECT id FROM org_roles WHERE org_id = $1 AND preset = $2 ORDER BY created_at, id LIMIT 1`, orgID, preset).Scan(&id)
	if err == nil {
		return id, nil
	}
	if err != pgx.ErrNoRows {
		return "", err
	}
	err = q.QueryRow(ctx, `SELECT id FROM org_roles WHERE org_id = $1 ORDER BY created_at, id LIMIT 1`, orgID).Scan(&id)
	if err == nil {
		return id, nil
	}
	if err != pgx.ErrNoRows {
		return "", err
	}
	if err := SeedRoles(ctx, q, orgID); err != nil {
		return "", err
	}
	return PresetRole(ctx, q, orgID, preset)
}

func LoadMembers(ctx context.Context, q database.Querier, orgID string, userID *string) ([]Member, error) {
	rows, err := q.Query(ctx, `
		SELECT m.user_id, m.role, m.role_id, r.perms
		FROM org_members m LEFT JOIN org_roles r ON r.id = m.role_id
		WHERE m.org_id = $1 AND m.status = 'active' AND ($2::uuid IS NULL OR m.user_id = $2)`, orgID, userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Member, error) {
		var (
			m     Member
			role  string
			perms []string
		)
		if err := row.Scan(&m.UserID, &role, &m.RoleID, &perms); err != nil {
			return m, err
		}
		m.Owner = role == "owner"
		m.Team = Set{}
		if m.Owner {
			m.RoleID = nil
			m.Team.Add(TeamPerms...)
		} else {
			m.Team.Add(perms...)
		}
		return m, nil
	})
}

func LoadGrants(ctx context.Context, q database.Querier, orgID string) ([]Grant, error) {
	rows, err := q.Query(ctx, `
		SELECT target_kind, target_id, subject_kind, subject_id, perms FROM grants
		WHERE org_id = $1 AND (expires_at IS NULL OR expires_at > now())`, orgID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Grant, error) {
		var g Grant
		err := row.Scan(&g.TargetKind, &g.TargetID, &g.SubjectKind, &g.SubjectID, &g.Perms)
		return g, err
	})
}

const projectRefSQL = `
	SELECT p.id, p.org_id, p.client_id, (p.restricted OR COALESCE(c.restricted, false)), p.deleted_at IS NOT NULL
	FROM projects p LEFT JOIN clients c ON c.id = p.client_id`

func scanProject(row pgx.CollectableRow) (ProjectRef, error) {
	var p ProjectRef
	err := row.Scan(&p.ID, &p.OrgID, &p.ClientID, &p.Restricted, &p.Deleted)
	return p, err
}

func LoadProjects(ctx context.Context, q database.Querier, orgID string) (map[string]ProjectRef, error) {
	rows, err := q.Query(ctx, projectRefSQL+` WHERE p.org_id = $1`, orgID)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, scanProject)
	if err != nil {
		return nil, err
	}
	out := make(map[string]ProjectRef, len(list))
	for _, p := range list {
		out[p.ID] = p
	}
	return out, nil
}

func FindProject(ctx context.Context, q database.Querier, projectID string) (*ProjectRef, error) {
	rows, err := q.Query(ctx, projectRefSQL+` WHERE p.id = $1`, projectID)
	if err != nil {
		return nil, err
	}
	p, err := pgx.CollectOneRow(rows, scanProject)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	return &p, err
}

func FindClient(ctx context.Context, q database.Querier, clientID string) (*ClientRef, error) {
	var c ClientRef
	err := q.QueryRow(ctx, `SELECT id, org_id, restricted FROM clients WHERE id = $1`, clientID).Scan(&c.ID, &c.OrgID, &c.Restricted)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	return &c, err
}

func Entitled(ctx context.Context, q database.Querier, orgID string) (map[string]map[string]bool, error) {
	members, err := LoadMembers(ctx, q, orgID, nil)
	if err != nil {
		return nil, err
	}
	grants, err := LoadGrants(ctx, q, orgID)
	if err != nil {
		return nil, err
	}
	projects, err := LoadProjects(ctx, q, orgID)
	if err != nil {
		return nil, err
	}
	out := make(map[string]map[string]bool, len(projects))
	for id, p := range projects {
		users := map[string]bool{}
		for _, m := range members {
			if ProjectPerms(m, grants, p).Has("view") {
				users[m.UserID] = true
			}
		}
		out[id] = users
	}
	return out, nil
}

func PruneKeys(ctx context.Context, q database.Querier, orgID string) error {
	want, err := Entitled(ctx, q, orgID)
	if err != nil {
		return err
	}
	rows, err := q.Query(ctx, `SELECT pk.project_id, pk.user_id FROM project_keys pk JOIN projects p ON p.id = pk.project_id WHERE p.org_id = $1`, orgID)
	if err != nil {
		return err
	}
	type key struct{ project, user string }
	keys, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (key, error) {
		var k key
		err := row.Scan(&k.project, &k.user)
		return k, err
	})
	if err != nil {
		return err
	}
	keepable := map[string]bool{}
	for _, k := range keys {
		if want[k.project][k.user] {
			keepable[k.project] = true
		}
	}
	for _, k := range keys {
		if keepable[k.project] && !want[k.project][k.user] {
			if _, err := q.Exec(ctx, `DELETE FROM project_keys WHERE project_id = $1 AND user_id = $2`, k.project, k.user); err != nil {
				return err
			}
		}
	}
	return nil
}

func MigrateLegacy(ctx context.Context, tx pgx.Tx) error {
	var name string
	err := tx.QueryRow(ctx, `INSERT INTO server_secrets (name, value) VALUES ('migration:perms1', '1') ON CONFLICT (name) DO NOTHING RETURNING name`).Scan(&name)
	if err == pgx.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT id FROM orgs`)
	if err != nil {
		return err
	}
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, orgID := range orgs {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM org_roles WHERE org_id = $1)`, orgID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			if err := SeedRoles(ctx, tx, orgID); err != nil {
				return err
			}
		}
		managerRole, err := PresetRole(ctx, tx, orgID, "manager")
		if err != nil {
			return err
		}
		memberRole, err := PresetRole(ctx, tx, orgID, "member")
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO grants (org_id, target_kind, target_id, subject_kind, subject_id, perms, expires_at, granted_by)
			SELECT p.org_id, 'project', pk.project_id, 'user', pk.user_id, ARRAY['view', 'create', 'edit'], pk.expires_at, pk.granted_by
			FROM project_keys pk JOIN projects p ON p.id = pk.project_id
			JOIN org_members m ON m.org_id = p.org_id AND m.user_id = pk.user_id AND m.role = 'member'
			WHERE p.org_id = $1
			ON CONFLICT DO NOTHING`, orgID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE org_members SET role = 'member', role_id = $2 WHERE org_id = $1 AND role = 'manager'`, orgID, managerRole); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE org_members SET role_id = $2 WHERE org_id = $1 AND role = 'member' AND role_id IS NULL`, orgID, memberRole); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE project_keys SET expires_at = NULL`)
	return err
}
