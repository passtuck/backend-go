package api

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/passtuck/backend-go/internal/access"
	"github.com/passtuck/backend-go/internal/database"
	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/permissions"
	"github.com/passtuck/backend-go/internal/plans"
	"github.com/passtuck/backend-go/internal/security"
)

var (
	websiteRe = regexp.MustCompile(`(?i)^https?://\S+$`)
	actionsRe = regexp.MustCompile(`^[a-z]+(\.[a-z0-9]+|\.\*)?(,[a-z]+(\.[a-z0-9]+|\.\*)?)*$`)
)

func (s *Server) orgRoutes(r *httpx.Router) {
	r.Handle("GET /api/orgs", s.listOrgs, httpx.BannedBackup())
	r.Handle("POST /api/orgs", s.createOrg)
	r.Handle("PATCH /api/orgs/{orgId}", s.updateOrg)
	r.Handle("GET /api/orgs/{orgId}/members", s.listMembers)
	r.Handle("POST /api/orgs/{orgId}/lookup", s.lookupUser, httpx.Limit(30))
	r.Handle("POST /api/orgs/{orgId}/members", s.addMember)
	r.Handle("GET /api/orgs/{orgId}/key-tasks", s.keyTasks)
	r.Handle("POST /api/orgs/{orgId}/members/{userId}/activate", s.activateMember)
	r.Handle("PATCH /api/orgs/{orgId}/members/{userId}", s.setMemberRole)
	r.Handle("POST /api/orgs/{orgId}/members/{userId}/remove", s.removeMember)
	r.Handle("GET /api/orgs/{orgId}/offboarding/{userId}", s.offboarding)
	r.Handle("GET /api/orgs/{orgId}/roles", s.listRoles)
	r.Handle("POST /api/orgs/{orgId}/roles", s.createRole)
	r.Handle("PUT /api/orgs/{orgId}/roles/{roleId}", s.updateRole)
	r.Handle("DELETE /api/orgs/{orgId}/roles/{roleId}", s.deleteRole)
	r.Handle("GET /api/orgs/{orgId}/grants", s.listGrants)
	r.Handle("PUT /api/orgs/{orgId}/grants", s.setGrant)
	r.Handle("PUT /api/orgs/{orgId}/restricted", s.setRestricted)
	r.Handle("POST /api/orgs/{orgId}/invites", func(w http.ResponseWriter, r *http.Request) error { return httpx.Fail(410, "invites_disabled") })
	r.Handle("GET /api/orgs/{orgId}/invites", s.listInvites)
	r.Handle("DELETE /api/invites/{id}", s.revokeInvite)
	r.Handle("POST /api/invites/{id}/info", s.inviteInfo, httpx.Public(), httpx.Limit(20))
	r.Handle("POST /api/invites/{id}/accept", s.acceptInvite, httpx.Limit(20))
	r.Handle("GET /api/orgs/{orgId}/log", s.auditLog)
}

func list[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}

func (s *Server) listOrgs(w http.ResponseWriter, r *http.Request) error {
	rows, err := s.DB.Query(r.Context(), `
		SELECT o.id, o.name, o.require_2fa, o.require_approval, o.avatar_updated_at, o.description, o.website, o.contact_email, o.created_at,
		       (SELECT u2.email FROM org_members m2 JOIN users u2 ON u2.id = m2.user_id
		        WHERE m2.org_id = o.id AND m2.role = 'owner' AND m2.status = 'active' ORDER BY m2.joined_at LIMIT 1),
		       (SELECT count(*)::int FROM org_members m3 WHERE m3.org_id = o.id AND m3.status = 'active'),
		       (SELECT count(*)::int FROM pending_changes pc WHERE pc.org_id = o.id AND pc.status = 'pending'),
		       m.role, m.role_id, m.status, m.org_key, r.name, r.preset, r.perms, u.totp_secret IS NOT NULL
		FROM org_members m JOIN orgs o ON o.id = m.org_id JOIN users u ON u.id = m.user_id
		LEFT JOIN org_roles r ON r.id = m.role_id
		WHERE m.user_id = $1 AND m.status <> 'removed' ORDER BY m.joined_at`, me(r))
	if err != nil {
		return err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var (
			id, name, description, website, contactEmail, role, status string
			require2fa, requireApproval, has2fa                        bool
			avatarAt                                                   *time.Time
			createdAt                                                  time.Time
			ownerEmail, roleID, orgKey, roleName, rolePreset           *string
			memberCount, pendingCount                                  int
			perms                                                      []string
		)
		if err := row.Scan(&id, &name, &require2fa, &requireApproval, &avatarAt, &description, &website, &contactEmail, &createdAt,
			&ownerEmail, &memberCount, &pendingCount, &role, &roleID, &status, &orgKey, &roleName, &rolePreset, &perms, &has2fa); err != nil {
			return nil, err
		}
		owner := role == "owner"
		if perms == nil {
			perms = []string{}
		}
		var (
			outRoleID, outRoleName any = roleID, nil
			preset                 any = rolePreset
		)
		if roleName != nil && *roleName != "" {
			outRoleName = *roleName
		}
		if owner {
			outRoleID, outRoleName, preset, perms = nil, nil, "owner", permissions.TeamPerms
		}
		pending := 0
		if owner || contains(perms, "changes.approve") {
			pending = pendingCount
		}
		return map[string]any{
			"id":               id,
			"name":             name,
			"role":             role,
			"roleId":           outRoleID,
			"roleName":         outRoleName,
			"rolePreset":       preset,
			"perms":            perms,
			"status":           status,
			"orgKey":           orgKey,
			"require2fa":       require2fa,
			"twofaMissing":     require2fa && !has2fa,
			"avatarVersion":    httpx.Millis(avatarAt),
			"requireApproval":  requireApproval,
			"description":      description,
			"website":          website,
			"contactEmail":     contactEmail,
			"createdAt":        httpx.TimeOf(createdAt),
			"ownerEmail":       ownerEmail,
			"memberCount":      memberCount,
			"pendingApprovals": pending,
		}, nil
	})
	if err != nil {
		return err
	}
	for _, o := range out {
		id := o["id"].(string)
		st, err := plans.Of(r.Context(), s.DB, id)
		if err != nil {
			return err
		}
		seats, err := plans.Seats(r.Context(), s.DB, id)
		if err != nil {
			return err
		}
		reqs, err := plans.RequestsThisMonth(r.Context(), s.DB, id)
		if err != nil {
			return err
		}
		totp, err := plans.TotpItems(r.Context(), s.DB, id)
		if err != nil {
			return err
		}
		info := map[string]any{
			"plan": st.Plan, "until": st.Until, "limits": st.Limits,
			"usage": map[string]int{"members": seats, "requestsThisMonth": reqs, "totpItems": totp},
		}
		b, err := loadBilling(r.Context(), s.DB, id, false)
		if err != nil {
			return err
		}
		if b != nil && b.SubscriptionID != "" {
			info["billing"] = map[string]any{
				"provider": b.Provider, "status": b.Status, "plan": b.Plan, "period": b.Period, "seats": b.Seats,
				"nextBilledAt": b.NextBilledAt, "cancelAt": b.CancelAt, "live": b.live(),
			}
		}
		o["plan"] = info
	}
	return reply(w, 200, list(out))
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (s *Server) createOrg(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		OrgKey string `json:"orgKey"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	name := strings.TrimSpace(b.Name)
	if err := httpx.Require(httpx.IsUUID(b.ID) && name != "" && len([]rune(name)) <= 100 && httpx.IsSealed(b.OrgKey)); err != nil {
		return err
	}
	ctx := r.Context()
	err := s.DB.Tx(ctx, func(tx pgx.Tx) error {
		if err := plans.CheckTeams(ctx, tx, me(r)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO orgs (id, name) VALUES ($1, $2)`, b.ID, name); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO org_members (org_id, user_id, role, status, org_key) VALUES ($1, $2, 'owner', 'active', $3)`, b.ID, me(r), b.OrgKey); err != nil {
			return err
		}
		if err := permissions.SeedRoles(ctx, tx, b.ID); err != nil {
			return err
		}
		return s.Guard.Log(r, tx, access.Entry{OrgID: b.ID, Action: "org.created"})
	})
	if err != nil {
		return err
	}
	return reply(w, 201, httpx.OK)
}

func (s *Server) updateOrg(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	var b struct {
		Name            *string `json:"name"`
		Require2fa      *bool   `json:"require2fa"`
		RequireApproval *bool   `json:"requireApproval"`
		Description     *string `json:"description"`
		Website         *string `json:"website"`
		ContactEmail    *string `json:"contactEmail"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	b.Name, b.Description, b.Website = trimmed(b.Name), trimmed(b.Description), trimmed(b.Website)
	details := map[string]any{}
	valid := true
	if b.Name != nil {
		valid = valid && *b.Name != "" && len([]rune(*b.Name)) <= 100
		details["name"] = *b.Name
	}
	if b.Require2fa != nil {
		details["require2fa"] = *b.Require2fa
	}
	if b.RequireApproval != nil {
		details["requireApproval"] = *b.RequireApproval
	}
	if b.Description != nil {
		valid = valid && len([]rune(*b.Description)) <= 300
		details["description"] = *b.Description
	}
	if b.Website != nil {
		valid = valid && (*b.Website == "" || (len(*b.Website) <= 200 && websiteRe.MatchString(*b.Website)))
		details["website"] = *b.Website
	}
	if b.ContactEmail != nil {
		if *b.ContactEmail != "" {
			email, ok := httpx.NormalizeEmail(*b.ContactEmail)
			valid = valid && ok
			b.ContactEmail = &email
		}
		details["contactEmail"] = *b.ContactEmail
	}
	if err := httpx.Require(valid); err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{Perm: "team.settings"}); err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `
		UPDATE orgs SET name = COALESCE($2, name), require_2fa = COALESCE($3, require_2fa), require_approval = COALESCE($4, require_approval),
		  description = COALESCE($5, description), website = COALESCE($6, website), contact_email = COALESCE($7, contact_email)
		WHERE id = $1`, orgID, b.Name, b.Require2fa, b.RequireApproval, b.Description, b.Website, b.ContactEmail); err != nil {
		return err
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: orgID, Action: "org.updated", Details: details}); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) listMembers(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{}); err != nil {
		return err
	}
	rows, err := s.DB.Query(ctx, `
		SELECT m.user_id, u.email, u.public_key, m.role, m.role_id, m.status, m.joined_at, m.removed_at,
		       u.totp_secret IS NOT NULL, u.avatar_updated_at
		FROM org_members m JOIN users u ON u.id = m.user_id WHERE m.org_id = $1 ORDER BY m.status, m.joined_at`, orgID)
	if err != nil {
		return err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var (
			userID, email, publicKey, role, status string
			roleID                                 *string
			joined                                 time.Time
			removed, avatarAt                      *time.Time
			has2fa                                 bool
		)
		if err := row.Scan(&userID, &email, &publicKey, &role, &roleID, &status, &joined, &removed, &has2fa, &avatarAt); err != nil {
			return nil, err
		}
		if role == "owner" {
			roleID = nil
		}
		return map[string]any{
			"userId":           userID,
			"email":            email,
			"publicKey":        publicKey,
			"role":             role,
			"roleId":           roleID,
			"status":           status,
			"joinedAt":         httpx.TimeOf(joined),
			"removedAt":        httpx.NullTime(removed),
			"twoFactorEnabled": has2fa,
			"avatarVersion":    httpx.Millis(avatarAt),
		}, nil
	})
	if err != nil {
		return err
	}
	return reply(w, 200, list(out))
}

func roleInOrg(ctx context.Context, q database.Querier, orgID, roleID string) error {
	var exists bool
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM org_roles WHERE id = $1 AND org_id = $2)`, roleID, orgID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return httpx.Fail(400, "invalid_role")
	}
	return nil
}

func withinPerms(m *access.Membership, perms []string) error {
	if m.Member.Owner {
		return nil
	}
	for _, p := range perms {
		if !m.Member.Can(p) {
			return httpx.Fail(403, "role_above_yours")
		}
	}
	return nil
}

func grantableRole(ctx context.Context, q database.Querier, m *access.Membership, roleID string) error {
	var perms []string
	err := q.QueryRow(ctx, `SELECT perms FROM org_roles WHERE id = $1 AND org_id = $2`, roleID, m.OrgID).Scan(&perms)
	if err == pgx.ErrNoRows {
		return httpx.Fail(400, "invalid_role")
	}
	if err != nil {
		return err
	}
	return withinPerms(m, perms)
}

func (s *Server) lookupUser(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	var b struct {
		Email string `json:"email"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	email, valid := httpx.NormalizeEmail(b.Email)
	if err := httpx.Require(valid); err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{Perm: "members.add"}); err != nil {
		return err
	}
	var (
		id, found, publicKey string
		status               *string
	)
	err = s.DB.QueryRow(ctx, `
		SELECT u.id, u.email, u.public_key, m.status FROM users u
		LEFT JOIN org_members m ON m.user_id = u.id AND m.org_id = $1 WHERE u.email = $2`, orgID, email).Scan(&id, &found, &publicKey, &status)
	if err == pgx.ErrNoRows {
		return reply(w, 200, map[string]any{"registered": false})
	}
	if err != nil {
		return err
	}
	if status != nil && *status != "removed" {
		return httpx.Fail(409, "already_member")
	}
	return reply(w, 200, map[string]any{"registered": true, "userId": id, "email": found, "publicKey": publicKey})
}

func (s *Server) addMember(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	var b struct {
		UserID string `json:"userId"`
		RoleID string `json:"roleId"`
		OrgKey string `json:"orgKey"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsUUID(b.UserID) && httpx.IsUUID(b.RoleID) && httpx.IsSealed(b.OrgKey)); err != nil {
		return err
	}
	ctx := r.Context()
	m, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{Perm: "members.add"})
	if err != nil {
		return err
	}
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		if err := grantableRole(ctx, tx, m, b.RoleID); err != nil {
			return err
		}
		var status string
		err := tx.QueryRow(ctx, `SELECT status FROM org_members WHERE org_id = $1 AND user_id = $2`, orgID, b.UserID).Scan(&status)
		if err != nil && err != pgx.ErrNoRows {
			return err
		}
		if status == "active" {
			return httpx.Fail(409, "already_member")
		}
		if status != "pending" {
			if err := plans.CheckSeat(ctx, tx, orgID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO org_members (org_id, user_id, role, role_id, status, org_key) VALUES ($1, $2, 'member', $3, 'active', $4)
			ON CONFLICT (org_id, user_id) DO UPDATE SET role = 'member', role_id = EXCLUDED.role_id, status = 'active',
			  org_key = EXCLUDED.org_key, removed_at = NULL, joined_at = now()`, orgID, b.UserID, b.RoleID, b.OrgKey); err != nil {
			return err
		}
		return s.Guard.Log(r, tx, access.Entry{OrgID: orgID, Action: "member.added", Details: map[string]any{"userId": b.UserID, "roleId": b.RoleID}})
	})
	if err != nil {
		return err
	}
	s.Hub.Orgs(b.UserID)
	return ok(w)
}

func (s *Server) keyTasks(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	ctx := r.Context()
	m, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{})
	if err != nil {
		return err
	}
	pendingMembers := []map[string]any{}
	if m.Member.Can("members.add") {
		rows, err := s.DB.Query(ctx, `
			SELECT m.user_id, u.email, u.public_key, m.role
			FROM org_members m JOIN users u ON u.id = m.user_id WHERE m.org_id = $1 AND m.status = 'pending'`, orgID)
		if err != nil {
			return err
		}
		pendingMembers, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
			var userID, email, publicKey, role string
			err := row.Scan(&userID, &email, &publicKey, &role)
			return map[string]any{"userId": userID, "email": email, "publicKey": publicKey, "role": role}, err
		})
		if err != nil {
			return err
		}
	}
	want, err := permissions.Entitled(ctx, s.DB, orgID)
	if err != nil {
		return err
	}
	rows, err := s.DB.Query(ctx, `SELECT pk.project_id, pk.user_id FROM project_keys pk JOIN projects p ON p.id = pk.project_id WHERE p.org_id = $1`, orgID)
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
	have := map[key]bool{}
	mine := map[string]bool{}
	for _, k := range keys {
		have[k] = true
		if k.user == me(r) {
			mine[k.project] = true
		}
	}
	var missing []key
	userSet := map[string]bool{}
	for projectID, users := range want {
		if !mine[projectID] {
			continue
		}
		for userID := range users {
			if !have[key{projectID, userID}] {
				missing = append(missing, key{projectID, userID})
				userSet[userID] = true
			}
		}
	}
	userIDs := make([]string, 0, len(userSet))
	for id := range userSet {
		userIDs = append(userIDs, id)
	}
	pubs := map[string]string{}
	if len(userIDs) > 0 {
		rows, err := s.DB.Query(ctx, `SELECT id, public_key FROM users WHERE id = ANY($1::uuid[])`, userIDs)
		if err != nil {
			return err
		}
		var id, pk string
		if _, err := pgx.ForEachRow(rows, []any{&id, &pk}, func() error {
			pubs[id] = pk
			return nil
		}); err != nil {
			return err
		}
	}
	tasks := make([]map[string]any, 0, len(missing))
	for _, k := range missing {
		tasks = append(tasks, map[string]any{"projectId": k.project, "userId": k.user, "publicKey": pubs[k.user]})
	}
	return reply(w, 200, map[string]any{"pendingMembers": list(pendingMembers), "projectKeys": tasks})
}

func memberPath(r *http.Request) (string, string, error) {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return "", "", err
	}
	userID, err := pathID(r, "userId")
	return orgID, userID, err
}

func (s *Server) activateMember(w http.ResponseWriter, r *http.Request) error {
	orgID, userID, err := memberPath(r)
	if err != nil {
		return err
	}
	var b struct {
		OrgKey string `json:"orgKey"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsSealed(b.OrgKey)); err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{Perm: "members.add"}); err != nil {
		return err
	}
	tag, err := s.DB.Exec(ctx, `UPDATE org_members SET status = 'active', org_key = $3 WHERE org_id = $1 AND user_id = $2 AND status = 'pending'`, orgID, userID, b.OrgKey)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return httpx.ErrNotFound
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: orgID, Action: "member.activated", Details: map[string]any{"userId": userID}}); err != nil {
		return err
	}
	s.Hub.Orgs(userID)
	return ok(w)
}

func assertHasOwner(ctx context.Context, q database.Querier, orgID string) error {
	var exists bool
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM org_members WHERE org_id = $1 AND role = 'owner' AND status = 'active')`, orgID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return httpx.Fail(409, "last_owner")
	}
	return nil
}

func (s *Server) setMemberRole(w http.ResponseWriter, r *http.Request) error {
	orgID, userID, err := memberPath(r)
	if err != nil {
		return err
	}
	var b struct {
		Owner  *bool   `json:"owner"`
		RoleID *string `json:"roleId"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.OptionalUUID(b.RoleID)); err != nil {
		return err
	}
	ctx := r.Context()
	m, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{Perm: "members.assign"})
	if err != nil {
		return err
	}
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		var (
			targetRole   string
			targetRoleID *string
		)
		err := tx.QueryRow(ctx, `SELECT role, role_id FROM org_members WHERE org_id = $1 AND user_id = $2 AND status <> 'removed' FOR UPDATE`, orgID, userID).
			Scan(&targetRole, &targetRoleID)
		if err == pgx.ErrNoRows {
			return httpx.ErrNotFound
		}
		if err != nil {
			return err
		}
		if (b.Owner != nil || targetRole == "owner") && !m.Member.Owner {
			return httpx.ErrForbidden
		}
		if !m.Member.Owner && userID == me(r) {
			return httpx.Fail(403, "own_role")
		}
		if !m.Member.Owner && targetRoleID != nil {
			if err := grantableRole(ctx, tx, m, *targetRoleID); err != nil {
				return err
			}
		}
		if b.RoleID != nil {
			if err := grantableRole(ctx, tx, m, *b.RoleID); err != nil {
				return err
			}
		}
		roleID := str(b.RoleID)
		if roleID == "" {
			roleID = str(targetRoleID)
		}
		if roleID == "" {
			if roleID, err = permissions.PresetRole(ctx, tx, orgID, "member"); err != nil {
				return err
			}
		}
		role := targetRole
		switch {
		case b.Owner != nil && *b.Owner:
			role = "owner"
		case b.Owner != nil:
			role = "member"
		case b.RoleID != nil:
			role = "member"
		}
		if _, err := tx.Exec(ctx, `UPDATE org_members SET role = $3, role_id = $4 WHERE org_id = $1 AND user_id = $2`, orgID, userID, role, roleID); err != nil {
			return err
		}
		if err := assertHasOwner(ctx, tx, orgID); err != nil {
			return err
		}
		if err := permissions.PruneKeys(ctx, tx, orgID); err != nil {
			return err
		}
		return s.Guard.Log(r, tx, access.Entry{OrgID: orgID, Action: "member.role", Details: map[string]any{"userId": userID, "role": role, "roleId": roleID}})
	})
	if err != nil {
		return err
	}
	s.Hub.Orgs(userID)
	return ok(w)
}

func (s *Server) removeMember(w http.ResponseWriter, r *http.Request) error {
	orgID, userID, err := memberPath(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	m, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{Perm: "members.remove"})
	if err != nil {
		return err
	}
	var report map[string]any
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		var role string
		err := tx.QueryRow(ctx, `SELECT role FROM org_members WHERE org_id = $1 AND user_id = $2 AND status <> 'removed' FOR UPDATE`, orgID, userID).Scan(&role)
		if err == pgx.ErrNoRows {
			return httpx.ErrNotFound
		}
		if err != nil {
			return err
		}
		if role == "owner" && !m.Member.Owner {
			return httpx.ErrForbidden
		}
		rows, err := tx.Query(ctx, `
			DELETE FROM project_keys pk USING projects p
			WHERE pk.project_id = p.id AND p.org_id = $1 AND pk.user_id = $2 RETURNING pk.project_id`, orgID, userID)
		if err != nil {
			return err
		}
		projectIDs, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		projectIDs = list(projectIDs)
		steps := []struct {
			sql  string
			args []any
		}{
			{`UPDATE org_members SET status = 'removed', org_key = NULL, removed_at = now() WHERE org_id = $1 AND user_id = $2`, []any{orgID, userID}},
			{`DELETE FROM grants WHERE org_id = $1 AND subject_kind = 'user' AND subject_id = $2`, []any{orgID, userID}},
		}
		for _, st := range steps {
			if _, err := tx.Exec(ctx, st.sql, st.args...); err != nil {
				return err
			}
		}
		if err := assertHasOwner(ctx, tx, orgID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE items SET rotate_after = now(), rotate_checked_at = NULL, rotate_checked_by = NULL
			WHERE rotate_after IS NULL AND id IN (
			  SELECT i.id FROM items i JOIN projects p ON p.id = i.project_id WHERE p.org_id = $1 AND (
			    i.project_id = ANY($3::uuid[]) OR i.id IN (
			      SELECT item_id FROM access_log WHERE org_id = $1 AND user_id = $2 AND action = 'item.reveal'
			    )))`, orgID, userID, projectIDs); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE invites SET expires_at = now() WHERE org_id = $1 AND created_by = $2 AND accepted_at IS NULL`, orgID, userID); err != nil {
			return err
		}
		if err := s.Guard.Log(r, tx, access.Entry{OrgID: orgID, Action: "member.removed", Details: map[string]any{"userId": userID, "projects": projectIDs}}); err != nil {
			return err
		}
		report, err = offboardingReport(ctx, tx, orgID, userID)
		return err
	})
	if err != nil {
		return err
	}
	s.Hub.Orgs(userID)
	return reply(w, 200, report)
}

func (s *Server) offboarding(w http.ResponseWriter, r *http.Request) error {
	orgID, userID, err := memberPath(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{Perm: "members.remove"}); err != nil {
		return err
	}
	report, err := offboardingReport(ctx, s.DB, orgID, userID)
	if err != nil {
		return err
	}
	return reply(w, 200, report)
}

func offboardingReport(ctx context.Context, q database.Querier, orgID, userID string) (map[string]any, error) {
	var (
		details   json.RawMessage
		removedAt *time.Time
	)
	err := q.QueryRow(ctx, `
		SELECT details, at FROM access_log WHERE org_id = $1 AND action = 'member.removed' AND details->>'userId' = $2
		ORDER BY at DESC LIMIT 1`, orgID, userID).Scan(&details, &removedAt)
	if err != nil && err != pgx.ErrNoRows {
		return nil, err
	}
	var removal struct {
		Projects []string `json:"projects"`
	}
	if len(details) > 0 {
		_ = json.Unmarshal(details, &removal)
	}
	projects := list(removal.Projects)
	rows, err := q.Query(ctx, `
		SELECT i.id, i.project_id, i.meta, i.rotate_after IS NULL, i.rotate_checked_at IS NOT NULL, v.last_viewed
		FROM items i JOIN projects p ON p.id = i.project_id
		LEFT JOIN (
		  SELECT item_id, max(at) AS last_viewed FROM access_log
		  WHERE org_id = $1 AND user_id = $2 AND action = 'item.reveal' GROUP BY item_id
		) v ON v.item_id = i.id
		WHERE p.org_id = $1 AND (v.item_id IS NOT NULL OR i.project_id = ANY($3::uuid[]))
		ORDER BY v.last_viewed DESC NULLS LAST`, orgID, userID, projects)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var (
			id, projectID, meta string
			noRotate, checked   bool
			viewed              *time.Time
		)
		if err := row.Scan(&id, &projectID, &meta, &noRotate, &checked, &viewed); err != nil {
			return nil, err
		}
		return map[string]any{
			"id":           id,
			"projectId":    projectID,
			"meta":         meta,
			"lastViewedAt": httpx.NullTime(viewed),
			"rotated":      noRotate && !checked,
			"checked":      noRotate && checked,
		}, nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"userId": userID, "removedAt": httpx.NullTime(removedAt), "projects": projects, "items": list(items)}, nil
}

func validRoleName(s string) bool {
	n := len([]rune(s))
	return n >= 1 && n <= 60
}

func (s *Server) listRoles(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{}); err != nil {
		return err
	}
	rows, err := s.DB.Query(ctx, `
		SELECT r.id, r.name, r.preset, r.perms,
		       (SELECT count(*)::int FROM org_members m WHERE m.role_id = r.id AND m.role <> 'owner' AND m.status <> 'removed')
		FROM org_roles r WHERE r.org_id = $1
		ORDER BY r.created_at, CASE r.preset WHEN 'manager' THEN 0 WHEN 'member' THEN 1 ELSE 2 END, r.id`, orgID)
	if err != nil {
		return err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var (
			id, name string
			preset   *string
			perms    []string
			count    int
		)
		err := row.Scan(&id, &name, &preset, &perms, &count)
		return map[string]any{"id": id, "name": name, "preset": preset, "perms": list(perms), "memberCount": count}, err
	})
	if err != nil {
		return err
	}
	return reply(w, 200, list(out))
}

func (s *Server) createRole(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	var b struct {
		Name  string   `json:"name"`
		Perms []string `json:"perms"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	b.Name = strings.TrimSpace(b.Name)
	if err := httpx.Require(validRoleName(b.Name) && b.Perms != nil && permissions.ValidTeamPerms(b.Perms)); err != nil {
		return err
	}
	ctx := r.Context()
	m, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{Perm: "roles.manage"})
	if err != nil {
		return err
	}
	if err := withinPerms(m, b.Perms); err != nil {
		return err
	}
	var id string
	if err := s.DB.QueryRow(ctx, `INSERT INTO org_roles (org_id, name, perms) VALUES ($1, $2, $3) RETURNING id`, orgID, b.Name, b.Perms).Scan(&id); err != nil {
		return err
	}
	if err := s.Guard.Log(r, s.DB, access.Entry{OrgID: orgID, Action: "role.created", Details: map[string]any{"roleId": id, "name": b.Name}}); err != nil {
		return err
	}
	return reply(w, 201, map[string]any{"id": id})
}

func rolePath(r *http.Request) (string, string, error) {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return "", "", err
	}
	roleID, err := pathID(r, "roleId")
	return orgID, roleID, err
}

func (s *Server) updateRole(w http.ResponseWriter, r *http.Request) error {
	orgID, roleID, err := rolePath(r)
	if err != nil {
		return err
	}
	var b struct {
		Name  *string  `json:"name"`
		Perms []string `json:"perms"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	b.Name = trimmed(b.Name)
	if err := httpx.Require((b.Name == nil || validRoleName(*b.Name)) && (b.Perms == nil || permissions.ValidTeamPerms(b.Perms))); err != nil {
		return err
	}
	ctx := r.Context()
	m, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{Perm: "roles.manage"})
	if err != nil {
		return err
	}
	if !m.Member.Owner && m.RoleID != nil && *m.RoleID == roleID {
		return httpx.Fail(403, "own_role")
	}
	if err := withinPerms(m, b.Perms); err != nil {
		return err
	}
	details := map[string]any{"roleId": roleID}
	if b.Name != nil {
		details["name"] = *b.Name
	}
	if b.Perms != nil {
		details["perms"] = b.Perms
	}
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		if err := grantableRole(ctx, tx, m, roleID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE org_roles SET name = COALESCE($3, name), preset = CASE WHEN $3::text IS NULL THEN preset END, perms = COALESCE($4, perms)
			WHERE id = $1 AND org_id = $2`, roleID, orgID, b.Name, b.Perms); err != nil {
			return err
		}
		if err := permissions.PruneKeys(ctx, tx, orgID); err != nil {
			return err
		}
		return s.Guard.Log(r, tx, access.Entry{OrgID: orgID, Action: "role.updated", Details: details})
	})
	if err != nil {
		return err
	}
	rows, err := s.DB.Query(ctx, `SELECT user_id FROM org_members WHERE org_id = $1 AND role_id = $2 AND status <> 'removed'`, orgID, roleID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	s.Hub.Orgs(ids...)
	return ok(w)
}

func (s *Server) deleteRole(w http.ResponseWriter, r *http.Request) error {
	orgID, roleID, err := rolePath(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	m, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{Perm: "roles.manage"})
	if err != nil {
		return err
	}
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		if err := grantableRole(ctx, tx, m, roleID); err != nil {
			return err
		}
		var inUse bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM org_members WHERE role_id = $1 AND role <> 'owner' AND status <> 'removed')`, roleID).Scan(&inUse); err != nil {
			return err
		}
		if inUse {
			return httpx.Fail(409, "role_in_use")
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*)::int FROM org_roles WHERE org_id = $1`, orgID).Scan(&count); err != nil {
			return err
		}
		if count <= 1 {
			return httpx.Fail(409, "last_role")
		}
		if _, err := tx.Exec(ctx, `DELETE FROM grants WHERE org_id = $1 AND subject_kind = 'role' AND subject_id = $2`, orgID, roleID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM org_roles WHERE id = $1`, roleID); err != nil {
			return err
		}
		return s.Guard.Log(r, tx, access.Entry{OrgID: orgID, Action: "role.deleted", Details: map[string]any{"roleId": roleID}})
	})
	if err != nil {
		return err
	}
	return ok(w)
}

type target struct {
	Kind string
	ID   string
}

func (s *Server) canManageTarget(ctx context.Context, orgID, userID string, t target, need string) (*access.Membership, error) {
	m, err := s.Guard.Org(ctx, orgID, userID, access.OrgOpts{})
	if err != nil {
		return nil, err
	}
	if m.Member.FullAccess() {
		return m, nil
	}
	if t.Kind == "org" {
		if m.Member.Can("roles.manage") {
			return m, nil
		}
		return nil, httpx.ErrForbidden
	}
	grants, err := permissions.LoadGrants(ctx, s.DB, orgID)
	if err != nil {
		return nil, err
	}
	if t.Kind == "client" {
		c, err := permissions.FindClient(ctx, s.DB, t.ID)
		if err != nil {
			return nil, err
		}
		if c == nil || c.OrgID != orgID {
			return nil, httpx.ErrNotFound
		}
		if !permissions.ClientPerms(m.Member, grants, *c).Has(need) {
			return nil, httpx.ErrForbidden
		}
		return m, nil
	}
	p, err := permissions.FindProject(ctx, s.DB, t.ID)
	if err != nil {
		return nil, err
	}
	if p == nil || p.OrgID != orgID {
		return nil, httpx.ErrNotFound
	}
	if !permissions.ProjectPerms(m.Member, grants, *p).Has(need) {
		return nil, httpx.ErrForbidden
	}
	return m, nil
}

func (s *Server) listGrants(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	t := target{Kind: r.URL.Query().Get("targetKind"), ID: r.URL.Query().Get("targetId")}
	if err := httpx.Require(httpx.OneOf(t.Kind, "org", "client", "project") && httpx.IsUUID(t.ID)); err != nil {
		return err
	}
	need := "view"
	if t.Kind == "org" {
		need = "manage"
	}
	ctx := r.Context()
	if _, err := s.canManageTarget(ctx, orgID, me(r), t, need); err != nil {
		return err
	}
	kinds, ids := []string{t.Kind}, []string{t.ID}
	if t.Kind == "project" {
		var clientID *string
		if err := s.DB.QueryRow(ctx, `SELECT client_id FROM projects WHERE id = $1`, t.ID).Scan(&clientID); err != nil && err != pgx.ErrNoRows {
			return err
		}
		if clientID != nil {
			kinds, ids = append(kinds, "client"), append(ids, *clientID)
		}
	}
	if t.Kind != "org" {
		kinds, ids = append(kinds, "org"), append(ids, orgID)
	}
	rows, err := s.DB.Query(ctx, `
		SELECT target_kind, target_id, subject_kind, subject_id, perms, expires_at
		FROM grants WHERE org_id = $1 AND (expires_at IS NULL OR expires_at > now())
		  AND (target_kind, target_id) IN (SELECT * FROM unnest($2::text[], $3::uuid[]))`, orgID, kinds, ids)
	if err != nil {
		return err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var (
			tk, tid, sk, sid string
			perms            []string
			expires          *time.Time
		)
		err := row.Scan(&tk, &tid, &sk, &sid, &perms, &expires)
		return map[string]any{
			"targetKind": tk, "targetId": tid, "subjectKind": sk, "subjectId": sid,
			"perms": list(perms), "expiresAt": httpx.NullTime(expires),
			"inherited": !(tk == t.Kind && tid == t.ID),
		}, err
	})
	if err != nil {
		return err
	}
	return reply(w, 200, list(out))
}

func (s *Server) setGrant(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	var b struct {
		TargetKind  string   `json:"targetKind"`
		TargetID    string   `json:"targetId"`
		SubjectKind string   `json:"subjectKind"`
		SubjectID   string   `json:"subjectId"`
		Perms       []string `json:"perms"`
		ExpiresAt   *string  `json:"expiresAt"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.OneOf(b.TargetKind, "org", "client", "project") && httpx.IsUUID(b.TargetID) &&
		httpx.OneOf(b.SubjectKind, "user", "role") && httpx.IsUUID(b.SubjectID) && b.Perms != nil && permissions.ValidResPerms(b.Perms)); err != nil {
		return err
	}
	var expires *time.Time
	if b.ExpiresAt != nil {
		t, err := time.Parse(time.RFC3339Nano, *b.ExpiresAt)
		if err != nil {
			return httpx.ErrInvalidRequest
		}
		expires = &t
	}
	if b.TargetKind == "org" && b.TargetID != orgID {
		return httpx.ErrInvalidRequest
	}
	if expires != nil && !expires.After(time.Now()) {
		return httpx.Fail(400, "invalid_expiry")
	}
	ctx := r.Context()
	if _, err := s.canManageTarget(ctx, orgID, me(r), target{b.TargetKind, b.TargetID}, "manage"); err != nil {
		return err
	}
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		if b.SubjectKind == "role" {
			if err := roleInOrg(ctx, tx, orgID, b.SubjectID); err != nil {
				return err
			}
		} else {
			var member bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM org_members WHERE org_id = $1 AND user_id = $2 AND status = 'active')`, orgID, b.SubjectID).Scan(&member); err != nil {
				return err
			}
			if !member {
				return httpx.Fail(400, "not_a_member")
			}
		}
		if len(b.Perms) == 0 {
			if _, err := tx.Exec(ctx, `DELETE FROM grants WHERE target_kind = $1 AND target_id = $2 AND subject_kind = $3 AND subject_id = $4`,
				b.TargetKind, b.TargetID, b.SubjectKind, b.SubjectID); err != nil {
				return err
			}
		} else if _, err := tx.Exec(ctx, `
			INSERT INTO grants (org_id, target_kind, target_id, subject_kind, subject_id, perms, expires_at, granted_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			ON CONFLICT (target_kind, target_id, subject_kind, subject_id) DO UPDATE SET perms = EXCLUDED.perms,
			  expires_at = EXCLUDED.expires_at, granted_by = EXCLUDED.granted_by, granted_at = now()`,
			orgID, b.TargetKind, b.TargetID, b.SubjectKind, b.SubjectID, b.Perms, expires, me(r)); err != nil {
			return err
		}
		if err := permissions.PruneKeys(ctx, tx, orgID); err != nil {
			return err
		}
		action := "access.revoke"
		if len(b.Perms) > 0 {
			action = "access.grant"
		}
		var projectID *string
		if b.TargetKind == "project" {
			projectID = &b.TargetID
		}
		return s.Guard.Log(r, tx, access.Entry{OrgID: orgID, ProjectID: projectID, Action: action, Details: map[string]any{
			"targetKind": b.TargetKind, "targetId": b.TargetID, "subjectKind": b.SubjectKind, "subjectId": b.SubjectID, "perms": b.Perms,
		}})
	})
	if err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) setRestricted(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	var b struct {
		TargetKind string `json:"targetKind"`
		TargetID   string `json:"targetId"`
		Restricted *bool  `json:"restricted"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.OneOf(b.TargetKind, "client", "project") && httpx.IsUUID(b.TargetID) && b.Restricted != nil); err != nil {
		return err
	}
	ctx := r.Context()
	m, err := s.canManageTarget(ctx, orgID, me(r), target{b.TargetKind, b.TargetID}, "manage")
	if err != nil {
		return err
	}
	table := "projects"
	if b.TargetKind == "client" {
		table = "clients"
	}
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE `+table+` SET restricted = $2 WHERE id = $1 AND org_id = $3`, b.TargetID, *b.Restricted, orgID); err != nil {
			return err
		}
		if *b.Restricted && !m.Member.FullAccess() {
			if _, err := tx.Exec(ctx, `
				INSERT INTO grants (org_id, target_kind, target_id, subject_kind, subject_id, perms, granted_by)
				VALUES ($1, $2, $3, 'user', $4, ARRAY['view', 'create', 'edit', 'delete', 'manage'], $4)
				ON CONFLICT (target_kind, target_id, subject_kind, subject_id) DO UPDATE SET perms = EXCLUDED.perms`,
				orgID, b.TargetKind, b.TargetID, me(r)); err != nil {
				return err
			}
		}
		if err := permissions.PruneKeys(ctx, tx, orgID); err != nil {
			return err
		}
		var projectID *string
		if b.TargetKind == "project" {
			projectID = &b.TargetID
		}
		return s.Guard.Log(r, tx, access.Entry{OrgID: orgID, ProjectID: projectID, Action: "access.restrict", Details: map[string]any{
			"targetKind": b.TargetKind, "targetId": b.TargetID, "restricted": *b.Restricted,
		}})
	})
	if err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) listInvites(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{Perm: "members.add"}); err != nil {
		return err
	}
	rows, err := s.DB.Query(ctx, `
		SELECT id, role_id, email, expires_at, created_at FROM invites
		WHERE org_id = $1 AND accepted_at IS NULL AND expires_at > now() AND email IS NOT NULL ORDER BY created_at DESC`, orgID)
	if err != nil {
		return err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var (
			id               string
			roleID, email    *string
			expires, created time.Time
		)
		err := row.Scan(&id, &roleID, &email, &expires, &created)
		return map[string]any{"id": id, "roleId": roleID, "email": email, "expiresAt": httpx.TimeOf(expires), "createdAt": httpx.TimeOf(created)}, err
	})
	if err != nil {
		return err
	}
	return reply(w, 200, list(out))
}

func (s *Server) revokeInvite(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	var orgID string
	if err := s.DB.QueryRow(ctx, `SELECT org_id FROM invites WHERE id = $1`, id).Scan(&orgID); err == pgx.ErrNoRows {
		return httpx.ErrNotFound
	} else if err != nil {
		return err
	}
	if _, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{Perm: "members.add"}); err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `UPDATE invites SET expires_at = now() WHERE id = $1`, id); err != nil {
		return err
	}
	return ok(w)
}

type invite struct {
	orgID, role, orgName string
	roleID, email        *string
	expiresAt            time.Time
}

func (s *Server) findInvite(ctx context.Context, q database.Querier, id, token string) (*invite, error) {
	var (
		inv      invite
		accepted *time.Time
	)
	err := q.QueryRow(ctx, `
		SELECT i.org_id, i.role, i.role_id, i.email, i.expires_at, i.accepted_at, o.name
		FROM invites i JOIN orgs o ON o.id = i.org_id WHERE i.id = $1 AND i.token_hash = $2`, id, security.HashToken(token)).
		Scan(&inv.orgID, &inv.role, &inv.roleID, &inv.email, &inv.expiresAt, &accepted, &inv.orgName)
	if err == pgx.ErrNoRows || (err == nil && (accepted != nil || inv.expiresAt.Before(time.Now()))) {
		return nil, httpx.Fail(404, "invite_invalid")
	}
	if err != nil {
		return nil, err
	}
	return &inv, nil
}

func inviteToken(r *http.Request) (string, string, error) {
	id, err := pathID(r, "id")
	if err != nil {
		return "", "", err
	}
	var b struct {
		Token string `json:"token"`
	}
	if err := decode(r, &b); err != nil {
		return "", "", err
	}
	if !httpx.IsToken(b.Token) {
		return "", "", httpx.ErrInvalidRequest
	}
	return id, b.Token, nil
}

func (s *Server) inviteInfo(w http.ResponseWriter, r *http.Request) error {
	id, token, err := inviteToken(r)
	if err != nil {
		return err
	}
	inv, err := s.findInvite(r.Context(), s.DB, id, token)
	if err != nil {
		return err
	}
	return reply(w, 200, map[string]any{"orgName": inv.orgName, "role": inv.role, "email": inv.email, "expiresAt": httpx.TimeOf(inv.expiresAt)})
}

func (s *Server) acceptInvite(w http.ResponseWriter, r *http.Request) error {
	id, token, err := inviteToken(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	var orgID string
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		inv, err := s.findInvite(ctx, tx, id, token)
		if err != nil {
			return err
		}
		var email string
		if err := tx.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, me(r)).Scan(&email); err != nil {
			return err
		}
		if inv.email != nil && *inv.email != email {
			return httpx.Fail(403, "invite_email_mismatch")
		}
		var status string
		if err := tx.QueryRow(ctx, `SELECT status FROM org_members WHERE org_id = $1 AND user_id = $2`, inv.orgID, me(r)).Scan(&status); err != nil && err != pgx.ErrNoRows {
			return err
		}
		if status != "" && status != "removed" {
			return httpx.Fail(409, "already_member")
		}
		if err := plans.CheckSeat(ctx, tx, inv.orgID); err != nil {
			return err
		}
		roleID := str(inv.roleID)
		if roleID == "" {
			preset := "member"
			if inv.role == "manager" {
				preset = "manager"
			}
			if roleID, err = permissions.PresetRole(ctx, tx, inv.orgID, preset); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO org_members (org_id, user_id, role, role_id, status) VALUES ($1, $2, 'member', $3, 'pending')
			ON CONFLICT (org_id, user_id) DO UPDATE SET role = 'member', role_id = EXCLUDED.role_id, status = 'pending', org_key = NULL,
			  removed_at = NULL, joined_at = now()`, inv.orgID, me(r), roleID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE invites SET accepted_by = $2, accepted_at = now() WHERE id = $1 AND accepted_at IS NULL`, id, me(r))
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return httpx.Fail(404, "invite_invalid")
		}
		orgID = inv.orgID
		return s.Guard.Log(r, tx, access.Entry{OrgID: inv.orgID, Action: "member.joined", Details: map[string]any{"userId": me(r), "roleId": roleID}})
	})
	if err != nil {
		return err
	}
	return reply(w, 200, map[string]any{"orgId": orgID})
}

func parseDate(s string) (*time.Time, bool) {
	if s == "" {
		return nil, true
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.000Z07:00", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return &t, true
		}
	}
	return nil, false
}

func (s *Server) auditLog(w http.ResponseWriter, r *http.Request) error {
	orgID, err := pathID(r, "orgId")
	if err != nil {
		return err
	}
	q := r.URL.Query()
	limit := 100
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			return httpx.ErrInvalidRequest
		}
		limit = n
	}
	var before *int64
	if v := q.Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			return httpx.ErrInvalidRequest
		}
		before = &n
	}
	opt := func(name string) (*string, bool) {
		v := q.Get(name)
		if v == "" {
			return nil, true
		}
		return &v, httpx.IsUUID(v)
	}
	userID, ok1 := opt("userId")
	itemID, ok2 := opt("itemId")
	projectID, ok3 := opt("projectId")
	from, ok4 := parseDate(q.Get("from"))
	to, ok5 := parseDate(q.Get("to"))
	var patterns []string
	actions := q.Get("actions")
	ok6 := actions == "" || (len(actions) <= 500 && actionsRe.MatchString(actions))
	if actions != "" && ok6 {
		for _, a := range strings.Split(actions, ",") {
			patterns = append(patterns, strings.Replace(a, "*", "%", 1))
		}
	}
	if err := httpx.Require(ok1 && ok2 && ok3 && ok4 && ok5 && ok6); err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := s.Guard.Org(ctx, orgID, me(r), access.OrgOpts{Perm: "log.view"}); err != nil {
		return err
	}
	plan, err := plans.Of(ctx, s.DB, orgID)
	if err != nil {
		return err
	}
	since := plans.LogSince(plan, time.Now())
	rows, err := s.DB.Query(ctx, `
		SELECT l.id, l.user_id, u.email, l.project_id, l.item_id, l.action, l.details, l.ip, l.at
		FROM access_log l LEFT JOIN users u ON u.id = l.user_id
		WHERE l.org_id = $1
		  AND ($2::bigint IS NULL OR l.id < $2)
		  AND ($3::uuid IS NULL OR l.user_id = $3)
		  AND ($4::uuid IS NULL OR l.item_id = $4)
		  AND ($5::uuid IS NULL OR l.project_id = $5)
		  AND ($7::text[] IS NULL OR l.action LIKE ANY($7::text[]))
		  AND ($8::timestamptz IS NULL OR l.at >= $8)
		  AND ($9::timestamptz IS NULL OR l.at < $9)
		  AND ($10::timestamptz IS NULL OR l.at >= $10)
		ORDER BY l.id DESC LIMIT $6`, orgID, before, userID, itemID, projectID, limit, patterns, from, to, since)
	if err != nil {
		return err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var (
			id                                   int64
			userID, email, projectID, itemID, ip *string
			action                               string
			details                              json.RawMessage
			at                                   time.Time
		)
		err := row.Scan(&id, &userID, &email, &projectID, &itemID, &action, &details, &ip, &at)
		return map[string]any{
			"id": id, "userId": userID, "email": email, "projectId": projectID, "itemId": itemID,
			"action": action, "details": details, "ip": ip, "at": httpx.TimeOf(at),
		}, err
	})
	if err != nil {
		return err
	}
	return reply(w, 200, list(out))
}
