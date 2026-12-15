package plans

import (
	"context"
	"time"

	"github.com/passtuck/backend-go/internal/database"
	"github.com/passtuck/backend-go/internal/httpx"
)

const (
	Free   = "free"
	Pro    = "pro"
	Agency = "agency"
)

type Limits struct {
	Members          int `json:"members"`
	LogDays          int `json:"logDays"`
	RequestsPerMonth int `json:"requestsPerMonth"`
	TeamsPerUser     int `json:"teamsPerUser"`
	TotpItems        int `json:"totpItems"`
}

func Valid(plan string) bool { return plan == Free || plan == Pro || plan == Agency }

func For(plan string, extraSeats int) Limits {
	l := Current().Tier(plan).Limits
	if l.Members > 0 && plan != Free {
		l.Members += max(0, extraSeats)
	}
	return l
}

func Effective(plan string, until *time.Time, now time.Time) string {
	if !Valid(plan) || plan == Free || (until != nil && !until.After(now)) {
		return Free
	}
	return plan
}

type State struct {
	Plan       string     `json:"plan"`
	Stored     string     `json:"storedPlan"`
	Until      *time.Time `json:"until"`
	ExtraSeats int        `json:"extraSeats"`
	Limits     Limits     `json:"limits"`
}

func Of(ctx context.Context, q database.Querier, orgID string) (State, error) {
	var s State
	err := q.QueryRow(ctx, `SELECT plan, plan_until, plan_extra_seats FROM orgs WHERE id = $1`, orgID).Scan(&s.Stored, &s.Until, &s.ExtraSeats)
	if err != nil {
		return s, err
	}
	s.Plan = Effective(s.Stored, s.Until, time.Now())
	s.Limits = For(s.Plan, s.ExtraSeats)
	return s, nil
}

func Seats(ctx context.Context, q database.Querier, orgID string) (int, error) {
	var n int
	err := q.QueryRow(ctx, `SELECT count(*)::int FROM org_members WHERE org_id = $1 AND status IN ('active', 'pending')`, orgID).Scan(&n)
	return n, err
}

func RequestsThisMonth(ctx context.Context, q database.Querier, orgID string) (int, error) {
	var n int
	err := q.QueryRow(ctx, `SELECT count(*)::int FROM requests WHERE org_id = $1 AND created_at >= date_trunc('month', now())`, orgID).Scan(&n)
	return n, err
}

func CheckSeat(ctx context.Context, q database.Querier, orgID string) error {
	s, err := Of(ctx, q, orgID)
	if err != nil || s.Limits.Members == 0 {
		return err
	}
	n, err := Seats(ctx, q, orgID)
	if err != nil {
		return err
	}
	if n >= s.Limits.Members {
		return httpx.Fail(402, "plan_members_limit")
	}
	return nil
}

func CheckRequest(ctx context.Context, q database.Querier, orgID string) error {
	s, err := Of(ctx, q, orgID)
	if err != nil || s.Limits.RequestsPerMonth == 0 {
		return err
	}
	n, err := RequestsThisMonth(ctx, q, orgID)
	if err != nil {
		return err
	}
	if n >= s.Limits.RequestsPerMonth {
		return httpx.Fail(402, "plan_requests_limit")
	}
	return nil
}

func TotpItems(ctx context.Context, q database.Querier, orgID string) (int, error) {
	var n int
	err := q.QueryRow(ctx, `
		SELECT count(*)::int FROM items i JOIN projects p ON p.id = i.project_id
		WHERE p.org_id = $1 AND i.has_totp AND i.deleted_at IS NULL AND p.deleted_at IS NULL`, orgID).Scan(&n)
	return n, err
}

func CheckTotp(ctx context.Context, q database.Querier, orgID string, adding int) error {
	if adding <= 0 {
		return nil
	}
	s, err := Of(ctx, q, orgID)
	if err != nil || s.Limits.TotpItems == 0 {
		return err
	}
	n, err := TotpItems(ctx, q, orgID)
	if err != nil {
		return err
	}
	if n+adding > s.Limits.TotpItems {
		return httpx.Fail(402, "plan_totp_limit")
	}
	return nil
}

func CheckTeams(ctx context.Context, q database.Querier, userID string) error {
	var owned int
	var best string
	err := q.QueryRow(ctx, `
		SELECT count(*)::int, COALESCE(max(CASE
			WHEN o.plan = 'free' OR (o.plan_until IS NOT NULL AND o.plan_until <= now()) THEN '0free'
			WHEN o.plan = 'pro' THEN '1pro' ELSE '2agency' END), '0free')
		FROM org_members m JOIN orgs o ON o.id = m.org_id
		WHERE m.user_id = $1 AND m.role = 'owner' AND m.status <> 'removed'`, userID).Scan(&owned, &best)
	if err != nil {
		return err
	}
	limit := For(best[1:], 0).TeamsPerUser
	if limit > 0 && owned >= limit {
		return httpx.Fail(402, "plan_teams_limit")
	}
	return nil
}

func LogSince(s State, now time.Time) *time.Time {
	if s.Limits.LogDays == 0 {
		return nil
	}
	t := now.AddDate(0, 0, -s.Limits.LogDays)
	return &t
}
