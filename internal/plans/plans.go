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
}

func Valid(plan string) bool { return plan == Free || plan == Pro || plan == Agency }

func For(plan string, extraSeats int) Limits {
	switch plan {
	case Pro:
		return Limits{Members: 25 + max(0, extraSeats), LogDays: 365}
	case Agency:
		return Limits{}
	default:
		return Limits{Members: 10, LogDays: 90, RequestsPerMonth: 10, TeamsPerUser: 3}
	}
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

func CheckTeams(ctx context.Context, q database.Querier, userID, orgID string) error {
	if orgID != "" {
		s, err := Of(ctx, q, orgID)
		if err != nil {
			return err
		}
		if s.Plan != Free {
			return nil
		}
	}
	var n int
	err := q.QueryRow(ctx, `
		SELECT count(*)::int FROM org_members m JOIN orgs o ON o.id = m.org_id
		WHERE m.user_id = $1 AND m.status <> 'removed' AND m.org_id IS DISTINCT FROM $2::uuid
		  AND (o.plan = 'free' OR (o.plan_until IS NOT NULL AND o.plan_until <= now()))`, userID, nullable(orgID)).Scan(&n)
	if err != nil {
		return err
	}
	if n >= For(Free, 0).TeamsPerUser {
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

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
