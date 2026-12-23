package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/plans"
)

const billingGrace = 3 * 24 * time.Hour

var recurrenceMonths = map[string]int{"monthly": 1, "quarterly": 3, "biannually": 6, "yearly": 12, "every_two_years": 24}

type sale struct {
	ID, Email, TeamEmail, Plan, Recurrence, Currency, OfferCode, OrgID string
	Cents                                                              int
	Test, Refunded, Recurring                                          bool
}

func parseGumroadSale(f url.Values, product string, productID ...string) (sale, bool) {
	link := f.Get("product_permalink")
	matched := product != "" && (link == product || strings.HasSuffix(link, "/"+product) || f.Get("short_product_id") == product)
	for _, id := range productID {
		if id != "" && f.Get("product_id") == id {
			matched = true
		}
	}
	if !matched {
		return sale{}, false
	}
	s := sale{
		ID:         f.Get("sale_id"),
		Email:      strings.ToLower(strings.TrimSpace(f.Get("email"))),
		Recurrence: f.Get("recurrence"),
		OfferCode:  f.Get("offer_code"),
		Currency:   strings.ToLower(f.Get("currency")),
		Test:       f.Get("test") == "true",
		Refunded:   f.Get("refunded") == "true" || f.Get("disputed") == "true",
		Recurring:  f.Get("is_recurring_charge") == "true",
	}
	s.Cents, _ = strconv.Atoi(f.Get("price"))
	if s.Currency == "" {
		s.Currency = "usd"
	}
	for k, v := range f {
		if len(v) == 0 {
			continue
		}
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "variants[") {
			if p := strings.ToLower(strings.TrimSpace(v[0])); p == plans.Pro || p == plans.Agency {
				s.Plan = p
			}
		}
		if lk == "url_params[org]" && httpx.IsUUID(v[0]) {
			s.OrgID = strings.ToLower(v[0])
		}
		if strings.Contains(lk, "passtuck") {
			if e, ok := httpx.NormalizeEmail(v[0]); ok {
				s.TeamEmail = e
			}
		}
	}
	if _, ok := recurrenceMonths[s.Recurrence]; s.ID == "" || (!s.Refunded && (!ok || s.Plan == "")) {
		return sale{}, false
	}
	return s, true
}

func extendPlan(stored string, until *time.Time, paid, recurrence string, now time.Time) (*time.Time, bool) {
	current := plans.Effective(stored, until, now)
	rank := map[string]int{plans.Free: 0, plans.Pro: 1, plans.Agency: 2}
	if rank[current] > rank[paid] || (current == paid && until == nil) {
		return until, false
	}
	base := now.Add(billingGrace)
	if current == paid {
		base = *until
	}
	next := base.AddDate(0, recurrenceMonths[recurrence], 0)
	return &next, true
}

func (s *Server) billingRoutes(r *httpx.Router) {
	r.Handle("POST /api/billing/gumroad/{secret}", s.gumroadPing, httpx.Public(), httpx.Limit(120), httpx.Body(64*1024))
	r.Handle("GET /api/admin/payments", s.admin(s.adminPayments), httpx.Limit(60))
}

func (s *Server) gumroadPing(w http.ResponseWriter, r *http.Request) error {
	want := s.Config.GumroadSecret
	if want == "" || subtle.ConstantTimeCompare([]byte(r.PathValue("secret")), []byte(want)) != 1 {
		return httpx.Fail(404, "not_found")
	}
	if err := r.ParseForm(); err != nil {
		return httpx.ErrInvalidRequest
	}
	sl, valid := parseGumroadSale(r.PostForm, s.Config.GumroadProduct, s.Config.GumroadProdID)
	if !valid {
		f := r.PostForm
		s.Log.Warn("gumroad ping ignored", "permalink", f.Get("product_permalink"), "short_product_id", f.Get("short_product_id"), "product_id", f.Get("product_id"), "recurrence", f.Get("recurrence"), "sale", f.Get("sale_id"), "variants", gumroadVariants(f), "test", f.Get("test"))
		return ok(w)
	}
	ctx := r.Context()
	var changed, outcome string
	err := s.DB.Tx(ctx, func(tx pgx.Tx) error {
		if sl.Refunded {
			var err error
			changed, err = refundSale(ctx, tx, sl)
			return err
		}
		var prevStatus string
		if err := tx.QueryRow(ctx, `DELETE FROM payments WHERE provider = 'gumroad' AND sale_id = $1 AND status IN ('test', 'unmatched') RETURNING status`, sl.ID).Scan(&prevStatus); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		status := "unmatched"
		var orgID *string
		var prevPlan *string
		var prevUntil, newUntil *time.Time
		switch {
		case sl.Test && !s.Config.GumroadTest:
			status = "test"
		default:
			var err error
			if orgID, err = saleOrg(ctx, tx, sl); err != nil {
				return err
			}
		}
		if orgID != nil {
			var stored string
			var until *time.Time
			if err := tx.QueryRow(ctx, `SELECT plan, plan_until FROM orgs WHERE id = $1 FOR UPDATE`, *orgID).Scan(&stored, &until); err != nil {
				return err
			}
			status = "kept"
			if next, apply := extendPlan(stored, until, sl.Plan, sl.Recurrence, time.Now()); apply {
				status = "applied"
				prevPlan, prevUntil, newUntil = &stored, until, next
				note := fmt.Sprintf("Gumroad %s · %s %.2f %s", sl.ID, strings.ToUpper(sl.Currency), float64(sl.Cents)/100, sl.Recurrence)
				if _, err := tx.Exec(ctx, `UPDATE orgs SET plan = $2, plan_until = $3, plan_extra_seats = CASE WHEN plan = $2 THEN plan_extra_seats ELSE 0 END, plan_note = $4 WHERE id = $1`, *orgID, sl.Plan, next, note); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `INSERT INTO plan_changes (org_id, plan, plan_until, extra_seats, note) SELECT id, plan, plan_until, plan_extra_seats, $2 FROM orgs WHERE id = $1`, *orgID, note); err != nil {
					return err
				}
			}
		}
		tag, err := tx.Exec(ctx, `INSERT INTO payments (provider, sale_id, email, plan, recurrence, amount_cents, currency, org_id, status, prev_plan, prev_until, new_until)
			VALUES ('gumroad', $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, (SELECT plan_until FROM orgs WHERE id = $7 AND $11)) ON CONFLICT (provider, sale_id) DO NOTHING`,
			sl.ID, firstNonEmpty(sl.TeamEmail, sl.Email), sl.Plan, sl.Recurrence, sl.Cents, sl.Currency, orgID, status, prevPlan, prevUntil, newUntil != nil)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errDuplicateSale
		}
		if status != "test" && !sl.Recurring && prevStatus != "unmatched" {
			if err := markPromoUsed(ctx, tx, sl.OfferCode, sl.ID, sl.Email, sl.TeamEmail); err != nil {
				return err
			}
		}
		outcome = status
		if status == "applied" {
			changed = *orgID
		}
		return nil
	})
	if err != nil && !errors.Is(err, errDuplicateSale) {
		s.Log.Error("gumroad ping failed", "sale", sl.ID, "error", err)
		return err
	}
	s.Log.Info("gumroad ping", "sale", sl.ID, "plan", sl.Plan, "recurrence", sl.Recurrence, "test", sl.Test, "refunded", sl.Refunded, "recurring", sl.Recurring, "duplicate", errors.Is(err, errDuplicateSale), "status", outcome, "applied_org", changed)
	if changed != "" {
		s.Hub.Org(changed)
	}
	return ok(w)
}

var errDuplicateSale = errors.New("duplicate sale")

func gumroadVariants(f url.Values) string {
	var out []string
	for k, v := range f {
		if strings.HasPrefix(strings.ToLower(k), "variants[") && len(v) > 0 {
			out = append(out, k+"="+v[0])
		}
	}
	return strings.Join(out, "; ")
}

func refundSale(ctx context.Context, tx pgx.Tx, sl sale) (string, error) {
	var id int64
	var status, plan, rec string
	var orgID, prevPlan *string
	var prevUntil, newUntil *time.Time
	err := tx.QueryRow(ctx, `SELECT id, status, plan, recurrence, org_id::text, prev_plan, prev_until, new_until FROM payments
		WHERE provider = 'gumroad' AND sale_id = $1 FOR UPDATE`, sl.ID).Scan(&id, &status, &plan, &rec, &orgID, &prevPlan, &prevUntil, &newUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		_, err = tx.Exec(ctx, `INSERT INTO payments (provider, sale_id, email, plan, recurrence, amount_cents, currency, status)
			VALUES ('gumroad', $1, $2, $3, $4, $5, $6, 'refunded')`, sl.ID, firstNonEmpty(sl.TeamEmail, sl.Email), sl.Plan, sl.Recurrence, sl.Cents, sl.Currency)
		return "", err
	}
	if err != nil || status == "refunded" {
		return "", err
	}
	if _, err := tx.Exec(ctx, `UPDATE payments SET status = 'refunded' WHERE id = $1`, id); err != nil {
		return "", err
	}
	if status != "applied" || orgID == nil {
		return "", nil
	}
	var cur string
	var curUntil *time.Time
	if err := tx.QueryRow(ctx, `SELECT plan, plan_until FROM orgs WHERE id = $1 FOR UPDATE`, *orgID).Scan(&cur, &curUntil); err != nil {
		return "", err
	}
	if cur != plan || curUntil == nil {
		return "", nil
	}
	restorePlan, restoreUntil := cur, curUntil.AddDate(0, -recurrenceMonths[rec], 0)
	var until *time.Time = &restoreUntil
	if newUntil != nil && curUntil.Equal(*newUntil) && prevPlan != nil {
		restorePlan, until = *prevPlan, prevUntil
	}
	note := "Gumroad refund " + sl.ID
	if _, err := tx.Exec(ctx, `UPDATE orgs SET plan = $2, plan_until = $3, plan_extra_seats = CASE WHEN plan = $2 THEN plan_extra_seats ELSE 0 END, plan_note = $4 WHERE id = $1`, *orgID, restorePlan, until, note); err != nil {
		return "", err
	}
	_, err = tx.Exec(ctx, `INSERT INTO plan_changes (org_id, plan, plan_until, extra_seats, note) SELECT id, plan, plan_until, plan_extra_seats, $2 FROM orgs WHERE id = $1`, *orgID, note)
	return *orgID, err
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func saleOrg(ctx context.Context, tx pgx.Tx, sl sale) (*string, error) {
	if sl.OrgID != "" {
		var id string
		err := tx.QueryRow(ctx, `SELECT id::text FROM orgs WHERE id = $1`, sl.OrgID).Scan(&id)
		if err == nil {
			return &id, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
	}
	return ownedOrg(ctx, tx, sl.TeamEmail, sl.Email)
}

func ownedOrg(ctx context.Context, tx pgx.Tx, emails ...string) (*string, error) {
	for _, e := range emails {
		if e = strings.ToLower(strings.TrimSpace(e)); e == "" {
			continue
		}
		rows, err := tx.Query(ctx, `SELECT m.org_id::text FROM org_members m JOIN users u ON u.id = m.user_id
			WHERE lower(u.email) = $1 AND m.role = 'owner' AND m.status = 'active' LIMIT 2`, e)
		if err != nil {
			return nil, err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, err
		}
		if len(ids) == 1 {
			return &ids[0], nil
		}
	}
	return nil, nil
}

func (s *Server) adminPayments(w http.ResponseWriter, r *http.Request) error {
	rows, err := s.DB.Query(r.Context(), `
		SELECT p.id, p.sale_id, p.email, p.plan, p.recurrence, p.amount_cents, p.currency, p.status, p.at, p.org_id::text, o.name
		FROM payments p LEFT JOIN orgs o ON o.id = p.org_id ORDER BY p.at DESC LIMIT 100`)
	if err != nil {
		return err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (map[string]any, error) {
		var id int64
		var saleID, email, plan, rec, cur, status string
		var cents int
		var at time.Time
		var orgID, orgName *string
		err := row.Scan(&id, &saleID, &email, &plan, &rec, &cents, &cur, &status, &at, &orgID, &orgName)
		return map[string]any{"id": id, "saleId": saleID, "email": email, "plan": plan, "recurrence": rec, "amountCents": cents,
			"currency": cur, "status": status, "at": httpx.TimeOf(at), "orgId": orgID, "orgName": orgName}, err
	})
	if err != nil {
		return err
	}
	return reply(w, 200, list(out))
}
