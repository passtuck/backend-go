package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/paddle"
	"github.com/passtuck/backend-go/internal/plans"
)

var txnID = regexp.MustCompile(`^txn_[a-z\d]{26}$`)

const (
	paddleSignatureTolerance = 5 * time.Minute
	paddleCatalogTTL         = time.Hour
	paddleMaxSeats           = 1000
)

var paddleProducts = []struct{ role, name, description string }{
	{plans.Pro, "Passtuck Pro", "Password manager for growing teams. One price for the whole team."},
	{plans.Agency, "Passtuck Agency", "Password manager for agencies: unlimited members and full history."},
	{"seat", "Passtuck extra member", "Extra member on the Pro plan above the included limit."},
}

type wantPrice struct {
	Role     string `json:"role"`
	Period   string `json:"period"`
	UAH      int    `json:"uah"`
	USD      int64  `json:"usd"`
	Currency string `json:"currency,omitempty"`
}

func (w wantPrice) key() string {
	if w.Currency != "" {
		return w.Role + ":" + w.Period + ":" + w.Currency
	}
	return w.Role + ":" + w.Period
}

type paddleSnapshot struct {
	Products map[string]string       `json:"products"`
	Prices   map[string]paddle.Price `json:"-"`
	Want     []wantPrice             `json:"want"`
	Key      string                  `json:"-"`
	SyncedAt time.Time               `json:"syncedAt"`
}

type paddleCatalog struct {
	mu    sync.Mutex
	snap  *paddleSnapshot
	err   string
	errAt time.Time
}

func usdCents(uah int, rate float64) int64 {
	if uah <= 0 {
		return 0
	}
	if rate <= 0 {
		rate = plans.DefaultUsdRate
	}
	return int64(math.Floor(float64(uah)/rate))*100 + 99
}

func seatYear(c plans.Catalog) int {
	if c.Pro.SeatPrice <= 0 {
		return 0
	}
	if c.Pro.Month <= 0 {
		return c.Pro.SeatPrice * 12
	}
	return int(math.Round(float64(c.Pro.SeatPrice) * float64(c.Pro.Year) / float64(c.Pro.Month)))
}

func desiredPrices(c plans.Catalog) []wantPrice {
	list := []wantPrice{
		{Role: plans.Pro, Period: "month", UAH: c.Pro.Month},
		{Role: plans.Pro, Period: "year", UAH: c.Pro.Year},
		{Role: plans.Agency, Period: "month", UAH: c.Agency.Month},
		{Role: plans.Agency, Period: "year", UAH: c.Agency.Year},
		{Role: "seat", Period: "month", UAH: c.Pro.SeatPrice},
		{Role: "seat", Period: "year", UAH: seatYear(c)},
	}
	out := make([]wantPrice, 0, len(list)*2)
	for _, w := range list {
		w.USD = usdCents(w.UAH, c.UsdRate)
		out = append(out, w)
		w.Currency = "usd"
		out = append(out, w)
	}
	return out
}

func catalogKey(want []wantPrice) string {
	b, _ := json.Marshal(want)
	return string(b)
}

func priceMatches(p paddle.Price, w wantPrice) bool {
	if p.UnitPrice.CurrencyCode != "USD" || p.UnitPrice.Minor() != w.USD {
		return false
	}
	if p.CustomData.Str("currency") != w.Currency {
		return false
	}
	if w.Currency == "usd" {
		if len(p.UnitPriceOverrides) > 0 {
			return false
		}
	} else if ua, ok := p.Override("UA"); !ok || ua.CurrencyCode != "UAH" || ua.Minor() != int64(w.UAH)*100 {
		return false
	}
	max := 1
	if w.Role == "seat" {
		max = paddleMaxSeats
	}
	return p.Quantity != nil && p.Quantity.Minimum == 1 && p.Quantity.Maximum == max
}

func (s *Server) paddleOn() bool { return s.paddle != nil }

func (s *Server) paddleCatalog(ctx context.Context, force bool) (*paddleSnapshot, error) {
	if !s.paddleOn() {
		return nil, httpx.Fail(503, "billing_unavailable")
	}
	c := &s.pcat
	c.mu.Lock()
	defer c.mu.Unlock()
	want := desiredPrices(plans.Current())
	key := catalogKey(want)
	if !force && c.snap != nil && c.snap.Key == key && time.Since(c.snap.SyncedAt) < paddleCatalogTTL {
		return c.snap, nil
	}
	snap, err := s.syncPaddle(ctx, want)
	if err != nil {
		c.err, c.errAt = err.Error(), time.Now()
		s.Log.Error("paddle catalog sync", "error", err)
		if c.snap != nil && c.snap.Key == key {
			return c.snap, nil
		}
		return nil, httpx.Fail(503, "billing_unavailable")
	}
	snap.Key = key
	c.snap, c.err = snap, ""
	return snap, nil
}

func (s *Server) syncPaddle(ctx context.Context, want []wantPrice) (*paddleSnapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	products, err := paddle.List[paddle.Product](ctx, s.paddle, "/products", url.Values{"status": {"active"}})
	if err != nil {
		return nil, err
	}
	snap := &paddleSnapshot{Products: map[string]string{}, Prices: map[string]paddle.Price{}, Want: want}
	for _, def := range paddleProducts {
		for _, p := range products {
			if p.CustomData.Str("plan") == def.role || (def.role == "seat" && p.CustomData.Str("kind") == "seat") {
				snap.Products[def.role] = p.ID
				break
			}
		}
		if snap.Products[def.role] != "" {
			continue
		}
		custom := paddle.Data{"plan": def.role}
		if def.role == "seat" {
			custom = paddle.Data{"kind": "seat"}
		}
		var created paddle.Product
		if err := s.paddle.Do(ctx, http.MethodPost, "/products", map[string]any{
			"name": def.name, "description": def.description, "tax_category": "saas", "custom_data": custom,
		}, &created); err != nil {
			return nil, err
		}
		snap.Products[def.role] = created.ID
	}
	ids := make([]string, 0, len(snap.Products))
	for _, id := range snap.Products {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	prices, err := paddle.List[paddle.Price](ctx, s.paddle, "/prices", url.Values{"status": {"active"}, "product_id": {strings.Join(ids, ",")}})
	if err != nil {
		return nil, err
	}
	for _, w := range want {
		var keep *paddle.Price
		var stale []string
		for i := range prices {
			p := prices[i]
			if p.ProductID != snap.Products[w.Role] || p.BillingCycle == nil || p.BillingCycle.Interval != w.Period || p.BillingCycle.Frequency != 1 || p.CustomData.Str("currency") != w.Currency {
				continue
			}
			if keep == nil && w.UAH > 0 && priceMatches(p, w) {
				keep = &prices[i]
				continue
			}
			stale = append(stale, p.ID)
		}
		if keep == nil && w.UAH > 0 {
			created, err := s.createPaddlePrice(ctx, snap.Products[w.Role], w)
			if err != nil {
				return nil, err
			}
			keep = &created
		}
		for _, id := range stale {
			if err := s.paddle.Do(ctx, http.MethodPatch, "/prices/"+id, map[string]any{"status": "archived"}, nil); err != nil {
				return nil, err
			}
		}
		if keep != nil {
			snap.Prices[w.key()] = *keep
		}
	}
	snap.SyncedAt = time.Now()
	return snap, nil
}

func (s *Server) createPaddlePrice(ctx context.Context, productID string, w wantPrice) (paddle.Price, error) {
	names := map[string]string{"month": "Monthly", "year": "Yearly"}
	custom := paddle.Data{"plan": w.Role, "period": w.Period}
	qty := paddle.Quantity{Minimum: 1, Maximum: 1}
	name := names[w.Period]
	if w.Role == "seat" {
		custom = paddle.Data{"kind": "seat", "period": w.Period}
		qty.Maximum = paddleMaxSeats
		name = "Per member, " + strings.ToLower(name)
	}
	body := map[string]any{
		"product_id":    productID,
		"description":   fmt.Sprintf("%s %sly · %d UAH", w.Role, w.Period, w.UAH),
		"name":          name,
		"billing_cycle": paddle.Cycle{Interval: w.Period, Frequency: 1},
		"unit_price":    paddle.Money{Amount: strconv.FormatInt(w.USD, 10), CurrencyCode: "USD"},
		"quantity":      qty,
		"tax_mode":      "account_setting",
		"custom_data":   custom,
	}
	if w.Currency == "usd" {
		custom["currency"] = "usd"
		body["description"] = fmt.Sprintf("%s %sly · USD only", w.Role, w.Period)
	} else {
		body["unit_price_overrides"] = []paddle.Override{{CountryCodes: []string{"UA"},
			UnitPrice: paddle.Money{Amount: strconv.Itoa(w.UAH * 100), CurrencyCode: "UAH"}}}
	}
	var out paddle.Price
	err := s.paddle.Do(ctx, http.MethodPost, "/prices", body, &out)
	return out, err
}

func (s *Server) SyncPaddle(ctx context.Context) error {
	if !s.paddleOn() {
		return nil
	}
	_, err := s.paddleCatalog(ctx, true)
	return err
}

type orgBilling struct {
	Provider       string     `json:"provider"`
	SubscriptionID string     `json:"subscriptionId"`
	CustomerID     string     `json:"customerId"`
	Status         string     `json:"status"`
	Plan           string     `json:"plan"`
	Period         string     `json:"period"`
	Seats          int        `json:"seats"`
	Currency       string     `json:"currency"`
	NextBilledAt   *time.Time `json:"nextBilledAt"`
	CancelAt       *time.Time `json:"cancelAt"`
	UpdatedAt      time.Time  `json:"updatedAt"`
}

func (b *orgBilling) live() bool {
	return b != nil && b.SubscriptionID != "" && (b.Status == "active" || b.Status == "trialing" || b.Status == "past_due" || b.Status == "paused")
}

func loadBilling(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, orgID string, lock bool) (*orgBilling, error) {
	sql := `SELECT billing FROM orgs WHERE id = $1`
	if lock {
		sql += ` FOR UPDATE`
	}
	var raw []byte
	if err := q.QueryRow(ctx, sql, orgID).Scan(&raw); err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var b orgBilling
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, nil
	}
	return &b, nil
}

func (s *Server) paddleRoutes(r *httpx.Router) {
	r.Handle("GET /api/billing/config", s.billingConfig, httpx.Public(), httpx.Limit(120))
	r.Handle("POST /api/billing/paddle", s.paddleWebhook, httpx.Public(), httpx.Limit(600), httpx.Body(1<<20))
	r.Handle("POST /api/billing/checkout", s.billingCheckout, httpx.Limit(20))
	r.Handle("POST /api/billing/change", s.billingChange, httpx.Limit(20))
	r.Handle("POST /api/billing/portal", s.billingPortal, httpx.Limit(20))
	r.Handle("POST /api/billing/cancel", s.billingCancel, httpx.Limit(20))
	r.Handle("POST /api/billing/confirm", s.billingConfirm, httpx.Limit(30))
	r.Handle("POST /api/billing/resume", s.billingResume, httpx.Limit(20))
	r.Handle("GET /api/admin/billing", s.admin(s.adminBilling), httpx.Limit(60))
	r.Handle("POST /api/admin/billing/sync", s.admin(s.adminBillingSync), httpx.Limit(10))
}

func (s *Server) billingConfig(w http.ResponseWriter, r *http.Request) error {
	w.Header().Set("Cache-Control", "public, max-age=60")
	if s.activeProvider(r.Context()) != providerPaddle {
		return reply(w, 200, map[string]any{"provider": providerGumroad})
	}
	return reply(w, 200, map[string]any{"provider": "paddle", "environment": s.paddle.Env(), "clientToken": s.Config.PaddleClient})
}

func (s *Server) requireOwner(ctx context.Context, orgID, userID string) error {
	var owner bool
	err := s.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM org_members WHERE org_id = $1 AND user_id = $2 AND role = 'owner' AND status = 'active')`, orgID, userID).Scan(&owner)
	if err != nil {
		return err
	}
	if !owner {
		return httpx.Fail(403, "billing_owner_only")
	}
	return nil
}

type billingRequest struct {
	OrgID    string `json:"orgId"`
	Plan     string `json:"plan"`
	Period   string `json:"period"`
	Seats    int    `json:"seats"`
	Currency string `json:"currency"`
	Preview  bool   `json:"preview"`
}

func (b *billingRequest) valid() bool {
	if b.Plan == plans.Agency {
		b.Seats = 0
	}
	b.Currency = strings.ToUpper(b.Currency)
	return httpx.IsUUID(b.OrgID) && (b.Plan == plans.Pro || b.Plan == plans.Agency) && (b.Period == "month" || b.Period == "year") &&
		b.Seats >= 0 && b.Seats <= paddleMaxSeats && (b.Currency == "" || b.Currency == "USD")
}

func (s *Server) billingItems(snap *paddleSnapshot, b billingRequest) ([]map[string]any, string, error) {
	suffix := ""
	if b.Currency == "USD" {
		suffix = ":usd"
	}
	plan, ok := snap.Prices[b.Plan+":"+b.Period+suffix]
	if !ok {
		return nil, "", httpx.Fail(503, "billing_unavailable")
	}
	items := []map[string]any{{"price_id": plan.ID, "quantity": 1}}
	if b.Seats > 0 {
		seat, ok := snap.Prices["seat:"+b.Period+suffix]
		if !ok {
			return nil, "", httpx.Fail(503, "billing_unavailable")
		}
		items = append(items, map[string]any{"price_id": seat.ID, "quantity": b.Seats})
	}
	return items, plan.ID, nil
}

type appliedDiscount struct {
	Percent int
	Promo   string
	Label   string
}

func (s *Server) bestDiscount(ctx context.Context, userID, plan string) (appliedDiscount, error) {
	var best appliedDiscount
	if d := plans.Current().Active(time.Now()).Tier(plan).Discount; d.Percent > 0 {
		best = appliedDiscount{Percent: d.Percent, Label: "plan " + plan}
	}
	p, err := loadPromo(ctx, s.DB, userID)
	if err != nil {
		return best, err
	}
	if p != nil && p.UsedAt == nil && (p.Plan == "" || p.Plan == plan) && p.Percent > best.Percent {
		best = appliedDiscount{Percent: p.Percent, Promo: p.Code, Label: "promo " + p.Code}
	}
	return best, nil
}

func (s *Server) paddleCustomer(ctx context.Context, email string) (string, error) {
	list, err := paddle.List[paddle.Customer](ctx, s.paddle, "/customers", url.Values{"email": {email}})
	if err != nil {
		return "", err
	}
	if len(list) > 0 {
		return list[0].ID, nil
	}
	var c paddle.Customer
	if err := s.paddle.Do(ctx, http.MethodPost, "/customers", map[string]any{"email": email}, &c); err != nil {
		return "", err
	}
	return c.ID, nil
}

func (s *Server) billingCheckout(w http.ResponseWriter, r *http.Request) error {
	var b billingRequest
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(b.valid()); err != nil {
		return err
	}
	ctx := r.Context()
	userID := me(r)
	if err := s.requireOwner(ctx, b.OrgID, userID); err != nil {
		return err
	}
	current, err := loadBilling(ctx, s.DB, b.OrgID, false)
	if err != nil {
		return err
	}
	if current.live() {
		return httpx.Fail(409, "subscription_exists")
	}
	if s.activeProvider(ctx) == providerGumroad {
		if b.Seats > 0 {
			return httpx.Fail(400, "seats_unavailable")
		}
		link, err := s.gumroadCheckoutURL(ctx, b, userID)
		if err != nil {
			return err
		}
		s.Log.Info("gumroad checkout", "org", b.OrgID, "plan", b.Plan, "period", b.Period)
		return reply(w, 200, map[string]any{"provider": providerGumroad, "url": link})
	}
	snap, err := s.paddleCatalog(ctx, false)
	if err != nil {
		return err
	}
	items, planPrice, err := s.billingItems(snap, b)
	if err != nil {
		return err
	}
	var email string
	if err := s.DB.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, userID).Scan(&email); err != nil {
		return err
	}
	customer, err := s.paddleCustomer(ctx, email)
	if err != nil {
		s.Log.Error("paddle customer", "error", err)
		return httpx.Fail(502, "billing_unavailable")
	}
	disc, err := s.bestDiscount(ctx, userID, b.Plan)
	if err != nil {
		return err
	}
	body := map[string]any{
		"items":           items,
		"customer_id":     customer,
		"collection_mode": "automatic",
		"custom_data":     paddle.Data{"org_id": b.OrgID, "user_id": userID, "promo": disc.Promo},
	}
	if b.Currency == "USD" {
		body["currency_code"] = "USD"
	}
	if disc.Percent > 0 {
		body["discount"] = map[string]any{
			"description": "Passtuck " + disc.Label,
			"type":        "percentage",
			"amount":      strconv.Itoa(disc.Percent),
			"recur":       false,
			"restrict_to": []string{planPrice},
		}
	}
	var txn paddle.Transaction
	if err := s.paddle.Do(ctx, http.MethodPost, "/transactions", body, &txn); err != nil {
		s.Log.Error("paddle transaction", "error", err)
		return httpx.Fail(502, "billing_unavailable")
	}
	if txn.Checkout == nil || txn.Checkout.URL == "" {
		return httpx.Fail(502, "billing_unavailable")
	}
	s.Log.Info("paddle checkout", "org", b.OrgID, "plan", b.Plan, "period", b.Period, "seats", b.Seats, "discount", disc.Percent, "txn", txn.ID)
	checkout := s.Config.SiteURL + "/checkout?_ptxn=" + url.QueryEscape(txn.ID)
	embed := s.Config.SiteURL + "/embed/checkout?_ptxn=" + url.QueryEscape(txn.ID) + "&ctm=" + url.QueryEscape(customer)
	return reply(w, 200, map[string]any{"provider": providerPaddle, "url": checkout, "embedUrl": embed, "transactionId": txn.ID, "discount": disc.Percent})
}

func (s *Server) billingChange(w http.ResponseWriter, r *http.Request) error {
	var b billingRequest
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(b.valid()); err != nil {
		return err
	}
	ctx := r.Context()
	if err := s.requireOwner(ctx, b.OrgID, me(r)); err != nil {
		return err
	}
	current, err := loadBilling(ctx, s.DB, b.OrgID, false)
	if err != nil {
		return err
	}
	if !current.live() || current.Status == "paused" {
		return httpx.Fail(409, "subscription_missing")
	}
	snap, err := s.paddleCatalog(ctx, false)
	if err != nil {
		return err
	}
	b.Currency = ""
	if current.Currency == "USD" {
		b.Currency = "USD"
	}
	items, _, err := s.billingItems(snap, b)
	if err != nil {
		return err
	}
	body := map[string]any{"items": items, "proration_billing_mode": "prorated_immediately", "on_payment_failure": "prevent_change"}
	if b.Preview {
		var out struct {
			ImmediateTransaction *struct {
				Details struct {
					Totals paddle.Totals `json:"totals"`
				} `json:"details"`
			} `json:"immediate_transaction"`
			NextBilledAt *time.Time `json:"next_billed_at"`
			CurrencyCode string     `json:"currency_code"`
		}
		if err := s.paddle.Do(ctx, http.MethodPatch, "/subscriptions/"+current.SubscriptionID+"/preview", body, &out); err != nil {
			s.Log.Error("paddle preview", "error", err)
			return httpx.Fail(502, "billing_unavailable")
		}
		amount, currency := "0", out.CurrencyCode
		if out.ImmediateTransaction != nil {
			amount, currency = out.ImmediateTransaction.Details.Totals.GrandTotal, out.ImmediateTransaction.Details.Totals.CurrencyCode
		}
		return reply(w, 200, map[string]any{"amount": amount, "currency": currency, "nextBilledAt": out.NextBilledAt})
	}
	if err := s.paddle.Do(ctx, http.MethodPatch, "/subscriptions/"+current.SubscriptionID, body, nil); err != nil {
		s.Log.Error("paddle change", "error", err)
		if paddle.IsCode(err, "subscription_payment_declined") || paddle.IsCode(err, "subscription_update_transaction_balance_less_than_charge_limit") {
			return httpx.Fail(402, "billing_payment_failed")
		}
		return httpx.Fail(502, "billing_unavailable")
	}
	if err := s.reconcileSubscription(ctx, current.SubscriptionID); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) ownedSubscription(r *http.Request) (*orgBilling, error) {
	var b struct {
		OrgID string `json:"orgId"`
	}
	if err := decode(r, &b); err != nil {
		return nil, err
	}
	if err := httpx.Require(httpx.IsUUID(b.OrgID)); err != nil {
		return nil, err
	}
	ctx := r.Context()
	if err := s.requireOwner(ctx, b.OrgID, me(r)); err != nil {
		return nil, err
	}
	if !s.paddleOn() {
		return nil, httpx.Fail(503, "billing_unavailable")
	}
	current, err := loadBilling(ctx, s.DB, b.OrgID, false)
	if err != nil {
		return nil, err
	}
	if !current.live() {
		return nil, httpx.Fail(409, "subscription_missing")
	}
	return current, nil
}

func (s *Server) billingConfirm(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		OrgID         string `json:"orgId"`
		TransactionID string `json:"transactionId"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsUUID(b.OrgID) && txnID.MatchString(b.TransactionID)); err != nil {
		return err
	}
	ctx := r.Context()
	if err := s.requireOwner(ctx, b.OrgID, me(r)); err != nil {
		return err
	}
	if !s.paddleOn() {
		return httpx.Fail(503, "billing_unavailable")
	}
	var txn paddle.Transaction
	if err := s.paddle.Do(ctx, http.MethodGet, "/transactions/"+b.TransactionID, nil, &txn); err != nil {
		s.Log.Error("paddle confirm", "error", err)
		return httpx.Fail(502, "billing_unavailable")
	}
	if txn.CustomData.Str("org_id") != b.OrgID {
		return httpx.ErrNotFound
	}
	if txn.Status != "completed" && txn.Status != "paid" {
		return reply(w, 200, map[string]any{"status": txn.Status, "active": false})
	}
	if txn.Status == "completed" {
		if err := s.recordPaddleTransaction(ctx, txn); err != nil {
			return err
		}
	}
	if txn.SubscriptionID != "" {
		if err := s.reconcileSubscription(ctx, txn.SubscriptionID); err != nil {
			return err
		}
	}
	return reply(w, 200, map[string]any{"status": txn.Status, "active": txn.SubscriptionID != ""})
}

func (s *Server) billingCancel(w http.ResponseWriter, r *http.Request) error {
	current, err := s.ownedSubscription(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	if err := s.paddle.Do(ctx, http.MethodPost, "/subscriptions/"+url.PathEscape(current.SubscriptionID)+"/cancel", map[string]any{"effective_from": "next_billing_period"}, nil); err != nil {
		s.Log.Error("paddle cancel", "error", err)
		return httpx.Fail(502, "billing_unavailable")
	}
	if err := s.reconcileSubscription(ctx, current.SubscriptionID); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) billingResume(w http.ResponseWriter, r *http.Request) error {
	current, err := s.ownedSubscription(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	if err := s.paddle.Do(ctx, http.MethodPatch, "/subscriptions/"+url.PathEscape(current.SubscriptionID), map[string]any{"scheduled_change": nil}, nil); err != nil {
		s.Log.Error("paddle resume", "error", err)
		return httpx.Fail(502, "billing_unavailable")
	}
	if err := s.reconcileSubscription(ctx, current.SubscriptionID); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) billingPortal(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		OrgID string `json:"orgId"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(httpx.IsUUID(b.OrgID)); err != nil {
		return err
	}
	ctx := r.Context()
	if err := s.requireOwner(ctx, b.OrgID, me(r)); err != nil {
		return err
	}
	if !s.paddleOn() {
		return httpx.Fail(503, "billing_unavailable")
	}
	current, err := loadBilling(ctx, s.DB, b.OrgID, false)
	if err != nil {
		return err
	}
	if current == nil || current.CustomerID == "" {
		return httpx.Fail(409, "subscription_missing")
	}
	var out struct {
		URLs struct {
			General struct {
				Overview string `json:"overview"`
			} `json:"general"`
		} `json:"urls"`
	}
	body := map[string]any{}
	if current.SubscriptionID != "" {
		body["subscription_ids"] = []string{current.SubscriptionID}
	}
	if err := s.paddle.Do(ctx, http.MethodPost, "/customers/"+current.CustomerID+"/portal-sessions", body, &out); err != nil {
		s.Log.Error("paddle portal", "error", err)
		return httpx.Fail(502, "billing_unavailable")
	}
	return reply(w, 200, map[string]any{"url": out.URLs.General.Overview})
}

func (s *Server) paddleWebhook(w http.ResponseWriter, r *http.Request) error {
	if !s.paddleOn() || s.Config.PaddleSecret == "" {
		return httpx.Fail(404, "not_found")
	}
	if s.pips.stale() {
		if err := s.refreshPaddleIPs(r.Context()); err != nil {
			s.Log.Warn("paddle ip list", "error", err)
		}
	}
	if allowed, known := s.pips.allows(httpx.ClientIP(r)); !allowed {
		s.Log.Warn("paddle webhook from unknown address", "ip", httpx.ClientIP(r))
		return httpx.Fail(403, "forbidden")
	} else if !known {
		s.Log.Warn("paddle ip list unavailable, relying on signature only")
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return httpx.ErrInvalidRequest
	}
	if err := paddle.Verify(s.Config.PaddleSecret, r.Header.Get("Paddle-Signature"), body, time.Now(), paddleSignatureTolerance); err != nil {
		s.Log.Warn("paddle webhook rejected", "ip", httpx.ClientIP(r))
		return httpx.Fail(401, "invalid_signature")
	}
	var ev paddle.Event
	if err := json.Unmarshal(body, &ev); err != nil || ev.EventID == "" {
		return httpx.ErrInvalidRequest
	}
	ctx := r.Context()
	var seen bool
	if err := s.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM paddle_events WHERE event_id = $1)`, ev.EventID).Scan(&seen); err != nil {
		return err
	}
	if seen {
		return ok(w)
	}
	if err := s.handlePaddleEvent(ctx, ev); err != nil {
		s.Log.Error("paddle webhook", "event", ev.EventID, "type", ev.EventType, "error", err)
		return err
	}
	if _, err := s.DB.Exec(ctx, `INSERT INTO paddle_events (event_id, event_type) VALUES ($1, $2) ON CONFLICT DO NOTHING`, ev.EventID, ev.EventType); err != nil {
		return err
	}
	s.Log.Info("paddle webhook", "event", ev.EventID, "type", ev.EventType)
	return ok(w)
}

func (s *Server) handlePaddleEvent(ctx context.Context, ev paddle.Event) error {
	switch {
	case strings.HasPrefix(ev.EventType, "subscription."):
		var sub struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(ev.Data, &sub); err != nil || sub.ID == "" {
			return nil
		}
		return s.reconcileSubscription(ctx, sub.ID)
	case ev.EventType == "customer.created" || ev.EventType == "customer.updated":
		var c paddle.Customer
		if err := json.Unmarshal(ev.Data, &c); err != nil || c.ID == "" {
			return nil
		}
		return s.mirrorCustomer(ctx, c.ID, c.Email)
	case ev.EventType == "transaction.completed":
		var t struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(ev.Data, &t); err != nil || t.ID == "" {
			return nil
		}
		var txn paddle.Transaction
		if err := s.paddle.Do(ctx, http.MethodGet, "/transactions/"+t.ID, nil, &txn); err != nil {
			return err
		}
		if err := s.recordPaddleTransaction(ctx, txn); err != nil {
			return err
		}
		if txn.SubscriptionID != "" {
			return s.reconcileSubscription(ctx, txn.SubscriptionID)
		}
		return nil
	case ev.EventType == "adjustment.created" || ev.EventType == "adjustment.updated":
		var a paddle.Adjustment
		if err := json.Unmarshal(ev.Data, &a); err != nil || a.ID == "" {
			return nil
		}
		return s.applyPaddleAdjustment(ctx, a)
	}
	return nil
}

type paddleItems struct {
	Plan   string
	Period string
	Seats  int
}

func (s *Server) parsePaddleItems(ctx context.Context, items []paddle.Item) (paddleItems, error) {
	snap, err := s.knownPaddleProducts(ctx)
	if err != nil {
		return paddleItems{}, err
	}
	roles := map[string]string{}
	for role, id := range snap {
		roles[id] = role
	}
	var out paddleItems
	for _, it := range items {
		role := roles[it.Price.ProductID]
		switch role {
		case plans.Pro, plans.Agency:
			if p := it.Price.CustomData.Str("plan"); p == role {
				out.Plan = role
				out.Period = it.Price.CustomData.Str("period")
				if out.Period == "" && it.Price.BillingCycle != nil {
					out.Period = it.Price.BillingCycle.Interval
				}
			}
		case "seat":
			out.Seats += it.Quantity
		}
	}
	if out.Plan != plans.Pro {
		out.Seats = 0
	}
	return out, nil
}

func (s *Server) knownPaddleProducts(ctx context.Context) (map[string]string, error) {
	s.pcat.mu.Lock()
	snap := s.pcat.snap
	s.pcat.mu.Unlock()
	if snap != nil && len(snap.Products) == len(paddleProducts) {
		return snap.Products, nil
	}
	snap, err := s.paddleCatalog(ctx, true)
	if err != nil {
		return nil, err
	}
	return snap.Products, nil
}

func (s *Server) ReconcilePaddle(ctx context.Context) error {
	if !s.paddleOn() {
		return nil
	}
	if err := s.refreshPaddleIPs(ctx); err != nil {
		s.Log.Warn("paddle ip list", "error", err)
	}
	since := time.Now().Add(-72 * time.Hour).UTC().Format(time.RFC3339)
	txns, err := paddle.List[paddle.Transaction](ctx, s.paddle, "/transactions", url.Values{"status": {"completed"}, "updated_at[GT]": {since}})
	if err != nil {
		return err
	}
	for _, t := range txns {
		if err := s.recordPaddleTransaction(ctx, t); err != nil {
			s.Log.Error("paddle reconcile transaction", "transaction", t.ID, "error", err)
		}
	}
	subs, err := paddle.List[paddle.Subscription](ctx, s.paddle, "/subscriptions", url.Values{"status": {"active,trialing,past_due,paused"}})
	if err != nil {
		return err
	}
	rows, err := s.DB.Query(ctx, `SELECT billing->>'subscriptionId' FROM orgs
		WHERE billing->>'provider' = 'paddle' AND billing->>'status' IN ('active', 'trialing', 'past_due', 'paused')`)
	if err != nil {
		return err
	}
	live, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, sub := range subs {
		seen[sub.ID] = true
		if err := s.applySubscription(ctx, sub); err != nil {
			s.Log.Error("paddle reconcile subscription", "subscription", sub.ID, "error", err)
		}
	}
	for _, id := range live {
		if id != "" && !seen[id] {
			if err := s.reconcileSubscription(ctx, id); err != nil {
				s.Log.Error("paddle reconcile subscription", "subscription", id, "error", err)
			}
		}
	}
	return nil
}

func (s *Server) reconcileSubscription(ctx context.Context, subID string) error {
	var sub paddle.Subscription
	if err := s.paddle.Do(ctx, http.MethodGet, "/subscriptions/"+url.PathEscape(subID), nil, &sub); err != nil {
		return err
	}
	return s.applySubscription(ctx, sub)
}

func accessUntil(sub paddle.Subscription, now time.Time) time.Time {
	switch sub.Status {
	case "active", "trialing":
		until := now.Add(billingGrace)
		if sub.CurrentBillingPeriod != nil {
			until = sub.CurrentBillingPeriod.EndsAt.Add(billingGrace)
		}
		if sub.ScheduledChange != nil && (sub.ScheduledChange.Action == "cancel" || sub.ScheduledChange.Action == "pause") && sub.ScheduledChange.EffectiveAt.Before(until) {
			until = sub.ScheduledChange.EffectiveAt
		}
		return until
	case "past_due":
		return now.Add(billingGrace)
	default:
		if sub.CanceledAt != nil {
			return *sub.CanceledAt
		}
		if sub.PausedAt != nil {
			return *sub.PausedAt
		}
		return now
	}
}

func grantsAccess(sub paddle.Subscription, now time.Time) bool {
	switch sub.Status {
	case "active", "trialing", "past_due":
		return accessUntil(sub, now).After(now)
	}
	return false
}

func (s *Server) mirrorCustomer(ctx context.Context, id, email string) error {
	if id == "" {
		return nil
	}
	if email == "" {
		var known bool
		if err := s.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM paddle_customers WHERE customer_id = $1)`, id).Scan(&known); err != nil {
			return err
		}
		if known {
			return nil
		}
		var c paddle.Customer
		if err := s.paddle.Do(ctx, http.MethodGet, "/customers/"+url.PathEscape(id), nil, &c); err != nil {
			return err
		}
		email = c.Email
	}
	_, err := s.DB.Exec(ctx, `INSERT INTO paddle_customers (customer_id, email) VALUES ($1, $2)
		ON CONFLICT (customer_id) DO UPDATE SET email = EXCLUDED.email, updated_at = now()`, id, email)
	return err
}

func (s *Server) mirrorSubscription(ctx context.Context, sub paddle.Subscription, items paddleItems, orgID string) error {
	if err := s.mirrorCustomer(ctx, sub.CustomerID, ""); err != nil {
		return err
	}
	var priceID, productID string
	for _, it := range sub.Items {
		if it.Price.CustomData.Str("plan") != "" {
			priceID, productID = it.Price.ID, it.Price.ProductID
		}
	}
	var action *string
	var at *time.Time
	if sub.ScheduledChange != nil {
		action, at = &sub.ScheduledChange.Action, &sub.ScheduledChange.EffectiveAt
	}
	var ends *time.Time
	if sub.CurrentBillingPeriod != nil {
		ends = &sub.CurrentBillingPeriod.EndsAt
	}
	var org *string
	if httpx.IsUUID(orgID) {
		org = &orgID
	}
	_, err := s.DB.Exec(ctx, `
		INSERT INTO paddle_subscriptions (subscription_id, customer_id, org_id, status, price_id, product_id, plan, period, seats, currency,
			current_period_ends_at, scheduled_change_action, scheduled_change_at, paddle_updated_at)
		VALUES ($1, $2, (SELECT id FROM orgs WHERE id = $3::uuid), $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		ON CONFLICT (subscription_id) DO UPDATE SET
			customer_id = EXCLUDED.customer_id, org_id = EXCLUDED.org_id, status = EXCLUDED.status, price_id = EXCLUDED.price_id,
			product_id = EXCLUDED.product_id, plan = EXCLUDED.plan, period = EXCLUDED.period, seats = EXCLUDED.seats, currency = EXCLUDED.currency,
			current_period_ends_at = EXCLUDED.current_period_ends_at, scheduled_change_action = EXCLUDED.scheduled_change_action,
			scheduled_change_at = EXCLUDED.scheduled_change_at, paddle_updated_at = EXCLUDED.paddle_updated_at, updated_at = now()
		WHERE paddle_subscriptions.paddle_updated_at IS NULL OR paddle_subscriptions.paddle_updated_at <= EXCLUDED.paddle_updated_at`,
		sub.ID, sub.CustomerID, org, sub.Status, priceID, productID, items.Plan, items.Period, items.Seats, sub.CurrencyCode,
		ends, action, at, sub.UpdatedAt)
	return err
}

func (s *Server) applySubscription(ctx context.Context, sub paddle.Subscription) error {
	orgID := sub.CustomData.Str("org_id")
	if !httpx.IsUUID(orgID) {
		s.Log.Warn("paddle subscription without org", "subscription", sub.ID)
		return nil
	}
	items, err := s.parsePaddleItems(ctx, sub.Items)
	if err != nil {
		return err
	}
	if items.Plan == "" {
		s.Log.Warn("paddle subscription without a Passtuck plan", "subscription", sub.ID)
		return nil
	}
	now := time.Now()
	if err := s.mirrorSubscription(ctx, sub, items, orgID); err != nil {
		return err
	}
	active := grantsAccess(sub, now)
	until := accessUntil(sub, now)
	next := orgBilling{
		Provider: "paddle", SubscriptionID: sub.ID, CustomerID: sub.CustomerID, Status: sub.Status,
		Plan: items.Plan, Period: items.Period, Seats: items.Seats, Currency: sub.CurrencyCode,
		NextBilledAt: sub.NextBilledAt, UpdatedAt: sub.UpdatedAt,
	}
	if sub.ScheduledChange != nil && sub.ScheduledChange.Action == "cancel" {
		at := sub.ScheduledChange.EffectiveAt
		next.CancelAt = &at
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	changed := false
	err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
		var stored string
		var storedUntil *time.Time
		var seats int
		err := tx.QueryRow(ctx, `SELECT plan, plan_until, plan_extra_seats FROM orgs WHERE id = $1`, orgID).Scan(&stored, &storedUntil, &seats)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		cur, err := loadBilling(ctx, tx, orgID, true)
		if err != nil {
			return err
		}
		if cur != nil && cur.SubscriptionID == sub.ID && sub.UpdatedAt.Before(cur.UpdatedAt) {
			return nil
		}
		if cur != nil && cur.SubscriptionID != "" && cur.SubscriptionID != sub.ID {
			if !active {
				return nil
			}
			if cur.live() {
				s.Log.Warn("paddle second live subscription for org", "org", orgID, "old", cur.SubscriptionID, "new", sub.ID)
			}
		}
		note := fmt.Sprintf("Paddle %s · %s %sly · %s", sub.ID, items.Plan, items.Period, sub.Status)
		if _, err := tx.Exec(ctx, `UPDATE orgs SET plan = $2, plan_until = $3, plan_extra_seats = $4, plan_note = $5, billing = $6 WHERE id = $1`,
			orgID, items.Plan, until, items.Seats, note, raw); err != nil {
			return err
		}
		if stored != items.Plan || seats != items.Seats || storedUntil == nil || !storedUntil.Equal(until) {
			changed = true
			if _, err := tx.Exec(ctx, `INSERT INTO plan_changes (org_id, plan, plan_until, extra_seats, note) VALUES ($1, $2, $3, $4, $5)`,
				orgID, items.Plan, until, items.Seats, note); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.Log.Info("paddle subscription", "subscription", sub.ID, "org", orgID, "status", sub.Status, "plan", items.Plan, "period", items.Period, "seats", items.Seats, "until", until, "changed", changed)
	s.Hub.Org(orgID)
	return nil
}

func (s *Server) recordPaddleTransaction(ctx context.Context, txn paddle.Transaction) error {
	items, err := s.parsePaddleItems(ctx, txn.Items)
	if err != nil {
		return err
	}
	orgID := txn.CustomData.Str("org_id")
	userID := txn.CustomData.Str("user_id")
	recurrence := map[string]string{"month": "monthly", "year": "yearly"}[items.Period]
	amount, _ := strconv.ParseInt(txn.Details.Totals.GrandTotal, 10, 64)
	currency := strings.ToLower(firstNonEmpty(txn.Details.Totals.CurrencyCode, txn.CurrencyCode))
	return s.DB.Tx(ctx, func(tx pgx.Tx) error {
		var org *string
		var email string
		if httpx.IsUUID(orgID) {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM orgs WHERE id = $1)`, orgID).Scan(&exists); err != nil {
				return err
			}
			if exists {
				org = &orgID
			}
		}
		if httpx.IsUUID(userID) {
			if err := tx.QueryRow(ctx, `SELECT email FROM users WHERE id = $1`, userID).Scan(&email); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		status := "unmatched"
		if org != nil && items.Plan != "" {
			status = "applied"
		}
		tag, err := tx.Exec(ctx, `INSERT INTO payments (provider, sale_id, email, plan, recurrence, amount_cents, currency, org_id, status)
			VALUES ('paddle', $1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (provider, sale_id) DO NOTHING`,
			txn.ID, email, items.Plan, recurrence, amount, currency, org, status)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		promo := strings.ToUpper(txn.CustomData.Str("promo"))
		discounted, _ := strconv.ParseInt(txn.Details.Totals.Discount, 10, 64)
		if promo != "" && discounted > 0 && (txn.Origin == "api" || txn.Origin == "web") && email != "" {
			return markPromoUsed(ctx, tx, promo, txn.ID, strings.ToLower(email))
		}
		return nil
	})
}

func (s *Server) applyPaddleAdjustment(ctx context.Context, a paddle.Adjustment) error {
	if a.Status != "approved" || (a.Action != "refund" && a.Action != "chargeback" && a.Action != "chargeback_warning") {
		return nil
	}
	if _, err := s.DB.Exec(ctx, `UPDATE payments SET status = 'refunded' WHERE provider = 'paddle' AND sale_id = $1 AND $2`, a.TransactionID, a.Type == "full"); err != nil {
		return err
	}
	if a.Type != "full" || a.SubscriptionID == "" {
		return nil
	}
	err := s.paddle.Do(ctx, http.MethodPost, "/subscriptions/"+url.PathEscape(a.SubscriptionID)+"/cancel", map[string]any{"effective_from": "immediately"}, nil)
	if err != nil && !paddle.IsCode(err, "subscription_locked_pending_changes") && !paddle.IsCode(err, "subscription_is_canceled_action_invalid") {
		var e *paddle.APIError
		if !errors.As(err, &e) || e.Status >= 500 {
			return err
		}
		s.Log.Warn("paddle cancel after refund", "subscription", a.SubscriptionID, "error", err)
	}
	return s.reconcileSubscription(ctx, a.SubscriptionID)
}

func (s *Server) adminBilling(w http.ResponseWriter, r *http.Request) error {
	if !s.paddleOn() {
		return reply(w, 200, map[string]any{"provider": "gumroad"})
	}
	s.pcat.mu.Lock()
	snap, errText, errAt := s.pcat.snap, s.pcat.err, s.pcat.errAt
	s.pcat.mu.Unlock()
	want := desiredPrices(plans.Current())
	prices := []map[string]any{}
	inSync := snap != nil && snap.Key == catalogKey(want)
	for _, wp := range want {
		row := map[string]any{"role": wp.Role, "period": wp.Period, "uah": wp.UAH, "usd": wp.USD, "currency": wp.Currency}
		if snap != nil {
			if p, ok := snap.Prices[wp.key()]; ok {
				row["id"] = p.ID
				row["synced"] = priceMatches(p, wp)
			}
		}
		prices = append(prices, row)
	}
	out := map[string]any{
		"provider": "paddle", "environment": s.paddle.Env(), "inSync": inSync, "prices": prices,
		"webhook": s.Config.PaddleSecret != "", "clientToken": s.Config.PaddleClient != "",
		"webhookUrl": s.Config.PublicURL + "/api/billing/paddle",
	}
	if snap != nil {
		out["syncedAt"] = snap.SyncedAt
	}
	if errText != "" {
		out["error"], out["errorAt"] = errText, errAt
	}
	return reply(w, 200, out)
}

func (s *Server) adminBillingSync(w http.ResponseWriter, r *http.Request) error {
	if !s.paddleOn() {
		return httpx.Fail(503, "billing_unavailable")
	}
	if _, err := s.paddleCatalog(r.Context(), true); err != nil {
		return err
	}
	return s.adminBilling(w, r)
}
