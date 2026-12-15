package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/passtuck/backend-go/internal/httpx"
	"github.com/passtuck/backend-go/internal/plans"
)

const (
	providerPaddle  = "paddle"
	providerGumroad = "gumroad"
)

var gumroadTiers = map[string]string{plans.Pro: "Z3WHkbk8mT98gv-E0vuEMw==", plans.Agency: "Q2B-plh6RImjf5POgUc3Ww=="}

func (s *Server) defaultProvider() string {
	if s.paddleOn() {
		return providerPaddle
	}
	return providerGumroad
}

func (s *Server) chosenProvider(ctx context.Context) (string, error) {
	var p string
	err := s.DB.QueryRow(ctx, `SELECT provider FROM billing_settings WHERE id`).Scan(&p)
	if errors.Is(err, pgx.ErrNoRows) {
		return s.defaultProvider(), nil
	}
	return p, err
}

func (s *Server) activeProvider(ctx context.Context) string {
	p, err := s.chosenProvider(ctx)
	if err != nil {
		s.Log.Error("billing provider", "error", err)
		p = s.defaultProvider()
	}
	if p == providerPaddle && !s.paddleOn() {
		return providerGumroad
	}
	return p
}

func (s *Server) gumroadCheckoutURL(ctx context.Context, b billingRequest, userID string) (string, error) {
	tier := gumroadTiers[b.Plan]
	if tier == "" || s.Config.GumroadURL == "" {
		return "", httpx.Fail(503, "billing_unavailable")
	}
	disc, err := s.bestDiscount(ctx, userID, b.Plan)
	if err != nil {
		return "", err
	}
	offer := disc.Promo
	if offer == "" && disc.Percent > 0 {
		offer = plans.Current().Active(time.Now()).Tier(b.Plan).Discount.OfferCode
	}
	link := strings.TrimRight(s.Config.GumroadURL, "/")
	if offer != "" {
		link += "/" + url.PathEscape(offer)
	}
	recurrence := "monthly"
	if b.Period == "year" {
		recurrence = "yearly"
	}
	q := url.Values{"option": {tier}, "recurrence": {recurrence}, "org": {b.OrgID}}
	return link + "?" + q.Encode(), nil
}

type providerCheck struct {
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

type paddleHealth struct {
	Configured    bool          `json:"configured"`
	Environment   string        `json:"environment,omitempty"`
	API           providerCheck `json:"api"`
	Webhook       bool          `json:"webhook"`
	ClientToken   bool          `json:"clientToken"`
	InSync        bool          `json:"inSync"`
	LastEventAt   *time.Time    `json:"lastEventAt"`
	LastPaymentAt *time.Time    `json:"lastPaymentAt"`
	Ready         bool          `json:"ready"`
}

type gumroadHealth struct {
	PingSecret bool          `json:"pingSecret"`
	Token      bool          `json:"token"`
	API        providerCheck `json:"api"`
	Product    string        `json:"product,omitempty"`
	Published  bool          `json:"published"`
	URL        string        `json:"url"`
	LastSaleAt *time.Time    `json:"lastSaleAt"`
	Ready      bool          `json:"ready"`
}

func (s *Server) paddleHealth(ctx context.Context) paddleHealth {
	h := paddleHealth{Configured: s.paddleOn(), Webhook: s.Config.PaddleSecret != "", ClientToken: s.Config.PaddleClient != ""}
	if err := s.DB.QueryRow(ctx, `SELECT (SELECT max(at) FROM paddle_events), (SELECT max(at) FROM payments WHERE provider = 'paddle')`).Scan(&h.LastEventAt, &h.LastPaymentAt); err != nil {
		s.Log.Warn("paddle health", "error", err)
	}
	if !h.Configured {
		h.API.Detail = "PADDLE_API_KEY is not set"
		return h
	}
	h.Environment = s.paddle.Env()
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := s.paddle.Do(cctx, http.MethodGet, "/event-types", nil, nil); err != nil {
		h.API.Detail = err.Error()
	} else {
		h.API.OK = true
	}
	s.pcat.mu.Lock()
	h.InSync = s.pcat.snap != nil && s.pcat.snap.Key == catalogKey(desiredPrices(plans.Current())) && s.pcat.err == ""
	s.pcat.mu.Unlock()
	h.Ready = h.API.OK && h.Webhook && h.ClientToken && h.InSync
	return h
}

func (s *Server) gumroadHealth(ctx context.Context) gumroadHealth {
	h := gumroadHealth{PingSecret: s.Config.GumroadSecret != "", Token: s.Config.GumroadToken != "", URL: s.Config.GumroadURL}
	if err := s.DB.QueryRow(ctx, `SELECT max(at) FROM payments WHERE provider = 'gumroad'`).Scan(&h.LastSaleAt); err != nil {
		s.Log.Warn("gumroad health", "error", err)
	}
	product := s.Config.GumroadProdID
	if product == "" {
		product = s.Config.GumroadProduct
	}
	switch {
	case !h.Token:
		h.API.Detail = "GUMROAD_ACCESS_TOKEN is not set"
	default:
		name, published, err := gumroadProduct(ctx, s.Config.GumroadToken, product)
		if err != nil {
			h.API.Detail = err.Error()
		} else {
			h.API.OK, h.Product, h.Published = true, name, published
		}
	}
	h.Ready = h.PingSecret && h.API.OK && h.Published && h.URL != ""
	return h
}

func gumroadProduct(ctx context.Context, token, product string) (string, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, gumroadAPI+"/products/"+url.PathEscape(product)+"?"+url.Values{"access_token": {token}}.Encode(), nil)
	if err != nil {
		return "", false, err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", false, err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 256*1024))
	var out struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
		Product struct {
			Name      string `json:"name"`
			Published bool   `json:"published"`
		} `json:"product"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", false, errors.New("gumroad: unexpected response " + res.Status)
	}
	if !out.Success {
		return "", false, errors.New("gumroad: " + firstNonEmpty(out.Message, res.Status))
	}
	return out.Product.Name, out.Product.Published, nil
}

func (s *Server) providerRoutes(r *httpx.Router) {
	r.Handle("GET /api/admin/billing/providers", s.admin(s.adminProviders), httpx.Limit(30))
	r.Handle("PUT /api/admin/billing/provider", s.admin(s.adminSetProvider), httpx.Limit(20))
}

func (s *Server) adminProviders(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	chosen, err := s.chosenProvider(ctx)
	if err != nil {
		return err
	}
	var updatedAt *time.Time
	var updatedBy string
	if err := s.DB.QueryRow(ctx, `SELECT b.updated_at, coalesce(u.email, '') FROM billing_settings b LEFT JOIN users u ON u.id::text = b.updated_by WHERE b.id`).Scan(&updatedAt, &updatedBy); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var ph paddleHealth
	var gh gumroadHealth
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); ph = s.paddleHealth(ctx) }()
	go func() { defer wg.Done(); gh = s.gumroadHealth(ctx) }()
	wg.Wait()
	return reply(w, 200, map[string]any{
		"chosen": chosen, "active": s.activeProvider(ctx), "updatedAt": updatedAt, "updatedBy": updatedBy,
		"paddle": ph, "gumroad": gh,
	})
}

func (s *Server) adminSetProvider(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		Provider string `json:"provider"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(b.Provider == providerPaddle || b.Provider == providerGumroad); err != nil {
		return err
	}
	if b.Provider == providerPaddle && !s.paddleOn() {
		return httpx.Fail(409, "paddle_not_configured")
	}
	ctx := r.Context()
	if _, err := s.DB.Exec(ctx, `INSERT INTO billing_settings (id, provider, updated_at, updated_by) VALUES (true, $1, now(), $2)
		ON CONFLICT (id) DO UPDATE SET provider = EXCLUDED.provider, updated_at = now(), updated_by = EXCLUDED.updated_by`, b.Provider, me(r)); err != nil {
		return err
	}
	s.Log.Info("billing provider changed", "provider", b.Provider, "by", me(r))
	return s.adminProviders(w, r)
}
