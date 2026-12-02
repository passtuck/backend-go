package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/passtuck/backend-go/internal/httpx"
)

const (
	promoMin      = 5
	promoMax      = 15
	promoAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
)

var storySlug = regexp.MustCompile(`^[a-z0-9-]{3,80}$`)

var gumroadAPI = "https://api.gumroad.com/v2"

func promoPercent(score int) int {
	score = max(0, min(100, score))
	return promoMin + (score*(promoMax-promoMin)+50)/100
}

func newPromoCode() (string, error) {
	var b strings.Builder
	b.WriteString("PT-")
	for i := range 8 {
		if i == 4 {
			b.WriteByte('-')
		}
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(promoAlphabet))))
		if err != nil {
			return "", err
		}
		b.WriteByte(promoAlphabet[n.Int64()])
	}
	return b.String(), nil
}

type promo struct {
	Code      string      `json:"code"`
	Percent   int         `json:"percent"`
	Story     string      `json:"story"`
	Plan      string      `json:"plan"`
	CreatedAt httpx.Time  `json:"createdAt"`
	UsedAt    *httpx.Time `json:"usedAt"`
}

func (s *Server) promoRoutes(r *httpx.Router) {
	r.Handle("GET /api/promo", s.getPromo)
	r.Handle("POST /api/promo/claim", s.claimPromo, httpx.Limit(10))
	r.Handle("DELETE /api/promo", s.declinePromo, httpx.Limit(10))
	r.Handle("POST /api/promo/activate", s.activatePromo, httpx.Limit(10))
	r.Handle("GET /api/promo/check/{code}", s.checkPromo, httpx.Public(), httpx.Limit(30))
	r.Handle("GET /api/admin/promos", s.admin(s.adminPromos), httpx.Limit(60))
	r.Handle("POST /api/admin/promos", s.admin(s.adminCreatePromo), httpx.Limit(30))
	r.Handle("DELETE /api/admin/promos/{code}", s.admin(s.adminDeletePromo), httpx.Limit(30))
}

func loadPromo(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, userID string) (*promo, error) {
	var p promo
	var created time.Time
	var used *time.Time
	err := q.QueryRow(ctx, `SELECT code, percent, story, plan, created_at, used_at FROM promo_codes WHERE user_id = $1 AND revoked_at IS NULL`, userID).
		Scan(&p.Code, &p.Percent, &p.Story, &p.Plan, &created, &used)
	if errors.Is(err, pgx.ErrNoRows) {
		err = q.QueryRow(ctx, `SELECT c.code, c.percent, c.story, c.plan, h.created_at, h.used_at FROM promo_holds h JOIN promo_codes c ON c.code = h.code
			WHERE h.user_id = $1 AND c.revoked_at IS NULL AND (h.used_at IS NOT NULL OR c.uses < c.max_uses)`, userID).
			Scan(&p.Code, &p.Percent, &p.Story, &p.Plan, &created, &used)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p.CreatedAt = httpx.TimeOf(created)
	if used != nil {
		t := httpx.TimeOf(*used)
		p.UsedAt = &t
	}
	return &p, nil
}

func (s *Server) getPromo(w http.ResponseWriter, r *http.Request) error {
	if err := s.syncOfferCodes(r.Context(), me(r)); err != nil {
		return err
	}
	p, err := loadPromo(r.Context(), s.DB, me(r))
	if err != nil {
		return err
	}
	eligible, claimed := false, p != nil
	if p == nil {
		var err error
		if claimed, err = s.hasClaimed(r.Context(), me(r)); err != nil {
			return err
		}
		paid, err := s.hasPaid(r.Context(), me(r))
		if err != nil {
			return err
		}
		eligible = !paid && !claimed
	}
	return reply(w, 200, map[string]any{"promo": p, "eligible": eligible, "claimed": claimed})
}

func (s *Server) hasPaid(ctx context.Context, userID string) (bool, error) {
	var paid bool
	err := s.DB.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM payments p
			WHERE p.status IN ('applied', 'kept', 'unmatched')
			  AND (lower(p.email) = (SELECT lower(email) FROM users WHERE id = $1)
			       OR p.org_id IN (SELECT org_id FROM org_members WHERE user_id = $1 AND role = 'owner' AND status = 'active'))
		) OR EXISTS (
			SELECT 1 FROM orgs o JOIN org_members m ON m.org_id = o.id
			WHERE m.user_id = $1 AND m.role = 'owner' AND m.status = 'active'
			  AND o.plan <> 'free' AND (o.plan_until IS NULL OR o.plan_until > now())
		)`, userID).Scan(&paid)
	return paid, err
}

func (s *Server) claimPromo(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		Story string `json:"story"`
		Score int    `json:"score"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	if err := httpx.Require(storySlug.MatchString(b.Story) && b.Score >= 0 && b.Score <= 100); err != nil {
		return err
	}
	ctx := r.Context()
	userID := me(r)
	if p, err := loadPromo(ctx, s.DB, userID); err != nil || p != nil {
		if err != nil {
			return err
		}
		return reply(w, 200, map[string]any{"promo": p, "existing": true})
	}
	paid, err := s.hasPaid(ctx, userID)
	if err != nil {
		return err
	}
	if paid {
		return httpx.Fail(409, "promo_not_first")
	}
	claimed, err := s.hasClaimed(ctx, userID)
	if err != nil {
		return err
	}
	if claimed {
		if p, err := loadPromo(ctx, s.DB, userID); err != nil || p != nil {
			if err != nil {
				return err
			}
			return reply(w, 200, map[string]any{"promo": p, "existing": true})
		}
		return httpx.Fail(409, "promo_already_claimed")
	}
	percent := promoPercent(b.Score)
	for attempt := 0; ; attempt++ {
		code, err := newPromoCode()
		if err != nil {
			return err
		}
		var p *promo
		var inserted bool
		err = s.DB.Tx(ctx, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `INSERT INTO promo_codes (user_id, code, percent, story) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
				userID, code, percent, b.Story)
			if err != nil {
				return err
			}
			if inserted = tag.RowsAffected() == 1; inserted {
				gid, err := s.createOfferCode(ctx, code, percent, 1)
				if err != nil {
					s.Log.Error("gumroad offer code", "err", err)
					return httpx.Fail(502, "promo_unavailable")
				}
				if gid != "" {
					if _, err := tx.Exec(ctx, `UPDATE promo_codes SET gumroad_id = $2 WHERE code = $1`, code, gid); err != nil {
						return err
					}
				}
			}
			p, err = loadPromo(ctx, tx, userID)
			return err
		})
		if err != nil {
			return err
		}
		if p != nil {
			return reply(w, 200, map[string]any{"promo": p, "existing": !inserted})
		}
		if claimed, err := s.hasClaimed(ctx, userID); err != nil || claimed {
			if err != nil {
				return err
			}
			return httpx.Fail(409, "promo_already_claimed")
		}
		if attempt >= 5 {
			return errors.New("promo code collision")
		}
	}
}

func (s *Server) createOfferCode(ctx context.Context, code string, percent, maxUses int) (string, error) {
	token := s.Config.GumroadToken
	if token == "" {
		s.Log.Warn("GUMROAD_ACCESS_TOKEN is not set: promo code saved without a Gumroad offer code", "code", code)
		return "", nil
	}
	product := s.Config.GumroadProdID
	if product == "" {
		product = s.Config.GumroadProduct
	}
	form := url.Values{
		"access_token":       {token},
		"name":               {code},
		"amount_off":         {strconv.Itoa(percent)},
		"offer_type":         {"percent"},
		"max_purchase_count": {strconv.Itoa(maxUses)},
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, gumroadAPI+"/products/"+url.PathEscape(product)+"/offer_codes", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 64*1024))
	var out struct {
		Success   bool   `json:"success"`
		Message   string `json:"message"`
		OfferCode struct {
			ID string `json:"id"`
		} `json:"offer_code"`
	}
	if err := json.Unmarshal(body, &out); err != nil || !out.Success {
		return "", fmt.Errorf("gumroad %d: %s %s", res.StatusCode, out.Message, strings.TrimSpace(string(body[:min(len(body), 200)])))
	}
	return out.OfferCode.ID, nil
}

func markPromoUsed(ctx context.Context, tx pgx.Tx, offerCode, saleID string, emails ...string) error {
	offerCode = strings.ToUpper(strings.TrimSpace(offerCode))
	if offerCode == "" {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE promo_holds SET used_at = now() WHERE code = $1 AND used_at IS NULL
		AND user_id IN (SELECT id FROM users WHERE lower(email) = ANY($2))`, offerCode, emails); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE promo_codes SET uses = uses + 1, sale_id = $2,
		used_at = CASE WHEN uses + 1 >= max_uses THEN now() ELSE used_at END
		WHERE code = $1 AND revoked_at IS NULL AND uses < max_uses`, offerCode, saleID)
	return err
}

func (s *Server) SyncOfferCodes(ctx context.Context) error {
	return s.syncOfferCodes(ctx, "")
}

func (s *Server) syncOfferCodes(ctx context.Context, userID string) error {
	if s.Config.GumroadToken == "" {
		return nil
	}
	rows, err := s.DB.Query(ctx, `SELECT code, percent, max_uses - uses FROM promo_codes
		WHERE gumroad_id IS NULL AND revoked_at IS NULL AND uses < max_uses AND ($1 = '' OR user_id::text = $1) ORDER BY created_at LIMIT 50`, userID)
	if err != nil {
		return err
	}
	type pending struct {
		code          string
		percent, left int
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (pending, error) {
		var p pending
		return p, r.Scan(&p.code, &p.percent, &p.left)
	})
	if err != nil {
		return err
	}
	for _, p := range list {
		gid, err := s.createOfferCode(ctx, p.code, p.percent, p.left)
		if err != nil {
			s.Log.Error("gumroad offer code sync", "code", p.code, "error", err)
			continue
		}
		if _, err := s.DB.Exec(ctx, `UPDATE promo_codes SET gumroad_id = $2 WHERE code = $1 AND gumroad_id IS NULL`, p.code, gid); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) hasClaimed(ctx context.Context, userID string) (bool, error) {
	var claimed bool
	err := s.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM promo_codes WHERE user_id = $1)`, userID).Scan(&claimed)
	return claimed, err
}

func (s *Server) revokePromo(ctx context.Context, code string, gid *string) error {
	if gid != nil && *gid != "" {
		if err := s.deleteOfferCode(ctx, *gid); err != nil {
			s.Log.Error("gumroad delete offer code", "code", code, "err", err)
			return httpx.Fail(502, "promo_unavailable")
		}
	}
	_, err := s.DB.Exec(ctx, `UPDATE promo_codes SET revoked_at = now(), gumroad_id = NULL WHERE code = $1 AND revoked_at IS NULL`, code)
	return err
}

func (s *Server) declinePromo(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var code string
	var gid *string
	err := s.DB.QueryRow(ctx, `SELECT code, gumroad_id FROM promo_codes WHERE user_id = $1 AND revoked_at IS NULL AND used_at IS NULL`, me(r)).Scan(&code, &gid)
	if errors.Is(err, pgx.ErrNoRows) {
		tag, err := s.DB.Exec(ctx, `DELETE FROM promo_holds WHERE user_id = $1 AND used_at IS NULL`, me(r))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return httpx.ErrNotFound
		}
		return ok(w)
	}
	if err != nil {
		return err
	}
	if err := s.revokePromo(ctx, code, gid); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) activatePromo(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		Code string `json:"code"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	code := strings.ToUpper(strings.TrimSpace(b.Code))
	if !customCode.MatchString(code) {
		return httpx.Fail(404, "promo_invalid")
	}
	ctx := r.Context()
	userID := me(r)
	var owner *string
	err := s.DB.QueryRow(ctx, `SELECT user_id::text FROM promo_codes WHERE code = $1 AND revoked_at IS NULL AND uses < max_uses`, code).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.Fail(404, "promo_invalid")
	}
	if err != nil {
		return err
	}
	if owner != nil && *owner != userID {
		return httpx.Fail(404, "promo_invalid")
	}
	if owner == nil {
		var busy bool
		if err := s.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM promo_codes WHERE user_id = $1 AND revoked_at IS NULL AND used_at IS NULL)
			OR EXISTS (SELECT 1 FROM promo_holds WHERE user_id = $1 AND used_at IS NOT NULL AND code = $2)`, userID, code).Scan(&busy); err != nil {
			return err
		}
		if busy {
			return httpx.Fail(409, "promo_user_has")
		}
		if _, err := s.DB.Exec(ctx, `INSERT INTO promo_holds (user_id, code) VALUES ($1, $2)
			ON CONFLICT (user_id) DO UPDATE SET code = EXCLUDED.code, created_at = now(), used_at = NULL`, userID, code); err != nil {
			return err
		}
	}
	p, err := loadPromo(ctx, s.DB, userID)
	if err != nil {
		return err
	}
	if p == nil {
		return httpx.Fail(404, "promo_invalid")
	}
	return reply(w, 200, map[string]any{"promo": p})
}

func (s *Server) checkPromo(w http.ResponseWriter, r *http.Request) error {
	code := strings.ToUpper(strings.TrimSpace(r.PathValue("code")))
	w.Header().Set("Cache-Control", "no-store")
	if !customCode.MatchString(code) {
		return reply(w, 200, map[string]any{"valid": false})
	}
	var percent int
	var plan string
	err := s.DB.QueryRow(r.Context(), `SELECT percent, plan FROM promo_codes WHERE code = $1 AND revoked_at IS NULL AND uses < max_uses`, code).Scan(&percent, &plan)
	if errors.Is(err, pgx.ErrNoRows) {
		return reply(w, 200, map[string]any{"valid": false})
	}
	if err != nil {
		return err
	}
	return reply(w, 200, map[string]any{"valid": true, "code": code, "percent": percent, "plan": plan})
}
