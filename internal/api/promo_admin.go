package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/passtuck/backend-go/internal/httpx"
)

var customCode = regexp.MustCompile(`^[A-Z0-9][A-Z0-9-]{2,30}[A-Z0-9]$`)

type adminPromo struct {
	Code      string      `json:"code"`
	Percent   int         `json:"percent"`
	Source    string      `json:"source"`
	Plan      string      `json:"plan"`
	Revoked   bool        `json:"revoked"`
	Story     string      `json:"story"`
	Note      string      `json:"note"`
	MaxUses   int         `json:"maxUses"`
	Uses      int         `json:"uses"`
	Email     *string     `json:"email"`
	CreatedBy string      `json:"createdBy"`
	Gumroad   bool        `json:"gumroad"`
	CreatedAt httpx.Time  `json:"createdAt"`
	UsedAt    *httpx.Time `json:"usedAt"`
}

func (s *Server) adminPromos(w http.ResponseWriter, r *http.Request) error {
	rows, err := s.DB.Query(r.Context(), `
		SELECT p.code, p.percent, p.source, p.plan, p.revoked_at IS NOT NULL, p.story, p.note, p.max_uses, p.uses, u.email, p.created_by, p.gumroad_id IS NOT NULL, p.created_at, p.used_at
		FROM promo_codes p LEFT JOIN users u ON u.id = p.user_id
		ORDER BY p.created_at DESC LIMIT 500`)
	if err != nil {
		return err
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (adminPromo, error) {
		var p adminPromo
		var created time.Time
		var used *time.Time
		if err := row.Scan(&p.Code, &p.Percent, &p.Source, &p.Plan, &p.Revoked, &p.Story, &p.Note, &p.MaxUses, &p.Uses, &p.Email, &p.CreatedBy, &p.Gumroad, &created, &used); err != nil {
			return p, err
		}
		p.CreatedAt = httpx.TimeOf(created)
		if used != nil {
			t := httpx.TimeOf(*used)
			p.UsedAt = &t
		}
		return p, nil
	})
	if err != nil {
		return err
	}
	var stats struct {
		Story, Root, Used int
	}
	for _, p := range list {
		if p.Source == "root" {
			stats.Root++
		} else {
			stats.Story++
		}
		if p.Uses > 0 {
			stats.Used++
		}
	}
	return reply(w, 200, map[string]any{
		"promos":     list,
		"stats":      map[string]int{"story": stats.Story, "root": stats.Root, "used": stats.Used},
		"gumroadApi": s.Config.GumroadToken != "",
	})
}

func (s *Server) adminCreatePromo(w http.ResponseWriter, r *http.Request) error {
	var b struct {
		Code    string `json:"code"`
		Percent int    `json:"percent"`
		MaxUses int    `json:"maxUses"`
		Note    string `json:"note"`
		Plan    string `json:"plan"`
		Email   string `json:"email"`
	}
	if err := decode(r, &b); err != nil {
		return err
	}
	b.Code = strings.ToUpper(strings.TrimSpace(b.Code))
	b.Note = strings.TrimSpace(b.Note)
	b.Email = strings.ToLower(strings.TrimSpace(b.Email))
	if b.Email != "" {
		b.MaxUses = 1
	}
	if err := httpx.Require(b.Percent >= 1 && b.Percent <= 100 && b.MaxUses >= 1 && b.MaxUses <= 100000 &&
		len(b.Note) <= 200 && (b.Plan == "" || b.Plan == "pro" || b.Plan == "agency") && (b.Code == "" || customCode.MatchString(b.Code))); err != nil {
		return err
	}
	a, err := s.rootAccess(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	var userID *string
	if b.Email != "" {
		var id string
		err := s.DB.QueryRow(ctx, `SELECT id::text FROM users WHERE lower(email) = $1`, b.Email).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.Fail(404, "user_not_found")
		}
		if err != nil {
			return err
		}
		var active bool
		if err := s.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM promo_codes WHERE user_id = $1 AND revoked_at IS NULL)`, id).Scan(&active); err != nil {
			return err
		}
		if active {
			return httpx.Fail(409, "promo_user_has")
		}
		if _, err := s.DB.Exec(ctx, `UPDATE promo_codes SET user_id = NULL WHERE user_id = $1 AND revoked_at IS NOT NULL`, id); err != nil {
			return err
		}
		userID = &id
	}
	code := b.Code
	for attempt := 0; ; attempt++ {
		if b.Code == "" {
			if code, err = newPromoCode(); err != nil {
				return err
			}
		}
		_, err = s.DB.Exec(ctx, `INSERT INTO promo_codes (code, percent, source, note, max_uses, created_by, plan, user_id) VALUES ($1, $2, 'root', $3, $4, $5, $6, $7)`,
			code, b.Percent, b.Note, b.MaxUses, a.email, b.Plan, userID)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			if b.Code != "" {
				return httpx.Fail(409, "promo_exists")
			}
			if attempt < 5 {
				continue
			}
		}
		if err != nil {
			return err
		}
		break
	}
	gid, err := s.createOfferCode(ctx, code, b.Percent, b.MaxUses)
	if err != nil {
		s.Log.Error("gumroad offer code", "err", err)
		_, _ = s.DB.Exec(context.WithoutCancel(ctx), `DELETE FROM promo_codes WHERE code = $1`, code)
		if strings.Contains(err.Error(), "$0.99") {
			return httpx.Fail(422, "promo_percent_gumroad")
		}
		return httpx.Fail(502, "promo_unavailable")
	}
	if gid != "" {
		if _, err := s.DB.Exec(ctx, `UPDATE promo_codes SET gumroad_id = $2 WHERE code = $1`, code, gid); err != nil {
			return err
		}
	}
	return reply(w, 200, map[string]any{"code": code})
}

func (s *Server) adminDeletePromo(w http.ResponseWriter, r *http.Request) error {
	code := strings.ToUpper(strings.TrimSpace(r.PathValue("code")))
	if !customCode.MatchString(code) {
		return httpx.ErrNotFound
	}
	ctx := r.Context()
	var gid *string
	var owned, revoked bool
	err := s.DB.QueryRow(ctx, `SELECT gumroad_id, user_id IS NOT NULL, revoked_at IS NOT NULL FROM promo_codes WHERE code = $1`, code).Scan(&gid, &owned, &revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.ErrNotFound
	}
	if err != nil {
		return err
	}
	if owned && !revoked {
		if err := s.revokePromo(ctx, code, gid); err != nil {
			return err
		}
		return ok(w)
	}
	if gid != nil && *gid != "" {
		if err := s.deleteOfferCode(ctx, *gid); err != nil {
			s.Log.Error("gumroad delete offer code", "err", err)
			return httpx.Fail(502, "promo_unavailable")
		}
	}
	if owned {
		return ok(w)
	}
	if _, err := s.DB.Exec(ctx, `DELETE FROM promo_codes WHERE code = $1`, code); err != nil {
		return err
	}
	return ok(w)
}

func (s *Server) deleteOfferCode(ctx context.Context, id string) error {
	if s.Config.GumroadToken == "" {
		return nil
	}
	product := s.Config.GumroadProdID
	if product == "" {
		product = s.Config.GumroadProduct
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	u := gumroadAPI + "/products/" + url.PathEscape(product) + "/offer_codes/" + url.PathEscape(id) + "?" + url.Values{"access_token": {s.Config.GumroadToken}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u, nil)
	if err != nil {
		return err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode != http.StatusNotFound {
		return errors.New("gumroad delete: " + res.Status)
	}
	return nil
}
