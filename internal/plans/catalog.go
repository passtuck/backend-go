package plans

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/passtuck/backend-go/internal/database"
)

type Discount struct {
	Percent   int        `json:"percent"`
	Label     string     `json:"label"`
	Until     *time.Time `json:"until"`
	OfferCode string     `json:"offerCode"`
}

type Tier struct {
	Name       string   `json:"name"`
	Note       string   `json:"note"`
	Month      int      `json:"month"`
	Year       int      `json:"year"`
	GiftMonths int      `json:"giftMonths"`
	SeatPrice  int      `json:"seatPrice"`
	Support    string   `json:"support"`
	Featured   bool     `json:"featured"`
	Limits     Limits   `json:"limits"`
	Discount   Discount `json:"discount"`
}

type Catalog struct {
	Free    Tier    `json:"free"`
	Pro     Tier    `json:"pro"`
	Agency  Tier    `json:"agency"`
	UsdRate float64 `json:"usdRate"`
}

const DefaultUsdRate = 45

var Default = Catalog{
	UsdRate: DefaultUsdRate,
	Free: Tier{Name: "Безкоштовний", Note: "Для невеликих команд і фрилансерів. Усі функції, без картки.", Support: "протягом 24 годин",
		Limits: Limits{Members: 10, LogDays: 15, RequestsPerMonth: 10, TeamsPerUser: 1, TotpItems: 10}},
	Pro: Tier{Name: "Про", Note: "Для студій, що ростуть. Одна ціна на всю команду.", Month: 290, Year: 2900, GiftMonths: 2, SeatPrice: 29, Support: "протягом 24 годин", Featured: true,
		Limits: Limits{Members: 25, LogDays: 365, TeamsPerUser: 5}},
	Agency: Tier{Name: "Агенція", Note: "Для великих агенцій: без обмежень і з повною історією.", Month: 990, Year: 9900, GiftMonths: 2, Support: "24 години + допомога з переїздом"},
}

var ErrInvalid = errors.New("invalid plan catalog")

var current atomic.Pointer[Catalog]

func init() { c := Default; current.Store(&c) }

func Current() Catalog { return *current.Load() }

func (c Catalog) Tier(plan string) Tier {
	switch plan {
	case Pro:
		return c.Pro
	case Agency:
		return c.Agency
	default:
		return c.Free
	}
}

func (c *Catalog) Normalize() error {
	for _, t := range []*Tier{&c.Free, &c.Pro, &c.Agency} {
		t.Name, t.Note, t.Support = strings.TrimSpace(t.Name), strings.TrimSpace(t.Note), strings.TrimSpace(t.Support)
		d := &t.Discount
		d.Label, d.OfferCode = strings.TrimSpace(d.Label), strings.TrimSpace(d.OfferCode)
		l := t.Limits
		bad := t.Name == "" || len([]rune(t.Name)) > 40 || len([]rune(t.Note)) > 300 || len([]rune(t.Support)) > 120 ||
			t.Month < 0 || t.Year < 0 || t.GiftMonths < 0 || t.GiftMonths > 11 || t.SeatPrice < 0 || t.Month > 1_000_000 || t.Year > 10_000_000 || t.SeatPrice > 100_000 ||
			l.Members < 0 || l.LogDays < 0 || l.RequestsPerMonth < 0 || l.TeamsPerUser < 0 || l.TotpItems < 0 || l.TotpItems > 1_000_000 ||
			l.Members > 100_000 || l.LogDays > 36_500 || l.RequestsPerMonth > 1_000_000 || l.TeamsPerUser > 1000 ||
			d.Percent < 0 || d.Percent > 95 || len([]rune(d.Label)) > 60 || len(d.OfferCode) > 64 || strings.ContainsAny(d.OfferCode, "/?#& ")
		if bad {
			return ErrInvalid
		}
		t.Year = t.Month * (12 - t.GiftMonths)
	}
	if c.UsdRate == 0 {
		c.UsdRate = DefaultUsdRate
	}
	if c.UsdRate < 1 || c.UsdRate > 10_000 {
		return ErrInvalid
	}
	c.Free.Month, c.Free.Year, c.Free.GiftMonths, c.Free.SeatPrice, c.Free.Discount = 0, 0, 0, 0, Discount{}
	return nil
}

func Load(ctx context.Context, q database.Querier) error {
	var raw []byte
	err := q.QueryRow(ctx, `SELECT config FROM plan_catalog WHERE id`).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		c := Default
		current.Store(&c)
		return nil
	}
	if err != nil {
		return err
	}
	c := Default
	if err := json.Unmarshal(raw, &c); err != nil {
		return err
	}
	c.inferGiftMonths()
	current.Store(&c)
	return nil
}

func (c *Catalog) inferGiftMonths() {
	for _, t := range []*Tier{&c.Pro, &c.Agency} {
		if t.GiftMonths == 0 && t.Month > 0 && t.Year > 0 && t.Year < t.Month*12 {
			t.GiftMonths = min(11, max(0, int(math.Round(12-float64(t.Year)/float64(t.Month)))))
		}
	}
}

func Save(ctx context.Context, q database.Querier, c Catalog) error {
	if err := c.Normalize(); err != nil {
		return err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if _, err := q.Exec(ctx, `INSERT INTO plan_catalog (id, config, updated_at) VALUES (true, $1, now())
		ON CONFLICT (id) DO UPDATE SET config = EXCLUDED.config, updated_at = now()`, raw); err != nil {
		return err
	}
	current.Store(&c)
	return nil
}

func (c Catalog) Active(now time.Time) Catalog {
	for _, t := range []*Tier{&c.Free, &c.Pro, &c.Agency} {
		if t.Discount.Percent == 0 || (t.Discount.Until != nil && !t.Discount.Until.After(now)) {
			t.Discount = Discount{}
		}
	}
	return c
}
