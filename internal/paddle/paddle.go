package paddle

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Client struct {
	key     string
	base    string
	Sandbox bool
	http    *http.Client
}

func New(key string) *Client {
	sandbox := strings.HasPrefix(key, "pdl_sdbx_")
	base := "https://api.paddle.com"
	if sandbox {
		base = "https://sandbox-api.paddle.com"
	}
	return &Client{key: key, base: base, Sandbox: sandbox, http: &http.Client{Timeout: 20 * time.Second}}
}

func (c *Client) Env() string {
	if c.Sandbox {
		return "sandbox"
	}
	return "live"
}

type APIError struct {
	Status int
	Code   string
	Detail string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("paddle %d %s: %s", e.Status, e.Code, e.Detail)
}

func IsCode(err error, code string) bool {
	var e *APIError
	return errors.As(err, &e) && e.Code == code
}

type envelope struct {
	Data json.RawMessage `json:"data"`
	Meta struct {
		Pagination struct {
			Next    string `json:"next"`
			HasMore bool   `json:"has_more"`
		} `json:"pagination"`
	} `json:"meta"`
	Error *struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
	} `json:"error"`
}

func (c *Client) raw(ctx context.Context, method, target string, body any) (*envelope, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	if !strings.HasPrefix(target, "https://") {
		target = c.base + target
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	var env envelope
	if len(data) > 0 {
		if err := json.Unmarshal(data, &env); err != nil {
			return nil, fmt.Errorf("paddle %d: bad response", res.StatusCode)
		}
	}
	if res.StatusCode >= 300 {
		e := &APIError{Status: res.StatusCode}
		if env.Error != nil {
			e.Code, e.Detail = env.Error.Code, env.Error.Detail
		}
		return nil, e
	}
	return &env, nil
}

func (c *Client) Do(ctx context.Context, method, path string, body, out any) error {
	env, err := c.raw(ctx, method, path, body)
	if err != nil {
		return err
	}
	if out == nil || len(env.Data) == 0 {
		return nil
	}
	return json.Unmarshal(env.Data, out)
}

func List[T any](ctx context.Context, c *Client, path string, q url.Values) ([]T, error) {
	if q == nil {
		q = url.Values{}
	}
	q.Set("per_page", "200")
	target := path + "?" + q.Encode()
	var out []T
	for page := 0; page < 50; page++ {
		env, err := c.raw(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, err
		}
		var items []T
		if err := json.Unmarshal(env.Data, &items); err != nil {
			return nil, err
		}
		out = append(out, items...)
		if !env.Meta.Pagination.HasMore || env.Meta.Pagination.Next == "" {
			return out, nil
		}
		target = env.Meta.Pagination.Next
	}
	return out, nil
}

type Money struct {
	Amount       string `json:"amount"`
	CurrencyCode string `json:"currency_code"`
}

func (m Money) Minor() int64 {
	n, _ := strconv.ParseInt(m.Amount, 10, 64)
	return n
}

type Override struct {
	CountryCodes []string `json:"country_codes"`
	UnitPrice    Money    `json:"unit_price"`
}

type Cycle struct {
	Interval  string `json:"interval"`
	Frequency int    `json:"frequency"`
}

type Quantity struct {
	Minimum int `json:"minimum"`
	Maximum int `json:"maximum"`
}

type Data map[string]any

func (d Data) Str(key string) string {
	v, _ := d[key].(string)
	return v
}

type Product struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Status     string `json:"status"`
	CustomData Data   `json:"custom_data"`
}

type Price struct {
	ID                 string     `json:"id"`
	ProductID          string     `json:"product_id"`
	Status             string     `json:"status"`
	Description        string     `json:"description"`
	Name               string     `json:"name"`
	BillingCycle       *Cycle     `json:"billing_cycle"`
	UnitPrice          Money      `json:"unit_price"`
	UnitPriceOverrides []Override `json:"unit_price_overrides"`
	Quantity           *Quantity  `json:"quantity"`
	CustomData         Data       `json:"custom_data"`
}

func (p Price) Override(country string) (Money, bool) {
	for _, o := range p.UnitPriceOverrides {
		for _, c := range o.CountryCodes {
			if c == country {
				return o.UnitPrice, true
			}
		}
	}
	return Money{}, false
}

type Period struct {
	StartsAt time.Time `json:"starts_at"`
	EndsAt   time.Time `json:"ends_at"`
}

type ScheduledChange struct {
	Action      string    `json:"action"`
	EffectiveAt time.Time `json:"effective_at"`
}

type Item struct {
	Quantity int   `json:"quantity"`
	Price    Price `json:"price"`
}

type Subscription struct {
	ID                   string           `json:"id"`
	Status               string           `json:"status"`
	CustomerID           string           `json:"customer_id"`
	CurrencyCode         string           `json:"currency_code"`
	CustomData           Data             `json:"custom_data"`
	CurrentBillingPeriod *Period          `json:"current_billing_period"`
	NextBilledAt         *time.Time       `json:"next_billed_at"`
	ScheduledChange      *ScheduledChange `json:"scheduled_change"`
	CanceledAt           *time.Time       `json:"canceled_at"`
	PausedAt             *time.Time       `json:"paused_at"`
	UpdatedAt            time.Time        `json:"updated_at"`
	Items                []Item           `json:"items"`
}

type Totals struct {
	Subtotal     string `json:"subtotal"`
	Discount     string `json:"discount"`
	Tax          string `json:"tax"`
	Total        string `json:"total"`
	GrandTotal   string `json:"grand_total"`
	CurrencyCode string `json:"currency_code"`
}

type Transaction struct {
	ID             string  `json:"id"`
	Status         string  `json:"status"`
	CustomerID     string  `json:"customer_id"`
	SubscriptionID string  `json:"subscription_id"`
	Origin         string  `json:"origin"`
	CurrencyCode   string  `json:"currency_code"`
	DiscountID     string  `json:"discount_id"`
	CustomData     Data    `json:"custom_data"`
	BillingPeriod  *Period `json:"billing_period"`
	Items          []Item  `json:"items"`
	Details        struct {
		Totals Totals `json:"totals"`
	} `json:"details"`
	Checkout *struct {
		URL string `json:"url"`
	} `json:"checkout"`
}

type Customer struct {
	ID    string `json:"id"`
	Email string `json:"email"`
}

type Adjustment struct {
	ID             string `json:"id"`
	Action         string `json:"action"`
	Type           string `json:"type"`
	Status         string `json:"status"`
	TransactionID  string `json:"transaction_id"`
	SubscriptionID string `json:"subscription_id"`
}

type Event struct {
	EventID    string          `json:"event_id"`
	EventType  string          `json:"event_type"`
	OccurredAt time.Time       `json:"occurred_at"`
	Data       json.RawMessage `json:"data"`
}

var ErrSignature = errors.New("invalid paddle signature")

func Verify(secret, header string, body []byte, now time.Time, tolerance time.Duration) error {
	if secret == "" || header == "" {
		return ErrSignature
	}
	var ts string
	var sigs []string
	for _, part := range strings.Split(header, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch k {
		case "ts":
			ts = v
		case "h1":
			sigs = append(sigs, v)
		}
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || len(sigs) == 0 {
		return ErrSignature
	}
	at := time.Unix(sec, 0)
	if d := now.Sub(at); d > tolerance || d < -tolerance {
		return ErrSignature
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + ":"))
	mac.Write(body)
	want := mac.Sum(nil)
	for _, s := range sigs {
		got, err := hex.DecodeString(s)
		if err == nil && hmac.Equal(got, want) {
			return nil
		}
	}
	return ErrSignature
}

func Sign(secret string, body []byte, at time.Time) string {
	ts := strconv.FormatInt(at.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + ":"))
	mac.Write(body)
	return "ts=" + ts + ";h1=" + hex.EncodeToString(mac.Sum(nil))
}
