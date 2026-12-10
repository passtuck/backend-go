package status

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	GlobalpingURL    = "https://api.globalping.io/v1"
	regionsInterval  = 15 * time.Minute
	regionsPollEvery = 2 * time.Second
	regionsPollLimit = 60 * time.Second
	probesPerCountry = 2
	externalTimeout  = 20 * time.Second
	regionsJob       = "regions"
	ReasonReachable  = "reachable"
	ReasonPartial    = "partial"
	ReasonTLS        = "tls"
	ReasonDNS        = "dns"
	ReasonTimeout    = "timeout"
	ReasonRefused    = "refused"
	ReasonError      = "error"
	ReasonNoProbes   = "no_probes"
	jobSchedulerTick = time.Minute
)

var RegionCountries = []string{"UA", "PL", "DE", "NL", "GB", "US"}

func regionLocations() []map[string]any {
	locations := make([]map[string]any, 0, len(RegionCountries))
	for _, country := range RegionCountries {
		locations = append(locations, map[string]any{"country": country, "limit": probesPerCountry})
	}
	return locations
}

type Regions struct {
	pool       *pgxpool.Pool
	targets    []string
	token      string
	globalping string
	client     *http.Client
	log        *slog.Logger
}

func NewRegions(pool *pgxpool.Pool, targets []string, token string, log *slog.Logger) *Regions {
	return &Regions{pool: pool, targets: targets, token: token, globalping: GlobalpingURL, client: &http.Client{Timeout: externalTimeout}, log: log}
}

func (r *Regions) Targets() []string { return r.targets }

func ParseTargets(raw ...string) []string {
	var targets []string
	seen := map[string]bool{}
	for _, chunk := range raw {
		for _, part := range strings.Split(chunk, ",") {
			host := strings.TrimSpace(part)
			host = strings.TrimPrefix(strings.TrimPrefix(host, "https://"), "http://")
			host = strings.ToLower(strings.TrimRight(strings.SplitN(host, "/", 2)[0], "."))
			if host == "" || seen[host] || strings.Contains(host, ":") || !strings.Contains(host, ".") || strings.HasSuffix(host, ".localhost") {
				continue
			}
			seen[host] = true
			targets = append(targets, host)
		}
	}
	return targets
}

func (r *Regions) Schedule(ctx context.Context) {
	if len(r.targets) == 0 {
		return
	}
	go func() {
		ticker := time.NewTicker(jobSchedulerTick)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if r.claim(ctx, regionsJob, regionsInterval) {
					r.runRegions(ctx)
				}
			}
		}
	}()
}

const claimJobSQL = `
INSERT INTO status_jobs (name, ran_at) VALUES ($1, now())
ON CONFLICT (name) DO UPDATE SET ran_at = now()
 WHERE status_jobs.ran_at < now() - make_interval(secs => $2)
RETURNING name`

func (r *Regions) claim(ctx context.Context, job string, every time.Duration) bool {
	var name string
	err := r.pool.QueryRow(ctx, claimJobSQL, job, every.Seconds()-5).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return false
	}
	if err != nil {
		r.log.Warn("claim status job", "job", job, "error", err)
		return false
	}
	return true
}

type CountryResult struct {
	Country   string
	State     string
	Reason    string
	Probes    int
	Succeeded int
	Failed    int
	Networks  int
}

type probeOutcome struct {
	Country string
	Network string
	OK      bool
	Reason  string
}

func ClassifyFailure(raw string) string {
	text := strings.ToLower(raw)
	switch {
	case strings.Contains(text, "tls"):
		return ReasonTLS
	case strings.Contains(text, "enotfound"), strings.Contains(text, "eai_again"), strings.Contains(text, "dns"):
		return ReasonDNS
	case strings.Contains(text, "econnrefused"), strings.Contains(text, "econnreset"):
		return ReasonRefused
	case strings.Contains(text, "timed out"), strings.Contains(text, "timeout"):
		return ReasonTimeout
	}
	return ReasonError
}

func Summarize(countries []string, outcomes []probeOutcome) []CountryResult {
	byCountry := map[string][]probeOutcome{}
	for _, o := range outcomes {
		byCountry[o.Country] = append(byCountry[o.Country], o)
	}

	results := make([]CountryResult, 0, len(countries))
	for _, country := range countries {
		list := byCountry[country]
		res := CountryResult{Country: country, Probes: len(list)}
		networks := map[string]bool{}
		reasons := map[string]int{}
		for _, o := range list {
			networks[o.Network] = true
			if o.OK {
				res.Succeeded++
			} else {
				res.Failed++
				reasons[o.Reason]++
			}
		}
		res.Networks = len(networks)

		switch {
		case res.Probes == 0:
			res.State, res.Reason = NoData, ReasonNoProbes
		case res.Failed == 0:
			res.State, res.Reason = Operational, ReasonReachable
		case res.Succeeded > 0:
			res.State, res.Reason = Degraded, ReasonPartial
		default:
			res.State, res.Reason = Outage, dominant(reasons)
		}
		results = append(results, res)
	}
	return results
}

func dominant(reasons map[string]int) string {
	best, count := ReasonError, 0
	for _, reason := range []string{ReasonTLS, ReasonDNS, ReasonRefused, ReasonTimeout, ReasonError} {
		if reasons[reason] > count {
			best, count = reason, reasons[reason]
		}
	}
	return best
}

type measurementRequest struct {
	Type               string           `json:"type"`
	Target             string           `json:"target"`
	Locations          []map[string]any `json:"locations"`
	MeasurementOptions map[string]any   `json:"measurementOptions"`
}

type measurementResponse struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Results []struct {
		Probe struct {
			Country string `json:"country"`
			Network string `json:"network"`
			ASN     int    `json:"asn"`
		} `json:"probe"`
		Result struct {
			Status     string `json:"status"`
			StatusCode *int   `json:"statusCode"`
			RawOutput  string `json:"rawOutput"`
		} `json:"result"`
	} `json:"results"`
}

func (r *Regions) request(ctx context.Context, method, endpoint string, body any, out any) error {
	payload := bytes.NewReader(nil)
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, payload)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if r.token != "" && strings.HasPrefix(endpoint, r.globalping) {
		req.Header.Set("Authorization", "Bearer "+r.token)
	}

	resp, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s: status %d", method, endpoint, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (r *Regions) measure(ctx context.Context, target string) ([]probeOutcome, error) {
	var created measurementResponse
	err := r.request(ctx, http.MethodPost, r.globalping+"/measurements", measurementRequest{
		Type:      "http",
		Target:    target,
		Locations: regionLocations(),
		MeasurementOptions: map[string]any{
			"protocol": "HTTPS",
			"request":  map[string]any{"method": "HEAD", "path": "/"},
		},
	}, &created)
	if err != nil {
		return nil, err
	}

	deadline := time.Now().Add(regionsPollLimit)
	var result measurementResponse
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(regionsPollEvery):
		}
		if err := r.request(ctx, http.MethodGet, r.globalping+"/measurements/"+url.PathEscape(created.ID), nil, &result); err != nil {
			return nil, err
		}
		if result.Status != "in-progress" || time.Now().After(deadline) {
			break
		}
	}

	outcomes := make([]probeOutcome, 0, len(result.Results))
	for _, item := range result.Results {
		network := item.Probe.Network
		if network == "" {
			network = fmt.Sprint(item.Probe.ASN)
		}
		ok := item.Result.Status == "finished" && item.Result.StatusCode != nil && *item.Result.StatusCode < 500
		outcome := probeOutcome{Country: strings.ToUpper(item.Probe.Country), Network: network, OK: ok}
		if !ok {
			if item.Result.StatusCode != nil {
				outcome.Reason = ReasonError
			} else {
				outcome.Reason = ClassifyFailure(item.Result.RawOutput)
			}
		}
		outcomes = append(outcomes, outcome)
	}
	return outcomes, nil
}

const upsertRegionSQL = `
INSERT INTO status_regions (target, country, state, reason, probes, succeeded, failed, networks, checked_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
ON CONFLICT (target, country) DO UPDATE SET
  state = excluded.state, reason = excluded.reason, probes = excluded.probes,
  succeeded = excluded.succeeded, failed = excluded.failed, networks = excluded.networks,
  checked_at = excluded.checked_at`

func (r *Regions) runRegions(ctx context.Context) {
	for _, target := range r.targets {
		runCtx, cancel := context.WithTimeout(ctx, regionsPollLimit+externalTimeout)
		outcomes, err := r.measure(runCtx, target)
		cancel()
		if err != nil {
			r.log.Info("regional availability check failed", "target", target, "error", err)
			continue
		}

		batch := &pgx.Batch{}
		for _, res := range Summarize(RegionCountries, outcomes) {
			batch.Queue(upsertRegionSQL, target, res.Country, res.State, res.Reason, res.Probes, res.Succeeded, res.Failed, res.Networks)
		}
		writeCtx, cancelWrite := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
		if err := r.pool.SendBatch(writeCtx, batch).Close(); err != nil {
			r.log.Warn("record regional availability", "target", target, "error", err)
		}
		cancelWrite()
	}
}
