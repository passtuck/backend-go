package status

import (
	"context"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/passtuck/backend-go/internal/httpx"
)

const (
	historyDays      = 90
	latencyWindow    = 24 * time.Hour
	recentIncidents  = 5
	staleAfter       = 3 * time.Minute
	regionsStale     = 3 * regionsInterval
	reportCacheTTL   = 30 * time.Second
	reportTimeout    = 10 * time.Second
	missingTolerance = 5
	selfComponent    = "api"
	dayLayout        = "2006-01-02"
	zoneName         = "Europe/Kyiv"
)

var zone = func() *time.Location {
	loc, err := time.LoadLocation(zoneName)
	if err != nil {
		return time.FixedZone("EET", 2*60*60)
	}
	return loc
}()

var ErrUnavailable = httpx.Fail(http.StatusServiceUnavailable, "status_unavailable")

type DayCounts struct {
	OK       int
	Degraded int
	Failed   int
}

func (d DayCounts) Total() int { return d.OK + d.Degraded + d.Failed }

func (d DayCounts) add(other DayCounts) DayCounts {
	return DayCounts{OK: d.OK + other.OK, Degraded: d.Degraded + other.Degraded, Failed: d.Failed + other.Failed}
}

type DayReport struct {
	State     string   `json:"state"`
	Uptime    *float64 `json:"uptime,omitempty"`
	Incidents []int64  `json:"incidents,omitempty"`
	Pending   bool     `json:"pending,omitempty"`
}

type ComponentReport struct {
	ID        string      `json:"id"`
	State     string      `json:"state"`
	LatencyMs *int        `json:"latencyMs"`
	CheckedAt *time.Time  `json:"checkedAt"`
	Uptime    *float64    `json:"uptime"`
	History   []DayReport `json:"history"`
}

type GroupReport struct {
	ID         string            `json:"id"`
	State      string            `json:"state"`
	Uptime     *float64          `json:"uptime"`
	History    []DayReport       `json:"history"`
	Components []ComponentReport `json:"components"`
}

type IncidentUpdate struct {
	Stage string    `json:"stage"`
	At    time.Time `json:"at"`
}

type Incident struct {
	ID         int64            `json:"id"`
	Component  string           `json:"component"`
	Severity   string           `json:"severity"`
	StartedAt  time.Time        `json:"startedAt"`
	ResolvedAt *time.Time       `json:"resolvedAt"`
	Recovering bool             `json:"recovering,omitempty"`
	Updates    []IncidentUpdate `json:"updates"`
}

type RangeReport struct {
	From     string  `json:"from"`
	To       string  `json:"to"`
	Previous *string `json:"previous"`
	Next     *string `json:"next"`
}

type RegionCountry struct {
	Country   string    `json:"country"`
	State     string    `json:"state"`
	Reason    string    `json:"reason"`
	Probes    int       `json:"probes"`
	Succeeded int       `json:"succeeded"`
	Failed    int       `json:"failed"`
	Networks  int       `json:"networks"`
	CheckedAt time.Time `json:"checkedAt"`
}

type RegionTarget struct {
	Target    string          `json:"target"`
	Countries []RegionCountry `json:"countries"`
}

type RegionsReport struct {
	IntervalSeconds int            `json:"intervalSeconds"`
	Targets         []RegionTarget `json:"targets"`
}

type Report struct {
	GeneratedAt time.Time             `json:"generatedAt"`
	Overall     string                `json:"overall"`
	Since       *time.Time            `json:"since"`
	Range       RangeReport           `json:"range"`
	Days        []string              `json:"days"`
	Groups      []GroupReport         `json:"groups"`
	Latency     map[string][][2]int64 `json:"latency"`
	Incidents   []Incident            `json:"incidents"`
	Active      []Incident            `json:"active"`
	Recent      []Incident            `json:"recent"`
	Regions     RegionsReport         `json:"regions"`
}

func DayState(counts DayCounts, incidents []string) string {
	worst := NoData
	if counts.Total() > 0 {
		worst = Operational
	}
	return Worst(append([]string{worst}, incidents...)...)
}

func uptime(c DayCounts) *float64 {
	if c.Total() == 0 {
		return nil
	}
	value := math.Floor(float64(c.Total()-c.Failed)/float64(c.Total())*10000) / 100
	return &value
}

func LocalDay(t time.Time) string { return t.In(zone).Format(dayLayout) }

func ParseDay(day string) (time.Time, bool) {
	t, err := time.ParseInLocation(dayLayout, day, zone)
	return t, err == nil
}

func DayKeysEnding(end time.Time) []string {
	keys := make([]string, historyDays)
	for i := 0; i < historyDays; i++ {
		keys[i] = end.AddDate(0, 0, i-historyDays+1).Format(dayLayout)
	}
	return keys
}

func ResolveRange(requested string, now time.Time, since *time.Time) (time.Time, RangeReport) {
	today, _ := ParseDay(LocalDay(now))
	end := today
	if day, ok := ParseDay(requested); ok && day.Before(today) {
		end = day
	}
	start := end.AddDate(0, 0, -historyDays+1)
	report := RangeReport{From: start.Format(dayLayout), To: end.Format(dayLayout)}

	if since != nil && since.Before(start) {
		previous := start.AddDate(0, 0, -1).Format(dayLayout)
		report.Previous = &previous
	}
	if end.Before(today) {
		next := end.AddDate(0, 0, historyDays)
		if next.After(today) {
			next = today
		}
		value := next.Format(dayLayout)
		report.Next = &value
	}
	return end, report
}

func ExpectedMinutes(day string, since, now time.Time) int {
	start, ok := ParseDay(day)
	if !ok {
		return 0
	}
	end := start.AddDate(0, 0, 1)
	if since.After(start) {
		start = since
	}
	if now.Before(end) {
		end = now
	}
	if !end.After(start) {
		return 0
	}
	return int(end.Sub(start) / time.Minute)
}

func WithMissing(c DayCounts, expected int) DayCounts {
	if missing := expected - c.Total(); missing > missingTolerance {
		c.Failed += missing
	}
	return c
}

func IncidentDays(i Incident, now time.Time) []string {
	end := now
	if i.ResolvedAt != nil {
		end = *i.ResolvedAt
	}
	first, _ := ParseDay(LocalDay(i.StartedAt))
	last, _ := ParseDay(LocalDay(end))
	var days []string
	for d := first; !d.After(last); d = d.AddDate(0, 0, 1) {
		days = append(days, d.Format(dayLayout))
	}
	return days
}

type cachedReport struct {
	report *Report
	at     time.Time
}

type Controller struct {
	pool    *pgxpool.Pool
	monitor *Monitor
	regions *Regions
	log     *slog.Logger

	mu    sync.Mutex
	cache map[string]cachedReport
}

func NewController(pool *pgxpool.Pool, monitor *Monitor, regions *Regions, log *slog.Logger) *Controller {
	return &Controller{pool: pool, monitor: monitor, regions: regions, log: log, cache: map[string]cachedReport{}}
}

func (c *Controller) Report(w http.ResponseWriter, r *http.Request) error {
	key := strings.TrimSpace(r.URL.Query().Get("end"))
	if _, ok := ParseDay(key); !ok {
		key = ""
	}

	c.mu.Lock()
	if hit, ok := c.cache[key]; ok && time.Since(hit.at) < reportCacheTTL {
		c.mu.Unlock()
		c.write(w, hit.report)
		return nil
	}
	c.mu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), reportTimeout)
	defer cancel()

	report, err := c.build(ctx, time.Now(), key)
	if err != nil {
		c.log.Error("build status report", "error", err)
		return ErrUnavailable
	}

	c.mu.Lock()
	for k, v := range c.cache {
		if time.Since(v.at) >= reportCacheTTL {
			delete(c.cache, k)
		}
	}
	c.cache[key] = cachedReport{report: report, at: time.Now()}
	c.mu.Unlock()
	c.write(w, report)
	return nil
}

func (c *Controller) write(w http.ResponseWriter, report *Report) {
	w.Header().Set("Cache-Control", "public, max-age=30")
	httpx.WriteJSON(w, http.StatusOK, report)
}

const daysSQL = `
SELECT component,
       to_char((bucket AT TIME ZONE '` + zoneName + `')::date, 'YYYY-MM-DD'),
       sum(ok)::int, sum(degraded)::int, sum(failed)::int
  FROM status_checks
 WHERE bucket >= $1 AND bucket < $2
 GROUP BY 1, 2`

const latencySQL = `
SELECT component, bucket, latency_max
  FROM status_checks
 WHERE bucket >= $1 AND latency_count > 0 AND component = any($2)
 ORDER BY bucket`

const latestSQL = `SELECT component, state, latency_ms, checked_at FROM status_latest`

const sinceSQL = `SELECT min(bucket) FROM status_checks WHERE component = $1`

const windowIncidentsSQL = `
SELECT id, component, severity, started_at, resolved_at
  FROM status_incidents
 WHERE started_at < $2 AND coalesce(resolved_at, now()) >= $1
 ORDER BY started_at DESC`

const activeIncidentsSQL = `
SELECT id, component, severity, started_at, resolved_at
  FROM status_incidents
 WHERE resolved_at IS NULL
 ORDER BY started_at DESC`

const recentIncidentsSQL = `
SELECT id, component, severity, started_at, resolved_at
  FROM status_incidents
 WHERE resolved_at IS NOT NULL
 ORDER BY started_at DESC
 LIMIT $1`

const regionsSQL = `
SELECT target, country, state, reason, probes, succeeded, failed, networks, checked_at
  FROM status_regions`

type latest struct {
	state     string
	latencyMs *int
	checkedAt time.Time
}

func (c *Controller) build(ctx context.Context, now time.Time, requestedEnd string) (*Report, error) {
	var since *time.Time
	if err := c.pool.QueryRow(ctx, sinceSQL, selfComponent).Scan(&since); err != nil {
		return nil, err
	}

	end, rng := ResolveRange(requestedEnd, now, since)
	keys := DayKeysEnding(end)
	windowStart, _ := ParseDay(keys[0])
	windowEnd := end.AddDate(0, 0, 1)

	counts := map[string]map[string]DayCounts{}
	rows, err := c.pool.Query(ctx, daysSQL, windowStart, windowEnd)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var component, day string
		var d DayCounts
		if err := rows.Scan(&component, &day, &d.OK, &d.Degraded, &d.Failed); err != nil {
			rows.Close()
			return nil, err
		}
		if counts[component] == nil {
			counts[component] = map[string]DayCounts{}
		}
		counts[component][day] = d
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	latency := map[string][][2]int64{}
	rows, err = c.pool.Query(ctx, latencySQL, now.Add(-latencyWindow), LatencyComponents)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var component string
		var bucket time.Time
		var peak int
		if err := rows.Scan(&component, &bucket, &peak); err != nil {
			rows.Close()
			return nil, err
		}
		latency[component] = append(latency[component], [2]int64{bucket.Unix(), int64(peak)})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	current, err := c.loadCurrent(ctx)
	if err != nil {
		return nil, err
	}

	windowIncidents, err := c.queryIncidents(ctx, windowIncidentsSQL, windowStart, windowEnd)
	if err != nil {
		return nil, err
	}
	active, err := c.queryIncidents(ctx, activeIncidentsSQL)
	if err != nil {
		return nil, err
	}
	recent, err := c.queryIncidents(ctx, recentIncidentsSQL, recentIncidents)
	if err != nil {
		return nil, err
	}
	if err := c.attachUpdates(ctx, append(append([]Incident{}, active...), recent...), active, recent); err != nil {
		return nil, err
	}
	markRecovering(current, now, windowIncidents, active)

	confirmed := map[string]bool{}
	for _, incident := range active {
		confirmed[incident.Component] = true
	}
	today := LocalDay(now)

	dayIncidents := map[string]map[string][]Incident{}
	for _, incident := range windowIncidents {
		if dayIncidents[incident.Component] == nil {
			dayIncidents[incident.Component] = map[string][]Incident{}
		}
		for _, day := range IncidentDays(incident, now) {
			dayIncidents[incident.Component][day] = append(dayIncidents[incident.Component][day], incident)
		}
	}

	report := &Report{
		GeneratedAt: now,
		Since:       since,
		Range:       rng,
		Days:        keys,
		Latency:     latency,
		Incidents:   windowIncidents,
		Active:      active,
		Recent:      recent,
	}

	var states []string
	groupIndex := map[string]int{}
	for _, comp := range c.monitor.Components() {
		cr := ComponentReport{ID: comp.ID, State: NoData}
		if l, ok := current[comp.ID]; ok && now.Sub(l.checkedAt) <= staleAfter {
			checked := l.checkedAt
			cr.State, cr.LatencyMs, cr.CheckedAt = l.state, l.latencyMs, &checked
		}
		states = append(states, cr.State)
		pending := (cr.State == Outage || cr.State == Degraded) && !confirmed[comp.ID]

		var total DayCounts
		cr.History = make([]DayReport, len(keys))
		for i, day := range keys {
			d := counts[comp.ID][day]
			if comp.ID == selfComponent && since != nil {
				d = WithMissing(d, ExpectedMinutes(day, *since, now))
			}
			total = total.add(d)

			var severities []string
			var ids []int64
			for _, incident := range dayIncidents[comp.ID][day] {
				severities = append(severities, incident.Severity)
				ids = append(ids, incident.ID)
			}
			cr.History[i] = DayReport{State: DayState(d, severities), Uptime: uptime(d), Incidents: ids}
			if pending && day == today {
				cr.History[i].State = Worst(cr.History[i].State, cr.State)
				cr.History[i].Pending = true
			}
		}
		cr.Uptime = uptime(total)

		idx, ok := groupIndex[comp.Group]
		if !ok {
			idx = len(report.Groups)
			groupIndex[comp.Group] = idx
			report.Groups = append(report.Groups, GroupReport{ID: comp.Group})
		}
		report.Groups[idx].Components = append(report.Groups[idx].Components, cr)
	}

	for gi := range report.Groups {
		group := &report.Groups[gi]
		group.History = make([]DayReport, len(keys))
		var total DayCounts
		var groupStates []string
		for _, comp := range group.Components {
			groupStates = append(groupStates, comp.State)
		}
		group.State = Worst(groupStates...)

		for i, day := range keys {
			var dayStates []string
			var ids []int64
			var dayCounts DayCounts
			pending := false
			for _, comp := range group.Components {
				dayStates = append(dayStates, comp.History[i].State)
				ids = append(ids, comp.History[i].Incidents...)
				dayCounts = dayCounts.add(counts[comp.ID][day])
				pending = pending || comp.History[i].Pending
			}
			total = total.add(dayCounts)
			group.History[i] = DayReport{State: Worst(dayStates...), Uptime: uptime(dayCounts), Incidents: ids, Pending: pending}
		}
		group.Uptime = uptime(total)
	}

	report.Regions, err = c.regionsReport(ctx, now)
	if err != nil {
		return nil, err
	}
	report.Overall = Worst(states...)
	return report, nil
}

func (c *Controller) loadCurrent(ctx context.Context) (map[string]latest, error) {
	rows, err := c.pool.Query(ctx, latestSQL)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	current := map[string]latest{}
	for rows.Next() {
		var component string
		var l latest
		if err := rows.Scan(&component, &l.state, &l.latencyMs, &l.checkedAt); err != nil {
			return nil, err
		}
		current[component] = l
	}
	return current, rows.Err()
}

func markRecovering(current map[string]latest, now time.Time, lists ...[]Incident) {
	for _, list := range lists {
		for i := range list {
			l, ok := current[list[i].Component]
			list[i].Recovering = list[i].ResolvedAt == nil && ok && now.Sub(l.checkedAt) <= staleAfter && l.state == Operational
		}
	}
}

func (c *Controller) queryIncidents(ctx context.Context, sql string, args ...any) ([]Incident, error) {
	rows, err := c.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	incidents := []Incident{}
	for rows.Next() {
		var i Incident
		if err := rows.Scan(&i.ID, &i.Component, &i.Severity, &i.StartedAt, &i.ResolvedAt); err != nil {
			return nil, err
		}
		i.Updates = []IncidentUpdate{}
		incidents = append(incidents, i)
	}
	return incidents, rows.Err()
}

const updatesSQL = `
SELECT incident_id, stage, at
  FROM status_incident_updates
 WHERE incident_id = any($1)
 ORDER BY at DESC, id DESC`

func (c *Controller) attachUpdates(ctx context.Context, all []Incident, targets ...[]Incident) error {
	if len(all) == 0 {
		return nil
	}
	ids := make([]int64, 0, len(all))
	for _, i := range all {
		ids = append(ids, i.ID)
	}

	rows, err := c.pool.Query(ctx, updatesSQL, ids)
	if err != nil {
		return err
	}
	defer rows.Close()

	updates := map[int64][]IncidentUpdate{}
	for rows.Next() {
		var id int64
		var u IncidentUpdate
		if err := rows.Scan(&id, &u.Stage, &u.At); err != nil {
			return err
		}
		updates[id] = append(updates[id], u)
	}
	if err := rows.Err(); err != nil {
		return err
	}

	for _, list := range targets {
		for i := range list {
			if u, ok := updates[list[i].ID]; ok {
				list[i].Updates = u
			}
		}
	}
	return nil
}

func (c *Controller) regionsReport(ctx context.Context, now time.Time) (RegionsReport, error) {
	report := RegionsReport{IntervalSeconds: int(regionsInterval.Seconds()), Targets: []RegionTarget{}}
	if c.regions == nil || len(c.regions.Targets()) == 0 {
		return report, nil
	}

	countries := map[string]map[string]RegionCountry{}
	rows, err := c.pool.Query(ctx, regionsSQL)
	if err != nil {
		return report, err
	}
	for rows.Next() {
		var target string
		var rc RegionCountry
		if err := rows.Scan(&target, &rc.Country, &rc.State, &rc.Reason, &rc.Probes, &rc.Succeeded, &rc.Failed, &rc.Networks, &rc.CheckedAt); err != nil {
			rows.Close()
			return report, err
		}
		if now.Sub(rc.CheckedAt) > regionsStale {
			rc.State = NoData
		}
		if countries[target] == nil {
			countries[target] = map[string]RegionCountry{}
		}
		countries[target][rc.Country] = rc
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return report, err
	}

	for _, target := range c.regions.Targets() {
		rt := RegionTarget{Target: target, Countries: []RegionCountry{}}
		for _, country := range RegionCountries {
			if rc, ok := countries[target][country]; ok {
				rt.Countries = append(rt.Countries, rc)
			}
		}
		report.Targets = append(report.Targets, rt)
	}
	return report, nil
}
