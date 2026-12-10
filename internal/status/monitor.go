package status

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	tickInterval      = time.Minute
	bucketSize        = 5 * time.Minute
	retention         = 366 * 24 * time.Hour
	pruneInterval     = time.Hour
	writeTimeout      = 15 * time.Second
	outageAfter       = 2
	degradedAfter     = 5
	recoveredAfter    = 3
	downtimeThreshold = 5 * time.Minute
)

const (
	StageInvestigating = "investigating"
	StageEscalated     = "escalated"
	StageResolved      = "resolved"
)

type streak struct {
	bad       int
	good      int
	worst     string
	badSince  time.Time
	goodSince time.Time
}

type Monitor struct {
	pool       *pgxpool.Pool
	components []Component
	log        *slog.Logger
	bootedAt   time.Time

	mu        sync.Mutex
	streaks   map[string]*streak
	lastPrune time.Time
}

func NewMonitor(pool *pgxpool.Pool, components []Component, log *slog.Logger) *Monitor {
	return &Monitor{pool: pool, components: components, log: log, bootedAt: time.Now(), streaks: map[string]*streak{}}
}

func (m *Monitor) Components() []Component { return m.components }

func (m *Monitor) Schedule(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(tickInterval)
		defer ticker.Stop()

		first := true
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if first {
					m.recordDowntime(ctx)
					first = false
				}
				m.tick(ctx)
			}
		}
	}()
}

func (m *Monitor) probeAll(ctx context.Context) map[string]Sample {
	samples := make(map[string]Sample, len(m.components))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, c := range m.components {
		wg.Add(1)
		go func(c Component) {
			defer wg.Done()
			sample := c.Probe(ctx)
			mu.Lock()
			samples[c.ID] = sample
			mu.Unlock()
		}(c)
	}
	wg.Wait()

	now := time.Now()
	for id, s := range samples {
		s.CheckedAt = now
		samples[id] = s
	}
	return samples
}

func (m *Monitor) tick(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	samples := m.probeAll(ctx)

	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer cancel()

	if err := m.record(writeCtx, samples); err != nil {
		m.log.Warn("record status checks", "error", err)
		return
	}
	m.trackIncidents(writeCtx, samples)
	m.prune(writeCtx)
}

const upsertCheckSQL = `
INSERT INTO status_checks (component, bucket, ok, degraded, failed, latency_sum, latency_count, latency_max)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (component, bucket) DO UPDATE SET
  ok = status_checks.ok + excluded.ok,
  degraded = status_checks.degraded + excluded.degraded,
  failed = status_checks.failed + excluded.failed,
  latency_sum = status_checks.latency_sum + excluded.latency_sum,
  latency_count = status_checks.latency_count + excluded.latency_count,
  latency_max = greatest(status_checks.latency_max, excluded.latency_max)`

const upsertLatestSQL = `
INSERT INTO status_latest (component, state, latency_ms, checked_at)
VALUES ($1, $2, $3, $4)
ON CONFLICT (component) DO UPDATE SET
  state = excluded.state, latency_ms = excluded.latency_ms, checked_at = excluded.checked_at`

func (m *Monitor) record(ctx context.Context, samples map[string]Sample) error {
	batch := &pgx.Batch{}
	for id, s := range samples {
		var ok, degraded, failed, count int
		switch s.State {
		case Operational:
			ok = 1
		case Degraded:
			degraded = 1
		case Outage:
			failed = 1
		default:
			continue
		}

		var latency *int
		ms := int(s.Latency.Milliseconds())
		if s.Measured {
			count = 1
			latency = &ms
		} else {
			ms = 0
		}

		batch.Queue(upsertCheckSQL, id, s.CheckedAt.Truncate(bucketSize), ok, degraded, failed, int64(ms), count, ms)
		batch.Queue(upsertLatestSQL, id, s.State, latency, s.CheckedAt)
	}
	return m.pool.SendBatch(ctx, batch).Close()
}

const openIncidentSQL = `
WITH existing AS (
  SELECT id, severity FROM status_incidents WHERE component = $1 AND resolved_at IS NULL
),
opened AS (
  INSERT INTO status_incidents (component, severity, started_at)
  SELECT $1, $2, $3 WHERE NOT EXISTS (SELECT 1 FROM existing)
  ON CONFLICT DO NOTHING
  RETURNING id, started_at AS at, 'investigating'::text AS stage
),
escalated AS (
  UPDATE status_incidents s SET severity = 'outage'
    FROM existing e
   WHERE s.id = e.id AND e.severity = 'degraded' AND $2 = 'outage'
  RETURNING s.id, $4::timestamptz AS at, 'escalated'::text AS stage
)
INSERT INTO status_incident_updates (incident_id, stage, at)
SELECT id, stage, at FROM opened
UNION ALL
SELECT id, stage, at FROM escalated`

const resolveIncidentSQL = `
WITH resolved AS (
  UPDATE status_incidents SET resolved_at = greatest(started_at, $2)
   WHERE component = $1 AND resolved_at IS NULL
  RETURNING id, resolved_at
)
INSERT INTO status_incident_updates (incident_id, stage, at)
SELECT id, 'resolved', resolved_at FROM resolved`

type incidentAction struct {
	open    string
	since   time.Time
	resolve bool
}

func (m *Monitor) step(id, state string, at time.Time) incidentAction {
	m.mu.Lock()
	defer m.mu.Unlock()

	s := m.streaks[id]
	if s == nil {
		s = &streak{}
		m.streaks[id] = s
	}
	return s.advance(state, at)
}

func (s *streak) advance(state string, at time.Time) incidentAction {
	switch state {
	case Outage, Degraded:
		if s.bad == 0 {
			s.badSince = at
		}
		s.good = 0
		s.bad++
		s.worst = Worst(s.worst, state)
		if s.worst == Outage && s.bad >= outageAfter {
			return incidentAction{open: Outage, since: s.badSince}
		}
		if s.bad >= degradedAfter {
			return incidentAction{open: Degraded, since: s.badSince}
		}
	case Operational:
		if s.good == 0 {
			s.goodSince = at
		}
		s.bad = 0
		s.worst = NoData
		s.good++
		if s.good == recoveredAfter {
			return incidentAction{resolve: true, since: s.goodSince}
		}
	}
	return incidentAction{}
}

func (m *Monitor) trackIncidents(ctx context.Context, samples map[string]Sample) {
	for id, s := range samples {
		action := m.step(id, s.State, s.CheckedAt)
		var err error
		switch {
		case action.open != "":
			_, err = m.pool.Exec(ctx, openIncidentSQL, id, action.open, action.since, s.CheckedAt)
		case action.resolve:
			_, err = m.pool.Exec(ctx, resolveIncidentSQL, id, action.since)
		}
		if err != nil {
			m.log.Warn("update status incident", "component", id, "error", err)
		}
	}
}

const downtimeSQL = `
WITH gap AS (
  SELECT checked_at + interval '1 minute' AS started_at
    FROM status_latest
   WHERE component = $1 AND checked_at < $2::timestamptz - make_interval(mins => $3)
),
opened AS (
  INSERT INTO status_incidents (component, severity, started_at, resolved_at)
  SELECT $1, 'outage', g.started_at, $2 FROM gap g
   WHERE NOT EXISTS (
     SELECT 1 FROM status_incidents i
      WHERE i.component = $1 AND i.started_at >= g.started_at - interval '1 minute'
   )
  ON CONFLICT DO NOTHING
  RETURNING id, started_at, resolved_at
)
INSERT INTO status_incident_updates (incident_id, stage, at)
SELECT id, 'investigating', started_at FROM opened
UNION ALL
SELECT id, 'resolved', resolved_at FROM opened`

func (m *Monitor) recordDowntime(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer cancel()
	if _, err := m.pool.Exec(ctx, downtimeSQL, selfComponent, m.bootedAt, int(downtimeThreshold.Minutes())); err != nil {
		m.log.Warn("record api downtime", "error", err)
	}
}

func (m *Monitor) prune(ctx context.Context) {
	m.mu.Lock()
	due := time.Since(m.lastPrune) >= pruneInterval
	if due {
		m.lastPrune = time.Now()
	}
	m.mu.Unlock()
	if !due {
		return
	}

	cutoff := time.Now().Add(-retention)
	if _, err := m.pool.Exec(ctx, `DELETE FROM status_checks WHERE bucket < $1`, cutoff); err != nil {
		m.log.Warn("prune status checks", "error", err)
	}
	if _, err := m.pool.Exec(ctx, `DELETE FROM status_incidents WHERE resolved_at < $1`, cutoff); err != nil {
		m.log.Warn("prune status incidents", "error", err)
	}
}
