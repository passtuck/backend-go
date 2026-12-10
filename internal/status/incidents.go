package status

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/passtuck/backend-go/internal/httpx"
)

const (
	historyPageSize = 20
	historyPageMax  = 50
)

const incidentByIDSQL = `
SELECT id, component, severity, started_at, resolved_at
  FROM status_incidents
 WHERE id = $1`

const historySQL = `
SELECT id, component, severity, started_at, resolved_at
  FROM status_incidents
 WHERE started_at < $1
 ORDER BY started_at DESC, id DESC
 LIMIT $2`

func (c *Controller) Incident(w http.ResponseWriter, r *http.Request) error {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return httpx.ErrNotFound
	}

	ctx, cancel := context.WithTimeout(r.Context(), reportTimeout)
	defer cancel()

	incidents, err := c.queryIncidents(ctx, incidentByIDSQL, id)
	if err == nil && len(incidents) == 0 {
		return httpx.ErrNotFound
	}
	if err == nil {
		err = c.attachUpdates(ctx, incidents, incidents)
	}
	if err == nil {
		err = c.markCurrent(ctx, incidents)
	}
	if err != nil {
		c.log.Error("read status incident", "error", err)
		return ErrUnavailable
	}

	w.Header().Set("Cache-Control", "public, max-age=30")
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"incident": incidents[0]})
	return nil
}

func (c *Controller) History(w http.ResponseWriter, r *http.Request) error {
	before := time.Now().Add(time.Minute)
	if raw := strings.TrimSpace(r.URL.Query().Get("before")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return httpx.ErrInvalidRequest
		}
		before = parsed
	}

	limit := historyPageSize
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = min(n, historyPageMax)
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), reportTimeout)
	defer cancel()

	incidents, err := c.queryIncidents(ctx, historySQL, before, limit+1)
	if err != nil {
		c.log.Error("read status history", "error", err)
		return ErrUnavailable
	}

	var next *time.Time
	if len(incidents) > limit {
		incidents = incidents[:limit]
		cursor := incidents[len(incidents)-1].StartedAt
		next = &cursor
	}
	err = c.attachUpdates(ctx, incidents, incidents)
	if err == nil {
		err = c.markCurrent(ctx, incidents)
	}
	if err != nil {
		c.log.Error("read status incident updates", "error", err)
		return ErrUnavailable
	}

	w.Header().Set("Cache-Control", "public, max-age=30")
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"incidents": incidents, "next": next})
	return nil
}

func (c *Controller) markCurrent(ctx context.Context, incidents []Incident) error {
	current, err := c.loadCurrent(ctx)
	if err != nil {
		return err
	}
	markRecovering(current, time.Now(), incidents)
	return nil
}
