package status

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	Operational = "operational"
	Degraded    = "degraded"
	Outage      = "outage"
	NoData      = "nodata"
)

const (
	probeTimeout = 10 * time.Second
	webSlowAfter = 3 * time.Second
	dbSlowAfter  = time.Second
	userAgent    = "Passtuck-Status/1.0 (+https://passtuck.com/status)"
)

type Sample struct {
	State     string
	Latency   time.Duration
	Measured  bool
	CheckedAt time.Time
}

type Probe func(ctx context.Context) Sample

type Component struct {
	ID    string
	Group string
	Probe Probe
}

func severity(state string) int {
	switch state {
	case Outage:
		return 3
	case Degraded:
		return 2
	case Operational:
		return 1
	}
	return 0
}

func Worst(states ...string) string {
	worst := NoData
	for _, s := range states {
		if severity(s) > severity(worst) {
			worst = s
		}
	}
	return worst
}

func classify(err error, latency, slowAfter time.Duration) string {
	if err != nil {
		return Outage
	}
	if latency > slowAfter {
		return Degraded
	}
	return Operational
}

func timed(run func(ctx context.Context) error, slowAfter time.Duration) Probe {
	return func(ctx context.Context) Sample {
		ctx, cancel := context.WithTimeout(ctx, probeTimeout)
		defer cancel()

		started := time.Now()
		err := run(ctx)
		latency := time.Since(started)
		return Sample{State: classify(err, latency, slowAfter), Latency: latency, Measured: err == nil}
	}
}

var probeClient = &http.Client{Timeout: probeTimeout}

type statusError struct{ code int }

func (e statusError) Error() string { return fmt.Sprintf("status %d", e.code) }

func getURL(ctx context.Context, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := probeClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return statusError{code: resp.StatusCode}
	}
	return nil
}

func HTTPProbe(url string) Probe {
	return timed(func(ctx context.Context) error { return getURL(ctx, url) }, webSlowAfter)
}

func FuncProbe(run func(ctx context.Context) error) Probe {
	return timed(run, dbSlowAfter)
}
