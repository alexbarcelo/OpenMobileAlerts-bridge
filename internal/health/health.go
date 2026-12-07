// Package health sends outbound health pings (healthchecks.io, Uptime Kuma
// push monitors, Gatus external endpoints, ...) so that an external service
// notices when the bridge stops running, and optionally when the Watchdog
// reports a problem.
//
// Ping URLs usually contain a secret (the check id): they are never logged,
// targets are identified by their index in the configuration.
package health

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/alexbarcelo/openmobilealerts-bridge/internal/config"
)

// Ping kinds, the "kind" metric label.
const (
	KindOK   = "ok"
	KindFail = "fail"
)

// Pinger pings every configured target on its own schedule.
type Pinger struct {
	targets []config.HealthCheck
	failing func() bool
	client  *http.Client
	log     *slog.Logger
	pings   *prometheus.CounterVec
	wake    []chan struct{}
}

// New returns a Pinger for targets. failing reports whether the Watchdog
// state is bad (silent or resolved); targets with a fail URL then ping it
// instead of their URL. Metrics are registered with reg if not nil.
func New(targets []config.HealthCheck, failing func() bool, reg prometheus.Registerer, log *slog.Logger) *Pinger {
	p := &Pinger{
		targets: targets,
		failing: failing,
		client: &http.Client{
			// Redirects are not followed, like pushes.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		log: log,
		pings: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "omabridge",
			Name:      "health_pings_total",
			Help:      "Outbound health pings, by target index, kind (ok or fail URL) and result (ok or error).",
		}, []string{"target", "kind", "result"}),
	}
	for range targets {
		p.wake = append(p.wake, make(chan struct{}, 1))
	}
	if reg != nil {
		reg.MustRegister(p.pings)
	}
	return p
}

// Run pings every target right away and then every interval, plus whenever
// Trigger is called, until ctx is done.
func (p *Pinger) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for i := range p.targets {
		wg.Go(func() { p.loop(ctx, i) })
	}
	wg.Wait()
}

// Trigger asks every target with a fail URL for an immediate ping (the
// Watchdog state changed). It never blocks.
func (p *Pinger) Trigger() {
	for i, t := range p.targets {
		if t.FailURL == "" {
			continue
		}
		select {
		case p.wake[i] <- struct{}{}:
		default:
		}
	}
}

func (p *Pinger) loop(ctx context.Context, i int) {
	t := p.targets[i]
	ticker := time.NewTicker(t.Interval)
	defer ticker.Stop()
	for {
		p.Ping(ctx, i)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-p.wake[i]:
			ticker.Reset(t.Interval)
		}
	}
}

// Ping sends one ping to target i and reports whether it succeeded (2xx).
func (p *Pinger) Ping(ctx context.Context, i int) bool {
	t := p.targets[i]
	target, kind := t.URL, KindOK
	if t.FailURL != "" && p.failing() {
		target, kind = t.FailURL, KindFail
	}
	log := p.log.With("target", i, "kind", kind)
	result := "error"
	defer func() { p.pings.WithLabelValues(strconv.Itoa(i), kind, result).Inc() }()

	ctx, cancel := context.WithTimeout(ctx, t.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, t.Method, target, http.NoBody)
	if err != nil {
		log.Warn("health ping failed: invalid request")
		return false
	}
	req.Header.Set("User-Agent", "omabridge")
	for k, v := range t.Headers {
		req.Header.Set(k, v)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		log.Warn("health ping failed", "err", stripURL(err))
		return false
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		log.Warn("health ping failed", "status", resp.StatusCode)
		return false
	}
	result = "ok"
	log.Debug("health ping sent")
	return true
}

// stripURL removes the request URL (which holds a secret) from a client
// error.
func stripURL(err error) error {
	if ue, ok := errors.AsType[*url.Error](err); ok {
		return ue.Err
	}
	return err
}
