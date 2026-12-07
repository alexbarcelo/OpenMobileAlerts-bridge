// Package server implements the bridge HTTP API: the Alertmanager webhook,
// the device API, health and metrics endpoints.
package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/alexbarcelo/openmobilealerts-bridge/internal/config"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/delivery"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/devices"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/health"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/payload"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/watchdog"
)

// Request body limits.
const (
	maxWebhookBody   = 32 << 20
	maxDeviceBody    = 64 << 10
	maxHeartbeatBody = 1 << 10
)

// monitorTick is the period of the monitor loop: lease pruning and
// Watchdog evaluation.
const monitorTick = 30 * time.Second

// drainTimeout bounds how long Close waits for queued pushes.
const drainTimeout = 10 * time.Second

// Server serves the bridge HTTP API, watches the Watchdog state and pushes
// its changes, and sends the outbound health pings.
type Server struct {
	cfg         *config.Config
	devices     *devices.Registry
	watchdog    *watchdog.Tracker
	dispatcher  *delivery.Dispatcher
	health      *health.Pinger
	vapidPublic string
	log         *slog.Logger
	metrics     *metrics
	now         func() time.Time

	// mu guards lastWD, the aggregate Watchdog state last reported.
	mu     sync.Mutex
	lastWD string
}

// New creates a Server delivering through pusher. Close releases it.
func New(cfg *config.Config, reg *devices.Registry, wd *watchdog.Tracker, pusher delivery.Pusher, vapidPublicKey string, log *slog.Logger) *Server {
	return newServer(cfg, reg, wd, pusher, delivery.Options{}, vapidPublicKey, log)
}

// newServer is New with delivery tuning (backoff, queue size) for tests;
// TTLs and metrics come from cfg and the server.
func newServer(cfg *config.Config, reg *devices.Registry, wd *watchdog.Tracker, pusher delivery.Pusher, dopts delivery.Options, vapidPublicKey string, log *slog.Logger) *Server {
	s := &Server{
		cfg:         cfg,
		devices:     reg,
		watchdog:    wd,
		vapidPublic: vapidPublicKey,
		log:         log,
		now:         time.Now,
	}
	s.metrics = newMetrics(reg, wd, func() time.Time { return s.now() })
	dopts.AlertTTL = cfg.AlertTTL
	dopts.Registerer = s.metrics.registry
	s.dispatcher = delivery.New(reg, pusher, dopts, log)
	s.health = health.New(cfg.HealthChecks, s.watchdogFailing, s.metrics.registry, log)
	s.lastWD = wd.Status(time.Now())
	return s
}

// Run is the bridge's background work until ctx is done: every 30 s it
// drops expired leases and evaluates the Watchdog state (pushing a change
// to every device), and it sends the health pings. The bridge sends no
// periodic heartbeats: devices request them.
func (s *Server) Run(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.health.Run(ctx)
	}()
	defer func() { <-done }()

	ticker := time.NewTicker(monitorTick)
	defer ticker.Stop()
	for {
		s.tick()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// tick drops devices whose lease ran out and evaluates the Watchdog state.
func (s *Server) tick() {
	for _, id := range s.devices.Prune() {
		s.log.Info("device registration expired", "device", id)
	}
	s.checkWatchdog()
}

// watchdogFailing reports whether the Watchdog state is bad, for the
// health pings.
func (s *Server) watchdogFailing() bool {
	st := s.watchdog.Status(s.now())
	return st == payload.WatchdogSilent || st == payload.WatchdogResolved
}

// checkWatchdog evaluates the aggregate Watchdog state; when it changed
// since the last evaluation, it pushes a "change" heartbeat to every device
// and triggers the health pings.
func (s *Server) checkWatchdog() {
	if !s.watchdog.Enabled() {
		return
	}
	now := s.now()
	wd := s.watchdog.Snapshot(now)
	s.mu.Lock()
	prev := s.lastWD
	s.lastWD = wd.St
	s.mu.Unlock()
	if wd.St == prev {
		return
	}
	lvl := slog.LevelInfo
	if wd.St == payload.WatchdogSilent || wd.St == payload.WatchdogResolved {
		lvl = slog.LevelWarn
	}
	s.log.Log(context.Background(), lvl, "watchdog state changed", "from", prev, "to", wd.St)
	s.health.Trigger()
	if st, dyn := s.devices.Counts(); st+dyn == 0 {
		return
	}
	msg, err := payload.HeartbeatMessage(now, payload.ReasonChange, "", wd)
	if err != nil {
		s.log.Error("building heartbeat failed", "err", err)
		return
	}
	s.dispatcher.Enqueue([]payload.Encoded{msg})
}

// heartbeatMessage builds a heartbeat carrying the current Watchdog state.
func (s *Server) heartbeatMessage(reason, req string) (payload.Encoded, error) {
	now := s.now()
	return payload.HeartbeatMessage(now, reason, req, s.watchdog.Snapshot(now))
}

// Close waits briefly for queued pushes to be delivered, then stops
// delivery. Call it after the HTTP server and Run have stopped.
func (s *Server) Close() {
	s.dispatcher.Close(drainTimeout)
}

// Handler returns the HTTP handler with all routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /webhook", s.handleWebhook)
	mux.HandleFunc("GET /api/v1/vapid", s.handleVAPID)
	mux.Handle("POST /api/v1/devices", s.requireAPIToken(http.HandlerFunc(s.handleUpsertDevice)))
	mux.Handle("DELETE /api/v1/devices/{id}", s.requireAPIToken(http.HandlerFunc(s.handleDeleteDevice)))
	mux.Handle("POST /api/v1/devices/{id}/test", s.requireAPIToken(http.HandlerFunc(s.handleTestDevice)))
	mux.Handle("POST /api/v1/devices/{id}/heartbeat", s.requireAPIToken(http.HandlerFunc(s.handleHeartbeatDevice)))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok"))
	})
	mux.Handle("GET /metrics", promhttp.HandlerFor(s.metrics.registry, promhttp.HandlerOpts{}))
	return mux
}

// --- auth ---

// secretsEqual compares two secrets in constant time. Hashing both sides
// first keeps the comparison from leaking the length.
func secretsEqual(got, want string) bool {
	a := sha256.Sum256([]byte(got))
	b := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

func tokenMatches(r *http.Request, want string) bool {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	return secretsEqual(strings.TrimSpace(token), want)
}

func basicAuthMatches(r *http.Request, want config.BasicAuth) bool {
	user, pass, ok := r.BasicAuth()
	if !ok {
		return false
	}
	// Compare both, without short-circuiting, as one secret.
	return secretsEqual(user+":"+pass, want.Username+":"+want.Password)
}

func unauthorized(w http.ResponseWriter, scheme string) {
	w.Header().Set("WWW-Authenticate", scheme+` realm="omabridge"`)
	writeError(w, http.StatusUnauthorized, "unauthorized")
}

func (s *Server) requireAPIToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !tokenMatches(r, s.cfg.APIToken) {
			unauthorized(w, "Bearer")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// webhookAuthorized checks the configured /webhook credentials, writing the
// 401 response if they are missing or wrong.
func (s *Server) webhookAuthorized(w http.ResponseWriter, r *http.Request) bool {
	switch {
	case s.cfg.WebhookToken != "":
		if tokenMatches(r, s.cfg.WebhookToken) {
			return true
		}
		unauthorized(w, "Bearer")
	case s.cfg.WebhookBasicAuth.Enabled():
		if basicAuthMatches(r, s.cfg.WebhookBasicAuth) {
			return true
		}
		unauthorized(w, "Basic")
	default:
		return true
	}
	return false
}

// --- helpers ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// --- webhook ---

// handleWebhook accepts an Alertmanager notification, queues its messages
// for every device and answers 200 right away. Delivery, including retries,
// happens in the background and never affects the response.
func (s *Server) handleWebhook(w http.ResponseWriter, r *http.Request) {
	code := http.StatusOK
	defer func() { s.metrics.webhooksReceived.WithLabelValues(strconv.Itoa(code)).Inc() }()

	if !s.webhookAuthorized(w, r) {
		code = http.StatusUnauthorized
		return
	}
	var wh payload.Webhook
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxWebhookBody))
	if err := dec.Decode(&wh); err != nil {
		code = http.StatusBadRequest
		writeError(w, code, "invalid webhook payload: "+err.Error())
		return
	}
	log := s.log.With("groupKey", wh.GroupKey, "alerts", len(wh.Alerts))
	if wh.Version != "" && wh.Version != "4" {
		log.Warn("unexpected webhook version", "version", wh.Version)
	}
	if wh.TruncatedAlerts > 0 {
		log.Warn("Alertmanager truncated alerts; set max_alerts: 0 on the webhook receiver", "truncated", wh.TruncatedAlerts)
	}
	now := s.now()
	res, err := payload.Build(&wh, payload.Options{
		WatchdogLabels: s.cfg.Watchdog.Labels,
		Labels:         payload.LabelOptions{Drop: s.cfg.Labels.Drop, Priority: s.cfg.Labels.Priority},
		Now:            now,
	})
	if err != nil {
		code = http.StatusInternalServerError
		log.Error("building messages failed", "err", err)
		writeError(w, code, "building messages failed")
		return
	}
	if len(res.Watchdog) > 0 {
		s.watchdog.Observe(res.Watchdog, now)
		s.checkWatchdog()
	}
	s.metrics.messagesPerWebhook.Observe(float64(len(res.Messages)))
	s.dispatcher.Enqueue(res.Messages)

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok"))
}

// --- device API ---

func (s *Server) handleVAPID(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"publicKey": s.vapidPublic})
}

func (s *Server) handleUpsertDevice(w http.ResponseWriter, r *http.Request) {
	var d devices.Device
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxDeviceBody)).Decode(&d); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if err := d.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	changed, err := s.devices.Upsert(d)
	if errors.Is(err, devices.ErrStatic) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if changed {
		// A new or changed subscription gets a heartbeat right away, so the
		// device knows deliveries work (again). Plain renewals stay silent.
		s.log.Info("device registered", "device", d.ID, "name", d.Name)
		if msg, err := s.heartbeatMessage(payload.ReasonRegister, ""); err != nil {
			s.log.Error("building heartbeat failed", "device", d.ID, "err", err)
		} else {
			s.dispatcher.EnqueueDevice(d.ID, msg)
		}
	} else {
		s.log.Debug("device registration renewed", "device", d.ID)
	}
	writeJSON(w, http.StatusOK, registration{ID: d.ID, TTL: int64(s.devices.TTL() / time.Second)})
}

// registration is the response of POST /api/v1/devices.
type registration struct {
	ID string `json:"id"`
	// TTL is the lease length in seconds: the device must register again
	// before it runs out.
	TTL int64 `json:"ttl"`
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	removed, err := s.devices.Delete(id)
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if removed {
		s.log.Info("device deleted", "device", id)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTestDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.devices.Get(id); !ok {
		writeError(w, http.StatusNotFound, "unknown device")
		return
	}
	msg, err := payload.Test(s.now())
	if err != nil {
		s.log.Error("building test message failed", "device", id, "err", err)
		writeError(w, http.StatusInternalServerError, "building test message failed")
		return
	}
	s.dispatcher.EnqueueDevice(id, msg)
	w.WriteHeader(http.StatusAccepted)
}

// heartbeatRequest is the optional body of POST /api/v1/devices/{id}/heartbeat.
type heartbeatRequest struct {
	Req string `json:"req"`
}

// handleHeartbeatDevice queues a "request" heartbeat for one device, so the
// device can check that pushes reach it.
func (s *Server) handleHeartbeatDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body heartbeatRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxHeartbeatBody))
	if err := dec.Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if body.Req != "" && !payload.ValidReq(body.Req) {
		writeError(w, http.StatusBadRequest, "req must be 1-64 characters of A-Z a-z 0-9 - _ .")
		return
	}
	if _, ok := s.devices.Get(id); !ok {
		writeError(w, http.StatusNotFound, "unknown device")
		return
	}
	msg, err := s.heartbeatMessage(payload.ReasonRequest, body.Req)
	if err != nil {
		s.log.Error("building heartbeat failed", "device", id, "err", err)
		writeError(w, http.StatusInternalServerError, "building heartbeat failed")
		return
	}
	s.metrics.heartbeatRequests.Inc()
	s.log.Debug("heartbeat requested", "device", id)
	s.dispatcher.EnqueueDevice(id, msg)
	w.WriteHeader(http.StatusAccepted)
}
