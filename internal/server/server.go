// Package server implements the bridge HTTP API: the Alertmanager webhook,
// the device API, health and metrics endpoints.
package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/alexbarcelo/openmobilealerts-bridge/internal/config"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/delivery"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/devices"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/payload"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/watchdog"
)

// Request body limits.
const (
	maxWebhookBody = 32 << 20
	maxDeviceBody  = 64 << 10
)

// drainTimeout bounds how long Close waits for queued pushes.
const drainTimeout = 10 * time.Second

// Server serves the bridge HTTP API and sends the heartbeat pings.
type Server struct {
	cfg         *config.Config
	devices     *devices.Registry
	watchdog    *watchdog.Tracker
	dispatcher  *delivery.Dispatcher
	vapidPublic string
	log         *slog.Logger
	metrics     *metrics
	now         func() time.Time

	// pingNow asks the heartbeat loop for an immediate ping.
	pingNow chan struct{}
}

// New creates a Server delivering through pusher. Close releases it.
func New(cfg *config.Config, reg *devices.Registry, wd *watchdog.Tracker, pusher delivery.Pusher, vapidPublicKey string, log *slog.Logger) *Server {
	return newServer(cfg, reg, wd, pusher, delivery.Options{}, vapidPublicKey, log)
}

// newServer is New with delivery tuning (backoff, queue size) for tests;
// TTLs and metrics come from cfg and the server.
func newServer(cfg *config.Config, reg *devices.Registry, wd *watchdog.Tracker, pusher delivery.Pusher, dopts delivery.Options, vapidPublicKey string, log *slog.Logger) *Server {
	m := newMetrics(reg, wd)
	dopts.AlertTTL = cfg.AlertTTL
	dopts.HeartbeatTTL = cfg.Heartbeat.Interval
	dopts.Registerer = m.registry
	return &Server{
		cfg:         cfg,
		devices:     reg,
		watchdog:    wd,
		dispatcher:  delivery.New(reg, pusher, dopts, log),
		vapidPublic: vapidPublicKey,
		log:         log,
		metrics:     m,
		now:         time.Now,
		pingNow:     make(chan struct{}, 1),
	}
}

// RunHeartbeats sends a heartbeat ping right away, then one every
// heartbeat.interval, plus an immediate one whenever the Watchdog state
// changes. It returns when ctx is done.
func (s *Server) RunHeartbeats(ctx context.Context) {
	ticker := time.NewTicker(s.cfg.Heartbeat.Interval)
	defer ticker.Stop()
	for {
		s.sendHeartbeat()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.pingNow:
			ticker.Reset(s.cfg.Heartbeat.Interval)
		}
	}
}

// requestPing asks for an immediate heartbeat ping without blocking.
func (s *Server) requestPing() {
	select {
	case s.pingNow <- struct{}{}:
	default:
	}
}

// sendHeartbeat drops devices whose lease ran out, then queues one heartbeat
// ping for every remaining device.
func (s *Server) sendHeartbeat() {
	for _, id := range s.devices.Prune() {
		s.log.Info("device registration expired", "device", id)
	}
	if st, dyn := s.devices.Counts(); st+dyn == 0 {
		return
	}
	msg, err := s.heartbeatMessage()
	if err != nil {
		s.log.Error("building heartbeat failed", "err", err)
		return
	}
	s.dispatcher.Enqueue([]payload.Encoded{msg})
}

// heartbeatMessage builds a heartbeat ping carrying the current Watchdog
// state.
func (s *Server) heartbeatMessage() (payload.Encoded, error) {
	now := s.now()
	return payload.HeartbeatPing(now, s.cfg.Heartbeat.Interval, s.watchdog.Snapshot(now, s.cfg.Watchdog.Interval))
}

// Close waits briefly for queued pushes to be delivered, then stops
// delivery. Call it after the HTTP server and RunHeartbeats have stopped.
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
		if s.watchdog.Observe(res.Watchdog, now) {
			log.Info("watchdog state changed", "status", s.watchdog.Snapshot(now, s.cfg.Watchdog.Interval).St)
			s.requestPing()
		}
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
		if msg, err := s.heartbeatMessage(); err != nil {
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
