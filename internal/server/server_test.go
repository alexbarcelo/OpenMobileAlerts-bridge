package server

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexbarcelo/openmobilealerts-bridge/internal/config"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/delivery"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/devices"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/payload"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/watchdog"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/webpush"
)

const (
	apiToken     = "api-secret"
	webhookToken = "hook-secret"
)

// received is one push as seen by the fake push service.
type received struct {
	Header http.Header
	Msg    payload.Message
}

// pushService is a fake push endpoint for one subscriber.
type pushService struct {
	t      *testing.T
	srv    *httptest.Server
	priv   *ecdh.PrivateKey
	auth   []byte
	mu     sync.Mutex
	status int
	fails  int // answer failStatus to this many pushes first
	failSt int
	got    []received
}

func newPushService(t *testing.T, status int) *pushService {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ps := &pushService{t: t, priv: priv, auth: make([]byte, 16), status: status}
	_, _ = rand.Read(ps.auth)
	ps.srv = httptest.NewServer(http.HandlerFunc(ps.handle))
	t.Cleanup(ps.srv.Close)
	return ps
}

func (ps *pushService) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	plain, err := webpush.Decrypt(body, ps.priv, ps.auth)
	if err != nil {
		ps.t.Errorf("decrypt: %v", err)
	}
	if len(plain) > payload.MaxMessageSize {
		ps.t.Errorf("plaintext %d bytes", len(plain))
	}
	var m payload.Message
	if err := json.Unmarshal(plain, &m); err != nil {
		ps.t.Errorf("plaintext JSON: %v", err)
	}
	ps.mu.Lock()
	ps.got = append(ps.got, received{Header: r.Header.Clone(), Msg: m})
	status := ps.status
	if ps.fails > 0 {
		ps.fails--
		status = ps.failSt
	}
	ps.mu.Unlock()
	w.WriteHeader(status)
}

// failFirst makes the next n pushes answer status.
func (ps *pushService) failFirst(n, status int) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.fails, ps.failSt = n, status
}

// setStatus changes the status answered from now on.
func (ps *pushService) setStatus(status int) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.status = status
}

// reset forgets the pushes received so far.
func (ps *pushService) reset() {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.got = nil
}

func (ps *pushService) received() []received {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return append([]received(nil), ps.got...)
}

func (ps *pushService) device(id string) devices.Device {
	return devices.Device{
		ID:       id,
		Name:     "Phone " + id,
		Endpoint: ps.srv.URL + "/up/" + id,
		P256dh:   base64.RawURLEncoding.EncodeToString(ps.priv.PublicKey().Bytes()),
		Auth:     base64.RawURLEncoding.EncodeToString(ps.auth),
	}
}

type fixture struct {
	t    *testing.T
	srv  *Server
	h    http.Handler
	reg  *devices.Registry
	cfg  *config.Config
	skew atomic.Int64 // added to the wall clock of the registry and server
}

func (f *fixture) now() time.Time { return time.Now().Add(time.Duration(f.skew.Load())) }

// advance moves the fixture clock forward by d.
func (f *fixture) advance(d time.Duration) { f.skew.Add(int64(d)) }

// newFixture builds a server whose Watchdog (fingerprint aaaa…, the one in
// sampleWebhook) is already firing, so webhooks carrying it change nothing.
func newFixture(t *testing.T, static ...devices.Device) *fixture {
	t.Helper()
	f := buildFixture(t, nil, static...)
	f.srv.watchdog.Observe([]payload.Item{{FP: "aaaaaaaaaaaaaaaa", St: payload.StatusFiring, Name: "Watchdog"}}, f.now())
	f.srv.lastWD = payload.WatchdogFiring // as if already reported
	return f
}

// newFixtureWith builds a server that has not received any Watchdog, after
// adjust (if not nil) changed the configuration.
func newFixtureWith(t *testing.T, adjust func(*config.Config)) *fixture {
	t.Helper()
	return buildFixture(t, adjust)
}

func buildFixture(t *testing.T, adjust func(*config.Config), static ...devices.Device) *fixture {
	t.Helper()
	cfg := &config.Config{
		Listen:          ":0",
		APIToken:        apiToken,
		WebhookToken:    webhookToken,
		VAPIDSubject:    "mailto:ops@example.org",
		RegistrationTTL: 72 * time.Hour,
		AlertTTL:        24 * time.Hour,
		Watchdog: config.Watchdog{
			Labels:      map[string]string{"alertname": "Watchdog"},
			Interval:    6 * time.Minute,
			Timeout:     24 * time.Minute,
			ForgetAfter: 24 * time.Hour,
		},
		Devices: static,
	}
	if adjust != nil {
		adjust(cfg)
	}
	f := &fixture{t: t, cfg: cfg}
	reg, err := devices.New(static, cfg.RegistrationTTL, f.now)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := webpush.GenerateVAPIDKeys()
	if err != nil {
		t.Fatal(err)
	}
	wd := watchdog.New(watchdog.Options{
		Interval:    cfg.Watchdog.Interval,
		Timeout:     cfg.Watchdog.Timeout,
		ForgetAfter: cfg.Watchdog.ForgetAfter,
		Disabled:    !cfg.Watchdog.IsEnabled(),
		Start:       f.now(),
	})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	dopts := delivery.Options{MinBackoff: 10 * time.Millisecond, MaxBackoff: 50 * time.Millisecond}
	s := newServer(cfg, reg, wd, webpush.NewSender(keys, cfg.VAPIDSubject), dopts, keys.PublicKey(), log)
	s.now = f.now
	t.Cleanup(s.Close)
	f.srv, f.h, f.reg = s, s.Handler(), reg
	return f
}

// flush waits until every queued push has been delivered or given up.
func (f *fixture) flush() {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := f.srv.dispatcher.WaitIdle(ctx); err != nil {
		f.t.Fatalf("pushes still pending: %v", err)
	}
}

// webhook posts body to /webhook, checks the 200 and waits for delivery.
func (f *fixture) webhook(body string) {
	f.t.Helper()
	if rec := f.do("POST", "/webhook", webhookToken, body); rec.Code != 200 {
		f.t.Fatalf("webhook: %d %s", rec.Code, rec.Body)
	}
	f.flush()
}

// tick runs one monitor tick (lease pruning, Watchdog evaluation) and waits
// for the resulting pushes.
func (f *fixture) tick() {
	f.t.Helper()
	f.srv.tick()
	f.flush()
}

// ofType returns the pushes of message type typ.
func ofType(got []received, typ string) []received {
	var out []received
	for _, r := range got {
		if r.Msg.Type == typ {
			out = append(out, r)
		}
	}
	return out
}

func (f *fixture) do(method, path, token, body string) *httptest.ResponseRecorder {
	f.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

// register registers a device of ps under id, waits for the heartbeat that
// answers a new registration and forgets it, so tests count only the pushes
// that follow.
func (f *fixture) register(ps *pushService, id string) devices.Device {
	f.t.Helper()
	d := ps.device(id)
	b, _ := json.Marshal(d)
	if rec := f.do("POST", "/api/v1/devices", apiToken, string(b)); rec.Code != 200 {
		f.t.Fatalf("register: %d %s", rec.Code, rec.Body)
	}
	f.flush()
	if got := ps.received(); len(got) != 1 || got[0].Msg.Type != payload.TypeHeartbeat {
		f.t.Fatalf("registration heartbeat: %+v", got)
	}
	ps.reset()
	return d
}

const sampleWebhook = `{
  "version": "4",
  "groupKey": "{}:{alertname=\"HighCPU\"}",
  "truncatedAlerts": 0,
  "status": "firing",
  "receiver": "openmobilealerts",
  "groupLabels": {"alertname": "HighCPU"},
  "commonLabels": {"alertname": "HighCPU"},
  "commonAnnotations": {},
  "externalURL": "http://alertmanager:9093",
  "alerts": [
    {
      "status": "firing",
      "labels": {"alertname": "HighCPU", "severity": "critical", "instance": "db-1:9100", "job": "node"},
      "annotations": {"summary": "CPU above 95% on db-1 for 10m"},
      "startsAt": "2026-11-27T09:50:00Z",
      "endsAt": "0001-01-01T00:00:00Z",
      "generatorURL": "http://prometheus/graph",
      "fingerprint": "4e1a8f0c2b7d9e35"
    },
    {
      "status": "firing",
      "labels": {"alertname": "Watchdog", "severity": "none"},
      "annotations": {"summary": "Alerting pipeline heartbeat. Always firing."},
      "startsAt": "2026-11-27T08:00:00Z",
      "endsAt": "2026-11-27T10:05:00Z",
      "generatorURL": "http://prometheus/graph",
      "fingerprint": "aaaaaaaaaaaaaaaa"
    }
  ]
}`

func TestHealthVAPIDMetrics(t *testing.T) {
	f := newFixture(t)
	if rec := f.do("GET", "/healthz", "", ""); rec.Code != 200 || rec.Body.String() != "ok" {
		t.Fatalf("healthz: %d %q", rec.Code, rec.Body)
	}
	rec := f.do("GET", "/api/v1/vapid", "", "")
	var v map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != 200 {
		t.Fatalf("vapid: %d %s", rec.Code, rec.Body)
	}
	if raw, err := base64.RawURLEncoding.DecodeString(v["publicKey"]); err != nil || len(raw) != 65 || raw[0] != 4 {
		t.Fatalf("publicKey %q", v["publicKey"])
	}
	rec = f.do("GET", "/metrics", "", "")
	for _, name := range []string{"omabridge_devices_registered", "omabridge_messages_per_webhook", `omabridge_watchdog_state{state="firing"} 1`, "omabridge_heartbeat_requests_total"} {
		if !strings.Contains(rec.Body.String(), name) {
			t.Errorf("metrics missing %s", name)
		}
	}
	if rec := f.do("GET", "/webhook", "", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /webhook: %d", rec.Code)
	}
}

func TestAuth(t *testing.T) {
	f := newFixture(t)
	ps := newPushService(t, 201)
	b, _ := json.Marshal(ps.device("d1"))
	for _, tok := range []string{"", "wrong", apiToken + "x"} {
		rec := f.do("POST", "/api/v1/devices", tok, string(b))
		if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") == "" {
			t.Errorf("token %q: %d", tok, rec.Code)
		}
	}
	if rec := f.do("DELETE", "/api/v1/devices/d1", "", ""); rec.Code != 401 {
		t.Errorf("delete without token: %d", rec.Code)
	}
	if rec := f.do("POST", "/api/v1/devices/d1/test", webhookToken, ""); rec.Code != 401 {
		t.Errorf("test with webhook token: %d", rec.Code)
	}
	if rec := f.do("POST", "/webhook", "", sampleWebhook); rec.Code != 401 {
		t.Errorf("webhook without token: %d", rec.Code)
	}
	if rec := f.do("POST", "/webhook", apiToken, sampleWebhook); rec.Code != 401 {
		t.Errorf("webhook with api token: %d", rec.Code)
	}
	// Lower-case scheme is accepted.
	req := httptest.NewRequest("POST", "/api/v1/devices", strings.NewReader(string(b)))
	req.Header.Set("Authorization", "bearer "+apiToken)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Errorf("lower-case bearer: %d", rec.Code)
	}
	f.flush() // the registration heartbeat
}

func TestWebhookOptionalToken(t *testing.T) {
	f := newFixture(t)
	f.cfg.WebhookToken = ""
	if rec := f.do("POST", "/webhook", "", sampleWebhook); rec.Code != 200 {
		t.Fatalf("webhook without configured token: %d %s", rec.Code, rec.Body)
	}
}

func TestWebhookBasicAuth(t *testing.T) {
	f := newFixture(t)
	f.cfg.WebhookToken = ""
	f.cfg.WebhookBasicAuth = config.BasicAuth{Username: "am", Password: "pw"}
	for _, c := range []struct {
		user, pass string
		want       int
	}{{"am", "pw", 200}, {"am", "nope", 401}, {"other", "pw", 401}, {"", "", 401}} {
		req := httptest.NewRequest("POST", "/webhook", strings.NewReader(sampleWebhook))
		if c.user != "" {
			req.SetBasicAuth(c.user, c.pass)
		}
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s:%s: %d, want %d", c.user, c.pass, rec.Code, c.want)
		}
		if c.want == 401 && !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Basic ") {
			t.Errorf("%s:%s: WWW-Authenticate %q", c.user, c.pass, rec.Header().Get("WWW-Authenticate"))
		}
	}
	// A bearer token is not accepted in place of basic credentials.
	if rec := f.do("POST", "/webhook", webhookToken, sampleWebhook); rec.Code != 401 {
		t.Errorf("bearer with basic auth configured: %d", rec.Code)
	}
}

func TestDeviceAPI(t *testing.T) {
	f := newFixture(t)
	ps := newPushService(t, 201)
	d := ps.device("0b7c7f9e-1d2a-4c3b-9e8f-123456789abc")
	b, _ := json.Marshal(d)
	rec := f.do("POST", "/api/v1/devices", apiToken, string(b))
	if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != `{"id":"`+d.ID+`","ttl":259200}` {
		t.Fatalf("register: %d %s", rec.Code, rec.Body)
	}
	f.flush()
	ps.reset()
	if rec := f.do("POST", "/api/v1/devices", apiToken, `{"id":"x","endpoint":"https://a/b","p256dh":"AA","auth":"AA"}`); rec.Code != 400 {
		t.Errorf("invalid device: %d", rec.Code)
	}
	if rec := f.do("POST", "/api/v1/devices", apiToken, `not json`); rec.Code != 400 {
		t.Errorf("bad json: %d", rec.Code)
	}

	// Test push.
	if rec := f.do("POST", "/api/v1/devices/unknown/test", apiToken, ""); rec.Code != 404 {
		t.Errorf("test unknown: %d", rec.Code)
	}
	if rec := f.do("POST", "/api/v1/devices/"+d.ID+"/test", apiToken, ""); rec.Code != 202 {
		t.Fatalf("test: %d", rec.Code)
	}
	f.flush()
	got := ps.received()
	if len(got) != 1 || got[0].Msg.Type != payload.TypeTest || got[0].Msg.Items == nil || len(got[0].Msg.Items) != 0 {
		t.Fatalf("test push: %+v", got)
	}

	if rec := f.do("DELETE", "/api/v1/devices/"+d.ID, apiToken, ""); rec.Code != 204 {
		t.Fatalf("delete: %d", rec.Code)
	}
	if _, ok := f.reg.Get(d.ID); ok {
		t.Fatal("device still registered")
	}
	if rec := f.do("DELETE", "/api/v1/devices/"+d.ID, apiToken, ""); rec.Code != 204 {
		t.Fatalf("delete again: %d", rec.Code)
	}
}

// A new or changed registration is answered with a heartbeat to that device
// only; renewals with the same subscription push nothing.
func TestRegistrationHeartbeat(t *testing.T) {
	f := newFixture(t)
	other, ps := newPushService(t, 201), newPushService(t, 201)
	f.register(other, "other")
	f.srv.watchdog.Observe([]payload.Item{{FP: "aaaaaaaaaaaaaaaa", St: payload.StatusFiring, Name: "Watchdog"}}, f.now())

	d := ps.device("d")
	post := func(d devices.Device) {
		t.Helper()
		b, _ := json.Marshal(d)
		if rec := f.do("POST", "/api/v1/devices", apiToken, string(b)); rec.Code != 200 {
			t.Fatalf("register: %d %s", rec.Code, rec.Body)
		}
		f.flush()
	}
	post(d)
	got := ps.received()
	if len(got) != 1 || got[0].Msg.Type != payload.TypeHeartbeat || got[0].Header.Get("Topic") != "heartbeat" {
		t.Fatalf("new registration: %+v", got)
	}
	if hb := got[0].Msg.HB; hb.Reason != payload.ReasonRegister || hb.Req != "" || hb.WD == nil || hb.WD.St != payload.WatchdogFiring || hb.WD.Timeout != 1440 {
		t.Fatalf("registration heartbeat: %+v", got[0].Msg.HB)
	}
	if h := got[0].Header; h.Get("TTL") != "86400" || h.Get("Urgency") != "normal" {
		t.Fatalf("registration heartbeat headers: %v", h)
	}

	// Renewal, also with a new name: silent.
	post(d)
	d.Name = "renamed"
	post(d)
	if n := len(ps.received()); n != 1 {
		t.Fatalf("renewals pushed: %d pushes", n)
	}

	// New endpoint: heartbeat to the new endpoint.
	d.Endpoint = ps.srv.URL + "/up/rotated"
	post(d)
	got = ps.received()
	if len(got) != 2 || got[1].Msg.Type != payload.TypeHeartbeat {
		t.Fatalf("endpoint change: %+v", got)
	}
	if n := len(other.received()); n != 0 {
		t.Fatalf("other device got %d pushes", n)
	}
}

// A lease that is not renewed runs out: the device gets nothing more, is
// pruned on the next heartbeat tick, and registering again revives it.
func TestRegistrationLeaseExpiry(t *testing.T) {
	f := newFixture(t)
	ps, renewing := newPushService(t, 201), newPushService(t, 201)
	d := f.register(ps, "d")
	r := f.register(renewing, "r")

	f.advance(f.cfg.RegistrationTTL - time.Minute)
	b, _ := json.Marshal(r)
	if rec := f.do("POST", "/api/v1/devices", apiToken, string(b)); rec.Code != 200 {
		t.Fatalf("renew: %d", rec.Code)
	}
	f.advance(time.Minute)

	f.webhook(sampleWebhook)
	if n := len(ps.received()); n != 0 {
		t.Fatalf("expired device got %d pushes", n)
	}
	if n := len(ofType(renewing.received(), payload.TypeAlert)); n != 1 {
		t.Fatalf("renewed device got %d alert pushes", n)
	}
	if m := f.do("GET", "/metrics", "", "").Body.String(); !strings.Contains(m, `omabridge_devices_registered{kind="dynamic"} 1`) {
		t.Errorf("metrics count expired lease:\n%s", m)
	}
	f.tick()
	if _, d := f.reg.Counts(); d != 1 {
		t.Fatalf("%d dynamic devices after prune", d)
	}

	f.register(ps, d.ID) // fails unless the registration heartbeat arrives
}

func TestStaticDeviceConflict(t *testing.T) {
	ps := newPushService(t, 201)
	d := ps.device("static")
	f := newFixture(t, d)
	b, _ := json.Marshal(d)
	if rec := f.do("POST", "/api/v1/devices", apiToken, string(b)); rec.Code != 409 {
		t.Errorf("upsert static: %d", rec.Code)
	}
	if rec := f.do("DELETE", "/api/v1/devices/static", apiToken, ""); rec.Code != 409 {
		t.Errorf("delete static: %d", rec.Code)
	}
}

func TestWebhookDelivery(t *testing.T) {
	f := newFixture(t)
	ps1, ps2 := newPushService(t, 201), newPushService(t, 201)
	f.register(ps1, "d1")
	f.register(ps2, "d2")

	f.webhook(sampleWebhook)
	for _, ps := range []*pushService{ps1, ps2} {
		// The Watchdog alert is not forwarded (and its state is unchanged);
		// only the alert message is pushed.
		got := ps.received()
		if len(got) != 1 {
			t.Fatalf("got %d pushes, want 1", len(got))
		}
		alert := got[0]
		if alert.Msg.Type != payload.TypeAlert || alert.Msg.Part != [2]int{1, 1} || len(alert.Msg.Items) != 1 {
			t.Errorf("alert message: %+v", alert.Msg)
		}
		if h := alert.Header; h.Get("TTL") != "86400" || h.Get("Urgency") != "high" || h.Get("Content-Encoding") != "aes128gcm" || !strings.HasPrefix(h.Get("Authorization"), "vapid t=") || h.Get("Topic") != "" {
			t.Errorf("alert headers: %v", h)
		}
		if it := alert.Msg.Items[0]; it.FP != "4e1a8f0c2b7d9e35" || it.End != "" || it.Sev != "critical" || len(it.GK) != 16 {
			t.Errorf("alert item: %+v", it)
		}
	}
	// The Watchdog was recorded.
	if wd := f.srv.watchdog.Snapshot(f.now()); wd.St != payload.WatchdogFiring || len(wd.FPs) != 1 || wd.FPs[0] != "aaaaaaaaaaaaaaaa" {
		t.Errorf("watchdog state: %+v", wd)
	}
	m := f.do("GET", "/metrics", "", "").Body.String()
	for _, want := range []string{
		`omabridge_webhooks_received_total{code="200"} 1`,
		`omabridge_pushes_sent_total{type="alert"} 2`,
		`omabridge_watchdog_last_seen_timestamp_seconds{fp="aaaaaaaaaaaaaaaa",status="firing"}`,
		`omabridge_push_queue_length 0`,
		`omabridge_devices_registered{kind="dynamic"} 2`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
}

// A transient failure on one device never affects the webhook response or
// the other devices; the bridge retries it internally.
func TestWebhookTransientFailureRetried(t *testing.T) {
	for _, status := range []int{429, 500, 503} {
		f := newFixture(t)
		ok, flaky := newPushService(t, 201), newPushService(t, 201)
		f.register(ok, "ok")
		f.register(flaky, "flaky")
		flaky.failFirst(2, status)
		f.webhook(sampleWebhook)
		if n := len(ok.received()); n != 1 {
			t.Errorf("status %d: healthy device got %d pushes", status, n)
		}
		got := flaky.received()
		if len(got) != 3 || got[2].Msg.Type != payload.TypeAlert {
			t.Errorf("status %d: flaky device got %d pushes, want 2 failures + 1 success", status, len(got))
		}
		if _, exists := f.reg.Get("flaky"); !exists {
			t.Errorf("status %d: device removed on transient failure", status)
		}
		m := f.do("GET", "/metrics", "", "").Body.String()
		for _, want := range []string{
			`omabridge_pushes_failed_total{class="transient",status="` + strconv.Itoa(status) + `",type="alert"} 2`,
			`omabridge_pushes_sent_total{type="alert"} 2`,
			`omabridge_webhooks_received_total{code="200"} 1`,
		} {
			if !strings.Contains(m, want) {
				t.Errorf("status %d: metrics missing %q", status, want)
			}
		}
	}

	// Network error: still 200; the registration heartbeat is retried (the
	// alert waits behind it) until the device is unregistered.
	f := newFixture(t)
	ps := newPushService(t, 201)
	b, _ := json.Marshal(ps.device("down"))
	ps.srv.Close()
	if rec := f.do("POST", "/api/v1/devices", apiToken, string(b)); rec.Code != 200 {
		t.Fatalf("register: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("POST", "/webhook", webhookToken, sampleWebhook); rec.Code != 200 {
		t.Errorf("network error: webhook returned %d", rec.Code)
	}
	time.Sleep(100 * time.Millisecond) // a few retries
	if rec := f.do("DELETE", "/api/v1/devices/down", apiToken, ""); rec.Code != 204 {
		t.Fatalf("delete: %d", rec.Code)
	}
	f.flush()
	m := f.do("GET", "/metrics", "", "").Body.String()
	for _, want := range []string{
		`omabridge_pushes_failed_total{class="transient",status="error",type="heartbeat"}`,
		`omabridge_pushes_dropped_total{reason="unregistered",type="alert"} 1`,
		`omabridge_pushes_dropped_total{reason="unregistered",type="heartbeat"} 1`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
}

func TestWebhookPermanentFailure(t *testing.T) {
	f := newFixture(t)
	ps := newPushService(t, 201)
	f.register(ps, "d")
	ps.setStatus(400)
	f.webhook(sampleWebhook)
	if n := len(ps.received()); n != 1 {
		t.Fatalf("permanent failure retried: %d pushes", n)
	}
	if _, ok := f.reg.Get("d"); !ok {
		t.Fatal("device removed on permanent failure")
	}
}

func TestWebhookGoneDevice(t *testing.T) {
	for _, status := range []int{404, 410} {
		ps := newPushService(t, 201)
		static := ps.device("static")
		f := newFixture(t, static)
		f.register(ps, "dynamic")
		ps.setStatus(status)
		// Two parts: delivery to a gone device stops after the first one.
		f.webhook(manyAlerts(40))
		if _, ok := f.reg.Get("dynamic"); ok {
			t.Errorf("status %d: dynamic device not removed", status)
		}
		if _, ok := f.reg.Get("static"); !ok {
			t.Errorf("status %d: static device removed", status)
		}
		if n := len(ps.received()); n != 2 {
			t.Errorf("status %d: %d pushes, want 1 per device", status, n)
		}
	}
}

func TestWebhookBadRequestAndEmpty(t *testing.T) {
	f := newFixture(t)
	if rec := f.do("POST", "/webhook", webhookToken, "{"); rec.Code != 400 {
		t.Errorf("bad JSON: %d", rec.Code)
	}
	ps := newPushService(t, 201)
	f.register(ps, "d")
	f.webhook(`{"version":"4","alerts":[]}`)
	if len(ps.received()) != 0 {
		t.Error("push sent for empty webhook")
	}
}

// The bridge pushes every change of the aggregate Watchdog state to every
// device, and nothing while it stays the same.
func TestWatchdogChangePushes(t *testing.T) {
	f := newFixtureWith(t, nil)
	ps := newPushService(t, 201)
	f.register(ps, "d1")

	// A Watchdog-only webhook pushes no alert, only the change unknown -> firing.
	wh := strings.Replace(sampleWebhook, `"labels": {"alertname": "HighCPU"`, `"labels": {"alertname": "Watchdog", "x": "y"`, 1)
	f.webhook(wh)
	got := ps.received()
	if len(got) != 1 {
		t.Fatalf("got %d pushes, want 1", len(got))
	}
	hb := got[0]
	if hb.Msg.Type != payload.TypeHeartbeat || hb.Msg.HB.Reason != payload.ReasonChange || len(hb.Msg.Items) != 0 {
		t.Fatalf("change heartbeat: %+v", hb.Msg)
	}
	if wd := hb.Msg.HB.WD; wd.St != payload.WatchdogFiring || wd.Age == nil || wd.Interval != 360 || wd.Timeout != 1440 || len(wd.FPs) != 2 {
		t.Fatalf("change wd: %+v", wd)
	}
	if h := hb.Header; h.Get("TTL") != "86400" || h.Get("Urgency") != "normal" || h.Get("Topic") != "heartbeat" {
		t.Errorf("change headers: %v", h)
	}

	// Ticks while nothing changes push nothing.
	f.advance(20 * time.Minute)
	f.tick()
	if n := len(ps.received()); n != 1 {
		t.Fatalf("got %d pushes without a change", n)
	}

	// Past the timeout: silent, pushed once with high urgency.
	f.advance(5 * time.Minute)
	f.tick()
	f.tick()
	got = ps.received()
	if len(got) != 2 {
		t.Fatalf("got %d pushes, want 2", len(got))
	}
	if wd := got[1].Msg.HB.WD; got[1].Msg.HB.Reason != payload.ReasonChange || wd.St != payload.WatchdogSilent || wd.Age == nil || *wd.Age != 1500 {
		t.Fatalf("silent heartbeat: %+v", got[1].Msg.HB)
	}
	if h := got[1].Header; h.Get("Urgency") != "high" || h.Get("TTL") != "86400" {
		t.Errorf("silent headers: %v", h)
	}
	if m := f.do("GET", "/metrics", "", "").Body.String(); !strings.Contains(m, `omabridge_watchdog_state{state="silent"} 1`) {
		t.Errorf("metrics:\n%s", m)
	}

	// Back: firing.
	f.webhook(wh)
	if got = ps.received(); len(got) != 3 || got[2].Msg.HB.WD.St != payload.WatchdogFiring {
		t.Fatalf("recovery: %+v", got)
	}

	// Resolved: immediate, high urgency.
	f.webhook(strings.ReplaceAll(wh, `"status": "firing"`, `"status": "resolved"`))
	got = ps.received()
	if len(got) != 4 || got[3].Msg.HB.WD.St != payload.WatchdogResolved || got[3].Header.Get("Urgency") != "high" {
		t.Fatalf("resolved: %+v", got[len(got)-1])
	}
}

// With no Watchdog at all since start-up, the state turns silent after the
// timeout.
func TestWatchdogNeverReceived(t *testing.T) {
	f := newFixtureWith(t, nil)
	ps := newPushService(t, 201)
	f.register(ps, "d")
	if wd := f.srv.watchdog.Snapshot(f.now()); wd.St != payload.WatchdogUnknown {
		t.Fatalf("at start: %+v", wd)
	}
	f.advance(25 * time.Minute)
	f.tick()
	got := ps.received()
	if len(got) != 1 || got[0].Msg.HB.WD.St != payload.WatchdogSilent || got[0].Msg.HB.WD.Age != nil {
		t.Fatalf("pushes: %+v", got)
	}
}

func TestWatchdogDisabled(t *testing.T) {
	f := newFixtureWith(t, func(c *config.Config) { c.Watchdog.Enabled = new(false) })
	ps := newPushService(t, 201)
	f.register(ps, "d")
	f.webhook(strings.ReplaceAll(sampleWebhook, `"status": "firing"`, `"status": "resolved"`))
	f.advance(48 * time.Hour)
	f.tick()
	got := ps.received()
	if len(got) != 1 || got[0].Msg.Type != payload.TypeAlert {
		t.Fatalf("pushes with Watchdog disabled: %+v", got)
	}
	// Requested heartbeats report unknown.
	if rec := f.do("POST", "/api/v1/devices/d/heartbeat", apiToken, ""); rec.Code != http.StatusAccepted {
		t.Fatalf("heartbeat: %d", rec.Code)
	}
	f.flush()
	if got := ps.received(); len(got) != 2 || got[1].Msg.HB.WD.St != payload.WatchdogUnknown {
		t.Fatalf("requested heartbeat: %+v", got)
	}
}

func TestHeartbeatRequest(t *testing.T) {
	f := newFixture(t)
	ps, other := newPushService(t, 201), newPushService(t, 201)
	f.register(ps, "d")
	f.register(other, "o")

	for _, c := range []struct {
		name, path, token, body string
		want                    int
	}{
		{"no token", "/api/v1/devices/d/heartbeat", "", "", http.StatusUnauthorized},
		{"wrong token", "/api/v1/devices/d/heartbeat", "nope", "", http.StatusUnauthorized},
		{"unknown device", "/api/v1/devices/zz/heartbeat", apiToken, "", http.StatusNotFound},
		{"bad JSON", "/api/v1/devices/d/heartbeat", apiToken, "{", http.StatusBadRequest},
		{"bad req", "/api/v1/devices/d/heartbeat", apiToken, `{"req":"has space"}`, http.StatusBadRequest},
		{"long req", "/api/v1/devices/d/heartbeat", apiToken, `{"req":"` + strings.Repeat("x", 65) + `"}`, http.StatusBadRequest},
	} {
		if rec := f.do("POST", c.path, c.token, c.body); rec.Code != c.want {
			t.Errorf("%s: %d, want %d", c.name, rec.Code, c.want)
		}
	}
	f.flush()
	if n := len(ps.received()); n != 0 {
		t.Fatalf("rejected requests pushed %d", n)
	}

	// Empty body.
	if rec := f.do("POST", "/api/v1/devices/d/heartbeat", apiToken, ""); rec.Code != http.StatusAccepted {
		t.Fatalf("empty body: %d %s", rec.Code, rec.Body)
	}
	// With a request id.
	if rec := f.do("POST", "/api/v1/devices/d/heartbeat", apiToken, `{"req":"3f6c0e2a"}`); rec.Code != http.StatusAccepted {
		t.Fatalf("with req: %d %s", rec.Code, rec.Body)
	}
	f.flush()
	got := ps.received()
	if len(got) < 1 || len(got) > 2 {
		// The two requests may coalesce into the newest heartbeat.
		t.Fatalf("got %d pushes", len(got))
	}
	last := got[len(got)-1]
	if hb := last.Msg.HB; last.Msg.Type != payload.TypeHeartbeat || hb.Reason != payload.ReasonRequest || hb.Req != "3f6c0e2a" || hb.WD == nil || hb.WD.Timeout != 1440 {
		t.Fatalf("requested heartbeat: %+v", last.Msg.HB)
	}
	if h := last.Header; h.Get("Urgency") != "high" || h.Get("TTL") != "86400" || h.Get("Topic") != "heartbeat" {
		t.Errorf("requested heartbeat headers: %v", h)
	}
	if len(got) == 2 && (got[0].Msg.HB.Reason != payload.ReasonRequest || got[0].Msg.HB.Req != "") {
		t.Errorf("first requested heartbeat: %+v", got[0].Msg.HB)
	}
	if n := len(other.received()); n != 0 {
		t.Fatalf("other device got %d pushes", n)
	}
	if m := f.do("GET", "/metrics", "", "").Body.String(); !strings.Contains(m, "omabridge_heartbeat_requests_total 2") {
		t.Errorf("heartbeat request metric missing:\n%s", m)
	}
}

// Health pings switch to the fail URL while the Watchdog is silent.
func TestHealthPingsFollowWatchdog(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
	}))
	t.Cleanup(target.Close)
	f := newFixtureWith(t, func(c *config.Config) {
		c.HealthChecks = []config.HealthCheck{{
			URL: target.URL + "/uuid", FailURL: target.URL + "/uuid/fail",
			Interval: time.Hour, Method: "GET", Timeout: 5 * time.Second,
		}}
	})
	ctx := context.Background()
	f.srv.health.Ping(ctx, 0)
	f.advance(25 * time.Minute) // never received: silent
	f.srv.health.Ping(ctx, 0)
	f.webhook(sampleWebhook) // Watchdog firing again
	f.srv.health.Ping(ctx, 0)
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(paths, ",") != "/uuid,/uuid/fail,/uuid" {
		t.Fatalf("pinged %v", paths)
	}
}

// manyAlerts returns a webhook with n alerts, enough to need several parts
// for n ≳ 20.
func manyAlerts(n int) string {
	wh := payload.Webhook{Version: "4", GroupKey: "g"}
	for i := range n {
		wh.Alerts = append(wh.Alerts, payload.Alert{
			Status:      "firing",
			Labels:      map[string]string{"alertname": "HighCPU", "instance": fmt.Sprintf("db-%03d:9100", i), "job": "node"},
			Annotations: map[string]string{"summary": strings.Repeat("CPU is high. ", 8)},
			StartsAt:    time.Date(2026, 11, 27, 9, 50, 0, 0, time.UTC),
			Fingerprint: fmt.Sprintf("%016x", i),
		})
	}
	b, _ := json.Marshal(wh)
	return string(b)
}

func TestLabelConfigApplied(t *testing.T) {
	f := newFixture(t)
	f.cfg.Labels = config.Labels{Drop: []string{"job"}, Priority: []string{"instance"}}
	ps := newPushService(t, 201)
	f.register(ps, "d")
	f.webhook(sampleWebhook)
	it := ps.received()[0].Msg.Items[0]
	if _, ok := it.Lbl["job"]; ok || it.Lbl["instance"] != "db-1:9100" {
		t.Fatalf("labels: %v", it.Lbl)
	}
}

// Two Watchdog sources: one going silent is reported as silent even though
// the other keeps firing.
func TestWatchdogPerSource(t *testing.T) {
	f := newFixture(t)
	t0 := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	f.srv.now = func() time.Time { return t0 }
	two := strings.Replace(sampleWebhook, `"labels": {"alertname": "HighCPU"`, `"labels": {"alertname": "Watchdog", "cluster": "b"`, 1)
	two = strings.Replace(two, `"fingerprint": "4e1a8f0c2b7d9e35"`, `"fingerprint": "bbbbbbbbbbbbbbbb"`, 1)
	f.webhook(two)
	f.srv.now = func() time.Time { return t0.Add(30 * time.Minute) }
	f.webhook(sampleWebhook) // only source "aaaa" refreshed
	wd := f.srv.watchdog.Snapshot(t0.Add(30 * time.Minute))
	if wd.St != payload.WatchdogSilent || wd.Age == nil || *wd.Age != 1800 || len(wd.FPs) != 2 {
		t.Fatalf("snapshot: %+v", wd)
	}
}
