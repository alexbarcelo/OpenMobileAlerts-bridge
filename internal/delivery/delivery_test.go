package delivery

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/alexbarcelo/openmobilealerts-bridge/internal/devices"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/payload"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/webpush"
)

// call is one Send seen by the fake pusher.
type call struct {
	dev  string
	msg  string // payload body
	opts webpush.Options
}

// fakePusher answers with respond (OK when nil). Queue logic is tested here
// without crypto; the server tests cover the real sender end to end.
type fakePusher struct {
	mu      sync.Mutex
	calls   []call
	respond func(c call, n int) webpush.Result // n: 0-based call index
}

func (p *fakePusher) Send(ctx context.Context, dev devices.Device, body []byte, opts webpush.Options) webpush.Result {
	p.mu.Lock()
	c := call{dev: dev.ID, msg: string(body), opts: opts}
	n := len(p.calls)
	p.calls = append(p.calls, c)
	respond := p.respond
	p.mu.Unlock()
	if respond == nil {
		return webpush.Result{Class: webpush.OK, Status: 201}
	}
	return respond(c, n)
}

func (p *fakePusher) got() []call {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]call(nil), p.calls...)
}

func device(t *testing.T, id string) devices.Device {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auth := make([]byte, 16)
	_, _ = rand.Read(auth)
	return devices.Device{
		ID:       id,
		Endpoint: "https://push.example.org/" + id,
		P256dh:   base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()),
		Auth:     base64.RawURLEncoding.EncodeToString(auth),
	}
}

type fixture struct {
	t    *testing.T
	reg  *devices.Registry
	p    *fakePusher
	d    *Dispatcher
	prom *prometheus.Registry
}

func newFixture(t *testing.T, p *fakePusher, o Options, ids ...string) *fixture {
	t.Helper()
	reg, err := devices.New(nil, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if _, err := reg.Upsert(device(t, id)); err != nil {
			t.Fatal(err)
		}
	}
	prom := prometheus.NewRegistry()
	if o.AlertTTL == 0 {
		o.AlertTTL = time.Hour
	}
	if o.MinBackoff == 0 {
		o.MinBackoff, o.MaxBackoff = time.Millisecond, 5*time.Millisecond
	}
	o.Registerer = prom
	d := New(reg, p, o, slog.New(slog.DiscardHandler))
	t.Cleanup(func() { d.Close(time.Second) })
	return &fixture{t: t, reg: reg, p: p, d: d, prom: prom}
}

func (f *fixture) idle() {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := f.d.WaitIdle(ctx); err != nil {
		f.t.Fatal("queues not drained")
	}
}

// counter returns the value of the counter name with exactly the labels
// given as name/value pairs (0 if absent).
func (f *fixture) counter(name string, labels ...string) float64 {
	f.t.Helper()
	mfs, err := f.prom.Gather()
	if err != nil {
		f.t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
	metrics:
		for _, m := range mf.GetMetric() {
			if len(m.GetLabel())*2 != len(labels) {
				continue
			}
			for i, l := range m.GetLabel() {
				if l.GetName() != labels[2*i] || l.GetValue() != labels[2*i+1] {
					continue metrics
				}
			}
			return m.GetCounter().GetValue()
		}
	}
	return 0
}

func (f *fixture) dropped(typ, reason string) int {
	return int(f.counter("omabridge_pushes_dropped_total", "reason", reason, "type", typ))
}

func msg(typ, body string) payload.Encoded {
	m := payload.Message{V: 1, Type: typ, Part: [2]int{1, 1}}
	if typ == payload.TypeHeartbeat {
		m.HB = &payload.Heartbeat{}
	}
	return payload.Encoded{Message: m, Body: []byte(body)}
}

func bodies(calls []call, dev string) []string {
	var out []string
	for _, c := range calls {
		if c.dev == dev {
			out = append(out, c.msg)
		}
	}
	return out
}

func TestRetriesInOrderWithoutBlockingOthers(t *testing.T) {
	var flakyCalls int
	p := &fakePusher{}
	p.respond = func(c call, _ int) webpush.Result {
		if c.dev == "flaky" {
			flakyCalls++ // only touched by the flaky worker
			if flakyCalls <= 3 {
				return webpush.Result{Class: webpush.Transient, Status: 503}
			}
		}
		return webpush.Result{Class: webpush.OK, Status: 201}
	}
	f := newFixture(t, p, Options{}, "flaky", "ok")
	f.d.Enqueue([]payload.Encoded{msg(payload.TypeAlert, "m1"), msg(payload.TypeAlert, "m2")})
	f.idle()
	calls := p.got()
	if got := strings.Join(bodies(calls, "ok"), ","); got != "m1,m2" {
		t.Errorf("ok device: %s", got)
	}
	if got := strings.Join(bodies(calls, "flaky"), ","); got != "m1,m1,m1,m1,m2" {
		t.Errorf("flaky device: %s", got)
	}
	if n := f.counter("omabridge_pushes_failed_total", "class", "transient", "status", "503", "type", "alert"); n != 3 {
		t.Errorf("transient failures counted: %v", n)
	}
	if n := f.counter("omabridge_pushes_sent_total", "type", "alert"); n != 4 {
		t.Errorf("sent: %v", n)
	}
}

func TestExpiredMessagesDropped(t *testing.T) {
	var mu sync.Mutex
	clock := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	p := &fakePusher{respond: func(c call, n int) webpush.Result {
		mu.Lock()
		clock = clock.Add(25 * time.Minute) // each attempt takes "25m"
		mu.Unlock()
		return webpush.Result{Class: webpush.Transient}
	}}
	f := newFixture(t, p, Options{AlertTTL: time.Hour, Now: now}, "d")
	f.d.Enqueue([]payload.Encoded{msg(payload.TypeAlert, "m1")})
	f.idle()
	calls := p.got()
	if len(calls) != 3 {
		t.Fatalf("%d attempts, want 3 within the 1h TTL", len(calls))
	}
	// The TTL header shrinks to the remaining lifetime.
	if calls[0].opts.TTL != time.Hour || calls[1].opts.TTL != 35*time.Minute || calls[2].opts.TTL != 10*time.Minute {
		t.Errorf("TTLs: %v %v %v", calls[0].opts.TTL, calls[1].opts.TTL, calls[2].opts.TTL)
	}
	if n := f.dropped("alert", "expired"); n != 1 {
		t.Errorf("expired drops: %d", n)
	}
}

// block makes the pusher hold the first call until release is closed.
func block() (*fakePusher, chan struct{}, chan struct{}) {
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	p := &fakePusher{respond: func(c call, n int) webpush.Result {
		if n == 0 {
			once.Do(func() { close(started) })
			<-release
		}
		return webpush.Result{Class: webpush.OK}
	}}
	return p, started, release
}

func TestHeartbeatsCoalesced(t *testing.T) {
	p, started, release := block()
	f := newFixture(t, p, Options{}, "d")
	f.d.Enqueue([]payload.Encoded{msg(payload.TypeHeartbeat, "hb1")})
	<-started
	f.d.Enqueue([]payload.Encoded{msg(payload.TypeHeartbeat, "hb2")})
	f.d.Enqueue([]payload.Encoded{msg(payload.TypeAlert, "a1")})
	f.d.Enqueue([]payload.Encoded{msg(payload.TypeHeartbeat, "hb3")})
	close(release)
	f.idle()
	calls := p.got()
	if got := strings.Join(bodies(calls, "d"), ","); got != "hb1,a1,hb3" {
		t.Fatalf("sent %s, want the in-flight heartbeat, the alert and only the newest heartbeat", got)
	}
	if c := calls[0]; c.opts.Topic != HeartbeatTopic || c.opts.TTL != time.Hour {
		t.Errorf("heartbeat opts: %+v", c.opts)
	}
	if c := calls[1]; c.opts.Topic != "" || c.opts.TTL != time.Hour {
		t.Errorf("alert opts: %+v", c.opts)
	}
}

func TestOverflowDropsOldestPending(t *testing.T) {
	p, started, release := block()
	f := newFixture(t, p, Options{QueueSize: 3}, "d")
	f.d.Enqueue([]payload.Encoded{msg(payload.TypeAlert, "a1")})
	<-started
	f.d.Enqueue([]payload.Encoded{
		msg(payload.TypeAlert, "a2"), msg(payload.TypeAlert, "a3"),
		msg(payload.TypeAlert, "a4"), msg(payload.TypeAlert, "a5"),
	})
	close(release)
	f.idle()
	if got := strings.Join(bodies(p.got(), "d"), ","); got != "a1,a4,a5" {
		t.Fatalf("sent %s", got)
	}
	if n := f.dropped("alert", "overflow"); n != 2 {
		t.Errorf("overflow drops: %d", n)
	}
}

func TestGoneRemovesDynamicDeviceAndDropsQueue(t *testing.T) {
	p := &fakePusher{respond: func(c call, n int) webpush.Result {
		return webpush.Result{Class: webpush.Gone, Status: 410}
	}}
	f := newFixture(t, p, Options{}, "d")
	f.d.Enqueue([]payload.Encoded{msg(payload.TypeAlert, "a1"), msg(payload.TypeAlert, "a2")})
	f.idle()
	if n := len(p.got()); n != 1 {
		t.Fatalf("%d sends to a gone device", n)
	}
	if _, ok := f.reg.Get("d"); ok {
		t.Fatal("gone device not removed")
	}
	if n := f.dropped("alert", "gone"); n != 1 {
		t.Errorf("gone drops: %d", n)
	}
}

func TestPermanentFailureNotRetried(t *testing.T) {
	p := &fakePusher{respond: func(c call, n int) webpush.Result {
		return webpush.Result{Class: webpush.Permanent, Status: 400}
	}}
	f := newFixture(t, p, Options{}, "d")
	f.d.Enqueue([]payload.Encoded{msg(payload.TypeAlert, "a1"), msg(payload.TypeAlert, "a2")})
	f.idle()
	if got := strings.Join(bodies(p.got(), "d"), ","); got != "a1,a2" {
		t.Fatalf("sent %s", got)
	}
}

func TestCloseDropsPending(t *testing.T) {
	p := &fakePusher{respond: func(c call, n int) webpush.Result {
		return webpush.Result{Class: webpush.Transient}
	}}
	f := newFixture(t, p, Options{MinBackoff: time.Hour, MaxBackoff: time.Hour}, "d")
	f.d.Enqueue([]payload.Encoded{msg(payload.TypeAlert, "a1"), msg(payload.TypeAlert, "a2")})
	start := time.Now()
	f.d.Close(50 * time.Millisecond)
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("Close took %v", el)
	}
	if n := f.dropped("alert", "shutdown"); n != 2 {
		t.Errorf("shutdown drops: %d", n)
	}
	f.d.Enqueue([]payload.Encoded{msg(payload.TypeAlert, "late")})
	if n := f.dropped("alert", "shutdown"); n != 3 {
		t.Errorf("enqueue after close not dropped: %d", n)
	}
}

func TestBackoff(t *testing.T) {
	d := &Dispatcher{opts: Options{MinBackoff: time.Second, MaxBackoff: 10 * time.Second}}
	for _, c := range []struct {
		attempt  int
		ra, want time.Duration
	}{
		{1, 0, time.Second}, {2, 0, 2 * time.Second}, {4, 0, 8 * time.Second},
		{5, 0, 10 * time.Second}, {50, 0, 10 * time.Second},
		{1, 3 * time.Second, 3 * time.Second}, {1, time.Hour, 10 * time.Second},
	} {
		if got := d.backoff(c.attempt, c.ra); got != c.want {
			t.Errorf("backoff(%d, %v) = %v, want %v", c.attempt, c.ra, got, c.want)
		}
	}
}

func TestUrgency(t *testing.T) {
	crit := payload.Message{Items: []payload.Item{{St: payload.StatusFiring, Sev: "critical"}}}
	resolvedCrit := payload.Message{Items: []payload.Item{{St: payload.StatusResolved, Sev: "critical"}}}
	hb := func(reason, st string) payload.Message {
		return payload.Message{HB: &payload.Heartbeat{Reason: reason, WD: &payload.Watchdog{St: st}}}
	}
	if Urgency(crit) != webpush.UrgencyHigh || Urgency(resolvedCrit) != webpush.UrgencyNormal {
		t.Fatal("alert urgency")
	}
	for _, c := range []struct {
		reason, st, want string
	}{
		{payload.ReasonChange, payload.WatchdogResolved, webpush.UrgencyHigh},
		{payload.ReasonChange, payload.WatchdogSilent, webpush.UrgencyHigh},
		{payload.ReasonChange, payload.WatchdogFiring, webpush.UrgencyNormal},
		{payload.ReasonRegister, payload.WatchdogUnknown, webpush.UrgencyNormal},
		{payload.ReasonRequest, payload.WatchdogFiring, webpush.UrgencyHigh},
	} {
		if got := Urgency(hb(c.reason, c.st)); got != c.want {
			t.Errorf("Urgency(%s, %s) = %s, want %s", c.reason, c.st, got, c.want)
		}
	}
}
