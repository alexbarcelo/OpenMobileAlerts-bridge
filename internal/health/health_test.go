package health

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/alexbarcelo/openmobilealerts-bridge/internal/config"
)

type hit struct{ method, path, header string }

type target struct {
	srv    *httptest.Server
	mu     sync.Mutex
	hits   []hit
	status atomic.Int32
}

func newTarget(t *testing.T) *target {
	tg := &target{}
	tg.status.Store(200)
	tg.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tg.mu.Lock()
		tg.hits = append(tg.hits, hit{r.Method, r.URL.Path, r.Header.Get("X-Test")})
		tg.mu.Unlock()
		w.WriteHeader(int(tg.status.Load()))
	}))
	t.Cleanup(tg.srv.Close)
	return tg
}

func (tg *target) got() []hit {
	tg.mu.Lock()
	defer tg.mu.Unlock()
	return append([]hit(nil), tg.hits...)
}

func hc(url, fail string) config.HealthCheck {
	return config.HealthCheck{URL: url, FailURL: fail, Interval: time.Hour, Method: "GET", Timeout: 5 * time.Second}
}

func TestPingSwitchesToFailURL(t *testing.T) {
	tg := newTarget(t)
	var failing atomic.Bool
	reg := prometheus.NewRegistry()
	c := hc(tg.srv.URL+"/uuid", tg.srv.URL+"/uuid/fail")
	c.Method, c.Headers = "POST", map[string]string{"X-Test": "yes"}
	p := New([]config.HealthCheck{c}, failing.Load, reg, slog.New(slog.DiscardHandler))

	if !p.Ping(context.Background(), 0) {
		t.Fatal("ok ping failed")
	}
	failing.Store(true)
	p.Ping(context.Background(), 0)
	failing.Store(false)
	p.Ping(context.Background(), 0)

	want := []hit{{"POST", "/uuid", "yes"}, {"POST", "/uuid/fail", "yes"}, {"POST", "/uuid", "yes"}}
	got := tg.got()
	if len(got) != len(want) {
		t.Fatalf("hits %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("hit %d = %v, want %v", i, got[i], want[i])
		}
	}
	if n := testutil.ToFloat64(p.pings.WithLabelValues("0", KindFail, "ok")); n != 1 {
		t.Errorf("fail pings metric = %v", n)
	}
	if n := testutil.ToFloat64(p.pings.WithLabelValues("0", KindOK, "ok")); n != 2 {
		t.Errorf("ok pings metric = %v", n)
	}
}

func TestLivenessOnlyWithoutFailURL(t *testing.T) {
	tg := newTarget(t)
	p := New([]config.HealthCheck{hc(tg.srv.URL+"/live", "")}, func() bool { return true }, nil, slog.New(slog.DiscardHandler))
	p.Ping(context.Background(), 0)
	if got := tg.got(); len(got) != 1 || got[0].path != "/live" || got[0].method != "GET" {
		t.Fatalf("hits %v", got)
	}
}

func TestFailureLoggedWithoutURL(t *testing.T) {
	tg := newTarget(t)
	tg.status.Store(302) // redirects are not followed and count as failures
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	p := New([]config.HealthCheck{hc(tg.srv.URL+"/secret-uuid", ""), hc("http://127.0.0.1:1/secret-uuid2", "")}, func() bool { return false }, nil, log)
	if p.Ping(context.Background(), 0) || p.Ping(context.Background(), 1) {
		t.Fatal("failed pings reported as ok")
	}
	if strings.Contains(logs.String(), "secret-uuid") {
		t.Fatalf("ping URL logged:\n%s", logs.String())
	}
	if !strings.Contains(logs.String(), "target=0") || !strings.Contains(logs.String(), "target=1") {
		t.Fatalf("targets not identified by index:\n%s", logs.String())
	}
	if n := testutil.ToFloat64(p.pings.WithLabelValues("1", KindOK, "error")); n != 1 {
		t.Errorf("error metric = %v", n)
	}
}

func TestRunPingsAtStartAndOnTrigger(t *testing.T) {
	tg := newTarget(t)
	live := newTarget(t)
	var failing atomic.Bool
	p := New([]config.HealthCheck{hc(tg.srv.URL+"/u", tg.srv.URL+"/u/fail"), hc(live.srv.URL+"/l", "")}, failing.Load, nil, slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); p.Run(ctx) }()
	defer func() { cancel(); <-done }()

	waitHits(t, tg, 1)
	waitHits(t, live, 1)
	failing.Store(true)
	p.Trigger()
	if got := waitHits(t, tg, 2); got[1].path != "/u/fail" {
		t.Fatalf("triggered ping: %v", got)
	}
	// Liveness-only targets are not triggered.
	time.Sleep(50 * time.Millisecond)
	if n := len(live.got()); n != 1 {
		t.Fatalf("liveness target pinged %d times", n)
	}
}

func waitHits(t *testing.T, tg *target, n int) []hit {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if got := tg.got(); len(got) >= n {
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("got %d hits, want %d", len(tg.got()), n)
	return nil
}
