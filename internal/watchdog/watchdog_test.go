package watchdog

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/alexbarcelo/openmobilealerts-bridge/internal/payload"
)

var t0 = time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)

const (
	fpA = "aaaaaaaaaaaaaaaa"
	fpB = "bbbbbbbbbbbbbbbb"
)

func item(fp, st string) payload.Item { return payload.Item{FP: fp, St: st, Name: "Watchdog"} }

func firing(fps ...string) []payload.Item {
	var out []payload.Item
	for _, fp := range fps {
		out = append(out, item(fp, payload.StatusFiring))
	}
	return out
}

// opts are evaluation options with an interval of 6m and a timeout of 24m,
// started at t0.
func opts(forget time.Duration) Options {
	return Options{Interval: 6 * time.Minute, Timeout: 24 * time.Minute, ForgetAfter: forget, Start: t0}
}

func TestTrackerLifecycle(t *testing.T) {
	tr := New(opts(24 * time.Hour))
	if wd := tr.Snapshot(t0); wd.St != payload.WatchdogUnknown || wd.Age != nil || wd.Interval != 360 || wd.Timeout != 1440 || wd.FPs != nil {
		t.Fatalf("initial: %+v", wd)
	}

	if tr.Observe(nil, t0) {
		t.Fatal("empty observe reported as change")
	}
	if !tr.Observe(firing(fpA), t0) {
		t.Fatal("first firing not reported as change")
	}
	if tr.Observe(firing(fpA), t0.Add(5*time.Minute)) {
		t.Fatal("repeated firing reported as change")
	}
	wd := tr.Snapshot(t0.Add(7 * time.Minute))
	if wd.St != payload.WatchdogFiring || wd.Age == nil || *wd.Age != 120 || !slices.Equal(wd.FPs, []string{fpA}) {
		t.Fatalf("firing snapshot: %+v", wd)
	}

	// Any resolved source makes the state resolved.
	items := []payload.Item{item(fpA, payload.StatusFiring), item(fpB, payload.StatusResolved)}
	if !tr.Observe(items, t0.Add(8*time.Minute)) {
		t.Fatal("firing -> resolved not reported as change")
	}
	wd = tr.Snapshot(t0.Add(9 * time.Minute))
	if wd.St != payload.WatchdogResolved || *wd.Age != 60 || len(wd.FPs) != 2 {
		t.Fatalf("resolved snapshot: %+v", wd)
	}

	// The resolved source firing again clears the aggregate.
	if !tr.Observe(firing(fpB), t0.Add(10*time.Minute)) {
		t.Fatal("resolved -> firing not reported as change")
	}
}

func TestSilentAfterTimeout(t *testing.T) {
	tr := New(opts(24 * time.Hour))
	tr.Observe(firing(fpA), t0)
	if st := tr.Status(t0.Add(24 * time.Minute)); st != payload.WatchdogFiring {
		t.Fatalf("at the timeout: %s", st)
	}
	wd := tr.Snapshot(t0.Add(25 * time.Minute))
	if wd.St != payload.WatchdogSilent || wd.Age == nil || *wd.Age != 1500 {
		t.Fatalf("after the timeout: %+v", wd)
	}
	// Receiving it again clears the silence (reported as a change).
	if !tr.Observe(firing(fpA), t0.Add(30*time.Minute)) {
		t.Fatal("silent -> firing not reported as change")
	}
	// Resolved is worse than silent.
	tr.Observe([]payload.Item{item(fpB, payload.StatusResolved)}, t0.Add(31*time.Minute))
	if st := tr.Status(t0.Add(2 * time.Hour)); st != payload.WatchdogResolved {
		t.Fatalf("silent + resolved: %s", st)
	}
}

func TestUnknownBecomesSilentAfterStart(t *testing.T) {
	tr := New(opts(24 * time.Hour))
	if st := tr.Status(t0.Add(24 * time.Minute)); st != payload.WatchdogUnknown {
		t.Fatalf("within the timeout of start: %s", st)
	}
	wd := tr.Snapshot(t0.Add(25 * time.Minute))
	if wd.St != payload.WatchdogSilent || wd.Age != nil || wd.FPs != nil {
		t.Fatalf("never received after the timeout: %+v", wd)
	}
	// A source forgotten long after it went silent keeps the state silent.
	tr.Observe(firing(fpA), t0.Add(time.Hour))
	if st := tr.Status(t0.Add(26 * time.Hour)); st != payload.WatchdogSilent {
		t.Fatalf("after forgetting the only source: %s", st)
	}
}

func TestDisabled(t *testing.T) {
	o := opts(24 * time.Hour)
	o.Disabled = true
	tr := New(o)
	if tr.Enabled() {
		t.Fatal("enabled")
	}
	if tr.Observe([]payload.Item{item(fpA, payload.StatusResolved)}, t0) {
		t.Fatal("disabled tracker reported a change")
	}
	wd := tr.Snapshot(t0.Add(time.Minute))
	if wd.St != payload.WatchdogUnknown || wd.Age != nil || !slices.Equal(wd.FPs, []string{fpA}) {
		t.Fatalf("disabled: %+v", wd)
	}
	if wd := tr.Snapshot(t0.Add(48 * time.Hour)); wd.St != payload.WatchdogUnknown {
		t.Fatalf("disabled, long after start: %+v", wd)
	}
}

// A healthy source must not hide a silent one.
func TestSilentSourceNotMasked(t *testing.T) {
	tr := New(opts(24 * time.Hour))
	tr.Observe(firing(fpA, fpB), t0)
	for i := 1; i <= 4; i++ {
		tr.Observe(firing(fpA), t0.Add(time.Duration(i)*15*time.Minute))
	}
	wd := tr.Snapshot(t0.Add(time.Hour))
	if wd.St != payload.WatchdogSilent || wd.Age == nil || *wd.Age != 3600 {
		t.Fatalf("the silent source should win: %+v", wd)
	}
	if !slices.Equal(wd.FPs, []string{fpB, fpA}) {
		t.Fatalf("fps not most recent last: %v", wd.FPs)
	}
}

func TestForgetAfter(t *testing.T) {
	o := opts(2 * time.Hour)
	o.Timeout = 0 // no silence, to watch forgetting alone
	tr := New(o)
	tr.Observe([]payload.Item{item(fpB, payload.StatusResolved)}, t0)
	tr.Observe(firing(fpA), t0.Add(90*time.Minute))
	if wd := tr.Snapshot(t0.Add(2 * time.Hour)); wd.St != payload.WatchdogResolved {
		t.Fatalf("before expiry: %+v", wd)
	}
	wd := tr.Snapshot(t0.Add(2*time.Hour + time.Second))
	if wd.St != payload.WatchdogFiring || !slices.Equal(wd.FPs, []string{fpA}) {
		t.Fatalf("after expiry: %+v", wd)
	}
	if n := len(tr.Sources(t0.Add(4 * time.Hour))); n != 0 {
		t.Fatalf("%d sources after everything expired", n)
	}
}

// Beyond the cap, the least recently seen fingerprint is evicted, even if
// it was first seen long ago and a still-active one was first seen earlier.
func TestSourceCapEvictsLeastRecentlySeen(t *testing.T) {
	tr := New(opts(0))
	tr.Observe(firing(fpA), t0)
	for i := range MaxSources + 3 {
		now := t0.Add(time.Duration(i+1) * time.Minute)
		tr.Observe(firing(fmt.Sprintf("%016x", i), fpA), now)
	}
	fps := tr.Snapshot(t0.Add(time.Hour)).FPs
	if len(fps) != MaxSources || !slices.Contains(fps, fpA) {
		t.Fatalf("fps: %v", fps)
	}
	if slices.Contains(fps, fmt.Sprintf("%016x", 0)) {
		t.Fatalf("oldest source not evicted: %v", fps)
	}
}
