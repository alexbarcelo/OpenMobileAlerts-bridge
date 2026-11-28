package watchdog

import (
	"fmt"
	"os"
	"path/filepath"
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

func open(t *testing.T, path string, forget time.Duration) *Tracker {
	t.Helper()
	tr, err := Open(path, forget)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func TestTrackerLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watchdog.json")
	tr := open(t, path, 24*time.Hour)
	if wd := tr.Snapshot(t0, 6*time.Minute); wd.St != payload.WatchdogUnknown || wd.Age != nil || wd.Interval != 360 || wd.FPs != nil {
		t.Fatalf("initial: %+v", wd)
	}

	if changed, err := tr.Observe(nil, t0); changed || err != nil {
		t.Fatalf("empty observe: %v %v", changed, err)
	}
	if changed, err := tr.Observe(firing(fpA), t0); !changed || err != nil {
		t.Fatalf("first firing: %v %v", changed, err)
	}
	if changed, _ := tr.Observe(firing(fpA), t0.Add(5*time.Minute)); changed {
		t.Fatal("repeated firing reported as change")
	}
	wd := tr.Snapshot(t0.Add(7*time.Minute), 6*time.Minute)
	if wd.St != payload.WatchdogFiring || wd.Age == nil || *wd.Age != 120 || !slices.Equal(wd.FPs, []string{fpA}) {
		t.Fatalf("firing snapshot: %+v", wd)
	}

	// Any resolved source makes the state resolved.
	items := []payload.Item{item(fpA, payload.StatusFiring), item(fpB, payload.StatusResolved)}
	if changed, _ := tr.Observe(items, t0.Add(8*time.Minute)); !changed {
		t.Fatal("firing -> resolved not reported as change")
	}

	// State survives a restart.
	tr2 := open(t, path, 24*time.Hour)
	wd = tr2.Snapshot(t0.Add(9*time.Minute), 6*time.Minute)
	if wd.St != payload.WatchdogResolved || *wd.Age != 60 || len(wd.FPs) != 2 {
		t.Fatalf("reloaded snapshot: %+v", wd)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v %v", fi, err)
	}

	// The resolved source firing again clears the aggregate.
	if changed, _ := tr2.Observe(firing(fpB), t0.Add(10*time.Minute)); !changed {
		t.Fatal("resolved -> firing not reported as change")
	}
}

// A healthy source must not hide a silent one: age follows the stalest.
func TestSilentSourceNotMasked(t *testing.T) {
	tr := open(t, filepath.Join(t.TempDir(), "watchdog.json"), 24*time.Hour)
	_, _ = tr.Observe(firing(fpA, fpB), t0)
	for i := 1; i <= 4; i++ {
		_, _ = tr.Observe(firing(fpA), t0.Add(time.Duration(i)*15*time.Minute))
	}
	wd := tr.Snapshot(t0.Add(time.Hour), 15*time.Minute)
	if wd.St != payload.WatchdogFiring || *wd.Age != 3600 {
		t.Fatalf("age should follow the silent source: %+v (age %d)", wd, *wd.Age)
	}
	if !slices.Equal(wd.FPs, []string{fpB, fpA}) {
		t.Fatalf("fps not most recent last: %v", wd.FPs)
	}
}

func TestForgetAfter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watchdog.json")
	tr := open(t, path, 2*time.Hour)
	_, _ = tr.Observe([]payload.Item{item(fpB, payload.StatusResolved)}, t0)
	_, _ = tr.Observe(firing(fpA), t0.Add(90*time.Minute))
	if wd := tr.Snapshot(t0.Add(2*time.Hour), time.Minute); wd.St != payload.WatchdogResolved {
		t.Fatalf("before expiry: %+v", wd)
	}
	wd := tr.Snapshot(t0.Add(2*time.Hour+time.Second), time.Minute)
	if wd.St != payload.WatchdogFiring || !slices.Equal(wd.FPs, []string{fpA}) {
		t.Fatalf("after expiry: %+v", wd)
	}
	if n := len(open(t, path, 2*time.Hour).Sources(t0.Add(4 * time.Hour))); n != 0 {
		t.Fatalf("%d sources after everything expired", n)
	}
}

// Beyond the cap, the least recently seen fingerprint is evicted, even if
// it was first seen long ago and a still-active one was first seen earlier.
func TestSourceCapEvictsLeastRecentlySeen(t *testing.T) {
	tr := open(t, filepath.Join(t.TempDir(), "watchdog.json"), 0)
	_, _ = tr.Observe(firing(fpA), t0)
	for i := range MaxSources + 3 {
		now := t0.Add(time.Duration(i+1) * time.Minute)
		_, _ = tr.Observe(firing(fmt.Sprintf("%016x", i), fpA), now)
	}
	fps := tr.Snapshot(t0.Add(time.Hour), time.Minute).FPs
	if len(fps) != MaxSources || !slices.Contains(fps, fpA) {
		t.Fatalf("fps: %v", fps)
	}
	if slices.Contains(fps, fmt.Sprintf("%016x", 0)) {
		t.Fatalf("oldest source not evicted: %v", fps)
	}
}

func TestLegacyFileIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watchdog.json")
	_ = os.WriteFile(path, []byte(`{"status":"firing","lastSeen":"2026-11-27T10:00:00Z","fingerprints":["x"]}`), 0o600)
	if wd := open(t, path, time.Hour).Snapshot(t0, time.Minute); wd.St != payload.WatchdogUnknown {
		t.Fatalf("legacy: %+v", wd)
	}
}
