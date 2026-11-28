// Package watchdog tracks the state of the Watchdog alerts delivered by
// Alertmanager, so that the bridge can report it in its heartbeat pings.
//
// Each Watchdog alert (one per fingerprint, e.g. one per Prometheus
// instance or cluster) is tracked on its own; the reported state is the
// worst of them, so a healthy source cannot hide a silent one.
package watchdog

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/alexbarcelo/openmobilealerts-bridge/internal/fsutil"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/payload"
)

// MaxSources caps the number of Watchdog fingerprints tracked. When a new
// one arrives beyond the cap, the least recently seen is forgotten.
const MaxSources = payload.MaxWatchdogFingerprints

// Source is the last observation of one Watchdog alert.
type Source struct {
	FP       string    `json:"fp"`
	Status   string    `json:"status"`
	LastSeen time.Time `json:"lastSeen"`
}

// fileFormat is the persisted form, stored in state_dir/watchdog.json.
type fileFormat struct {
	Sources []Source `json:"sources"`
}

// Tracker records the last observation of every Watchdog alert. It is safe
// for concurrent use.
type Tracker struct {
	path        string
	forgetAfter time.Duration

	mu      sync.Mutex
	sources map[string]Source
}

// Open loads the tracker state from path (a missing file means no Watchdog
// seen yet). Sources not seen for forgetAfter are forgotten; zero keeps
// them forever.
func Open(path string, forgetAfter time.Duration) (*Tracker, error) {
	t := &Tracker{path: path, forgetAfter: forgetAfter, sources: make(map[string]Source)}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return t, nil
	}
	if err != nil {
		return nil, err
	}
	var f fileFormat
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, s := range f.Sources {
		if s.FP == "" || (s.Status != payload.WatchdogFiring && s.Status != payload.WatchdogResolved) {
			continue
		}
		t.sources[s.FP] = s
	}
	t.evictLocked()
	return t, nil
}

// Observe records the Watchdog items of one webhook call received at now
// and persists the result. It reports whether the aggregate state (see
// Snapshot) changed, including the first observation.
func (t *Tracker) Observe(items []payload.Item, now time.Time) (changed bool, err error) {
	if len(items) == 0 {
		return false, nil
	}
	now = now.UTC()

	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(now)
	before := t.statusLocked()
	for _, it := range items {
		st := payload.WatchdogResolved
		if it.Firing() {
			st = payload.WatchdogFiring
		}
		t.sources[it.FP] = Source{FP: it.FP, Status: st, LastSeen: now}
	}
	t.evictLocked()
	changed = t.statusLocked() != before

	data, err := json.MarshalIndent(fileFormat{Sources: t.sortedLocked()}, "", "  ")
	if err != nil {
		return changed, err
	}
	return changed, fsutil.WriteFileAtomic(t.path, append(data, '\n'), 0o600)
}

// Snapshot returns the Watchdog section of a heartbeat ping at now:
//
//   - st is "resolved" if any source is resolved, else "firing" if any
//     source is known, else "unknown";
//   - age is the age of the oldest observation among the sources in that
//     state, so a single silent source makes it grow;
//   - fps lists every tracked fingerprint, most recently seen last.
func (t *Tracker) Snapshot(now time.Time, interval time.Duration) payload.Watchdog {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(now)
	wd := payload.Watchdog{St: t.statusLocked(), Interval: int64(interval / time.Second)}
	for _, s := range t.sortedLocked() {
		wd.FPs = append(wd.FPs, s.FP)
		if s.Status != wd.St {
			continue
		}
		age := max(int64(now.Sub(s.LastSeen)/time.Second), 0)
		if wd.Age == nil || age > *wd.Age {
			wd.Age = &age
		}
	}
	return wd
}

// Sources returns the tracked sources at now, least recently seen first.
func (t *Tracker) Sources(now time.Time) []Source {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(now)
	return t.sortedLocked()
}

func (t *Tracker) statusLocked() string {
	st := payload.WatchdogUnknown
	for _, s := range t.sources {
		if s.Status == payload.WatchdogResolved {
			return payload.WatchdogResolved
		}
		st = payload.WatchdogFiring
	}
	return st
}

// pruneLocked forgets sources not seen for forgetAfter. Only memory is
// updated; the file catches up on the next Observe.
func (t *Tracker) pruneLocked(now time.Time) {
	if t.forgetAfter <= 0 {
		return
	}
	for fp, s := range t.sources {
		if now.Sub(s.LastSeen) > t.forgetAfter {
			delete(t.sources, fp)
		}
	}
}

// evictLocked enforces MaxSources, dropping the least recently seen.
func (t *Tracker) evictLocked() {
	if len(t.sources) <= MaxSources {
		return
	}
	for _, s := range t.sortedLocked()[:len(t.sources)-MaxSources] {
		delete(t.sources, s.FP)
	}
}

// sortedLocked returns the sources by LastSeen ascending, then fingerprint.
func (t *Tracker) sortedLocked() []Source {
	out := make([]Source, 0, len(t.sources))
	for _, s := range t.sources {
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b Source) int {
		return cmp.Or(a.LastSeen.Compare(b.LastSeen), strings.Compare(a.FP, b.FP))
	})
	return out
}
