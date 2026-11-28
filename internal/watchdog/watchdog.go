// Package watchdog tracks the state of the Watchdog alerts delivered by
// Alertmanager, so that the bridge can report it in its heartbeat pings.
//
// Each Watchdog alert (one per fingerprint, e.g. one per Prometheus
// instance or cluster) is tracked on its own; the reported state is the
// worst of them, so a healthy source cannot hide a silent one.
//
// State is kept in memory only: after a restart the state is unknown until
// the next Watchdog notification arrives.
package watchdog

import (
	"cmp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/alexbarcelo/openmobilealerts-bridge/internal/payload"
)

// MaxSources caps the number of Watchdog fingerprints tracked. When a new
// one arrives beyond the cap, the least recently seen is forgotten.
const MaxSources = payload.MaxWatchdogFingerprints

// Source is the last observation of one Watchdog alert.
type Source struct {
	FP       string
	Status   string
	LastSeen time.Time
}

// Tracker records the last observation of every Watchdog alert. It is safe
// for concurrent use.
type Tracker struct {
	forgetAfter time.Duration

	mu      sync.Mutex
	sources map[string]Source
}

// New returns an empty tracker. Sources not seen for forgetAfter are
// forgotten; zero keeps them forever.
func New(forgetAfter time.Duration) *Tracker {
	return &Tracker{forgetAfter: forgetAfter, sources: make(map[string]Source)}
}

// Observe records the Watchdog items of one webhook call received at now.
// It reports whether the aggregate state (see Snapshot) changed, including
// the first observation.
func (t *Tracker) Observe(items []payload.Item, now time.Time) bool {
	if len(items) == 0 {
		return false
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
	return t.statusLocked() != before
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

// pruneLocked forgets sources not seen for forgetAfter.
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
