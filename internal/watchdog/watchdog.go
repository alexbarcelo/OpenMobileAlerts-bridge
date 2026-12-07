// Package watchdog tracks the state of the Watchdog alerts delivered by
// Alertmanager and evaluates it: the bridge reports it in its heartbeat
// pushes and pushes a heartbeat to every device when it changes.
//
// Each Watchdog alert (one per fingerprint, e.g. one per Prometheus
// instance or cluster) is tracked on its own; the reported state is the
// worst of them, so a healthy source cannot hide a silent one.
//
// State is kept in memory only: after a restart the state is unknown until
// the next Watchdog notification arrives, and silent if none arrives within
// the timeout.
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
	FP string
	// Status is the status last received: "firing" or "resolved".
	Status   string
	LastSeen time.Time
}

// Options configure a Tracker.
type Options struct {
	// Interval is the expected time between Watchdog webhooks (reported only).
	Interval time.Duration
	// Timeout is how long a firing source may stay unseen before it counts
	// as silent. Zero disables silence detection.
	Timeout time.Duration
	// ForgetAfter is how long an unseen source is tracked; zero keeps
	// sources forever.
	ForgetAfter time.Duration
	// Disabled turns evaluation off: the state is always "unknown".
	// Sources are still recorded (their fingerprints are reported).
	Disabled bool
	// Start is when the bridge started; with no source, the state becomes
	// silent once Timeout has passed since Start.
	Start time.Time
}

// Tracker records the last observation of every Watchdog alert. It is safe
// for concurrent use.
type Tracker struct {
	opts Options

	mu      sync.Mutex
	sources map[string]Source
}

// New returns an empty tracker.
func New(opts Options) *Tracker {
	return &Tracker{opts: opts, sources: make(map[string]Source)}
}

// Enabled reports whether the Watchdog state is evaluated.
func (t *Tracker) Enabled() bool { return !t.opts.Disabled }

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
	before := t.statusLocked(now)
	for _, it := range items {
		st := payload.WatchdogResolved
		if it.Firing() {
			st = payload.WatchdogFiring
		}
		t.sources[it.FP] = Source{FP: it.FP, Status: st, LastSeen: now}
	}
	t.evictLocked()
	return t.statusLocked(now) != before
}

// Snapshot returns the Watchdog section of a heartbeat at now:
//
//   - st is the worst state over all sources: "resolved" (a source was last
//     received resolved), then "silent" (a firing source unseen for longer
//     than the timeout), then "firing". With no source it is "silent" once
//     the timeout has passed since start, else "unknown". It is always
//     "unknown" when evaluation is disabled;
//   - age is the age of the oldest observation among the sources in that
//     state (omitted when there is none);
//   - fps lists every tracked fingerprint, most recently seen last.
func (t *Tracker) Snapshot(now time.Time) payload.Watchdog {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(now)
	wd := payload.Watchdog{
		St:       t.statusLocked(now),
		Interval: int64(t.opts.Interval / time.Second),
		Timeout:  int64(t.opts.Timeout / time.Second),
	}
	for _, s := range t.sortedLocked() {
		wd.FPs = append(wd.FPs, s.FP)
		if t.sourceStatus(s, now) != wd.St {
			continue
		}
		age := max(int64(now.Sub(s.LastSeen)/time.Second), 0)
		if wd.Age == nil || age > *wd.Age {
			wd.Age = &age
		}
	}
	return wd
}

// Status returns the aggregate state at now (the st of Snapshot).
func (t *Tracker) Status(now time.Time) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(now)
	return t.statusLocked(now)
}

// Sources returns the tracked sources at now, least recently seen first.
func (t *Tracker) Sources(now time.Time) []Source {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(now)
	return t.sortedLocked()
}

// sourceStatus evaluates one source at now.
func (t *Tracker) sourceStatus(s Source, now time.Time) string {
	if s.Status == payload.WatchdogResolved {
		return payload.WatchdogResolved
	}
	if t.opts.Timeout > 0 && now.Sub(s.LastSeen) > t.opts.Timeout {
		return payload.WatchdogSilent
	}
	return payload.WatchdogFiring
}

// severity orders states, worst highest.
func severity(st string) int {
	switch st {
	case payload.WatchdogResolved:
		return 3
	case payload.WatchdogSilent:
		return 2
	case payload.WatchdogFiring:
		return 1
	}
	return 0
}

func (t *Tracker) statusLocked(now time.Time) string {
	if t.opts.Disabled {
		return payload.WatchdogUnknown
	}
	if len(t.sources) == 0 {
		if t.opts.Timeout > 0 && !t.opts.Start.IsZero() && now.Sub(t.opts.Start) > t.opts.Timeout {
			return payload.WatchdogSilent
		}
		return payload.WatchdogUnknown
	}
	st := payload.WatchdogUnknown
	for _, s := range t.sources {
		if ss := t.sourceStatus(s, now); severity(ss) > severity(st) {
			st = ss
		}
	}
	return st
}

// pruneLocked forgets sources not seen for ForgetAfter.
func (t *Tracker) pruneLocked(now time.Time) {
	if t.opts.ForgetAfter <= 0 {
		return
	}
	for fp, s := range t.sources {
		if now.Sub(s.LastSeen) > t.opts.ForgetAfter {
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
