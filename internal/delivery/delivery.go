// Package delivery queues OMA messages per device and pushes them in the
// background, retrying transient failures.
//
// Every device has its own FIFO queue served by its own worker, so a slow or
// failing push service only delays the devices behind it. A message is
// retried with exponential backoff until it is delivered, fails permanently,
// or outlives its TTL (after which the push service would discard it
// anyway). Queues live in memory: pending pushes are lost on restart, and
// Alertmanager re-sends firing alerts on its repeat_interval.
package delivery

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/alexbarcelo/openmobilealerts-bridge/internal/devices"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/payload"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/webpush"
)

// HeartbeatTopic is the RFC 8030 Topic of heartbeat pushes: a push service
// holding an undelivered heartbeat replaces it with the newer one.
const HeartbeatTopic = "heartbeat"

// Defaults for Options.
const (
	DefaultMinBackoff = 5 * time.Second
	DefaultMaxBackoff = 5 * time.Minute
	DefaultQueueSize  = 1000
	DefaultParallel   = 16
)

// Pusher delivers one encrypted push message to a device.
type Pusher interface {
	Send(ctx context.Context, dev devices.Device, body []byte, opts webpush.Options) webpush.Result
}

// Options configure a Dispatcher.
type Options struct {
	// AlertTTL is the TTL of every message (alerts, tests and heartbeats).
	AlertTTL time.Duration
	// MinBackoff and MaxBackoff bound the delay between retries.
	MinBackoff, MaxBackoff time.Duration
	// QueueSize is the maximum number of pending messages per device. When
	// full, the oldest pending message is dropped.
	QueueSize int
	// Parallel is the maximum number of pushes in flight.
	Parallel int
	// Registerer receives the delivery metrics; nil disables them.
	Registerer prometheus.Registerer
	// Now returns the current time; nil means time.Now.
	Now func() time.Time
}

// Dispatcher owns the per-device queues and their workers. It is safe for
// concurrent use.
type Dispatcher struct {
	opts    Options
	reg     *devices.Registry
	pusher  Pusher
	log     *slog.Logger
	metrics *metrics
	sem     chan struct{}

	// ctx is cancelled by Close to stop the workers.
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu      sync.Mutex
	queues  map[string]*queue // by device id; present while a worker runs
	closed  bool
	changed chan struct{} // closed and replaced whenever a worker exits
}

type queue struct {
	jobs []job // jobs[0] is the one being sent
}

type job struct {
	msg     payload.Encoded
	opts    webpush.Options
	expires time.Time
}

// New returns a Dispatcher delivering to the devices of reg through pusher.
func New(reg *devices.Registry, pusher Pusher, opts Options, log *slog.Logger) *Dispatcher {
	if opts.MinBackoff <= 0 {
		opts.MinBackoff = DefaultMinBackoff
	}
	if opts.MaxBackoff < opts.MinBackoff {
		opts.MaxBackoff = max(DefaultMaxBackoff, opts.MinBackoff)
	}
	if opts.QueueSize <= 0 {
		opts.QueueSize = DefaultQueueSize
	}
	opts.QueueSize = max(opts.QueueSize, 2) // room for the job in flight
	if opts.Parallel <= 0 {
		opts.Parallel = DefaultParallel
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	d := &Dispatcher{
		opts:    opts,
		reg:     reg,
		pusher:  pusher,
		log:     log,
		sem:     make(chan struct{}, opts.Parallel),
		queues:  make(map[string]*queue),
		changed: make(chan struct{}),
	}
	d.ctx, d.cancel = context.WithCancel(context.Background())
	d.metrics = newMetrics(opts.Registerer, d.pending)
	return d
}

// Enqueue queues msgs, in order, for every registered device.
func (d *Dispatcher) Enqueue(msgs []payload.Encoded) {
	if len(msgs) == 0 {
		return
	}
	devs := d.reg.List()
	if len(devs) == 0 {
		d.log.Warn("no devices registered; dropping messages", "messages", len(msgs))
		return
	}
	for _, dev := range devs {
		d.enqueue(dev.ID, msgs)
	}
}

// EnqueueDevice queues msg for the device with the given id.
func (d *Dispatcher) EnqueueDevice(id string, msg payload.Encoded) {
	d.enqueue(id, []payload.Encoded{msg})
}

func (d *Dispatcher) enqueue(id string, msgs []payload.Encoded) {
	now := d.opts.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		for _, m := range msgs {
			d.drop(id, m, "shutdown")
		}
		return
	}
	q, running := d.queues[id]
	if !running {
		q = &queue{}
		d.queues[id] = q
		d.wg.Go(func() { d.run(id, q) })
	}
	for _, m := range msgs {
		j := d.newJob(m, now)
		if m.Message.Type == payload.TypeHeartbeat {
			// Only the newest heartbeat matters; replace a pending one
			// unless it is already being sent.
			for i := len(q.jobs) - 1; i >= 1; i-- {
				if q.jobs[i].msg.Message.Type == payload.TypeHeartbeat {
					q.jobs = append(q.jobs[:i], q.jobs[i+1:]...)
				}
			}
		}
		if len(q.jobs) >= d.opts.QueueSize {
			// Drop the oldest job that is not in flight.
			i := min(1, len(q.jobs)-1)
			d.drop(id, q.jobs[i].msg, "overflow")
			q.jobs = append(q.jobs[:i], q.jobs[i+1:]...)
		}
		q.jobs = append(q.jobs, j)
	}
}

func (d *Dispatcher) newJob(m payload.Encoded, now time.Time) job {
	opts := webpush.Options{TTL: d.opts.AlertTTL, Urgency: Urgency(m.Message)}
	if m.Message.Type == payload.TypeHeartbeat {
		opts.Topic = HeartbeatTopic
	}
	return job{msg: m, opts: opts, expires: now.Add(opts.TTL)}
}

// run is the worker of one device queue. It exits when the queue is empty
// or the dispatcher is closed.
func (d *Dispatcher) run(id string, q *queue) {
	attempt := 0
	for {
		d.mu.Lock()
		if len(q.jobs) == 0 || d.ctx.Err() != nil {
			for _, j := range q.jobs {
				d.drop(id, j.msg, "shutdown")
			}
			delete(d.queues, id)
			close(d.changed)
			d.changed = make(chan struct{})
			d.mu.Unlock()
			return
		}
		j := q.jobs[0]
		d.mu.Unlock()

		dev, ok := d.reg.Get(id)
		if !ok {
			d.dropAll(id, q, "unregistered")
			continue
		}
		now := d.opts.Now()
		if !now.Before(j.expires) {
			d.pop(id, q, "expired")
			attempt = 0
			continue
		}
		opts := j.opts
		// Remaining lifetime, rounded up so a first attempt keeps the full TTL.
		opts.TTL = (j.expires.Sub(now) + time.Second - 1).Truncate(time.Second)
		res, sent := d.send(dev, j.msg, opts)
		if !sent {
			continue // closed while waiting for a slot
		}
		switch res.Class {
		case webpush.OK, webpush.Permanent:
			d.pop(id, q, "")
			attempt = 0
		case webpush.Gone:
			d.pop(id, q, "") // counted as failed
			d.dropAll(id, q, "gone")
			attempt = 0
		case webpush.Transient:
			attempt++
			d.sleep(d.backoff(attempt, res.RetryAfter))
		}
	}
}

// send pushes one message and records the outcome. It reports false if the
// dispatcher was closed before the push could start.
func (d *Dispatcher) send(dev devices.Entry, m payload.Encoded, opts webpush.Options) (webpush.Result, bool) {
	select {
	case d.sem <- struct{}{}:
	case <-d.ctx.Done():
		return webpush.Result{}, false
	}
	res := d.pusher.Send(d.ctx, dev.Device, m.Body, opts)
	<-d.sem

	typ := m.Message.Type
	log := d.log.With("device", dev.ID, "type", typ, "part", m.Message.Part)
	switch res.Class {
	case webpush.OK:
		d.metrics.sent.WithLabelValues(typ).Inc()
		log.Debug("push sent", "status", res.Status)
		return res, true
	case webpush.Gone:
		if dev.Static {
			log.Warn("push endpoint gone for static device; update the configuration", "status", res.Status)
		} else if d.reg.RemoveGone(dev.ID, dev.Endpoint) {
			log.Info("push endpoint gone; device removed", "status", res.Status)
		}
	case webpush.Transient:
		if d.ctx.Err() == nil {
			log.Warn("push failed transiently; will retry", "status", res.Status, "err", res.Err)
		}
	default:
		log.Error("push failed permanently", "status", res.Status, "err", res.Err)
	}
	d.metrics.failed.WithLabelValues(typ, res.Class.String(), res.StatusLabel()).Inc()
	return res, true
}

// backoff returns the delay before retry number attempt (1-based).
func (d *Dispatcher) backoff(attempt int, retryAfter time.Duration) time.Duration {
	delay := d.opts.MinBackoff
	for i := 1; i < attempt && delay < d.opts.MaxBackoff; i++ {
		delay *= 2
	}
	return min(max(delay, retryAfter), d.opts.MaxBackoff)
}

func (d *Dispatcher) sleep(delay time.Duration) {
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-t.C:
	case <-d.ctx.Done():
	}
}

// pop removes the head job; a non-empty reason counts it as dropped.
func (d *Dispatcher) pop(id string, q *queue, reason string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if reason != "" {
		d.drop(id, q.jobs[0].msg, reason)
	}
	q.jobs = q.jobs[1:]
}

func (d *Dispatcher) dropAll(id string, q *queue, reason string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, j := range q.jobs {
		d.drop(id, j.msg, reason)
	}
	q.jobs = nil
}

func (d *Dispatcher) drop(id string, m payload.Encoded, reason string) {
	d.metrics.dropped.WithLabelValues(m.Message.Type, reason).Inc()
	if reason != "unregistered" && reason != "gone" {
		d.log.Warn("push dropped", "device", id, "type", m.Message.Type, "part", m.Message.Part, "reason", reason)
	}
}

// pending returns the number of queued messages, including those in flight.
func (d *Dispatcher) pending() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, q := range d.queues {
		n += len(q.jobs)
	}
	return n
}

// WaitIdle blocks until every queue is empty or ctx is done.
func (d *Dispatcher) WaitIdle(ctx context.Context) error {
	for {
		d.mu.Lock()
		idle := len(d.queues) == 0
		changed := d.changed
		d.mu.Unlock()
		if idle {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Close stops accepting messages, waits up to grace for the queues to
// drain, then stops the workers and drops what is left.
func (d *Dispatcher) Close(grace time.Duration) {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	if err := d.WaitIdle(ctx); err != nil {
		d.log.Warn("shutting down with pending pushes", "pending", d.pending())
	}
	d.cancel()
	d.wg.Wait() // exiting workers drop what is left
}

// Urgency is "high" when any item is firing with severity critical, for
// requested heartbeats (so Doze does not delay the device's check), and for
// heartbeats reporting a resolved or silent Watchdog; otherwise "normal".
func Urgency(m payload.Message) string {
	if hb := m.HB; hb != nil {
		if hb.Reason == payload.ReasonRequest {
			return webpush.UrgencyHigh
		}
		if hb.WD != nil && (hb.WD.St == payload.WatchdogResolved || hb.WD.St == payload.WatchdogSilent) {
			return webpush.UrgencyHigh
		}
	}
	for _, it := range m.Items {
		if it.Firing() && it.Sev == "critical" {
			return webpush.UrgencyHigh
		}
	}
	return webpush.UrgencyNormal
}
