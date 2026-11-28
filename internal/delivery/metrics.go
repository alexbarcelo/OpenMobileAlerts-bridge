package delivery

import "github.com/prometheus/client_golang/prometheus"

type metrics struct {
	sent    *prometheus.CounterVec
	failed  *prometheus.CounterVec
	dropped *prometheus.CounterVec
}

func newMetrics(r prometheus.Registerer, pending func() int) *metrics {
	m := &metrics{
		sent: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "omabridge",
			Name:      "pushes_sent_total",
			Help:      "Push messages accepted by the push service, by message type.",
		}, []string{"type"}),
		failed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "omabridge",
			Name:      "pushes_failed_total",
			Help:      "Push attempts not accepted, by message type, failure class (gone, transient, permanent) and HTTP status (\"error\" when no response).",
		}, []string{"type", "class", "status"}),
		dropped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "omabridge",
			Name:      "pushes_dropped_total",
			Help:      "Queued push messages removed without a final push attempt, by message type and reason (expired, overflow, gone, unregistered, shutdown).",
		}, []string{"type", "reason"}),
	}
	if r != nil {
		r.MustRegister(m.sent, m.failed, m.dropped, prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Namespace: "omabridge",
			Name:      "push_queue_length",
			Help:      "Push messages waiting for delivery (including in flight), over all devices.",
		}, func() float64 { return float64(pending()) }))
	}
	return m
}
