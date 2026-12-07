package server

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"

	"github.com/alexbarcelo/openmobilealerts-bridge/internal/devices"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/payload"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/watchdog"
)

type metrics struct {
	registry           *prometheus.Registry
	webhooksReceived   *prometheus.CounterVec
	messagesPerWebhook prometheus.Histogram
	heartbeatRequests  prometheus.Counter
}

func newMetrics(reg *devices.Registry, wd *watchdog.Tracker, now func() time.Time) *metrics {
	m := &metrics{
		registry: prometheus.NewRegistry(),
		webhooksReceived: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "omabridge",
			Name:      "webhooks_received_total",
			Help:      "Alertmanager webhook calls received, by response code.",
		}, []string{"code"}),
		messagesPerWebhook: prometheus.NewHistogram(prometheus.HistogramOpts{
			Namespace: "omabridge",
			Name:      "messages_per_webhook",
			Help:      "Number of OMA messages built from one webhook call.",
			Buckets:   []float64{0, 1, 2, 3, 5, 10, 20, 50, 100},
		}),
		heartbeatRequests: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: "omabridge",
			Name:      "heartbeat_requests_total",
			Help:      "Heartbeats requested by devices through POST /api/v1/devices/{id}/heartbeat.",
		}),
	}
	m.registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.webhooksReceived,
		m.messagesPerWebhook,
		m.heartbeatRequests,
		deviceCollector{
			desc: prometheus.NewDesc("omabridge_devices_registered", "Devices currently registered, by kind (static or dynamic).", []string{"kind"}, nil),
			reg:  reg,
		},
		watchdogCollector{
			desc: prometheus.NewDesc("omabridge_watchdog_last_seen_timestamp_seconds", "Unix time at which each tracked Watchdog alert was last received, by fingerprint and status.", []string{"fp", "status"}, nil),
			wd:   wd,
			now:  now,
		},
		watchdogStateCollector{
			desc: prometheus.NewDesc("omabridge_watchdog_state", "Aggregate Watchdog state: 1 for the current state (firing, silent, resolved or unknown), 0 for the others.", []string{"state"}, nil),
			wd:   wd,
			now:  now,
		},
	)
	return m
}

type deviceCollector struct {
	desc *prometheus.Desc
	reg  *devices.Registry
}

func (c deviceCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }

func (c deviceCollector) Collect(ch chan<- prometheus.Metric) {
	s, d := c.reg.Counts()
	ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, float64(s), "static")
	ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, float64(d), "dynamic")
}

type watchdogCollector struct {
	desc *prometheus.Desc
	wd   *watchdog.Tracker
	now  func() time.Time
}

func (c watchdogCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }

func (c watchdogCollector) Collect(ch chan<- prometheus.Metric) {
	for _, s := range c.wd.Sources(c.now()) {
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, float64(s.LastSeen.UnixNano())/1e9, s.FP, s.Status)
	}
}

type watchdogStateCollector struct {
	desc *prometheus.Desc
	wd   *watchdog.Tracker
	now  func() time.Time
}

func (c watchdogStateCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }

func (c watchdogStateCollector) Collect(ch chan<- prometheus.Metric) {
	cur := c.wd.Status(c.now())
	for _, st := range []string{payload.WatchdogFiring, payload.WatchdogSilent, payload.WatchdogResolved, payload.WatchdogUnknown} {
		v := 0.0
		if st == cur {
			v = 1
		}
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, v, st)
	}
}
