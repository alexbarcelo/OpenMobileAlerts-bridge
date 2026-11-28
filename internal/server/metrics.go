package server

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"

	"github.com/alexbarcelo/openmobilealerts-bridge/internal/devices"
	"github.com/alexbarcelo/openmobilealerts-bridge/internal/watchdog"
)

type metrics struct {
	registry           *prometheus.Registry
	webhooksReceived   *prometheus.CounterVec
	messagesPerWebhook prometheus.Histogram
}

func newMetrics(reg *devices.Registry, wd *watchdog.Tracker) *metrics {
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
	}
	m.registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.webhooksReceived,
		m.messagesPerWebhook,
		deviceCollector{
			desc: prometheus.NewDesc("omabridge_devices_registered", "Devices currently registered, by kind (static or dynamic).", []string{"kind"}, nil),
			reg:  reg,
		},
		watchdogCollector{
			desc: prometheus.NewDesc("omabridge_watchdog_last_seen_timestamp_seconds", "Unix time at which each tracked Watchdog alert was last received, by fingerprint and status.", []string{"fp", "status"}, nil),
			wd:   wd,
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
}

func (c watchdogCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }

func (c watchdogCollector) Collect(ch chan<- prometheus.Metric) {
	for _, s := range c.wd.Sources(time.Now()) {
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, float64(s.LastSeen.UnixNano())/1e9, s.FP, s.Status)
	}
}
