// Package config loads and validates the omabridge YAML configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/alexbarcelo/openmobilealerts-bridge/internal/devices"
)

// Defaults.
const (
	DefaultListen            = ":8787"
	DefaultAlertTTL          = 24 * time.Hour
	DefaultHeartbeatInterval = 15 * time.Minute
	// DefaultWatchdogInterval matches Alertmanager's effective resend period
	// for the recommended Watchdog route (repeat_interval 10m, group_interval
	// 5m): a resend happens on the first group_interval tick after
	// repeat_interval has elapsed.
	DefaultWatchdogInterval = 15 * time.Minute
	// DefaultWatchdogForgetAfter is how long a Watchdog source that stopped
	// arriving keeps affecting the reported state.
	DefaultWatchdogForgetAfter = 24 * time.Hour
	// DefaultRegistrationTTL is the lease length of devices registered
	// through the API.
	DefaultRegistrationTTL = 72 * time.Hour
)

// Bounds for registration_ttl.
const (
	MinRegistrationTTL = time.Hour
	MaxRegistrationTTL = 30 * 24 * time.Hour
)

// Bounds for alert_ttl, heartbeat.interval and watchdog.interval.
const (
	MinInterval = time.Minute
	MaxInterval = 7 * 24 * time.Hour
)

// Environment variables that override secrets from the file.
const (
	EnvAPIToken        = "OMABRIDGE_API_TOKEN"
	EnvWebhookToken    = "OMABRIDGE_WEBHOOK_TOKEN"
	EnvWebhookPassword = "OMABRIDGE_WEBHOOK_PASSWORD"
	EnvVAPIDPrivateKey = "OMABRIDGE_VAPID_PRIVATE_KEY"
)

// Config is the bridge configuration.
type Config struct {
	Listen           string           `yaml:"listen"`
	APIToken         string           `yaml:"api_token"`
	WebhookToken     string           `yaml:"webhook_token"`
	WebhookBasicAuth BasicAuth        `yaml:"webhook_basic_auth"`
	VAPIDSubject     string           `yaml:"vapid_subject"`
	VAPIDPrivateKey  string           `yaml:"vapid_private_key"`
	RegistrationTTL  time.Duration    `yaml:"registration_ttl"`
	AlertTTL         time.Duration    `yaml:"alert_ttl"`
	Labels           Labels           `yaml:"labels"`
	Heartbeat        Heartbeat        `yaml:"heartbeat"`
	Watchdog         Watchdog         `yaml:"watchdog"`
	Devices          []devices.Device `yaml:"devices"`
}

// BasicAuth holds HTTP basic authentication credentials for /webhook.
type BasicAuth struct {
	Username string `yaml:"username"`
	Password string `yaml:"password"`
}

// Enabled reports whether basic authentication is configured.
func (b BasicAuth) Enabled() bool { return b.Username != "" || b.Password != "" }

// WebhookAuthEnabled reports whether /webhook requires credentials.
func (c *Config) WebhookAuthEnabled() bool {
	return c.WebhookToken != "" || c.WebhookBasicAuth.Enabled()
}

// Labels selects and orders the labels forwarded with each alert.
type Labels struct {
	// Drop lists labels that are never forwarded.
	Drop []string `yaml:"drop"`
	// Priority lists labels forwarded first, in this order; the others
	// follow alphabetically. Only the first 8 are sent, and an oversized
	// alert loses labels from the end of this order.
	Priority []string `yaml:"priority"`
}

// Heartbeat configures the bridge's own heartbeat pings to devices.
type Heartbeat struct {
	// Interval is the time between heartbeat pings. It is also the TTL of
	// heartbeat pushes.
	Interval time.Duration `yaml:"interval"`
}

// Watchdog selects the always-firing Watchdog alert and says how often
// Alertmanager delivers it. Watchdog alerts are not forwarded; their state is
// reported inside heartbeat pings.
type Watchdog struct {
	// Labels must all match (equality) for an alert to be a Watchdog alert.
	Labels map[string]string `yaml:"labels"`
	// Interval is the expected time between Watchdog webhooks: the
	// repeat_interval of the Watchdog route rounded up to the next
	// group_interval tick (repeat_interval + group_interval is safe).
	Interval time.Duration `yaml:"interval"`
	// ForgetAfter is how long a Watchdog alert (by fingerprint) that stopped
	// arriving is still tracked. Until then it keeps the reported state
	// resolved, or its growing age keeps the pipeline reported as silent.
	ForgetAfter time.Duration `yaml:"forget_after"`
}

// Load reads the file at path, applies defaults and environment overrides
// and validates the result.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	cfg, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Parse decodes YAML from r, applies defaults and environment overrides and
// validates the result.
func Parse(r io.Reader) (*Config, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	cfg := &Config{}
	if len(bytes.TrimSpace(data)) > 0 {
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(cfg); err != nil {
			return nil, fmt.Errorf("parse config: %w", err)
		}
	}
	cfg.applyEnv(os.LookupEnv)
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) applyEnv(lookup func(string) (string, bool)) {
	if v, ok := lookup(EnvAPIToken); ok {
		c.APIToken = v
	}
	if v, ok := lookup(EnvWebhookToken); ok {
		c.WebhookToken = v
	}
	if v, ok := lookup(EnvWebhookPassword); ok {
		c.WebhookBasicAuth.Password = v
	}
	if v, ok := lookup(EnvVAPIDPrivateKey); ok {
		c.VAPIDPrivateKey = v
	}
}

func (c *Config) applyDefaults() {
	if c.Listen == "" {
		c.Listen = DefaultListen
	}
	if c.AlertTTL == 0 {
		c.AlertTTL = DefaultAlertTTL
	}
	if c.RegistrationTTL == 0 {
		c.RegistrationTTL = DefaultRegistrationTTL
	}
	if c.Heartbeat.Interval == 0 {
		c.Heartbeat.Interval = DefaultHeartbeatInterval
	}
	if c.Watchdog.Interval == 0 {
		c.Watchdog.Interval = DefaultWatchdogInterval
	}
	if c.Watchdog.ForgetAfter == 0 {
		c.Watchdog.ForgetAfter = DefaultWatchdogForgetAfter
	}
	if len(c.Watchdog.Labels) == 0 {
		c.Watchdog.Labels = map[string]string{"alertname": "Watchdog"}
	}
}

// Validate reports every configuration problem found, joined.
func (c *Config) Validate() error {
	var errs []error
	if c.APIToken == "" {
		errs = append(errs, fmt.Errorf("api_token is required (or set %s)", EnvAPIToken))
	}
	if c.VAPIDSubject == "" {
		errs = append(errs, errors.New("vapid_subject is required (mailto: or https: URI)"))
	} else if !validSubject(c.VAPIDSubject) {
		errs = append(errs, errors.New("vapid_subject must be a mailto:address or https://host URI"))
	}
	if strings.TrimSpace(c.VAPIDPrivateKey) == "" {
		errs = append(errs, fmt.Errorf("vapid_private_key is required (or set %s); generate one with 'omabridge genkey'", EnvVAPIDPrivateKey))
	}
	if c.RegistrationTTL < MinRegistrationTTL || c.RegistrationTTL > MaxRegistrationTTL {
		errs = append(errs, fmt.Errorf("registration_ttl must be between 1h and 30d (720h), got %v", c.RegistrationTTL))
	}
	if c.WebhookToken != "" && c.WebhookBasicAuth.Enabled() {
		errs = append(errs, errors.New("set either webhook_token or webhook_basic_auth, not both"))
	}
	if b := c.WebhookBasicAuth; b.Enabled() && (b.Username == "" || b.Password == "") {
		errs = append(errs, fmt.Errorf("webhook_basic_auth needs both username and password (or set %s)", EnvWebhookPassword))
	}
	if strings.Contains(c.WebhookBasicAuth.Username, ":") {
		errs = append(errs, errors.New("webhook_basic_auth.username must not contain ':'"))
	}
	for _, f := range []struct {
		name string
		d    time.Duration
	}{
		{"alert_ttl", c.AlertTTL},
		{"heartbeat.interval", c.Heartbeat.Interval},
		{"watchdog.interval", c.Watchdog.Interval},
	} {
		if f.d < MinInterval || f.d > MaxInterval {
			errs = append(errs, fmt.Errorf("%s must be between 1m and 1w (168h), got %v", f.name, f.d))
		}
	}
	if c.Watchdog.ForgetAfter <= c.Watchdog.Interval {
		errs = append(errs, errors.New("watchdog.forget_after must be longer than watchdog.interval"))
	}
	for k := range c.Watchdog.Labels {
		if strings.TrimSpace(k) == "" {
			errs = append(errs, errors.New("watchdog.labels contains an empty label name"))
		}
	}
	for _, f := range []struct {
		name   string
		labels []string
	}{
		{"labels.drop", c.Labels.Drop},
		{"labels.priority", c.Labels.Priority},
	} {
		for _, k := range f.labels {
			switch strings.TrimSpace(k) {
			case "":
				errs = append(errs, fmt.Errorf("%s contains an empty label name", f.name))
			case "alertname", "severity":
				errs = append(errs, fmt.Errorf("%s: %q is always sent in its own field", f.name, k))
			}
		}
	}
	seen := map[string]bool{}
	for i, d := range c.Devices {
		if err := d.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("devices[%d]: %w", i, err))
			continue
		}
		if seen[d.ID] {
			errs = append(errs, fmt.Errorf("devices[%d]: duplicate id %q", i, d.ID))
		}
		seen[d.ID] = true
	}
	return errors.Join(errs...)
}

// validSubject accepts mailto:<address> and https://<host>[...] URIs.
func validSubject(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	switch u.Scheme {
	case "mailto":
		return strings.Contains(u.Opaque, "@")
	case "https":
		return u.Host != ""
	}
	return false
}
