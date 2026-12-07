package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefaults(t *testing.T) {
	for _, env := range []string{EnvAPIToken, EnvVAPIDPrivateKey} {
		t.Setenv(env, "")
		os.Unsetenv(env)
	}
	cfg, err := Parse(strings.NewReader(`
vapid_private_key: k
api_token: secret
vapid_subject: mailto:admin@example.org
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != ":8787" || cfg.AlertTTL != 24*time.Hour || cfg.Heartbeat.Interval != 0 || len(cfg.Deprecations()) != 0 {
		t.Fatalf("defaults: %+v", cfg)
	}
	if !cfg.Watchdog.IsEnabled() || cfg.Watchdog.Timeout != time.Hour {
		t.Fatalf("watchdog enabled/timeout: %+v", cfg.Watchdog)
	}
	if !cfg.Setup.PrintQR() || cfg.Setup.ExternalURL != "" || len(cfg.HealthChecks) != 0 {
		t.Fatalf("setup/healthchecks: %+v %+v", cfg.Setup, cfg.HealthChecks)
	}
	if len(cfg.Watchdog.Labels) != 1 || cfg.Watchdog.Labels["alertname"] != "Watchdog" {
		t.Fatalf("watchdog labels: %v", cfg.Watchdog.Labels)
	}
	if cfg.Watchdog.Interval != 15*time.Minute || cfg.Watchdog.ForgetAfter != 24*time.Hour {
		t.Fatalf("watchdog: %+v", cfg.Watchdog)
	}
	if cfg.RegistrationTTL != 336*time.Hour || cfg.VAPIDPrivateKey != "k" {
		t.Fatalf("registration: %v %q", cfg.RegistrationTTL, cfg.VAPIDPrivateKey)
	}
	if cfg.WebhookAuthEnabled() {
		t.Fatal("webhook auth enabled by default")
	}
}

func TestWebhookBasicAuthFromEnv(t *testing.T) {
	t.Setenv(EnvWebhookPassword, "pw")
	cfg, err := Parse(strings.NewReader(`
vapid_private_key: k
api_token: secret
vapid_subject: https://example.org/contact
webhook_basic_auth: {username: alertmanager}
labels: {drop: [prometheus], priority: [namespace, pod]}
`))
	if err != nil {
		t.Fatal(err)
	}
	if b := cfg.WebhookBasicAuth; b.Username != "alertmanager" || b.Password != "pw" || !cfg.WebhookAuthEnabled() {
		t.Fatalf("basic auth: %+v", b)
	}
	if len(cfg.Labels.Drop) != 1 || len(cfg.Labels.Priority) != 2 {
		t.Fatalf("labels: %+v", cfg.Labels)
	}
}

func TestExampleConfigAndEnvOverride(t *testing.T) {
	t.Setenv(EnvAPIToken, "from-env")
	t.Setenv(EnvWebhookToken, "hook-env")
	t.Setenv(EnvVAPIDPrivateKey, "key-env")
	cfg, err := Load(filepath.Join("..", "..", "examples", "omabridge.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.APIToken != "from-env" || cfg.WebhookToken != "hook-env" || cfg.VAPIDPrivateKey != "key-env" {
		t.Fatalf("env override: %q %q %q", cfg.APIToken, cfg.WebhookToken, cfg.VAPIDPrivateKey)
	}
	if cfg.AlertTTL != 24*time.Hour || cfg.Watchdog.Timeout != time.Hour || cfg.RegistrationTTL != 336*time.Hour {
		t.Fatalf("durations: %+v", cfg)
	}
	if len(cfg.Deprecations()) != 0 {
		t.Fatalf("example config uses deprecated settings: %v", cfg.Deprecations())
	}
}

func TestDeprecatedHeartbeatAccepted(t *testing.T) {
	cfg, err := Parse(strings.NewReader("vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nheartbeat: {interval: 30s}\n"))
	if err != nil {
		t.Fatalf("0.2 heartbeat section rejected: %v", err)
	}
	if d := cfg.Deprecations(); len(d) != 1 || !strings.Contains(d[0], "heartbeat.interval") {
		t.Fatalf("deprecations: %v", d)
	}
}

func TestSetupAndHealthChecks(t *testing.T) {
	cfg, err := Parse(strings.NewReader(`
vapid_private_key: k
api_token: x
vapid_subject: mailto:a@b
watchdog: {enabled: false, interval: 10m, timeout: 30m}
setup:
  qr: false
  external_url: https://omabridge.example.org
  internal_url: http://10.0.0.5:8787
healthchecks:
  - url: https://hc-ping.com/abc
    fail_url: https://hc-ping.com/abc/fail
  - url: https://kuma.example.org/api/push/x?status=up
    method: post
    interval: 1m
    timeout: 5s
    headers: {X-Test: "1"}
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Setup.PrintQR() || cfg.Setup.ExternalURL != "https://omabridge.example.org" || cfg.Setup.InternalURL != "http://10.0.0.5:8787" {
		t.Fatalf("setup: %+v", cfg.Setup)
	}
	if cfg.Watchdog.IsEnabled() || cfg.Watchdog.Timeout != 30*time.Minute {
		t.Fatalf("watchdog: %+v", cfg.Watchdog)
	}
	h := cfg.HealthChecks
	if len(h) != 2 || h[0].Method != "GET" || h[0].Interval != 5*time.Minute || h[0].Timeout != 10*time.Second || h[0].FailURL == "" {
		t.Fatalf("healthchecks[0]: %+v", h)
	}
	if h[1].Method != "POST" || h[1].Interval != time.Minute || h[1].Timeout != 5*time.Second || h[1].Headers["X-Test"] != "1" {
		t.Fatalf("healthchecks[1]: %+v", h[1])
	}
}

func TestValidationHidesHealthCheckURLs(t *testing.T) {
	_, err := Parse(strings.NewReader("vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nhealthchecks: [{url: 'ftp://secret-uuid'}]\n"))
	if err == nil || strings.Contains(err.Error(), "secret-uuid") || !strings.Contains(err.Error(), "healthchecks[0].url") {
		t.Fatalf("error: %v", err)
	}
}

func TestValidation(t *testing.T) {
	for _, env := range []string{EnvAPIToken, EnvVAPIDPrivateKey} {
		t.Setenv(env, "")
		os.Unsetenv(env)
	}
	for name, doc := range map[string]string{
		"missing vapid key": "api_token: x\nvapid_subject: mailto:a@b\n",
		"missing api_token": "vapid_private_key: k\nvapid_subject: mailto:a@b\n",
		"legacy state_dir":  "state_dir: /x\nvapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\n",
		"short reg ttl":     "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nregistration_ttl: 59m\n",
		"long reg ttl":      "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nregistration_ttl: 721h\n",
		"bad subject":       "vapid_private_key: k\napi_token: x\nvapid_subject: admin@example.org\n",
		"unknown key":       "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nlisten_addr: x\n",
		"bad duration":      "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nalert_ttl: soon\n",
		"bad device":        "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\ndevices: [{id: a, endpoint: https://x/y, p256dh: AA, auth: AA}]\n",
		"bare mailto":       "vapid_private_key: k\napi_token: x\nvapid_subject: 'mailto:'\n",
		"bare https":        "vapid_private_key: k\napi_token: x\nvapid_subject: 'https:'\n",
		"timeout too short": "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nwatchdog: {interval: 15m, timeout: 15m}\n",
		"forget < timeout":  "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nwatchdog: {interval: 15m, timeout: 2h, forget_after: 1h}\n",
		"bad external url":  "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nsetup: {external_url: omabridge.example.org}\n",
		"bad internal url":  "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nsetup: {internal_url: 'ftp://x'}\n",
		"hc no url":         "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nhealthchecks: [{interval: 1m}]\n",
		"hc bad fail url":   "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nhealthchecks: [{url: 'https://x/y', fail_url: '/fail'}]\n",
		"hc short interval": "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nhealthchecks: [{url: 'https://x/y', interval: 10s}]\n",
		"hc long timeout":   "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nhealthchecks: [{url: 'https://x/y', timeout: 2m}]\n",
		"hc bad method":     "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nhealthchecks: [{url: 'https://x/y', method: PUT}]\n",
		"hc bad header":     "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nhealthchecks: [{url: 'https://x/y', headers: {'a b': c}}]\n",
		"long alert_ttl":    "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nalert_ttl: 169h\n",
		"short watchdog":    "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nwatchdog: {interval: 10s}\n",
		"forget too short":  "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nwatchdog: {interval: 15m, forget_after: 10m}\n",
		"token and basic":   "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nwebhook_token: t\nwebhook_basic_auth: {username: u, password: p}\n",
		"basic no password": "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nwebhook_basic_auth: {username: u}\n",
		"basic colon user":  "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nwebhook_basic_auth: {username: 'u:x', password: p}\n",
		"drop alertname":    "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nlabels: {drop: [alertname]}\n",
		"empty priority":    "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nlabels: {priority: ['']}\n",
	} {
		if _, err := Parse(strings.NewReader(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
