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
	if cfg.Listen != ":8787" || cfg.AlertTTL != 24*time.Hour || cfg.Heartbeat.Interval != 15*time.Minute {
		t.Fatalf("defaults: %+v", cfg)
	}
	if len(cfg.Watchdog.Labels) != 1 || cfg.Watchdog.Labels["alertname"] != "Watchdog" {
		t.Fatalf("watchdog labels: %v", cfg.Watchdog.Labels)
	}
	if cfg.Watchdog.Interval != 15*time.Minute || cfg.Watchdog.ForgetAfter != 24*time.Hour {
		t.Fatalf("watchdog: %+v", cfg.Watchdog)
	}
	if cfg.RegistrationTTL != 72*time.Hour || cfg.VAPIDPrivateKey != "k" {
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
	if cfg.Heartbeat.Interval != 15*time.Minute || cfg.AlertTTL != 24*time.Hour {
		t.Fatalf("durations: %+v", cfg)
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
		"short heartbeat":   "vapid_private_key: k\napi_token: x\nvapid_subject: mailto:a@b\nheartbeat: {interval: 30s}\n",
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
