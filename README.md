# omabridge — OpenMobileAlerts bridge

`omabridge` is a small sidecar for [Prometheus Alertmanager](https://prometheus.io/docs/alerting/latest/alertmanager/).
It receives Alertmanager's standard webhook and forwards every alert as an
end-to-end encrypted [Web Push](https://datatracker.ietf.org/doc/html/rfc8030)
message to your phones, through any [UnifiedPush](https://unifiedpush.org/)
server (ntfy, NextPush, Sunup, …).

On the phone, the [OpenMobileAlerts](https://github.com/alexbarcelo/openmobilealerts)
Android app shows firing alerts as notifications, clears them when they
resolve, and raises an alarm when the alerting pipeline goes silent.

```
Prometheus ──▶ Alertmanager ──webhook──▶ omabridge ──Web Push──▶ push server ──▶ phone
```

- Alertmanager and Prometheus are not modified; everything is configuration.
- The phone never needs to reach Alertmanager or the bridge to receive alerts.
- Push messages are encrypted for each device (RFC 8291) and signed with VAPID (RFC 8292).
- Large notifications are split into several pushes; no alert is dropped to fit.
- Each phone has its own delivery queue with retries, so one unreachable push
  server never delays or duplicates notifications to the others.
- The bridge watches the always-firing Watchdog alert and pushes "Alertmanager
  down" / "Prometheus not reporting" to every phone when it stops or resolves.
  Phones check the bridge and their push delivery themselves at their own
  interval (1h to 1w); there is no periodic push traffic.
- Outbound health pings (healthchecks.io, Uptime Kuma, Gatus, ...) let an
  external service notice when the bridge itself, or the Watchdog, fails.
- A setup QR code in the log (or from `omabridge qr`) configures the app.
- Stateless: no volume, no database. The only long-lived secret, the VAPID
  key, comes from the configuration; phones keep their registration alive by
  renewing it.

The wire format and HTTP API are specified in [docs/protocol.md](docs/protocol.md).

## Quick start

### Generate the VAPID key

The VAPID key pair identifies the bridge to push services. Generate it once
and keep the private key in a secret store; it must never change (see
[Keys and state](#keys-and-state)):

```sh
docker run --rm ghcr.io/alexbarcelo/openmobilealerts-bridge:latest genkey
# vapid_private_key: <43 base64url characters>
# # public key: B<86 base64url characters>
```

### Docker

```sh
mkdir -p config
cp examples/omabridge.yml config/omabridge.yml   # edit api_token and vapid_subject

export OMABRIDGE_VAPID_PRIVATE_KEY="<private key from genkey>"
export OMABRIDGE_API_TOKEN="$(openssl rand -hex 32)"   # enter this token in the app
echo "$OMABRIDGE_API_TOKEN"

docker run -d --name omabridge \
  -p 8787:8787 \
  -v "$PWD/config:/etc/omabridge:ro" \
  -e OMABRIDGE_VAPID_PRIVATE_KEY \
  -e OMABRIDGE_API_TOKEN \
  ghcr.io/alexbarcelo/openmobilealerts-bridge:latest
```

Images are published for `linux/amd64` and `linux/arm64`, tagged with the
release version (`1.2.3`, `1.2`, `1`), `latest` for the newest release, and
`edge` for the `main` branch. To build your own: `docker build -t omabridge .`

The image runs as a non-root user (UID 65532) and writes no files, so it
works with a read-only root file system.

### Kubernetes

Run a single replica without a volume. Keep the key and tokens in a Secret:

```yaml
apiVersion: v1
kind: Secret
metadata: { name: omabridge }
stringData:
  OMABRIDGE_VAPID_PRIVATE_KEY: "<private key from genkey>"
  OMABRIDGE_API_TOKEN: "<random token>"
  OMABRIDGE_WEBHOOK_TOKEN: "<random token>"
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: omabridge }
spec:
  replicas: 1
  selector: { matchLabels: { app: omabridge } }
  template:
    metadata: { labels: { app: omabridge } }
    spec:
      containers:
        - name: omabridge
          image: ghcr.io/alexbarcelo/openmobilealerts-bridge:latest
          ports: [{ containerPort: 8787 }]
          envFrom: [{ secretRef: { name: omabridge } }]
          volumeMounts: [{ name: config, mountPath: /etc/omabridge, readOnly: true }]
          securityContext: { readOnlyRootFilesystem: true, allowPrivilegeEscalation: false }
          readinessProbe: { httpGet: { path: /healthz, port: 8787 } }
      volumes:
        - name: config
          configMap: { name: omabridge }   # omabridge.yml without secrets
```

Each replica keeps its own registry of devices, and a device registers with
only one of them, so do not scale beyond one replica.

### Binary

Requires Go 1.26 or newer.

```sh
go install github.com/alexbarcelo/openmobilealerts-bridge/cmd/omabridge@latest
omabridge genkey          # once; store the private key
OMABRIDGE_VAPID_PRIVATE_KEY=... omabridge --config /etc/omabridge/omabridge.yml
```

Or from a checkout: `go build -o omabridge ./cmd/omabridge`.

Check that it is running:

```sh
curl http://localhost:8787/healthz          # ok
curl http://localhost:8787/api/v1/vapid     # {"publicKey":"B..."}
```

### Connect the app

At start-up the bridge prints a setup QR code on stderr. Scan it in
OpenMobileAlerts (profile editor, "Scan setup QR"). It always contains the
`api_token`, plus the bridge URL if `setup.external_url` (and/or
`setup.internal_url`) is configured; otherwise type the URL in the app. The
QR is drawn for a dark terminal (light blocks); the app also reads it
inverted. `omabridge qr --config <file>` prints it, and the
`openmobilealerts://setup?...` link as text, on demand.

**The QR code contains `api_token`, so the token ends up in your logs.** If
logs are shipped somewhere less trusted than the token, set
`setup.qr: false` and use `omabridge qr` instead.

Alternatively, add a server profile by hand with the bridge URL and the
`api_token`. The app fetches the VAPID key, subscribes with your UnifiedPush
distributor and registers itself with the bridge, which answers with a
heartbeat. Use the app's "send test" action to verify delivery.

## Command line

`omabridge [flags]` runs the bridge. `omabridge genkey` prints a new VAPID
key pair (the `vapid_private_key` line and the public key) and exits.
`omabridge qr [flags]` loads the configuration, prints the setup QR code and
the setup link, and exits. Flags may come before or after the command.

| Flag | Default | Meaning |
|---|---|---|
| `--config` | `/etc/omabridge/omabridge.yml` | Configuration file. |
| `--log-level` | `info` | `debug`, `info`, `warn` or `error`. |
| `--log-format` | `text` | `text` or `json`. |
| `--version` | | Print the version and exit. |

`SIGINT`/`SIGTERM` trigger a graceful shutdown: in-flight requests finish,
and queued pushes get up to 10 seconds to be delivered, before the process
exits.

## Configuration

See [examples/omabridge.yml](examples/omabridge.yml) for an annotated file.

| Key | Default | Meaning |
|---|---|---|
| `listen` | `:8787` | Listen address. |
| `vapid_private_key` | *(required)* | The bridge's VAPID private key, as printed by `omabridge genkey`. Env: `OMABRIDGE_VAPID_PRIVATE_KEY`. |
| `api_token` | *(required)* | Bearer token for the device API. Env: `OMABRIDGE_API_TOKEN`. |
| `webhook_token` | empty | Bearer token required on `/webhook`. Env: `OMABRIDGE_WEBHOOK_TOKEN`. |
| `webhook_basic_auth.username`, `.password` | empty | HTTP basic credentials required on `/webhook`, as an alternative to `webhook_token` (set one, not both). Env for the password: `OMABRIDGE_WEBHOOK_PASSWORD`. |
| `vapid_subject` | *(required)* | Contact URI given to push services: `mailto:address` or `https://host/...`. |
| `registration_ttl` | `336h` | Lease of devices registered through the API. A device that does not register again within it is dropped. Keep it at least twice the app's longest check interval (1w). 1h–30d. |
| `alert_ttl` | `24h` | How long push services keep undelivered alert messages; the bridge also stops retrying a message after it. 1m–1w. |
| `labels.drop` | `[]` | Labels never forwarded (e.g. `prometheus`, `endpoint`). |
| `labels.priority` | `[]` | Labels forwarded first, in this order; the others follow alphabetically. At most 8 labels are sent, and an oversized alert loses labels from the end of this order. |
| `heartbeat.interval` | — | **Removed in 0.3.0** (no periodic heartbeats). Still accepted and ignored, with a warning. |
| `watchdog.enabled` | `true` | Watchdog monitoring. Set to `false` if you have no Watchdog alert, or the bridge reports Alertmanager down once `watchdog.timeout` has passed after start-up. |
| `watchdog.labels` | `{alertname: Watchdog}` | Alerts matching all these labels are Watchdog alerts. They are not forwarded; their state goes into heartbeats. |
| `watchdog.interval` | `15m` | Expected time between Watchdog webhooks: the Watchdog route's `repeat_interval` + `group_interval` (Alertmanager resends on the first `group_interval` tick after `repeat_interval`). 1m–1w. |
| `watchdog.timeout` | 4 × `watchdog.interval` (`1h`) | How long the Watchdog may stay unreceived before it counts as silent ("Alertmanager down", pushed to every device). Longer than `watchdog.interval`. 1m–1w. |
| `watchdog.forget_after` | `24h` | How long a Watchdog source that stopped arriving is still tracked (and keeps the pipeline reported as broken). Must exceed `watchdog.timeout`. |
| `setup.qr` | `true` | Print the setup QR code (which contains `api_token`) on stderr at start-up. |
| `setup.external_url`, `setup.internal_url` | empty | Bridge base URLs put in the setup QR code. Optional. |
| `healthchecks[]` | `[]` | Outbound health ping targets, see [Health pings](#health-pings). |
| `devices` | `[]` | Static devices (`id`, `name`, `endpoint`, `p256dh`, `auth`). They need no lease and cannot be changed or deleted through the API. |

Environment variables take precedence over the file. Durations use Go syntax
(`90s`, `5m`, `24h`).

### Keys and state

The bridge writes nothing to disk. Its configuration and environment are
all it needs:

- **VAPID key.** Push services bind every subscription to the bridge's
  public key. Changing `vapid_private_key` invalidates all of them: every
  device has to subscribe again. Keep the key in a secret store and back it
  up; the bridge never generates one on its own.
- **Devices** registered through the API are leases held in memory, valid
  for `registration_ttl` and renewed whenever the device registers again.
  A device whose push endpoint answers `404` or `410` is dropped. After a
  restart the bridge knows no dynamic devices until each phone registers
  again: the app does so on its background sync (about every 15 minutes)
  whenever it can reach the bridge, and at every check otherwise. Alerts
  sent while a phone was unregistered are not queued for it: firing alerts
  come back with Alertmanager's `repeat_interval`, and the app reconciles
  with Alertmanager if its profile has access to it. Use [health
  pings](#health-pings) to notice restarts and outages from outside.
- **Watchdog state** is kept in memory. After a restart it is `unknown`
  until the next Watchdog notification; if none arrives within
  `watchdog.timeout`, it becomes `silent`.

## Alertmanager setup

Add a webhook receiver pointing at the bridge (full example in
[examples/alertmanager.yml](examples/alertmanager.yml)):

```yaml
route:
  receiver: openmobilealerts
  group_by: [alertname, instance]
  routes:
    - matchers: ['alertname="Watchdog"']
      receiver: openmobilealerts
      group_wait: 0s
      group_interval: 5m
      repeat_interval: 10m       # bridge watchdog.interval = 10m + 5m = 15m

receivers:
  - name: openmobilealerts
    webhook_configs:
      - url: http://omabridge:8787/webhook
        send_resolved: true      # required: resolved alerts clear notifications
        max_alerts: 0            # required: never truncate; the bridge splits
        http_config:
          authorization:
            credentials: <webhook_token>
          # or, with webhook_basic_auth:
          # basic_auth: { username: <username>, password: <password> }
```

- `send_resolved: true` is required, otherwise notifications are never cleared.
- `max_alerts: 0` is required; the bridge splits large groups itself.
- Drop `http_config` if you set neither `webhook_token` nor
  `webhook_basic_auth` (the bridge logs a warning at start-up: anyone who can
  reach `/webhook` could then notify every phone).

The bridge answers the webhook as soon as it has queued the messages.
Delivery happens per device in the background: if a push fails transiently
(push server unreachable, `429`, `5xx`), the bridge retries that device with
exponential backoff until the message's TTL passes, without touching other
devices. Watch `omabridge_pushes_failed_total` and
`omabridge_pushes_dropped_total` to find failing devices.

## Prometheus setup (Watchdog)

Load [examples/watchdog.rules.yml](examples/watchdog.rules.yml) in Prometheus:

```yaml
groups:
  - name: openmobilealerts
    rules:
      - alert: Watchdog
        expr: vector(1)
        labels: { severity: none }
        annotations:
          summary: Alerting pipeline heartbeat. Always firing.
```

### How the Watchdog and heartbeats work

The bridge sends no periodic pushes. It sends a `heartbeat` push only:

- to one device, when that device asks for it
  (`POST /api/v1/devices/{id}/heartbeat`). The app does this at its check
  interval (1h to 1w, per profile): it registers again (proving the bridge is
  up and the token valid), requests a heartbeat and expects it within a few
  minutes (proving push delivery works);
- to one device, right after a new or changed registration;
- to every device, when the Watchdog state changes.

The `Watchdog` alert is always firing, so Alertmanager re-sends it about every
`repeat_interval`. The bridge recognises it by `watchdog.labels`, does not
forward it as an alert, and evaluates it every 30 seconds and on every
webhook:

| State | Meaning | App shows |
|---|---|---|
| `firing` | Received within `watchdog.timeout`. | OK |
| `silent` | Not received for `watchdog.timeout` (also when none arrived since the bridge started). Alertmanager is down, or no longer delivers to the bridge (receiver or route misconfigured). | "Alertmanager down" |
| `resolved` | Prometheus stopped evaluating rules; Alertmanager sent the Watchdog as resolved. | "Prometheus not reporting" |
| `unknown` | Monitoring disabled, or the bridge started less than `watchdog.timeout` ago. | — |

Every change is pushed at once (high urgency for `silent` and `resolved`,
kept by the push server for `alert_ttl`), and every heartbeat carries the
current state. With several Prometheus servers (each with its own Watchdog
alert), the bridge tracks each one by fingerprint and reports the worst, so
one healthy Prometheus cannot hide a silent one.

Set `watchdog.interval` to the Watchdog route's `repeat_interval` +
`group_interval`. With the defaults (Watchdog every 15m, timeout 1h) the
phones hear about an Alertmanager outage about an hour after it starts;
"Prometheus not reporting" is immediate.

What the bridge cannot report by itself: its own outage, and outages while
it has just restarted and phones have not registered again yet. Health pings
cover those.

## Health pings

The bridge can ping one or more external monitors on a schedule, so they
alarm when the pings stop (bridge down, host down, network down):

```yaml
healthchecks:
  - url: https://hc-ping.com/<uuid>
    fail_url: https://hc-ping.com/<uuid>/fail
    interval: 5m
```

| Key | Default | Meaning |
|---|---|---|
| `url` | *(required)* | Pinged every `interval`. |
| `fail_url` | empty | If set, pinged instead of `url` while the Watchdog is `silent` or `resolved`, and right away when that starts or ends; the monitor then also alarms on Alertmanager/Prometheus problems. Without it, pings only prove the bridge is running. |
| `interval` | `5m` | 30s–1d. |
| `method` | `GET` | `GET`, `POST` (empty body) or `HEAD`. |
| `headers` | `{}` | Extra request headers. |
| `timeout` | `10s` | 1s–1m. |

Every target is pinged once at start-up. Any `2xx` is success; redirects are
not followed. Failures are logged by target index (never the URL, which
usually holds a secret) and counted in `omabridge_health_pings_total`.
Examples: healthchecks.io (`<uuid>` and `<uuid>/fail`), Uptime Kuma push
monitors (`...?status=up&msg=OK` and `...?status=down&msg=Watchdog`).

## Monitoring

`GET /metrics` exposes Prometheus metrics (webhooks received, pushes sent,
failed and dropped, queue length, registered devices, Watchdog sources and
state, heartbeat requests, health pings); the full list
is in [docs/protocol.md](docs/protocol.md#48-get-metrics). `GET /healthz`
returns `200 ok`.

## Security notes

- Put the bridge behind TLS (reverse proxy) if devices register over an
  untrusted network; the API token travels in a header.
- Protect `/webhook` with `webhook_token` or `webhook_basic_auth`. These are
  the schemes Alertmanager sends natively (it cannot sign payloads, e.g.
  with HMAC). For stronger guarantees, terminate mTLS in a reverse proxy and
  use Alertmanager's `tls_config` client certificate.
- Push contents are encrypted end to end; push servers only see ciphertext.
- `/healthz`, `/metrics` and `/api/v1/vapid` are unauthenticated. The VAPID
  public key is not secret.
- The setup QR code printed at start-up contains `api_token` (see
  `setup.qr`). The bridge logs no other secret: tokens, push keys, decrypted
  payloads and health ping URLs are never logged.

## License

Apache License 2.0, see [LICENSE](LICENSE).
