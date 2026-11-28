# AGENTS.md

Guidance for coding agents and contributors working on `omabridge`.
User-facing documentation is in `README.md`; the wire protocol and HTTP API
are specified in `docs/protocol.md`.

## Layout

```
cmd/omabridge/        main: flags, slog setup, wiring, graceful shutdown
internal/config/      YAML config: load, defaults, env overrides, validation
internal/devices/     device registry (static + dynamic), atomic persistence
internal/payload/     Alertmanager webhook v4 types → OMA v1 messages, packing
internal/watchdog/    per-fingerprint Watchdog tracker (persisted in watchdog.json)
internal/webpush/     RFC 8291 encryption, RFC 8292 VAPID, sender + result classes
internal/delivery/    per-device push queues, retries with backoff, push metrics
internal/fsutil/      atomic file writes
internal/server/      HTTP handlers, auth, heartbeat loop, Prometheus metrics
examples/             omabridge.yml, alertmanager.yml, watchdog.rules.yml
.github/workflows/    ci.yml (test, lint, govulncheck, Docker build), image.yml (ghcr.io)
docs/protocol.md      canonical OMA v1 specification
```

Dependency direction: `server` → `delivery`, `payload`, `devices`, `config`,
`watchdog`; `delivery` → `devices`, `payload`, `webpush`; `config` and
`webpush` → `devices`; `watchdog` → `payload`; `devices`, `webpush` and
`watchdog` → `fsutil`. Keep `payload` free of I/O.

## Commands

```sh
go build ./...
go test ./...
go test -race ./...
go vet ./...
gofmt -l .            # must print nothing
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
go run honnef.co/go/tools/cmd/staticcheck@latest ./...
docker build -t omabridge .
```

Run locally:

```sh
mkdir -p /tmp/omabridge-state
cat > /tmp/omabridge.yml <<'EOF'
state_dir: /tmp/omabridge-state
api_token: dev
vapid_subject: mailto:dev@example.org
EOF
go run ./cmd/omabridge --config /tmp/omabridge.yml --log-level debug
```

## Conventions

- Go 1.24 is the minimum (`go.mod`); CI also tests and builds images with
  the latest stable Go. Standard library first. Direct dependencies are
  limited to `prometheus/client_golang` and `go.yaml.in/yaml/v3` (plus
  `prometheus/common`, used only by a test as the fingerprint reference);
  justify any new one.
- Web Push crypto uses only the standard library (`crypto/ecdh`,
  `crypto/hkdf`, `crypto/aes`, `crypto/ecdsa`).
- Routing uses `net/http.ServeMux` method/path patterns.
- Logging uses `log/slog` with key/value pairs; never log tokens, push keys or
  decrypted payloads.
- Errors are returned, wrapped with context (`fmt.Errorf("...: %w", err)`);
  only `main` exits.
- Tests use `httptest` fake push services that decrypt the body; avoid
  mocking the crypto. (`internal/delivery` tests queue logic with a fake
  `Pusher`; end-to-end delivery is covered in `internal/server`.)
- Keep files `gofmt`-clean and `go vet`-clean.

## Invariants

- **Protocol changes must update `docs/protocol.md` in the same change.**
  Anything existing receivers cannot handle by ignoring unknown fields
  requires bumping `v` (`payload.Version`). Additive optional fields keep `v`.
- Plaintext of every push is at most 3000 bytes (`payload.MaxMessageSize`).
- Items are never dropped by packing. Oversized items shrink in this order:
  drop `lbl` entries (lowest ranked first: `labels.priority`, then
  alphabetical), shorten `sum`, then (last resort) `name`, `sev`.
- Watchdog alerts are never forwarded as items. Heartbeats are the bridge's
  own pings (`type: heartbeat`, empty `items`, Watchdog state in `hb.wd`),
  sent every `heartbeat.interval`, at start-up and on Watchdog state changes,
  with RFC 8030 `Topic: heartbeat`. Watchdog state is tracked per
  fingerprint; `hb.wd` reports the worst source.
- `fp` is the Alertmanager fingerprint and the identity of an alert; never
  alter it.
- `/webhook` answers `200` once the notification is parsed and queued;
  delivery never affects the response. Each device has its own in-memory
  FIFO queue; transient failures (network error, 429, 5xx) are retried with
  backoff until the message's TTL passes, without affecting other devices.
  Permanent failures are logged and skipped.
- Gone responses delete dynamic devices only (and only if the endpoint is
  unchanged); static devices are logged.
- `devices.json`, `vapid.json` and `watchdog.json` are written atomically (temp file + rename),
  mode 0600. Never change the VAPID key once generated.
- Token comparisons are constant time (`crypto/subtle`).
- Config keys, env variable names, API paths and status codes are part of the
  public contract; changing them is a breaking change.

## Testing checklist for changes

- Packing changes: run `internal/payload` tests; add cases for size limits.
- Crypto changes: the RFC 8291 Appendix A vector test must keep passing.
- API changes: extend `internal/server/server_test.go` and `docs/protocol.md`.
- Delivery changes: run `go test -race ./internal/delivery ./internal/server`;
  queue behaviour (order, retries, expiry, coalescing) has unit tests there.
