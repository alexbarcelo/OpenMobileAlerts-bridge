# AGENTS.md

Guidance for coding agents and contributors working on `omabridge`.
User-facing documentation is in `README.md`; the wire protocol and HTTP API
are specified in `docs/protocol.md`.

## Layout

```
cmd/omabridge/        main: flags, genkey, qr, slog setup, wiring, graceful shutdown
internal/config/      YAML config: load, defaults, env overrides, validation
internal/devices/     in-memory device registry: static devices + leased dynamic ones
internal/payload/     Alertmanager webhook v4 types → OMA v1 messages, packing
internal/watchdog/    per-fingerprint Watchdog tracker and evaluation (in memory)
internal/webpush/     RFC 8291 encryption, RFC 8292 VAPID, sender + result classes
internal/delivery/    per-device push queues, retries with backoff, push metrics
internal/server/      HTTP handlers, auth, monitor loop (leases, Watchdog changes), metrics
internal/health/      outbound health pings (healthchecks.io, Uptime Kuma, ...)
internal/setup/       setup link and terminal QR code for the app
examples/             omabridge.yml, alertmanager.yml, watchdog.rules.yml
.github/workflows/    ci.yml (test, lint, govulncheck, Docker build), image.yml (ghcr.io)
docs/protocol.md      canonical OMA v1 specification
```

Dependency direction: `server` → `delivery`, `payload`, `devices`, `config`,
`watchdog`, `health`; `health` → `config`; `setup` → nothing internal; `delivery` → `devices`, `payload`, `webpush`; `config` and
`webpush` → `devices`; `watchdog` → `payload`. Keep `payload` free of I/O.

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
go run ./cmd/omabridge genkey > /tmp/omabridge.yml   # vapid_private_key line
cat >> /tmp/omabridge.yml <<'EOF'
api_token: dev
vapid_subject: mailto:dev@example.org
EOF
go run ./cmd/omabridge --config /tmp/omabridge.yml --log-level debug
```

## Conventions

- Go 1.26 is the minimum (`go.mod`): the oldest release still supported
  upstream. CI also tests and builds images with the latest stable Go. When
  a new Go release ships, raise the minimum to the previous one and run
  `go fix ./...` to apply the modernizers. Use current idioms (`wg.Go`,
  `range n`, `strings.SplitSeq`, `min`/`max`, `errors.AsType`, `new(expr)`). Standard library first. Direct dependencies are
  limited to `prometheus/client_golang`, `go.yaml.in/yaml/v3` and
  `rsc.io/qr` (plus `prometheus/common`, used only by a test as the
  fingerprint reference); justify any new one. `rsc.io/qr` (BSD-3, by the
  Go authors, no dependencies) encodes the setup QR code; a QR encoder is
  too much code to own for a convenience feature. It always uses mask 0,
  which every scanner reads.
- Web Push crypto uses only the standard library (`crypto/ecdh`,
  `crypto/hkdf`, `crypto/aes`, `crypto/ecdsa`).
- Routing uses `net/http.ServeMux` method/path patterns.
- Logging uses `log/slog` with key/value pairs; never log tokens, push keys,
  decrypted payloads or health ping URLs (identify targets by index). The
  one exception is the setup QR code (it encodes `api_token`): printed raw
  on stderr outside slog, only when `setup.qr` is on (the default; opt-out,
  documented as such), and its header line never repeats the token.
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
- Watchdog alerts are never forwarded as items. **There are no periodic
  heartbeats.** A heartbeat (`type: heartbeat`, empty `items`, Watchdog
  state in `hb.wd`, RFC 8030 `Topic: heartbeat`, TTL `alert_ttl`) is sent
  only: on request to one device (`reason: request`,
  `POST /api/v1/devices/{id}/heartbeat`), to one device whose registration
  is new or whose subscription changed (`reason: register`), and to every
  device when the aggregate Watchdog state changes (`reason: change`). The
  bridge evaluates the Watchdog itself (`firing`/`silent`/`resolved`/
  `unknown`, per fingerprint, worst reported) on every webhook and every
  30 s monitor tick; receivers do not apply a grace factor.
- `fp` is the Alertmanager fingerprint and the identity of an alert; never
  alter it.
- `/webhook` answers `200` once the notification is parsed and queued;
  delivery never affects the response. Each device has its own in-memory
  FIFO queue; transient failures (network error, 429, 5xx) are retried with
  backoff until the message's TTL passes, without affecting other devices.
  Permanent failures are logged and skipped.
- **The bridge is stateless: it writes no files and needs no volume.** All
  runtime state (device registrations, Watchdog sources, push queues) lives
  in memory and is rebuilt after a restart by devices renewing and
  Alertmanager resending. Do not add persistence; design features so they
  recover the same way.
- The VAPID key comes only from `vapid_private_key` /
  `OMABRIDGE_VAPID_PRIVATE_KEY` (`omabridge genkey` prints one). The bridge
  never generates one implicitly; replacing it invalidates every push
  subscription.
- Dynamic devices are leases of `registration_ttl`, renewed by every
  `POST /api/v1/devices`; expired leases are invisible at once and pruned on
  each monitor tick. Renewals with an unchanged subscription push nothing.
  Static devices have no lease.
- Gone responses end the lease of dynamic devices only (and only if the
  endpoint is unchanged); static devices are logged.
- Token comparisons are constant time (`crypto/subtle`).
- Config keys, env variable names, API paths and status codes are part of the
  public contract: change them deliberately, together with `README.md`,
  `examples/omabridge.yml` and `docs/protocol.md`. Before 1.0 breaking
  changes are allowed when they make the design simpler or sounder.

## Testing checklist for changes

- Packing changes: run `internal/payload` tests; add cases for size limits.
- Crypto changes: the RFC 8291 Appendix A vector test must keep passing.
- API changes: extend `internal/server/server_test.go` and `docs/protocol.md`.
- Registration changes: lease, renewal and expiry cases live in
  `internal/devices` (fake clock) and `internal/server` (`fixture.advance`).
- Watchdog changes: evaluation in `internal/watchdog`; pushes on change in
  `internal/server` (`newFixtureWith` starts with no Watchdog received,
  `newFixture` with it firing; `fixture.tick` runs the monitor once).
- Health pings: `internal/health` against an `httptest` target; check that
  URLs never reach the logs.
- Delivery changes: run `go test -race ./internal/delivery ./internal/server`;
  queue behaviour (order, retries, expiry, coalescing) has unit tests there.
