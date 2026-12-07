# OpenMobileAlerts protocol, version 1 (OMA v1)

This document is the specification of:

1. the **push message** that `omabridge` sends to devices over Web Push, and
2. the **bridge HTTP API** used by Alertmanager (webhook) and by devices (registration).

It is the reference for both the bridge and for receivers such as the
[OpenMobileAlerts](https://github.com/alexbarcelo/openmobilealerts) Android app.
The key words MUST, SHOULD and MAY are used as in RFC 2119.

## 1. Overview

```
Prometheus ──▶ Alertmanager ──webhook──▶ omabridge ──Web Push──▶ push server ──▶ distributor ──▶ app
```

- Alertmanager calls `POST /webhook` with its standard webhook payload (version 4).
- The bridge converts the alerts into one or more OMA v1 messages and sends each
  message to every registered device as an encrypted Web Push message.
- Devices register their push subscription (endpoint and keys) with the bridge
  through the device API. Any UnifiedPush or Web Push compatible endpoint works.
  A registration is a lease that the device renews by registering again
  (section 4.3.1); the bridge keeps no state across restarts.

## 2. Transport

Every message is delivered as a Web Push message (RFC 8030):

| Aspect | Value |
|---|---|
| Encryption | RFC 8291 with the `aes128gcm` content coding (RFC 8188); single record, record size 4096. |
| Authentication | VAPID (RFC 8292), ES256 JWT with `aud` = origin of the endpoint, `sub` = bridge `vapid_subject`, `exp` = now + 12 h. Header form: `Authorization: vapid t=<jwt>, k=<public key>`. |
| `Content-Encoding` | `aes128gcm` |
| `TTL` | Seconds: bridge `alert_ttl` (default 86400) for every message type. A retried push carries the remaining lifetime of the message (section 4.1). |
| `Urgency` | `high` if any item in the message has `st` = `firing` and `sev` = `critical`, for every `heartbeat` with `hb.reason` = `request`, and for every `heartbeat` whose `hb.wd.st` is `resolved` or `silent`; otherwise `normal`. |
| `Topic` | `heartbeat` on `heartbeat` messages, so a push service holding an undelivered heartbeat replaces it with the newer one (RFC 8030 §5.4). Not set on other messages. |

The VAPID public key is published at `GET /api/v1/vapid` (section 4.2). It
is derived from the bridge's configured `vapid_private_key` and does not
change unless the operator replaces that key, which invalidates every
existing push subscription.

## 3. Push message

The decrypted payload is a UTF-8 JSON object of **at most 3000 bytes**.

### 3.1 Example

```json
{
  "v": 1,
  "type": "alert",
  "sent": "2026-11-27T10:00:00.000Z",
  "part": [1, 2],
  "items": [
    {
      "fp": "4e1a8f0c2b7d9e35",
      "st": "firing",
      "name": "HighCPU",
      "sev": "critical",
      "sum": "CPU above 95% on db-1 for 10m",
      "lbl": { "instance": "db-1:9100", "job": "node" },
      "start": "2026-11-27T09:50:00Z",
      "end": "2026-11-27T10:05:00Z",
      "gk": "9c1d2e3f4a5b6c7d"
    }
  ]
}
```

A heartbeat message (it carries no items; this one answers a device's
heartbeat request):

```json
{
  "v": 1,
  "type": "heartbeat",
  "sent": "2026-11-27T10:00:00.000Z",
  "part": [1, 1],
  "hb": {
    "reason": "request",
    "req": "3f6c0e2a",
    "wd": { "st": "firing", "age": 420, "interval": 900, "timeout": 3600, "fps": ["aaaaaaaaaaaaaaaa"] }
  },
  "items": []
}
```

A test message:

```json
{"v":1,"type":"test","sent":"2026-11-27T10:00:00.000Z","part":[1,1],"items":[]}
```

### 3.2 Message fields

| Field | Required | Type | Meaning |
|---|---|---|---|
| `v` | yes | integer | Protocol version. Always `1`. Receivers MUST ignore messages with an unknown `v`. |
| `type` | yes | string | `alert`, `heartbeat` or `test`. |
| `sent` | yes | string | RFC 3339 UTC time at which the bridge built the message. Used for ordering (section 3.5). |
| `part` | yes | `[i, n]` | This is part `i` of `n` messages produced from one webhook call (1-based). |
| `hb` | heartbeat only | object | Heartbeat data, see below. Present only on `heartbeat` messages. |
| `items` | yes | array | Alert items. Always present; empty for `test` and `heartbeat`. |

`hb` fields:

| Field | Required | Type | Meaning |
|---|---|---|---|
| `reason` | yes | string | Why the heartbeat was sent: `request` (answer to `POST /api/v1/devices/{id}/heartbeat`, sent to that device only), `register` (the device's registration was created or its subscription changed, sent to that device only), `change` (the aggregate Watchdog state changed, sent to every device). Receivers MUST treat unknown values like `change`. |
| `req` | no | string | Echo of the `req` of the heartbeat request (only with `reason` = `request`). Informational. |
| `wd` | yes | object | State of the Watchdog alerts as evaluated by the bridge (see below). |
| `wd.st` | yes | string | `firing`: every source was received within `timeout`. `resolved`: at least one source was last received resolved (its Prometheus stopped evaluating it). `silent`: at least one firing source has not been received for more than `timeout`, or no source was received at all and the bridge has been running for more than `timeout`; Alertmanager is down or not delivering to the bridge. `unknown`: Watchdog monitoring is disabled, or the bridge started less than `timeout` ago and has received no Watchdog yet. Receivers SHOULD treat any other value as `unknown`. |
| `wd.age` | no | integer | Seconds since the bridge last received the stalest source in state `st`, measured by the bridge (so it is immune to clock skew). Omitted when no source is in that state (`unknown`, or `silent` with no source received since start-up). |
| `wd.interval` | yes | integer | Seconds expected between Watchdog webhooks (bridge `watchdog.interval`). |
| `wd.timeout` | yes | integer | Seconds after which an unreceived Watchdog counts as `silent` (bridge `watchdog.timeout`). Informational. |
| `wd.fps` | no | array of strings | Fingerprints of the tracked Watchdog sources (at most 16, most recently received last). Receivers exclude them when reconciling with Alertmanager. |

The bridge tracks every Watchdog alert separately by fingerprint, so with
several Prometheus instances (each with its own Watchdog) one healthy source
cannot hide a silent one: `wd` reports the worst source, in the order
`resolved`, `silent`, `firing`. A source that has not been received for
bridge `watchdog.forget_after` (default 24 h) is forgotten. At most 16
sources are tracked; beyond that, the least recently received is forgotten.

The bridge evaluates the state at least every 30 seconds and on every
webhook, and sends a `change` heartbeat to every device whenever it differs
from the last evaluation. Receivers use `wd.st` as is; they do not compute
silence themselves.

### 3.3 Item fields

| Field | Required | Type | Meaning |
|---|---|---|---|
| `fp` | yes | string | Alertmanager fingerprint, 16 lowercase hex chars. Same value as `fingerprint` in the Alertmanager API v2. **Identity of an alert.** |
| `st` | yes | string | `firing` or `resolved`. |
| `name` | yes | string | Value of the `alertname` label. |
| `sev` | no | string | Value of the `severity` label, if present. |
| `sum` | no | string | `annotations.summary`, else `annotations.description`, at most 256 characters. A shortened value ends in `…`. |
| `lbl` | no | object | Remaining labels (all except `alertname`, `severity` and those in bridge `labels.drop`), at most 8 keys, each value at most 128 characters (a shortened value ends in `…`). |
| `start` | yes | string | `startsAt`, RFC 3339 UTC. |
| `end` | no | string | `endsAt`, RFC 3339 UTC. Omitted when Alertmanager reports no end time. |
| `gk` | no | string | First 16 hex chars of SHA-256 of the Alertmanager `groupKey`. Used to group notifications. |

Notes:

- Lengths of `sum` and `lbl` values are counted in Unicode code points.
- Labels are ranked: those in bridge `labels.priority` first (in that
  order), then the rest in byte-wise ascending key order. When more than 8
  remain, the first 8 are kept. Receivers MUST NOT rely on key order in
  `lbl`.
- Optional fields are omitted rather than sent empty.
- Timestamps follow RFC 3339 in UTC. `sent` carries millisecond precision
  (`2026-11-27T10:00:00.000Z`); `start` and `end` carry whole seconds.
  Receivers MUST accept RFC 3339 timestamps with or without fractional seconds.
- Receivers MUST ignore unknown fields, so that fields can be added within v1.

### 3.4 Message types

| `type` | Meaning | Receiver action |
|---|---|---|
| `alert` | Normal alerts from a webhook call. | Apply each item: `firing` shows or updates a notification, `resolved` clears it. |
| `heartbeat` | Sent only on demand (`hb.reason` = `request`, section 4.6), to a single device right after its registration is created or its subscription changes (`register`, section 4.3.1), and to every device when the Watchdog state changes (`change`). There are no periodic heartbeats. `items` is empty; `hb.wd` reports the Watchdog. | Any heartbeat received after a heartbeat request proves the bridge → push server → device path works. Then apply `hb.wd.st`: `firing` → OK; `silent` → Alertmanager down (or not delivering to the bridge); `resolved` → Prometheus not reporting; `unknown` → no information. Heartbeats with an older `sent` than the last applied one are ignored. |
| `test` | Sent on demand through `POST /api/v1/devices/{id}/test`. | Show a "test received" notification. |

### 3.5 Packing rules

The bridge turns one webhook call into messages as follows:

1. Watchdog alerts (by default those with `alertname="Watchdog"`, bridge
   `watchdog.labels`) are removed from the webhook. They are never sent as
   items; the bridge records their state for its heartbeats. `part`
   numbers run across the remaining alert messages of the call.
2. Items are packed greedily, in webhook order, into messages whose JSON
   encoding is at most 3000 bytes.
3. If a single item does not fit in a message on its own, it is shrunk:
   first `lbl` entries are dropped (lowest ranked first), then `sum` is
   shortened (ending in `…`, or removed). In the pathological case that it
   still does not fit, `name` and then `sev` are shortened the same way.
   **Items are never dropped.**

Consequences for receivers:

- Every message is self-contained; parts MAY arrive out of order, duplicated
  or not at all. `part` is informational (e.g. for logging); receivers MUST
  NOT wait for all parts before applying a message.
- The same items can arrive more than once (a push accepted but its
  response lost and retried, Alertmanager resending on `repeat_interval`).
  Receivers MUST be idempotent: store per alert (`fp`) the `sent` of the
  last applied update and ignore updates with an older `sent`.

## 4. Bridge HTTP API

All request and response bodies are JSON unless stated otherwise. Error
responses have the form `{"error": "<message>"}`.

The device API uses bearer tokens: `Authorization: Bearer <token>` (the
scheme is case-insensitive). `/webhook` uses either a bearer token
(`webhook_token`) or HTTP basic authentication (`webhook_basic_auth`,
RFC 7617), both supported natively by Alertmanager's `http_config`; with
neither configured it is open. Missing or wrong credentials yield `401` with
a `WWW-Authenticate: Bearer` (or `Basic`) header.

| Method & path | Auth | Success |
|---|---|---|
| `POST /webhook` | bearer `webhook_token` or basic `webhook_basic_auth`, if configured | `200` |
| `GET /api/v1/vapid` | none | `200` |
| `POST /api/v1/devices` | bearer `api_token` | `200` |
| `DELETE /api/v1/devices/{id}` | bearer `api_token` | `204` |
| `POST /api/v1/devices/{id}/test` | bearer `api_token` | `202` |
| `POST /api/v1/devices/{id}/heartbeat` | bearer `api_token` | `202` |
| `GET /healthz` | none | `200` |
| `GET /metrics` | none | `200` |

### 4.1 `POST /webhook`

Body: the Alertmanager webhook payload, version 4. Configure the
Alertmanager receiver with `send_resolved: true` and `max_alerts: 0`.

| Status | Meaning |
|---|---|
| `200` (`ok`, text/plain) | The notification was accepted and its messages queued for every device (also when there is nothing to send). |
| `400` | Body is not a valid webhook payload. |
| `401` | Webhook authentication is configured and the request does not pass it. |

The response never depends on delivery: messages are queued per device and
pushed in the background, so a failing device or push server does not cause
Alertmanager to retry, and does not delay or duplicate pushes to other
devices. Messages for one device are pushed one at a time, in order.

Push results are classified per device and message:

| Push service response | Class | Effect |
|---|---|---|
| `2xx` | ok | Next message. |
| `404`, `410` | gone | The dynamic device's registration ends (if its endpoint is unchanged); a static device is only logged. Messages queued for it are dropped. |
| network error, `429`, `5xx` | transient | Retried with exponential backoff (5 s doubling to 5 min, at least `Retry-After`), until delivered or the message's TTL has passed. Later messages for that device wait. |
| any other status, including `3xx` | permanent | Logged; next message. Redirects are not followed. |

Queues are kept in memory, at most 1000 messages per device (the oldest
pending one is dropped when full). Pending heartbeats are replaced by newer
ones (each carries the full current state), so a receiver waiting for the
answer to its heartbeat request MUST accept any heartbeat received after the
request, not only one with a matching `req`.
Pushes still pending at shutdown (after a 10 s grace period) are
lost; Alertmanager resends firing alerts on its `repeat_interval`.

### 4.2 `GET /api/v1/vapid`

Response `200`:

```json
{"publicKey": "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"}
```

`publicKey` is the uncompressed P-256 point (65 bytes, starting with `0x04`),
base64url-encoded without padding. Pass it as the VAPID key when creating the
push subscription.

### 4.3 `POST /api/v1/devices`

Registers a device or updates it (upsert by `id`).

```json
{
  "id": "0b7c7f9e-1d2a-4c3b-9e8f-123456789abc",
  "name": "Pixel 8",
  "endpoint": "https://ntfy.example.org/upAbCdEf?up=1",
  "p256dh": "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
  "auth": "BTBZMqHH6r4Tts7J_aSIgg"
}
```

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | Device identifier, generated once by the device (a UUID is recommended) and kept forever, so that endpoint changes are upserts. 1–128 chars of `A-Z a-z 0-9 - _ .` |
| `name` | no | Display name, at most 256 chars. |
| `endpoint` | yes | Absolute `https://` (or `http://`) push endpoint URL. |
| `p256dh` | yes | Subscriber public key: uncompressed P-256 point, base64url. |
| `auth` | yes | Subscriber authentication secret: 16 bytes, base64url. |

Base64url values are accepted with or without padding.

| Status | Meaning |
|---|---|
| `200` `{"id": "<id>", "ttl": <seconds>}` | Registered or renewed. `ttl` is the lease length (bridge `registration_ttl`, default 1209600 = 14 d), counted from this request. |
| `400` | Invalid JSON or invalid field. |
| `401` | Missing or wrong `api_token`. |
| `409` | `id` belongs to a static device defined in the bridge configuration. |

#### 4.3.1 Registration lifecycle

The bridge holds registrations in memory only. A registration is a lease:

- Every successful `POST /api/v1/devices` starts a new lease of `ttl`
  seconds for that `id`. When it runs out, the bridge stops delivering to the
  device and forgets it. Static devices from the bridge configuration have no
  lease.
- When the push service answers `404` or `410`, the bridge ends the lease
  at once (section 4.1).
- A bridge restart ends every lease. Messages produced while a device is not
  registered are not kept for it.
- If the request creates a registration (no live lease for `id`) or changes
  the subscription (`endpoint`, `p256dh` or `auth`), the bridge sends that
  device a `heartbeat` with `reason` = `register` right away. A renewal with
  the same subscription sends nothing; a change of `name` alone counts as a
  renewal.

Devices MUST therefore:

1. register again before the lease runs out. They SHOULD renew well
   ahead of it, at least every `ttl` / 2, and also when they start;
2. register again whenever they check the bridge (before requesting a
   heartbeat, section 4.6), and whenever their push subscription changes;
3. register again often while the bridge is reachable, because a bridge
   restart ends every lease and nothing tells the device: the bridge cannot
   push to a device it forgot. The OpenMobileAlerts app renews on its
   background sync (about every 15 minutes), skipping renewals less than
   10 minutes apart.

Receivers that also query Alertmanager SHOULD reconcile with it after
registering again, to catch up on alerts sent while they were not registered.
Without that, firing alerts are sent again on Alertmanager's
`repeat_interval`, but a resolution sent in the gap is lost.

### 4.4 `DELETE /api/v1/devices/{id}`

| Status | Meaning |
|---|---|
| `204` | Registration ended, or there was none (idempotent). |
| `401` | Missing or wrong `api_token`. |
| `409` | The device is static and can only be removed from the configuration. |

### 4.5 `POST /api/v1/devices/{id}/test`

Sends a `test` message to the device asynchronously.

| Status | Meaning |
|---|---|
| `202` | Test push queued. Delivery failures are only visible in the bridge logs and metrics. |
| `401` | Missing or wrong `api_token`. |
| `404` | Unknown device. |

### 4.6 `POST /api/v1/devices/{id}/heartbeat`

Asks the bridge to push a `heartbeat` (`reason` = `request`) to the device,
so the device can verify that pushes reach it. The heartbeat carries the
current Watchdog state and is pushed with `Urgency: high`.

Body: optional JSON object; an empty body is allowed.

```json
{"req": "3f6c0e2a"}
```

| Field | Required | Meaning |
|---|---|---|
| `req` | no | Request identifier echoed in `hb.req`: 1–64 chars of `A-Z a-z 0-9 - _ .` |

| Status | Meaning |
|---|---|
| `202` | Heartbeat queued. |
| `400` | Invalid JSON or invalid `req`. |
| `401` | Missing or wrong `api_token`. |
| `404` | Unknown device (no live lease): register first. |

A device check is therefore: `POST /api/v1/devices` (renews the lease and
proves the bridge is up and the token valid), then this request, then wait
for any `heartbeat` received after it (section 4.1: pending heartbeats
coalesce).

### 4.7 `GET /healthz`

`200` with the text body `ok`.

### 4.8 `GET /metrics`

Prometheus text exposition format.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `omabridge_webhooks_received_total` | counter | `code` | Webhook calls received, by HTTP response code. |
| `omabridge_pushes_sent_total` | counter | `type` | Pushes accepted by the push service, by message type. |
| `omabridge_pushes_failed_total` | counter | `type`, `class`, `status` | Failed push attempts by message type, class (`gone`, `transient`, `permanent`) and HTTP status (`error` when no response was received). Every retry counts. |
| `omabridge_pushes_dropped_total` | counter | `type`, `reason` | Queued messages removed without a final attempt: `expired` (TTL passed while retrying), `overflow` (queue full), `gone` (device gone), `unregistered` (device deleted or its lease ran out), `shutdown`. |
| `omabridge_push_queue_length` | gauge | — | Messages waiting for delivery, over all devices. |
| `omabridge_devices_registered` | gauge | `kind` | Registered devices, `static` or `dynamic` (live leases only). |
| `omabridge_messages_per_webhook` | histogram | — | Messages built from one webhook call. |
| `omabridge_watchdog_last_seen_timestamp_seconds` | gauge | `fp`, `status` | Unix time at which each tracked Watchdog source was last received, with its last status. Alert on it to watch Alertmanager from the bridge side. |
| `omabridge_watchdog_state` | gauge | `state` | 1 for the current aggregate Watchdog state (`firing`, `silent`, `resolved`, `unknown`), 0 for the others. |
| `omabridge_heartbeat_requests_total` | counter | — | Heartbeats requested through `POST /api/v1/devices/{id}/heartbeat`. |
| `omabridge_health_pings_total` | counter | `target`, `kind`, `result` | Outbound health pings by target index, `kind` (`ok`: the target's URL, `fail`: its fail URL) and `result` (`ok`, `error`). |

Standard Go runtime and process metrics are exported as well.

## 5. Versioning

Any change to the push message or API that existing receivers cannot handle
by ignoring unknown fields requires a new value of `v`. Additive changes
(new optional fields, new endpoints) keep `v` = 1.

While the project is in beta (before 1.0), the HTTP API and its rules may
change incompatibly without a new `v`. The push message format is
versioned by `v` from the start.

## 6. Changes in 0.3

Bridge 0.3 and receivers written for 0.2 do not work together; upgrade both.
`v` stays `1`: the message shape only lost a field, and a new `v` would make
older receivers drop every message silently instead of failing visibly.

- No periodic heartbeats: `heartbeat.interval` and `hb.interval` are gone
  (receivers MUST NOT require `hb.interval`). Devices request heartbeats
  with the new `POST /api/v1/devices/{id}/heartbeat`.
- New `hb.reason` (`request`, `register`, `change`) and `hb.req`.
- The bridge evaluates Watchdog silence itself: new `wd.st` value `silent`
  and new `wd.timeout`; receivers no longer apply a grace factor. A
  `change` heartbeat is pushed to every device when the state changes.
- Heartbeats use `alert_ttl` as TTL; `request` heartbeats and those
  reporting `silent` or `resolved` use `Urgency: high`.
- Default `registration_ttl` raised from 72 h to 14 d.
- New metrics: `omabridge_watchdog_state`,
  `omabridge_heartbeat_requests_total`, `omabridge_health_pings_total`.
- Setup link (not part of the wire protocol, documented here for
  receivers): `openmobilealerts://setup?v=1&token=<api_token>[&external=<url>][&internal=<url>]`,
  values percent-encoded (space as `%20`). Printed as a QR code by the bridge.
