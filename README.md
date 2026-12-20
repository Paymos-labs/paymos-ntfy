# paymos-ntfy

Zero-dependency Go webhook bridge and CLI that verifies signed [Paymos](https://paymos.io) webhooks (`X-Webhook-Signature`) and delivers real-time push notifications to [ntfy](https://ntfy.sh) (hosted `ntfy.sh` or self-hosted `ntfy` instances).

Built exclusively on the Go 1.23+ standard library with zero third-party runtime dependencies.

## Features

- **Fail-closed webhook verification:** Constant-time `HMAC-SHA256` signature verification over exact raw body bytes with replay-window enforcement (`0..86400s`) and zero-downtime secret rotation (`PAYMOS_WEBHOOK_SECRET` + `PAYMOS_PREVIOUS_WEBHOOK_SECRET`).
- **All 18 Paymos webhook events:** Maps invoice, payment channel deposit, withdrawal, and refund events to concise `ntfy` notifications with priority (`urgent`, `high`, `default`), emoji tags, sandbox indicators, and allowlisted Hosted Checkout `Click` URLs.
- **Bounded replay deduplication:** Thread-safe in-memory deduplication store with ownership-token leases that automatically roll back on upstream `ntfy` failures (`5xx`, `429`, or network errors) so Paymos retries deliver cleanly without duplicates.
- **Hardened outbound `ntfy` client:** TLS 1.2+ minimum, strict topic validation (`[A-Za-z0-9_-]{1,64}`), disabled HTTP redirects, SSRF IP filtering blocking private/link-local/metadata/loopback ranges by default, bounded 16 KiB response reads, and CRLF/control-character sanitization on every header.
- **RFC 9457 error responses:** All HTTP error responses emit `application/problem+json; charset=utf-8` with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
- **Operational CLI:** Includes `serve`, offline `verify-webhook`, and unsigned `check-time` (`GET https://api.paymos.io/v1/time`) commands.

## Installation

### From source (Go 1.23+)

```bash
go install github.com/Paymos-labs/paymos-ntfy/cmd/paymos-ntfy@v1.0.0
```

Or build locally:

```bash
git clone https://github.com/Paymos-labs/paymos-ntfy.git
cd paymos-ntfy
go build -trimpath -o paymos-ntfy ./cmd/paymos-ntfy
```

### Container image (non-root distroless)

```bash
docker build -t paymos-ntfy:1.0.0 .
docker run --rm -p 8080:8080 \
  -e PAYMOS_WEBHOOK_SECRET="<your-whsec-signing-secret>" \
  -e NTFY_TOKEN="<your-ntfy-token>" \
  paymos-ntfy:1.0.0 \
  serve --listen 0.0.0.0:8080 --ntfy-url https://ntfy.sh --ntfy-topic paymos-alerts
```

## Quick Start

1. Create a webhook endpoint in the Paymos Merchant Dashboard (`https://app.paymos.io`) pointing to `https://your-domain.example/webhooks/paymos` and copy the `whsec_*` signing secret. See the [Paymos Webhooks Guide](https://paymos.io/docs/webhooks) and [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify).
2. Start the bridge (secrets are read exclusively from environment variables, never CLI flags):

```bash
export PAYMOS_WEBHOOK_SECRET="<your-whsec-signing-secret>"
export NTFY_TOKEN="<your-ntfy-token>" # optional, for protected ntfy topics

paymos-ntfy serve \
  --listen 127.0.0.1:8080 \
  --path /webhooks/paymos \
  --ntfy-url https://ntfy.sh \
  --ntfy-topic paymos-alerts
```

3. Subscribe to `paymos-alerts` in the `ntfy` mobile app, web app, or CLI (`ntfy subscribe paymos-alerts`).

### Secret Rotation

To rotate a Paymos webhook signing secret without downtime, set both environment variables during the 24-hour overlap window:

```bash
export PAYMOS_WEBHOOK_SECRET="<your-new-whsec-secret>"
export PAYMOS_PREVIOUS_WEBHOOK_SECRET="<your-previous-whsec-secret>"
```

Verification fails closed whenever `PAYMOS_WEBHOOK_SECRET` is empty or invalid, even if `PAYMOS_PREVIOUS_WEBHOOK_SECRET` is set.

## CLI Reference

### `paymos-ntfy serve`

| Flag | Default | Description |
| --- | --- | --- |
| `--listen` | `127.0.0.1:8080` | TCP bind address (`host:port`) |
| `--path` | `/webhooks/paymos` | Webhook POST mount path (`GET /healthz` is always served) |
| `--ntfy-url` | `https://ntfy.sh` | Base URL of hosted or self-hosted `ntfy` server |
| `--ntfy-topic` | `$NTFY_TOPIC` | Target `ntfy` topic (`^[A-Za-z0-9_-]{1,64}$`) |
| `--allow-loopback-ntfy` | `false` | Permit loopback `http://` targets (`localhost`, `127.x.y.z`, `[::1]`) |
| `--tolerance` | `300` | Replay window tolerance in seconds (`0..86400`) |
| `--replay-ttl` | `24h` | Deduplication lease TTL (`1s..168h`) |
| `--replay-max-entries` | `10000` | Maximum event IDs retained in memory (`1..1000000`) |
| `--click-url` | *(empty)* | Optional fallback allowlisted `Click` URL (`checkout.paymos.io`, `pay.paymos.io`, or `paymos.io`) |
| `--require-known-events` | `false` | Reject unrecognized Paymos webhook `event_type` values |
| `--ntfy-timeout` | `10s` | Upstream `ntfy` HTTP publish timeout |

Environment variables:

- `PAYMOS_WEBHOOK_SECRET`: Primary Paymos webhook signing secret (`whsec_*`).
- `PAYMOS_PREVIOUS_WEBHOOK_SECRET`: Optional previous secret during rotation (`whsec_*`).
- `NTFY_TOKEN`: Optional `ntfy` access token sent as a Bearer token via the `Authorization` header (never logged, never forwarded across redirects).
- `NTFY_TOPIC`: Optional default topic if `--ntfy-topic` is omitted.

### `paymos-ntfy verify-webhook`

Verify a raw webhook payload offline from a file or `stdin`:

```bash
PAYMOS_WEBHOOK_SECRET="<your-whsec-signing-secret>" \
  paymos-ntfy verify-webhook \
  --signature "t=1700000000,v1=..." \
  --file payload.json
```

### `paymos-ntfy check-time`

Check local clock skew against the unsigned Paymos system time endpoint (`GET https://api.paymos.io/v1/time`):

```bash
paymos-ntfy check-time --max-skew 60
```

## Event Priority & Tag Mapping

| Paymos Event | Priority | Tags |
| --- | --- | --- |
| `invoice.paid` | `4` (`high`) | `white_check_mark,moneybag` |
| `invoice.paid_over` | `4` (`high`) | `moneybag,heavy_plus_sign` |
| `invoice.underpaid` | `5` (`urgent`) | `warning,credit_card` |
| `invoice.paid_late` | `5` (`urgent`) | `warning,alarm_clock` |
| `invoice.awaiting_payment`, `invoice.confirming`, `invoice.underpaid_waiting`, `invoice.expired`, `invoice.cancelled` | `3` (`default`) | Event-specific status icons |
| `payment_channel.deposit.confirmed` | `4` (`high`) | `white_check_mark,moneybag` |
| `payment_channel.deposit.confirming` | `3` (`default`) | `arrows_counterclockwise` |
| `payment_channel.deposit.reorged` | `5` (`urgent`) | `rotating_light,warning` |
| `withdrawal.completed` (including refunds) | `4` (`high`) | `white_check_mark,money_with_wings` |
| `withdrawal.failed`, `withdrawal.completion_rewound` | `5` (`urgent`) | `rotating_light,x` / `rotating_light,rewind` |
| `withdrawal.created`, `withdrawal.processing`, `withdrawal.cancelled` | `3` (`default`) | `outbox_tray` / `gear` / `no_entry_sign` |

Sandbox events (`data.is_test == true`) append `[SANDBOX]` to the title and add the `test_tube` tag.

## Paymos Documentation

- [Paymos API Overview](https://paymos.io/docs/overview)
- [Webhooks Reference](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [RFC 9457 Error Codes](https://paymos.io/docs/errors/codes)

## License

MIT License. Copyright (c) 2026 Paymos Labs. Contact: `support@paymos.io` / `security@paymos.io`.
