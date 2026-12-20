# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| 1.0.x | Yes |

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@paymos.io** (PGP or encrypted archive welcome). Do not open public issues for undisclosed security vulnerabilities.

Include:
- Affected component and version (`paymos-ntfy version`)
- Reproduction steps or proof of concept
- Impact assessment

Paymos Labs acknowledges security reports within 2 business days and coordinates fixes and disclosure with the reporter.

## Security Architecture

- **Zero external runtime dependencies:** Built exclusively on the Go standard library (`go 1.23+`).
- **Fail-closed webhook verification:** Constant-time, non-short-circuiting branchless `HMAC-SHA256` verification across primary and rotated `whsec_*` secrets with constant-work dummy HMAC padding and uniform HTTP `401` RFC 9457 responses (zero secret-presence oracle).
- **Strict HTTP framing & RFC 8259 JSON parsing:** Enforces `POST`-only (rejecting method-override headers and `_method` query params with `405` + `Allow: POST`), rejects `CL+TE` conflicts, enforces a streaming 1 MiB body cap (`413`) before `Content-Encoding` validation (`415`), rejects forbidden header aliases and duplicates, rejects duplicate JSON keys (including `\uXXXX` escapes), nesting depth `> 32`, and oversized/exponent-DoS numbers.
- **SSRF, redirect, and header-injection hardening:** Outbound `ntfy` requests enforce TLS 1.2+, strict topic syntax (`[A-Za-z0-9_-]{1,64}`), disabled HTTP redirects (preventing token leakage and redirect SSRF), custom `DialContext` IP filtering blocking private/link-local/metadata/loopback ranges by default, bounded 16 KiB response drains, allowlisted `Click` URLs, and CRLF/control-char/secret scrubbing on all outgoing headers.
- **No secrets on CLI flags:** Signing secrets and `ntfy` access tokens are read exclusively from environment variables (`PAYMOS_WEBHOOK_SECRET`, `PAYMOS_PREVIOUS_WEBHOOK_SECRET`, `NTFY_TOKEN`).
