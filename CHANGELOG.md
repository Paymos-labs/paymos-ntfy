# Changelog

All notable changes to `paymos-ntfy` are documented in this file.

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added
- Zero-dependency Go 1.23+ Paymos-to-ntfy webhook bridge and CLI (`paymos-ntfy serve`, `verify-webhook`, `check-time`, `version`).
- Canonical Paymos Merchant API v1 request signing (`HMAC-SHA256` + `X-Request-Timestamp`), strict origin lock (`https://api.paymos.io`), 6-pass percent-decoded path/role/environment checks, and pinned 20/20 `contract.json` conformance test vectors.
- Fail-closed `X-Webhook-Signature` verifier with zero-downtime key rotation, uniform HTTP `401` RFC 9457 responses, strict HTTP framing guards, and strict RFC 8259 JSON envelope parser.
- Thread-safe bounded `InMemoryReplayStore` with ownership-token leases and automatic rollback on upstream `ntfy` delivery failure.
- SSRF-, redirect-, and header-injection-hardened `ntfy` publisher mapping all 18 canonical Paymos webhook events to concise notifications with priority, tags, and allowlisted `Click` URLs.
- Linear-time `O(N)` fail-closed secret redactor (`RedactSecrets`, `SanitizeForDisplay`, `RedactAndTruncate`) with Aho-Corasick explicit-secret matching and multi-view ANSI/C1/escape defense.
- Multi-stage non-root distroless `Dockerfile` and GitHub Actions CI matrix (`Go 1.23`, `Go 1.24`).
