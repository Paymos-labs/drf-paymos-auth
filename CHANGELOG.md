# Changelog

All notable changes to `drf-paymos-auth` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.2] - 2026-12-31

- fix(ecosystem): fix lockfile-less CI workflows, dynamic SemVer assertions, and canonical contract SHA-256 across 25 Tier-2 mirrors

## [1.0.1] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.0] - 2026-12-20

### Added
- Authentic Django REST Framework `PaymosWebhookAuthentication(BaseAuthentication)` verifying Paymos `X-Webhook-Signature` over exact raw request bytes before JSON parsing, returning `(PaymosWebhookPrincipal, PaymosWebhookEvent)` and emitting `'HMAC-SHA256 realm="paymos-webhook"'` via `authenticate_header()`.
- `PaymosWebhookEventPermission(BasePermission)` and `require_paymos_event_types(*event_types)` permission factory.
- Drop-in `PaymosWebhookMixin` and `PaymosWebhookAPIView(APIView)` with `PaymosWebhookRawParser`, RFC 9457 `paymos_problem_exception_handler`, strict `POST`-only enforcement (rejecting method overrides with `405` + `Allow: POST`), bounded `1 MiB` streaming body capture before Django `request.body` buffers (`413` before `415` `Content-Encoding`), and automatic ownership-token replay rollback on unhandled exceptions or HTTP `>= 500`.
- Pluggable replay stores: `PaymosReplayStore` protocol, thread-safe bounded `InMemoryPaymosReplayStore`, atomic `DjangoCachePaymosReplayStore` (`cache.add()` + ownership-token verified release), and `NoopPaymosReplayStore`.
- Canonical Paymos Merchant API v1 `HMAC-SHA256` request signer (`signing.py`) locked to `https://api.paymos.io` with RFC 3986 encode-before-sort query canonicalization and 6-pass percent-decoded route/role/environment validation.
- Canonical Paymos asset, network, fiat, status, webhook event, and Hosted Checkout URL catalog (`catalog.py`).
- RFC 9457 `ProblemDetails` model, strict parser, `PaymosProblemJSONRenderer`, and `PaymosProblemResponse` (`problem_details.py`).
- Strictly linear-time `O(N)` fail-closed secret redactor and ECMA-48 ANSI/control scrubber (`redactor.py`).
- Full self-contained conformance suite pinning all 20/20 `contract.json` vectors.
