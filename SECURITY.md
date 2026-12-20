# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

Please report security issues privately to **security@paymos.io** instead of opening a public GitHub issue.

Include:
- Package version (`drf_paymos_auth.__version__`) and Python, `Django`, and `djangorestframework` versions
- Minimal reproduction steps (with all API keys, secrets, and webhook secrets redacted)
- Expected vs. observed behavior

We acknowledge reports promptly and coordinate fixes before public disclosure.

## Built-in Security Controls

- **DRF `BaseAuthentication` over exact raw request bytes:** `PaymosWebhookAuthentication` verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`) BEFORE DRF parses JSON, returning `(PaymosWebhookPrincipal, PaymosWebhookEvent)` and implementing `authenticate_header()` (`'HMAC-SHA256 realm="paymos-webhook"'`) so DRF emits HTTP `401` (not `403`).
- **Bounded streaming body capture before Django `request.body` buffers:** Captures chunks directly from WSGI `META["wsgi.input"]` (or ASGI `_stream`) up to `max_body_bytes + 1` (`1 MiB` default, `10 MiB` upper cap), rejects `CL+TE`, duplicate/comma/leading-zero/mismatched `Content-Length`, and invalid `Transfer-Encoding` (`400` / `413`), enforces `413` ahead of `415` (`Content-Encoding`), and rehydrates `request._body` / `request._stream` for downstream DRF views.
- **Strict HTTP `POST`-only enforcement:** `PaymosWebhookMixin`, `PaymosWebhookAPIView`, and `PaymosWebhookAuthentication` reject non-`POST` methods and method-override headers/query parameters (`X-HTTP-Method-Override`, `X-Method-Override`, `X-HTTP-Method`, `_method`) with RFC 9457 `405 Method Not Allowed` + `Allow: POST`.
- **Constant-time HMAC verification with zero secret-presence oracles:** Rejects legacy/typo signature header aliases and duplicate `X-Webhook-Signature` headers (`400`), evaluates all `(secret, v1)` pairs with `hmac.compare_digest` (primary + rotated `PAYMOS_PREVIOUS_WEBHOOK_SECRET`), and ignores previous secrets while executing a constant-work dummy HMAC using a non-prefixed padding key (`b"paymos-drf-constant-work-pad-000"`) whenever the primary secret is missing, empty, or invalid (`401`).
- **Strict RFC 8259 JSON parsing & RFC 9457 error envelopes:** Rejects duplicate object keys, nesting depth `> 32`, lone UTF-16 surrogates, unbounded numeric tokens (`> 64` chars) / exponent DoS, and `NaN`/`Infinity`, while preserving JSON `null` values inside `data`. `paymos_problem_exception_handler` and `PaymosProblemResponse` always emit `application/problem+json; charset=utf-8` with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
- **Atomic ownership-token replay protection:** `InMemoryPaymosReplayStore` and `DjangoCachePaymosReplayStore` (using Django's atomic `cache.add()`) issue per-lease ownership tokens with automatic rollback in `PaymosWebhookMixin.dispatch()` whenever a view raises an unhandled exception or returns HTTP `>= 500`.
- **Strictly O(N) fail-closed redaction & API request signing:** Canonical `HMAC-SHA256` request signing enforces route-vs-role (`pk_*` vs. `rk_*`) and environment (`*_live_*` vs. `*_test_*`) isolation on `https://api.paymos.io`, Hosted Checkout URLs are strictly allowlisted, and `redact_secrets` scrubs credentials, auth tokens, ANSI/C1/control splices, and `v1=` signatures in linear time.
