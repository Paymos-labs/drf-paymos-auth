# drf-paymos-auth

Fail-closed **Django REST Framework** authentication, permission classes, drop-in webhook `APIView`/mixin, replay stores, RFC 9457 `ProblemDetails` responses, and canonical `HMAC-SHA256` Merchant API v1 request signing for **[Paymos](https://paymos.io)** — a custodial crypto payment processor for 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT` across 13 mainnet deposit networks (11 withdrawal and Payment Channel networks; `NEAR` and `SUI` are deposit-only) and 45 ISO 4217 fiat invoicing currencies.

- **Runtime dependencies:** Strictly `Django>=4.2,<6` and `djangorestframework>=3.14,<4` (Python 3.10+).
- **Zero-drift wire contract:** Verified against all 20/20 official Paymos SDK conformance vectors (`tests/fixtures/contract.json`).
- **Pricing & onboarding:** 1.0% standard incoming processing fee (down to 0.3% on request for high-volume merchants), 0% Paymos withdrawal commission (disclosed subsidised network fee only), and self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up. See [Paymos Pricing](https://paymos.io/pricing) and [Paymos Docs](https://paymos.io/docs/overview).

## Installation

```bash
pip install drf-paymos-auth
```

## Quick Start

### 1. Configure your Paymos webhook secret in `settings.py`

```python
import os

PAYMOS_WEBHOOK_SECRET = os.environ["PAYMOS_WEBHOOK_SECRET"]  # whsec_...
# Optional during secret rotation:
PAYMOS_PREVIOUS_WEBHOOK_SECRET = os.environ.get("PAYMOS_PREVIOUS_WEBHOOK_SECRET")
# Optional replay store (defaults to a thread-safe bounded in-memory store):
# PAYMOS_WEBHOOK_REPLAY_STORE = "django_cache"  # uses Django's atomic cache.add()
```

### 2. Subclass `PaymosWebhookAPIView`

`PaymosWebhookAPIView` wires together `PaymosWebhookAuthentication`, `PaymosWebhookEventPermission`, `PaymosWebhookRawParser`, `paymos_problem_exception_handler`, strict `POST`-only routing (`405` + `Allow: POST`), bounded `1 MiB` streaming body capture before Django buffers `request.body`, and automatic ownership-token replay-lease rollback on unhandled exceptions or HTTP `>= 500`:

```python
from rest_framework.response import Response

from drf_paymos_auth import (
    PaymosWebhookAPIView,
    require_paymos_event_types,
)


class PaymosInvoiceWebhookView(PaymosWebhookAPIView):
    permission_classes = [
        require_paymos_event_types("invoice.paid", "invoice.paid_over"),
    ]

    def post(self, request, *args, **kwargs):
        event = request.paymos_event  # identical to request.auth (frozen PaymosWebhookEvent)
        principal = request.user      # PaymosWebhookPrincipal(is_authenticated=True, key_slot=...)

        if event.is_duplicate:
            return Response({"status": "already_processed"}, status=200)

        invoice_id = event.data.get("invoice_id")
        return Response(
            {
                "received": True,
                "event_id": principal.event_id,
                "invoice_id": invoice_id,
                "key_slot": principal.key_slot,
            },
            status=200,
        )
```

### 3. Multi-tenant per-route secret resolution

Override `get_webhook_secret(self, request)` on a `PaymosWebhookAPIView` / `PaymosWebhookMixin` subclass. Before `get_webhook_secret` is called, `request.body` and `request.paymos_raw_body` are rehydrated with the bounded raw bytes and DRF URL `kwargs` are populated on `self.kwargs` and `request.parser_context["kwargs"]`:

```python
from rest_framework.response import Response

from drf_paymos_auth import PaymosWebhookAPIView


class TenantPaymosWebhookView(PaymosWebhookAPIView):
    def get_webhook_secret(self, request):
        tenant_id = self.kwargs["tenant_id"]
        return lookup_tenant_webhook_secret(tenant_id)  # returns whsec_... or None (fail-closed 401)

    def post(self, request, tenant_id):
        event = request.paymos_event
        return Response({"tenant": tenant_id, "event_id": event.event_id}, status=200)
```

### 4. Using `PaymosWebhookAuthentication` on any DRF `APIView`

Because `PaymosWebhookAuthentication` implements `authenticate_header()` returning `'HMAC-SHA256 realm="paymos-webhook"'`, DRF emits HTTP `401 Unauthorized` (never `403`) on failed authentication:

```python
from rest_framework.response import Response
from rest_framework.views import APIView

from drf_paymos_auth import (
    PaymosWebhookAuthentication,
    PaymosWebhookEventPermission,
    PaymosWebhookRawParser,
    paymos_problem_exception_handler,
)


class CustomWebhookView(APIView):
    authentication_classes = [PaymosWebhookAuthentication]
    permission_classes = [PaymosWebhookEventPermission]
    parser_classes = [PaymosWebhookRawParser]
    http_method_names = ["post"]

    def get_exception_handler(self):
        return paymos_problem_exception_handler

    def post(self, request):
        return Response({"event_type": request.auth.event_type}, status=200)
```

> **Note on replay rollback without `PaymosWebhookMixin`:** `paymos_problem_exception_handler` automatically rolls back active replay leases on unhandled exceptions, HTTP `>= 500` DRF exceptions, and HTTP `429` throttle rejections. If a standalone `APIView` without `PaymosWebhookMixin` returns a raw `Response(..., status=500)` directly instead of raising, call `rollback_paymos_replay_lease(request)` before returning or subclass `PaymosWebhookAPIView`.

### 5. Replay protection with `DjangoCachePaymosReplayStore`

Use `DjangoCachePaymosReplayStore` for multi-worker deployments backed by Redis, Memcached, or `LocMemCache`:

```python
from drf_paymos_auth import DjangoCachePaymosReplayStore, PaymosWebhookAPIView


class DistributedWebhookView(PaymosWebhookAPIView):
    paymos_replay_store = DjangoCachePaymosReplayStore(
        cache_alias="default",
        ttl_seconds=86_400,
    )
    paymos_reject_replays = True  # optional: return RFC 9457 409 duplicate_event
```

If your `post()` handler raises an unhandled exception or returns HTTP `>= 500` or `429` (or if permissions/throttles reject in `initial()` before `post()` executes), `PaymosWebhookMixin` verifies the per-request ownership token and rolls back the replay lease automatically so Paymos retries succeed. Returning HTTP `400` from `post()` keeps the lease intact. On Redis backends (`django.core.cache.backends.redis.RedisCache` and `django-redis`), ownership-verified rollback executes an atomic server-side Lua compare-and-delete script; Memcached lacks atomic CAS-delete in Django's `BaseCache` API and falls back to a process-locked `get` + `delete`.

### 6. Canonical Paymos Merchant API v1 Request Signing

Both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`) share the single API origin `https://api.paymos.io`:

```python
import time
from drf_paymos_auth import sign_request

signed = sign_request(
    api_key="pk_test_your_key",
    api_secret="sk_test_your_secret",
    timestamp=int(time.time()),
    method="POST",
    path="/v1/invoices",
    body='{"amount":"10.00","currency":"USD","project_id":"prj_1"}',
)
# signed.headers -> {"Authorization": "HMAC-SHA256 pk_test_your_key:<base64>", "X-Request-Timestamp": "..."}
```

`sign_request()` enforces:
- Origin lock to `https://api.paymos.io` (loopback HTTP allowed only with explicit `bool` `allow_loopback_http=True`).
- RFC 3986 encode-before-sort query canonicalization (`canonicalize_query`).
- Empty-string `body_hash` (`""`) for body-less requests (never `sha256("")`).
- Route-vs-role (`pk_*` vs. `rk_*`) and live-vs-sandbox isolation across raw and multi-pass percent-decoded paths, rejecting `/v1/time*` and `/v1/sandbox/time*` (unsigned endpoints), matrix parameters (`;`), duplicate slashes (`//`), and widget keys (`wgt_*`).

## Security Highlights

- **Exact raw-byte verification before JSON parsing:** Verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`) over exact raw bytes before DRF parses `request.data`.
- **Framing & header hardening:** Rejects `Content-Length` + `Transfer-Encoding` conflicts, malformed/duplicate/comma/leading-zero `Content-Length`, non-`chunked` `Transfer-Encoding`, non-`identity` `Content-Encoding` (`415` checked strictly after `413` body cap), legacy/typo signature header aliases (`400`), duplicate `X-Webhook-Signature` headers (`400`, including linear-time comma-joined checks), method overrides (`405` + `Allow: POST`), and control characters / `U+2028` / `U+2029` in headers.
- **Zero secret-presence or timing oracles:** When the primary secret is missing, empty, or invalid, any rotated previous secret is ignored and a constant-work dummy HMAC executes before returning a uniform RFC 9457 `401`.
- **Strict RFC 8259 JSON & RFC 9457 ProblemDetails:** Rejects duplicate JSON keys, depth `> 32`, numeric tokens `> 64` chars, lone UTF-16 surrogates, and `NaN`/`Infinity`, while preserving JSON `null` inside `data`. All errors emit `application/problem+json; charset=utf-8` with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
- **Strictly O(N) fail-closed redaction:** `redact_secrets`, `sanitize_for_display`, and `redact_and_truncate` scrub Paymos credentials, auth tokens, `v1=` signatures, and ANSI/C1/control splices in guaranteed linear time.

## Documentation & Links

- [Webhook Verification Guide](https://paymos.io/docs/webhooks/verify)
- [Webhooks Reference](https://paymos.io/docs/webhooks)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Security Policy](SECURITY.md)

## License

MIT License — Copyright (c) 2026 Paymos Labs. See [LICENSE](LICENSE).
