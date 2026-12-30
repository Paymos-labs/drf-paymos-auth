"""End-to-end Django REST Framework authentication, permissions, WSGI/ASGI, streaming, and replay rollback tests."""

from __future__ import annotations

import io
import json
from typing import Any

import pytest
from django.core.handlers.asgi import ASGIRequest
from django.core.handlers.wsgi import WSGIHandler
from django.test import override_settings
from django.urls import path
from rest_framework.renderers import BrowsableAPIRenderer, JSONRenderer
from rest_framework.response import Response
from rest_framework.test import APIClient, APIRequestFactory
from rest_framework.throttling import BaseThrottle
from rest_framework.views import APIView

from drf_paymos_auth import (
    PAYMOS_AUTHENTICATE_HEADER,
    PROBLEM_CONTENT_TYPE,
    DjangoCachePaymosReplayStore,
    InMemoryPaymosReplayStore,
    PaymosWebhookAPIException,
    PaymosWebhookAPIView,
    PaymosWebhookAuthentication,
    PaymosWebhookEvent,
    PaymosWebhookEventPermission,
    PaymosWebhookPrincipal,
    PaymosWebhookRawParser,
    build_webhook_signature_header,
    get_paymos_event,
    get_paymos_raw_body,
    paymos_problem_exception_handler,
    require_paymos_event_types,
)

FIXED_NOW = 1_700_000_000
PRIMARY_SECRET = "whsec_drf_primary_test_001"
PREVIOUS_SECRET = "whsec_drf_previous_test_002"
TENANT_SECRETS = {
    "acme": "whsec_tenant_acme_001",
    "beta": "whsec_tenant_beta_002",
}


def _alias_header(name_suffix: str) -> str:
    return "X-" + "Paymos-" + name_suffix


def _make_event_bytes(
    event_id: str = "evt_drf_1",
    event_type: str = "invoice.paid",
    occurred_at: int = FIXED_NOW,
    data: dict[str, Any] | None = None,
) -> bytes:
    payload = {
        "event_id": event_id,
        "event_type": event_type,
        "version": 1,
        "occurred_at": occurred_at,
        "data": data if data is not None else {"invoice_id": "inv_1", "status": "paid", "memo": None},
    }
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


# ---------------------------------------------------------------------------
# Test DRF Views & URL Configuration
# ---------------------------------------------------------------------------


class BasicPaymosWebhookView(PaymosWebhookAPIView):
    paymos_now_provider = staticmethod(lambda: FIXED_NOW)

    def post(self, request: Any, *args: Any, **kwargs: Any) -> Response:
        event = request.paymos_event
        assert event is request.auth
        assert get_paymos_event(request) is event
        assert get_paymos_raw_body(request) == request.paymos_raw_body
        assert request.body == request.paymos_raw_body
        return Response(
            {
                "event_id": event.event_id,
                "event_type": event.event_type,
                "key_slot": request.user.key_slot,
                "is_authenticated": request.user.is_authenticated,
                "is_duplicate": event.is_duplicate,
                "memo_is_none": event.data.get("memo") is None and "memo" in event.data,
                "data_keys": sorted(request.data.keys()),
            },
            status=200,
        )


class RestrictedInvoiceWebhookView(PaymosWebhookAPIView):
    paymos_now_provider = staticmethod(lambda: FIXED_NOW)
    permission_classes = [require_paymos_event_types("invoice.paid", "invoice.paid_over")]

    def post(self, request: Any, *args: Any, **kwargs: Any) -> Response:
        return Response({"accepted": request.auth.event_type}, status=200)


class TenantWebhookView(PaymosWebhookAPIView):
    paymos_now_provider = staticmethod(lambda: FIXED_NOW)

    def get_webhook_secret(self, request: Any) -> str | None:
        tenant_id = self.kwargs["tenant_id"]
        # Verify raw body and DRF URL kwargs are already populated before secret resolution!
        assert request.body == request.paymos_raw_body
        assert request.parser_context["kwargs"]["tenant_id"] == tenant_id
        if tenant_id == "boom":
            raise RuntimeError("vault lookup failure")
        return TENANT_SECRETS.get(tenant_id)

    def post(self, request: Any, tenant_id: str) -> Response:
        return Response(
            {
                "tenant_id": tenant_id,
                "event_id": request.paymos_event.event_id,
                "key_slot": request.user.key_slot,
            },
            status=200,
        )


class RejectReplaysWebhookView(PaymosWebhookAPIView):
    paymos_now_provider = staticmethod(lambda: FIXED_NOW)
    paymos_reject_replays = True

    def post(self, request: Any, *args: Any, **kwargs: Any) -> Response:
        mode = request.auth.data.get("mode")
        if mode == "status_500":
            return Response({"detail": "downstream error"}, status=500)
        if mode == "status_400":
            return Response({"detail": "business reject"}, status=400)
        if mode == "raise":
            raise RuntimeError("unhandled db crash")
        return Response({"ok": True, "event_id": request.auth.event_id}, status=200)


class DjangoCacheReplayWebhookView(PaymosWebhookAPIView):
    paymos_now_provider = staticmethod(lambda: FIXED_NOW)
    paymos_replay_store = DjangoCachePaymosReplayStore(cache_alias="default", ttl_seconds=300)
    paymos_reject_replays = True

    def post(self, request: Any, *args: Any, **kwargs: Any) -> Response:
        mode = request.auth.data.get("mode")
        if mode == "status_500":
            return Response({"detail": "temporary outage"}, status=500)
        if mode == "status_400":
            return Response({"detail": "permanent bad request"}, status=400)
        return Response({"ok": True, "event_id": request.auth.event_id}, status=200)


class PlainDrfAuthOnlyView(APIView):
    """Plain DRF APIView using PaymosWebhookAuthentication WITHOUT PaymosWebhookMixin."""

    authentication_classes = [PaymosWebhookAuthentication]
    permission_classes = [PaymosWebhookEventPermission]
    http_method_names = ["post"]

    def post(self, request: Any) -> Response:
        return Response({"event_id": request.auth.event_id}, status=200)


class BrowsableFallbackView(PaymosWebhookAPIView):
    paymos_now_provider = staticmethod(lambda: FIXED_NOW)
    renderer_classes = (JSONRenderer, BrowsableAPIRenderer)

    def post(self, request: Any) -> Response:
        return Response({"ok": True}, status=200)


urlpatterns = [
    path("webhooks/paymos/", BasicPaymosWebhookView.as_view(), name="webhook-basic"),
    path("webhooks/invoices/", RestrictedInvoiceWebhookView.as_view(), name="webhook-invoices"),
    path("webhooks/tenants/<str:tenant_id>/", TenantWebhookView.as_view(), name="webhook-tenant"),
    path("webhooks/strict-replay/", RejectReplaysWebhookView.as_view(), name="webhook-strict-replay"),
    path("webhooks/cache-replay/", DjangoCacheReplayWebhookView.as_view(), name="webhook-cache-replay"),
    path("webhooks/plain-drf/", PlainDrfAuthOnlyView.as_view(), name="webhook-plain-drf"),
    path("webhooks/browsable/", BrowsableFallbackView.as_view(), name="webhook-browsable"),
]


def _assert_problem_headers(resp: Any, expected_status: int, expected_code: str) -> dict[str, Any]:
    assert resp.status_code == expected_status
    assert resp["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert resp["X-Content-Type-Options"] == "nosniff"
    assert resp["Cache-Control"] == "no-store"
    payload = json.loads(resp.content.decode("utf-8"))
    assert payload["status"] == expected_status
    assert payload["code"] == expected_code
    assert payload["type"] == f"https://paymos.io/docs/errors/codes#{expected_code}"
    return payload


# ---------------------------------------------------------------------------
# 1. Core DRF Authentication, Principal, Rotation & Fail-Closed Secret Tests
# ---------------------------------------------------------------------------


@override_settings(
    PAYMOS_WEBHOOK_SECRET=PRIMARY_SECRET,
    PAYMOS_PREVIOUS_WEBHOOK_SECRET=PREVIOUS_SECRET,
)
def test_drf_authentication_success_principal_json_null_and_rotation() -> None:
    client = APIClient()
    body = _make_event_bytes("evt_primary_1", data={"invoice_id": "inv_1", "memo": None})
    sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, body)

    resp = client.post(
        "/webhooks/paymos/",
        data=body,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=sig,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["event_id"] == "evt_primary_1"
    assert data["event_type"] == "invoice.paid"
    assert data["key_slot"] == "primary"
    assert data["is_authenticated"] is True
    assert data["is_duplicate"] is False
    assert data["memo_is_none"] is True
    assert "event_id" in data["data_keys"]

    # Rotated previous secret authenticates with key_slot == "previous"
    body2 = _make_event_bytes("evt_prev_1")
    sig2 = build_webhook_signature_header(PREVIOUS_SECRET, FIXED_NOW, body2)
    resp2 = client.post(
        "/webhooks/paymos/",
        data=body2,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=sig2,
    )
    assert resp2.status_code == 200
    assert resp2.json()["key_slot"] == "previous"


@override_settings(PAYMOS_WEBHOOK_SECRET=PRIMARY_SECRET, PAYMOS_WEBHOOK_NOW_PROVIDER=lambda: FIXED_NOW)
def test_plain_drf_view_emits_401_not_403_via_authenticate_header() -> None:
    client = APIClient()
    body = _make_event_bytes("evt_plain_1")

    # Missing signature on plain DRF APIView -> HTTP 401 (NOT 403) + WWW-Authenticate!
    resp = client.post("/webhooks/plain-drf/", data=body, content_type="application/json")
    assert resp.status_code == 401
    assert resp["WWW-Authenticate"] == PAYMOS_AUTHENTICATE_HEADER

    # Valid signature succeeds
    sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, body)
    ok = client.post(
        "/webhooks/plain-drf/",
        data=body,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=sig,
    )
    assert ok.status_code == 200
    assert ok.json()["event_id"] == "evt_plain_1"


@pytest.mark.parametrize("bad_primary", [None, "", (), [], "not_whsec_secret"])
def test_fail_closed_missing_or_invalid_primary_ignores_previous_secret(bad_primary: Any) -> None:
    client = APIClient()
    body = _make_event_bytes("evt_fail_closed")
    sig_with_prev = build_webhook_signature_header(PREVIOUS_SECRET, FIXED_NOW, body)

    with override_settings(
        PAYMOS_WEBHOOK_SECRET=bad_primary,
        PAYMOS_PREVIOUS_WEBHOOK_SECRET=PREVIOUS_SECRET,
    ):
        resp = client.post(
            "/webhooks/paymos/",
            data=body,
            content_type="application/json",
            HTTP_X_WEBHOOK_SIGNATURE=sig_with_prev,
        )
    payload = _assert_problem_headers(resp, 401, "invalid_signature")
    assert resp["WWW-Authenticate"] == PAYMOS_AUTHENTICATE_HEADER
    assert payload["detail"] == "Webhook signature verification failed."


def test_per_tenant_get_webhook_secret_with_url_kwargs_and_raw_body() -> None:
    client = APIClient()
    body = _make_event_bytes("evt_tenant_acme")
    sig_acme = build_webhook_signature_header(TENANT_SECRETS["acme"], FIXED_NOW, body)

    resp = client.post(
        "/webhooks/tenants/acme/",
        data=body,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=sig_acme,
    )
    assert resp.status_code == 200
    assert resp.json() == {"tenant_id": "acme", "event_id": "evt_tenant_acme", "key_slot": "primary"}

    # Cross-tenant secret rejected with uniform 401
    resp_wrong = client.post(
        "/webhooks/tenants/beta/",
        data=body,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=sig_acme,
    )
    _assert_problem_headers(resp_wrong, 401, "invalid_signature")

    # Unknown tenant (returns None) and crashing resolver ("boom") BOTH return uniform 401 (no oracle)
    for tid in ("unknown", "boom"):
        r = client.post(
            f"/webhooks/tenants/{tid}/",
            data=body,
            content_type="application/json",
            HTTP_X_WEBHOOK_SIGNATURE=sig_acme,
        )
        _assert_problem_headers(r, 401, "invalid_signature")


@override_settings(PAYMOS_WEBHOOK_SECRET=PRIMARY_SECRET, PAYMOS_WEBHOOK_TOLERANCE_SECONDS=0)
def test_tolerance_zero_explicitly_allowed() -> None:
    client = APIClient()
    body = _make_event_bytes("evt_tol_zero")
    exact_sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, body)
    resp_ok = client.post(
        "/webhooks/paymos/",
        data=body,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=exact_sig,
    )
    assert resp_ok.status_code == 200

    off_by_one_sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW - 1, body)
    resp_fail = client.post(
        "/webhooks/paymos/",
        data=body,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=off_by_one_sig,
    )
    _assert_problem_headers(resp_fail, 401, "invalid_signature")


# ---------------------------------------------------------------------------
# 2. Permissions & Event-Type Restriction
# ---------------------------------------------------------------------------


@override_settings(PAYMOS_WEBHOOK_SECRET=PRIMARY_SECRET)
def test_event_type_permission_allows_matching_and_rejects_others() -> None:
    client = APIClient()

    paid_body = _make_event_bytes("evt_perm_1", event_type="invoice.paid")
    paid_sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, paid_body)
    resp_ok = client.post(
        "/webhooks/invoices/",
        data=paid_body,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=paid_sig,
    )
    assert resp_ok.status_code == 200
    assert resp_ok.json() == {"accepted": "invoice.paid"}

    wd_body = _make_event_bytes("evt_perm_2", event_type="withdrawal.completed")
    wd_sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, wd_body)
    resp_denied = client.post(
        "/webhooks/invoices/",
        data=wd_body,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=wd_sig,
    )
    _assert_problem_headers(resp_denied, 403, "event_type_not_allowed")

    # Non-Paymos request fails PaymosWebhookEventPermission directly
    perm = PaymosWebhookEventPermission()
    fake_req = type("FakeReq", (), {"user": None, "auth": None})()
    assert perm.has_permission(fake_req, None) is False
    with pytest.raises(ValueError):
        require_paymos_event_types()


# ---------------------------------------------------------------------------
# 3. Strict POST-Only & Method Overrides -> 405 + Allow: POST
# ---------------------------------------------------------------------------


@override_settings(PAYMOS_WEBHOOK_SECRET=PRIMARY_SECRET)
def test_strict_post_only_and_method_override_rejection() -> None:
    client = APIClient()
    for method in ("get", "put", "patch", "delete", "head", "options"):
        resp = getattr(client, method)("/webhooks/paymos/")
        assert resp.status_code == 405
        assert resp["Allow"] == "POST"
        assert resp["Content-Type"] == PROBLEM_CONTENT_TYPE

    body = _make_event_bytes("evt_override")
    sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, body)

    # Method override headers -> 405 + Allow: POST
    for override_meta in ("HTTP_X_HTTP_METHOD_OVERRIDE", "HTTP_X_METHOD_OVERRIDE", "HTTP_X_HTTP_METHOD"):
        resp = client.post(
            "/webhooks/paymos/",
            data=body,
            content_type="application/json",
            HTTP_X_WEBHOOK_SIGNATURE=sig,
            **{override_meta: "DELETE"},
        )
        _assert_problem_headers(resp, 405, "method_not_allowed")
        assert resp["Allow"] == "POST"

    # _method query param (raw, percent-encoded, semicolon-delimited) -> 405 + Allow: POST
    for qs in ("?_method=DELETE", "?%5fmethod=PUT", "?foo=1;_method=GET"):
        resp = client.post(
            f"/webhooks/paymos/{qs}",
            data=body,
            content_type="application/json",
            HTTP_X_WEBHOOK_SIGNATURE=sig,
        )
        _assert_problem_headers(resp, 405, "method_not_allowed")
        assert resp["Allow"] == "POST"


# ---------------------------------------------------------------------------
# 4. Bounded 1 MiB Streaming Body Cap, 413-before-415, WSGIHandler & ASGI Framing
# ---------------------------------------------------------------------------


class _CountingOversizedStream:
    """WSGI input stream yielding chunks up to 5 MiB while tracking exact bytes read."""

    def __init__(self, total_bytes: int) -> None:
        self.remaining = total_bytes
        self.bytes_read = 0

    def read(self, size: int = -1) -> bytes:
        if self.remaining <= 0:
            return b""
        n = self.remaining if (size is None or size < 0) else min(size, self.remaining)
        self.remaining -= n
        self.bytes_read += n
        return b"x" * n

    def readline(self, size: int = -1) -> bytes:
        return self.read(size)


def _run_wsgi_request(environ: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
    handler = WSGIHandler()
    captured_status = [0]
    captured_headers: dict[str, str] = {}

    def start_response(status_str: str, headers: list[tuple[str, str]], exc_info: Any = None) -> None:
        captured_status[0] = int(status_str.split(" ", 1)[0])
        captured_headers.clear()
        for k, v in headers:
            captured_headers[k] = v

    chunks = list(handler(environ, start_response))
    return captured_status[0], captured_headers, b"".join(chunks)


@override_settings(PAYMOS_WEBHOOK_SECRET=PRIMARY_SECRET)
def test_streaming_1mib_cap_and_413_before_415_via_real_wsgi_handler() -> None:
    # 1. Chunked 5 MiB stream + Content-Encoding: gzip -> aborts at ~1 MiB with 413 (NOT 415!)
    stream = _CountingOversizedStream(5 * 1024 * 1024)
    environ = {
        "REQUEST_METHOD": "POST",
        "PATH_INFO": "/webhooks/paymos/",
        "QUERY_STRING": "",
        "SERVER_NAME": "testserver",
        "SERVER_PORT": "80",
        "wsgi.url_scheme": "https",
        "wsgi.input": stream,
        "HTTP_TRANSFER_ENCODING": "chunked",
        "HTTP_CONTENT_ENCODING": "gzip",
        "CONTENT_TYPE": "application/json",
    }
    status, headers, raw_resp = _run_wsgi_request(environ)
    assert status == 413
    assert headers["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Cache-Control"] == "no-store"
    assert json.loads(raw_resp.decode("utf-8"))["code"] == "payload_too_large"
    # Proves streaming aborted strictly at 1 MiB + 1 byte without draining the 5 MiB stream!
    assert stream.bytes_read <= (1_048_576 + 8192)
    assert stream.bytes_read < 2_000_000

    # 2. Valid chunked small body WITHOUT Content-Length works through real WSGIHandler!
    body = _make_event_bytes("evt_chunked_wsgi")
    sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, body)
    chunked_env = {
        "REQUEST_METHOD": "POST",
        "PATH_INFO": "/webhooks/paymos/",
        "QUERY_STRING": "",
        "SERVER_NAME": "testserver",
        "SERVER_PORT": "80",
        "wsgi.url_scheme": "https",
        "wsgi.input": io.BytesIO(body),
        "HTTP_TRANSFER_ENCODING": "chunked",
        "HTTP_X_WEBHOOK_SIGNATURE": sig,
        "CONTENT_TYPE": "application/json",
    }
    st_ok, _, raw_ok = _run_wsgi_request(chunked_env)
    assert st_ok == 200
    assert json.loads(raw_ok.decode("utf-8"))["event_id"] == "evt_chunked_wsgi"

    # 3. Declared oversized Content-Length + Content-Encoding: gzip -> 413 BEFORE 415!
    cl_over_env = {
        "REQUEST_METHOD": "POST",
        "PATH_INFO": "/webhooks/paymos/",
        "QUERY_STRING": "",
        "SERVER_NAME": "testserver",
        "SERVER_PORT": "80",
        "wsgi.url_scheme": "https",
        "wsgi.input": io.BytesIO(b"{}"),
        "CONTENT_LENGTH": "2000000",
        "HTTP_CONTENT_ENCODING": "gzip",
        "CONTENT_TYPE": "application/json",
    }
    st_cl, _, raw_cl = _run_wsgi_request(cl_over_env)
    assert st_cl == 413
    assert json.loads(raw_cl.decode("utf-8"))["code"] == "payload_too_large"

    # 4. Small body + non-identity Content-Encoding (without signature) -> 415 BEFORE 401!
    for bad_ce in ("gzip", "br", "identity, gzip", "", ",", "identity,\u00a0"):
        ce_env = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/webhooks/paymos/",
            "QUERY_STRING": "",
            "SERVER_NAME": "testserver",
            "SERVER_PORT": "80",
            "wsgi.url_scheme": "https",
            "wsgi.input": io.BytesIO(body),
            "CONTENT_LENGTH": str(len(body)),
            "HTTP_CONTENT_ENCODING": bad_ce,
            "CONTENT_TYPE": "application/json",
        }
        st_ce, _, raw_ce = _run_wsgi_request(ce_env)
        assert st_ce == 415, f"Expected 415 for Content-Encoding={bad_ce!r}, got {st_ce}"
        assert json.loads(raw_ce.decode("utf-8"))["code"] == "unsupported_media_type"

    # 5. Single 'identity' Content-Encoding succeeds
    id_body = _make_event_bytes("evt_identity_ce")
    id_sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, id_body)
    id_env = {
        "REQUEST_METHOD": "POST",
        "PATH_INFO": "/webhooks/paymos/",
        "QUERY_STRING": "",
        "SERVER_NAME": "testserver",
        "SERVER_PORT": "80",
        "wsgi.url_scheme": "https",
        "wsgi.input": io.BytesIO(id_body),
        "CONTENT_LENGTH": str(len(id_body)),
        "HTTP_CONTENT_ENCODING": "identity",
        "HTTP_X_WEBHOOK_SIGNATURE": id_sig,
        "CONTENT_TYPE": "application/json",
    }
    st_id, _, _ = _run_wsgi_request(id_env)
    assert st_id == 200


@override_settings(PAYMOS_WEBHOOK_SECRET=PRIMARY_SECRET)
def test_framing_aliases_duplicates_and_control_headers_wsgi_and_asgi() -> None:
    body = _make_event_bytes("evt_hdr_sec")
    sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, body)

    def _base_env(**extra: Any) -> dict[str, Any]:
        env: dict[str, Any] = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/webhooks/paymos/",
            "QUERY_STRING": "",
            "SERVER_NAME": "testserver",
            "SERVER_PORT": "80",
            "wsgi.url_scheme": "https",
            "wsgi.input": io.BytesIO(body),
            "CONTENT_LENGTH": str(len(body)),
            "CONTENT_TYPE": "application/json",
            "HTTP_X_WEBHOOK_SIGNATURE": sig,
        }
        env.update(extra)
        return env

    # CL + TE conflict -> 400 invalid_content_length
    st, _, raw = _run_wsgi_request(_base_env(HTTP_TRANSFER_ENCODING="chunked"))
    assert st == 400 and json.loads(raw)["code"] == "invalid_content_length"

    # Bad Transfer-Encoding -> 400 invalid_transfer_encoding
    for bad_te in ("gzip", "chunked, chunked", ",", "chunked,", "chunked\u00a0"):
        env = _base_env(HTTP_TRANSFER_ENCODING=bad_te)
        env.pop("CONTENT_LENGTH")
        st, _, raw = _run_wsgi_request(env)
        assert st == 400 and json.loads(raw)["code"] == "invalid_transfer_encoding"

    # Bad / duplicate / leading-zero / comma / mismatched Content-Length -> 400
    for bad_cl in ("05", "10, 10", "abc", "-1"):
        st, _, raw = _run_wsgi_request(_base_env(CONTENT_LENGTH=bad_cl))
        assert st == 400 and json.loads(raw)["code"] == "invalid_content_length"

    st, _, raw = _run_wsgi_request(_base_env(CONTENT_LENGTH=str(len(body) + 5)))
    assert st == 400 and json.loads(raw)["code"] == "invalid_payload"

    # Forbidden signature aliases (even when valid X-Webhook-Signature is ALSO present!) -> 400
    for alias in (
        _alias_header("Signature"),
        "Webhook-Signature",
        "X-Webhook-Signatures",
        "Webhook-Signatures",
        "Paymos-Webhook-Signature",
        "Paymos-Signature",
    ):
        env = _base_env()
        env["paymos.raw_headers"] = [
            ("Content-Length", str(len(body))),
            ("X-Webhook-Signature", sig),
            (alias, sig),
        ]
        st, _, raw = _run_wsgi_request(env)
        assert st == 400 and json.loads(raw)["code"] == "unsupported_signature_header"

    # Duplicate X-Webhook-Signature (raw tuples AND comma-joined) -> 400
    env_dup = _base_env()
    env_dup["paymos.raw_headers"] = [
        ("Content-Length", str(len(body))),
        ("X-Webhook-Signature", sig),
        ("X-Webhook-Signature", sig),
    ]
    st, _, raw = _run_wsgi_request(env_dup)
    assert st == 400 and json.loads(raw)["code"] == "duplicate_signature_header"

    st, _, raw = _run_wsgi_request(_base_env(HTTP_X_WEBHOOK_SIGNATURE=f"{sig},{sig}"))
    assert st == 400 and json.loads(raw)["code"] == "duplicate_signature_header"

    # U+2028 / U+2029 / control chars in headers -> 400 invalid_header
    for bad_hdr_val in ("abc\u2028def", "abc\u2029def", "abc\x00def", "abc\r\ndef"):
        st, _, raw = _run_wsgi_request(_base_env(HTTP_X_CUSTOM=bad_hdr_val))
        assert st == 400 and json.loads(raw)["code"] == "invalid_header"

    # ASGI scope["headers"] duplicate X-Webhook-Signature detection
    asgi_req = ASGIRequest(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "https",
            "path": "/webhooks/paymos/",
            "raw_path": b"/webhooks/paymos/",
            "query_string": b"",
            "headers": [
                (b"content-length", str(len(body)).encode("ascii")),
                (b"x-webhook-signature", sig.encode("ascii")),
                (b"x-webhook-signature", sig.encode("ascii")),
            ],
        },
        io.BytesIO(body),
    )
    auth = PaymosWebhookAuthentication(
        webhook_secret=PRIMARY_SECRET,
        now_provider=lambda: FIXED_NOW,
    )
    with pytest.raises(Exception) as exc_info:
        auth.authenticate(asgi_req)
    assert getattr(exc_info.value, "status_code", None) == 400
    assert getattr(exc_info.value, "default_code", None) == "duplicate_signature_header"


# ---------------------------------------------------------------------------
# 5. Strict JSON / Envelope Validation & Replay Rollback (500 vs 400 vs Exception)
# ---------------------------------------------------------------------------


@override_settings(PAYMOS_WEBHOOK_SECRET=PRIMARY_SECRET)
def test_strict_json_and_envelope_validation_rejects_malformed_signed_payloads() -> None:
    client = APIClient()
    bad_bodies: list[bytes] = [
        b'{"event_id":"e1","event_id":"e2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
        b'{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"x":NaN}}',
        b'{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"n":' + (b"9" * 65) + b"}}",
        b'{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"d":' + (b"[" * 35) + b"1" + (b"]" * 35) + b"}}",
        b'{"event_id":"e1\\u2028x","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
        b'{"event_id":"e1","event_type":"invoice.paid\\u2029","version":1,"occurred_at":1700000000,"data":{}}',
        b'{"event_id":"e1","event_type":"' + (b"a" * 257) + b'","version":1,"occurred_at":1700000000,"data":{}}',
        b'{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":0,"data":{}}',
        b"\xff\xfeinvalid-utf8",
    ]
    for raw in bad_bodies:
        sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, raw)
        resp = client.post(
            "/webhooks/paymos/",
            data=raw,
            content_type="application/json",
            HTTP_X_WEBHOOK_SIGNATURE=sig,
        )
        _assert_problem_headers(resp, 400, "invalid_payload")


@override_settings(PAYMOS_WEBHOOK_SECRET=PRIMARY_SECRET)
def test_replay_rollback_on_500_and_exception_vs_no_rollback_on_400() -> None:
    client = APIClient()

    # 1. HTTP 500 rolls back lease -> retry succeeds with 200
    body_500 = _make_event_bytes("evt_rb_500", data={"mode": "status_500"})
    sig_500 = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, body_500)
    r1 = client.post(
        "/webhooks/strict-replay/",
        data=body_500,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=sig_500,
    )
    assert r1.status_code == 500

    body_500_retry = _make_event_bytes("evt_rb_500", data={"mode": "ok"})
    sig_500_retry = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, body_500_retry)
    r2 = client.post(
        "/webhooks/strict-replay/",
        data=body_500_retry,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=sig_500_retry,
    )
    assert r2.status_code == 200
    assert r2.json()["ok"] is True

    # 2. Replay after 200 -> 409 duplicate_event
    r3 = client.post(
        "/webhooks/strict-replay/",
        data=body_500_retry,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=sig_500_retry,
    )
    _assert_problem_headers(r3, 409, "duplicate_event")

    # 3. Unhandled exception rolls back lease -> retry succeeds with 200
    body_exc = _make_event_bytes("evt_rb_exc", data={"mode": "raise"})
    sig_exc = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, body_exc)
    with pytest.raises(RuntimeError, match="unhandled db crash"):
        client.post(
            "/webhooks/strict-replay/",
            data=body_exc,
            content_type="application/json",
            HTTP_X_WEBHOOK_SIGNATURE=sig_exc,
        )

    body_exc_retry = _make_event_bytes("evt_rb_exc", data={"mode": "ok"})
    sig_exc_retry = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, body_exc_retry)
    r_exc_ok = client.post(
        "/webhooks/strict-replay/",
        data=body_exc_retry,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=sig_exc_retry,
    )
    assert r_exc_ok.status_code == 200

    # 4. HTTP 400 does NOT roll back lease -> retry rejected with 409 duplicate_event
    body_400 = _make_event_bytes("evt_no_rb_400", data={"mode": "status_400"})
    sig_400 = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, body_400)
    r_400 = client.post(
        "/webhooks/strict-replay/",
        data=body_400,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=sig_400,
    )
    assert r_400.status_code == 400

    r_400_retry = client.post(
        "/webhooks/strict-replay/",
        data=body_400,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=sig_400,
    )
    _assert_problem_headers(r_400_retry, 409, "duplicate_event")


@override_settings(PAYMOS_WEBHOOK_SECRET=PRIMARY_SECRET)
def test_django_cache_replay_view_end_to_end_and_browsable_problem_json() -> None:
    client = APIClient()

    # 500 rolls back DjangoCachePaymosReplayStore lease
    b500 = _make_event_bytes("evt_dj_cache_500", data={"mode": "status_500"})
    s500 = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, b500)
    assert client.post(
        "/webhooks/cache-replay/",
        data=b500,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=s500,
    ).status_code == 500

    bok = _make_event_bytes("evt_dj_cache_500", data={"mode": "ok"})
    sok = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, bok)
    assert client.post(
        "/webhooks/cache-replay/",
        data=bok,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=sok,
    ).status_code == 200

    # Replay now returns 409
    r_dup = client.post(
        "/webhooks/cache-replay/",
        data=bok,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=sok,
    )
    _assert_problem_headers(r_dup, 409, "duplicate_event")

    # 400 does NOT roll back DjangoCachePaymosReplayStore lease
    b400 = _make_event_bytes("evt_dj_cache_400", data={"mode": "status_400"})
    s400 = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, b400)
    assert client.post(
        "/webhooks/cache-replay/",
        data=b400,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=s400,
    ).status_code == 400
    r_400_dup = client.post(
        "/webhooks/cache-replay/",
        data=b400,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=s400,
    )
    _assert_problem_headers(r_400_dup, 409, "duplicate_event")

    # Even with BrowsableAPIRenderer and Accept: text/html, errors stay RFC 9457 JSON!
    r_html = client.post(
        "/webhooks/browsable/",
        data=bok,
        content_type="application/json",
        HTTP_ACCEPT="text/html",
    )
    _assert_problem_headers(r_html, 401, "invalid_signature")


@override_settings(PAYMOS_WEBHOOK_SECRET=PRIMARY_SECRET)
def test_api_request_factory_direct_view_and_safe_bool_status_code_rollback() -> None:
    factory = APIRequestFactory()
    store = InMemoryPaymosReplayStore()

    class BoolStatusView(PaymosWebhookAPIView):
        paymos_now_provider = staticmethod(lambda: FIXED_NOW)
        paymos_replay_store = store

        def post(self, request: Any) -> Any:
            return type("WeirdResp", (), {"status_code": True})()

        def finalize_response(self, request: Any, response: Any, *args: Any, **kwargs: Any) -> Any:
            return response

    body = _make_event_bytes("evt_bool_status")
    sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, body)
    req = factory.post(
        "/webhooks/weird/",
        data=body,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=sig,
    )
    resp = BoolStatusView.as_view()(req)
    assert resp.status_code is True
    # Safe status_code check treated bool status_code as invalid and rolled back the lease!
    assert store.has_seen("evt_bool_status") is False


def test_replay_store_outage_returns_503_and_principal_contract() -> None:
    class BrokenStore:
        def try_acquire_lease(self, event_id: str, ttl_seconds: float | None = None) -> str | None:
            raise ConnectionError("redis unreachable")

        def release(self, event_id: str, owner_token: str | None = None) -> None:
            return None

        def has_seen(self, event_id: str) -> bool:
            return False

    class BrokenStoreView(PaymosWebhookAPIView):
        paymos_webhook_secret = PRIMARY_SECRET
        paymos_now_provider = staticmethod(lambda: FIXED_NOW)
        paymos_replay_store = BrokenStore()

        def post(self, request: Any) -> Response:
            return Response({"ok": True}, status=200)

    factory = APIRequestFactory()
    body = _make_event_bytes("evt_503")
    sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, body)
    req = factory.post(
        "/webhooks/outage/",
        data=body,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=sig,
    )
    resp = BrokenStoreView.as_view()(req)
    resp.render()
    _assert_problem_headers(resp, 503, "replay_store_unavailable")

    # Direct principal + exception handler sanity
    principal = PaymosWebhookPrincipal(
        event_id="evt_p1",
        event_type="invoice.paid",
        occurred_at=FIXED_NOW,
        key_slot="primary",
    )
    assert principal.is_authenticated is True
    assert principal.is_anonymous is False
    assert principal.pk is None
    assert principal.username == "paymos-webhook:evt_p1"
    assert isinstance(PaymosWebhookEvent(event_id="e", event_type="invoice.paid", version=1, occurred_at=1, data={}), PaymosWebhookEvent)
    assert paymos_problem_exception_handler(ValueError("internal secret"), {}) is None


# ---------------------------------------------------------------------------
# 6. Round-1 Audit Regression Tests (H4, H5, M2, M4, L2, L3)
# ---------------------------------------------------------------------------


@override_settings(PAYMOS_WEBHOOK_SECRET=PRIMARY_SECRET)
def test_h4_non_seekable_raw_wsgi_stream_never_reads_past_content_length() -> None:
    body = _make_event_bytes("evt_h4_keepalive")
    sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, body)

    class _KeepAliveSocketStream:
        """Non-seekable raw WSGI socket stream that raises if read() is called past Content-Length."""

        def __init__(self, payload: bytes) -> None:
            self._payload = payload
            self._pos = 0
            self.reads_past_eof = 0

        def seekable(self) -> bool:
            return False

        def read(self, size: int = -1) -> bytes:
            if self._pos >= len(self._payload):
                self.reads_past_eof += 1
                raise AssertionError("PEP 3333 violation: read() called past declared Content-Length on non-seekable socket")
            end = len(self._payload) if (size is None or size < 0) else min(len(self._payload), self._pos + size)
            chunk = self._payload[self._pos : end]
            self._pos = end
            return chunk

        def readline(self, size: int = -1) -> bytes:
            return self.read(size)

    sock_stream = _KeepAliveSocketStream(body)
    env = {
        "REQUEST_METHOD": "POST",
        "PATH_INFO": "/webhooks/paymos/",
        "QUERY_STRING": "",
        "SERVER_NAME": "testserver",
        "SERVER_PORT": "80",
        "wsgi.url_scheme": "https",
        "wsgi.input": sock_stream,
        "CONTENT_LENGTH": str(len(body)),
        "CONTENT_TYPE": "application/json",
        "HTTP_X_WEBHOOK_SIGNATURE": sig,
    }
    st, _, raw = _run_wsgi_request(env)
    assert st == 200
    assert sock_stream.reads_past_eof == 0
    assert json.loads(raw.decode("utf-8"))["event_id"] == "evt_h4_keepalive"

    # Short-read mismatch on non-seekable stream STILL returns 400
    class _ShortNonSeekableStream:
        def __init__(self, payload: bytes) -> None:
            self._buf = io.BytesIO(payload)

        def seekable(self) -> bool:
            return False

        def read(self, size: int = -1) -> bytes:
            return self._buf.read(size)

        def readline(self, size: int = -1) -> bytes:
            return self._buf.readline(size)

    short_env = dict(env)
    short_env["wsgi.input"] = _ShortNonSeekableStream(body[:10])
    st_short, _, raw_short = _run_wsgi_request(short_env)
    assert st_short == 400
    assert json.loads(raw_short.decode("utf-8"))["code"] == "invalid_payload"


@override_settings(PAYMOS_WEBHOOK_SECRET=PRIMARY_SECRET)
def test_h5_content_negotiation_never_short_circuits_on_accept_or_format() -> None:
    client = APIClient()
    for idx, (url, accept) in enumerate(
        (
            ("/webhooks/paymos/", "text/html"),
            ("/webhooks/paymos/", "application/xml"),
            ("/webhooks/paymos/?format=api", "application/json"),
            ("/webhooks/paymos/?format=api", "text/html"),
        )
    ):
        # 1. Valid signed request succeeds with 200 JSON (never 406/404!)
        body = _make_event_bytes(f"evt_h5_ok_{idx}")
        sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, body)
        r_ok = client.post(
            url,
            data=body,
            content_type="application/json",
            HTTP_ACCEPT=accept,
            HTTP_X_WEBHOOK_SIGNATURE=sig,
        )
        assert r_ok.status_code == 200, f"Expected 200 for {url} Accept={accept}, got {r_ok.status_code}"
        assert r_ok.json()["event_id"] == f"evt_h5_ok_{idx}"

        # 2. Unsigned request returns RFC 9457 401 (never 406/404!)
        r_401 = client.post(
            url,
            data=body,
            content_type="application/json",
            HTTP_ACCEPT=accept,
        )
        _assert_problem_headers(r_401, 401, "invalid_signature")

        # 3. Oversized request returns RFC 9457 413 (never 406/404!)
        r_413 = client.post(
            url,
            data=b"x" * (1_048_576 + 16),
            content_type="application/json",
            HTTP_ACCEPT=accept,
        )
        _assert_problem_headers(r_413, 413, "payload_too_large")


@override_settings(PAYMOS_WEBHOOK_SECRET=PRIMARY_SECRET, PAYMOS_WEBHOOK_NOW_PROVIDER=lambda: FIXED_NOW)
def test_m2_replay_rollback_on_429_pre_handler_403_and_standalone_view_exception() -> None:
    factory = APIRequestFactory()

    # 1. Standalone APIView (WITHOUT PaymosWebhookMixin) using paymos_problem_exception_handler:
    #    unhandled exception rolls back the replay lease automatically!
    standalone_store = InMemoryPaymosReplayStore()

    class StandaloneCustomWebhookView(APIView):
        authentication_classes = [PaymosWebhookAuthentication]
        permission_classes = [PaymosWebhookEventPermission]
        http_method_names = ["post"]
        paymos_replay_store = standalone_store
        paymos_reject_replays = True

        def get_exception_handler(self) -> Any:
            return paymos_problem_exception_handler

        def post(self, request: Any) -> Response:
            if request.auth.data.get("crash"):
                raise RuntimeError("standalone db failure")
            return Response({"ok": True}, status=200)

    crash_body = _make_event_bytes("evt_m2_standalone", data={"crash": True})
    crash_sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, crash_body)
    req1 = factory.post(
        "/standalone/",
        data=crash_body,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=crash_sig,
    )
    with pytest.raises(RuntimeError, match="standalone db failure"):
        StandaloneCustomWebhookView.as_view()(req1)
    assert standalone_store.has_seen("evt_m2_standalone") is False

    # Retry succeeds
    ok_body = _make_event_bytes("evt_m2_standalone", data={"crash": False})
    ok_sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, ok_body)
    req2 = factory.post(
        "/standalone/",
        data=ok_body,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=ok_sig,
    )
    resp2 = StandaloneCustomWebhookView.as_view()(req2)
    assert resp2.status_code == 200
    assert standalone_store.has_seen("evt_m2_standalone") is True

    # 2. PaymosWebhookAPIView: 429 from throttle in initial() rolls back lease
    throttle_store = InMemoryPaymosReplayStore()
    deny_throttle = [True]

    class ToggleThrottle(BaseThrottle):
        def allow_request(self, request: Any, view: Any) -> bool:
            return not deny_throttle[0]

        def wait(self) -> float:
            return 15.0

    class ThrottledWebhookView(PaymosWebhookAPIView):
        paymos_replay_store = throttle_store
        paymos_reject_replays = True
        throttle_classes = [ToggleThrottle]

        def post(self, request: Any) -> Response:
            return Response({"ok": True}, status=200)

    t_body = _make_event_bytes("evt_m2_throttle_429")
    t_sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, t_body)
    r_429 = ThrottledWebhookView.as_view()(
        factory.post("/t/", data=t_body, content_type="application/json", HTTP_X_WEBHOOK_SIGNATURE=t_sig)
    )
    r_429.render()
    _assert_problem_headers(r_429, 429, "throttled")
    assert r_429["Retry-After"] == "15"
    assert throttle_store.has_seen("evt_m2_throttle_429") is False

    # Retry after throttle lifts succeeds
    deny_throttle[0] = False
    r_after = ThrottledWebhookView.as_view()(
        factory.post("/t/", data=t_body, content_type="application/json", HTTP_X_WEBHOOK_SIGNATURE=t_sig)
    )
    assert r_after.status_code == 200
    assert throttle_store.has_seen("evt_m2_throttle_429") is True

    # 3. PaymosWebhookAPIView: 429 returned directly from post() rolls back lease
    view_429_store = InMemoryPaymosReplayStore()

    class Direct429View(PaymosWebhookAPIView):
        paymos_replay_store = view_429_store
        paymos_reject_replays = True

        def post(self, request: Any) -> Response:
            return Response({"detail": "rate limited"}, status=429)

    b_429 = _make_event_bytes("evt_m2_direct_429")
    s_429 = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, b_429)
    r_d429 = Direct429View.as_view()(
        factory.post("/d429/", data=b_429, content_type="application/json", HTTP_X_WEBHOOK_SIGNATURE=s_429)
    )
    assert r_d429.status_code == 429
    assert view_429_store.has_seen("evt_m2_direct_429") is False

    # 4. PaymosWebhookAPIView: 403 permission denial in initial() BEFORE post() rolls back lease
    perm_store = InMemoryPaymosReplayStore()

    class RestrictedSharedStoreView(PaymosWebhookAPIView):
        paymos_replay_store = perm_store
        paymos_reject_replays = True
        permission_classes = [require_paymos_event_types("invoice.paid")]

        def post(self, request: Any) -> Response:
            return Response({"ok": True}, status=200)

    wd_body = _make_event_bytes("evt_m2_perm_403", event_type="withdrawal.completed")
    wd_sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, wd_body)
    r_403 = RestrictedSharedStoreView.as_view()(
        factory.post("/p403/", data=wd_body, content_type="application/json", HTTP_X_WEBHOOK_SIGNATURE=wd_sig)
    )
    r_403.render()
    _assert_problem_headers(r_403, 403, "event_type_not_allowed")
    assert perm_store.has_seen("evt_m2_perm_403") is False


def test_m4_asgi_list_pair_headers_supported() -> None:
    body = _make_event_bytes("evt_m4_asgi_list")
    sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, body)
    auth = PaymosWebhookAuthentication(
        webhook_secret=PRIMARY_SECRET,
        now_provider=lambda: FIXED_NOW,
    )

    # Valid ASGI 3.0 scope["headers"] using 2-element list pairs
    asgi_ok = ASGIRequest(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "https",
            "path": "/webhooks/paymos/",
            "raw_path": b"/webhooks/paymos/",
            "query_string": b"",
            "headers": [
                [b"content-length", str(len(body)).encode("ascii")],
                [b"x-webhook-signature", sig.encode("ascii")],
            ],
        },
        io.BytesIO(body),
    )
    principal, event = auth.authenticate(asgi_ok)
    assert isinstance(principal, PaymosWebhookPrincipal)
    assert event.event_id == "evt_m4_asgi_list"

    # Duplicate signature in ASGI list pairs -> 400 duplicate_signature_header
    asgi_dup = ASGIRequest(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "https",
            "path": "/webhooks/paymos/",
            "raw_path": b"/webhooks/paymos/",
            "query_string": b"",
            "headers": [
                [b"content-length", str(len(body)).encode("ascii")],
                [b"x-webhook-signature", sig.encode("ascii")],
                [b"x-webhook-signature", sig.encode("ascii")],
            ],
        },
        io.BytesIO(body),
    )
    with pytest.raises(PaymosWebhookAPIException) as exc_info:
        auth.authenticate(asgi_dup)
    assert exc_info.value.status_code == 400
    assert exc_info.value.default_code == "duplicate_signature_header"


@override_settings(PAYMOS_WEBHOOK_SECRET=PRIMARY_SECRET)
def test_l2_non_post_checked_before_raw_headers_and_hardened_method_override_query() -> None:
    # GET with malformed raw_headers returns 405 (NOT 400!)
    bad_get_env = {
        "REQUEST_METHOD": "GET",
        "PATH_INFO": "/webhooks/paymos/",
        "QUERY_STRING": "",
        "SERVER_NAME": "testserver",
        "SERVER_PORT": "80",
        "wsgi.url_scheme": "https",
        "wsgi.input": io.BytesIO(b""),
        "paymos.raw_headers": "not-a-sequence",
    }
    st, hdrs, raw = _run_wsgi_request(bad_get_env)
    assert st == 405
    assert hdrs["Allow"] == "POST"
    assert json.loads(raw.decode("utf-8"))["code"] == "method_not_allowed"

    # Hardened _method query detection: plus/space padding AND >6-pass nested percent encoding -> 405
    client = APIClient()
    body = _make_event_bytes("evt_l2_override")
    sig = build_webhook_signature_header(PRIMARY_SECRET, FIXED_NOW, body)
    seven_pass_method = "%2525252525255fmethod"
    for qs in (
        "?+_method+=DELETE",
        "?%20_method=DELETE",
        "?%2b_method=DELETE",
        f"?{seven_pass_method}=DELETE",
    ):
        resp = client.post(
            f"/webhooks/paymos/{qs}",
            data=body,
            content_type="application/json",
            HTTP_X_WEBHOOK_SIGNATURE=sig,
        )
        _assert_problem_headers(resp, 405, "method_not_allowed")
        assert resp["Allow"] == "POST"


def test_l3_raw_parser_wraps_webhook_error_into_drf_api_exception() -> None:
    parser = PaymosWebhookRawParser()
    oversized = io.BytesIO(b"x" * (1_048_576 + 10))
    with pytest.raises(PaymosWebhookAPIException) as exc_info:
        parser.parse(oversized)
    assert exc_info.value.status_code == 413
    assert exc_info.value.default_code == "payload_too_large"


# ---------------------------------------------------------------------------
# 7. Wave 10 R10-A5-07: Explicit whsec_live_/whsec_test_ Environment Parity
# ---------------------------------------------------------------------------


def test_r10_a5_07_drf_explicit_prefix_environment_parity_before_replay_store() -> None:
    """R10-A5-07: PaymosWebhookAuthentication enforces matched whsec_live_/whsec_test_ vs strict bool data.is_test."""
    from drf_paymos_auth.webhook import (
        WebhookEnvironmentMismatchError,
        classify_webhook_secret_environment,
        validate_webhook_secret_environment_parity,
        verify_webhook_signature_with_matched_secrets,
    )

    live_primary = "whsec_live_drf_primary_1"
    live_previous = "whsec_live_drf_previous_0"
    test_secret = "whsec_test_drf_sandbox_1"
    generic_secret = "whsec_generic_drf_legacy_1"

    assert classify_webhook_secret_environment(live_primary) is False
    assert classify_webhook_secret_environment(test_secret) is True
    assert classify_webhook_secret_environment(generic_secret) is None

    for bad_data in (
        {},
        {"is_test": None},
        {"is_test": 1},
        {"is_test": 0},
        {"is_test": "true"},
        {"is_test": "false"},
        {"is_test": []},
    ):
        with pytest.raises(WebhookEnvironmentMismatchError):
            validate_webhook_secret_environment_parity(bad_data, live_primary)
        with pytest.raises(WebhookEnvironmentMismatchError):
            validate_webhook_secret_environment_parity(bad_data, test_secret)

    factory = APIRequestFactory()
    live_store = InMemoryPaymosReplayStore()
    view_calls: list[str] = []

    class LiveWebhookView(PaymosWebhookAPIView):
        paymos_webhook_secret = live_primary
        paymos_previous_webhook_secret = live_previous
        paymos_replay_store = live_store
        paymos_reject_replays = True
        paymos_now_provider = staticmethod(lambda: FIXED_NOW)

        def post(self, request: Any) -> Response:
            view_calls.append(request.paymos_event.event_id)
            return Response({"ok": True, "event_id": request.paymos_event.event_id, "key_slot": request.user.key_slot})

    # 1. whsec_live_* rejects sandbox bool, missing, None, 1, 0, "true", "false" with HTTP 403 BEFORE replay store!
    bad_live_datas: list[dict[str, Any]] = [
        {"invoice_id": "inv_1", "is_test": True},
        {"invoice_id": "inv_2"},
        {"invoice_id": "inv_3", "is_test": None},
        {"invoice_id": "inv_4", "is_test": 0},
        {"invoice_id": "inv_5", "is_test": 1},
        {"invoice_id": "inv_6", "is_test": "false"},
        {"invoice_id": "inv_7", "is_test": "true"},
    ]
    for data in bad_live_datas:
        body = _make_event_bytes("evt_drf_live_nopollute", data=data)
        for sec in (live_primary, live_previous):
            sig = build_webhook_signature_header(sec, FIXED_NOW, body)
            req = factory.post(
                "/webhooks/live/",
                data=body,
                content_type="application/json",
                HTTP_X_WEBHOOK_SIGNATURE=sig,
            )
            resp = LiveWebhookView.as_view()(req)
            resp.render()
            _assert_problem_headers(resp, 403, "environment_mismatch")
            assert sec not in resp.content.decode("utf-8")
    assert live_store.has_seen("evt_drf_live_nopollute") is False
    assert view_calls == []

    # 2. Direct authenticator raises PaymosWebhookAPIException(status_code=403, default_code="environment_mismatch")
    auth = PaymosWebhookAuthentication(
        webhook_secret=live_primary,
        previous_webhook_secret=test_secret,
        replay_store=live_store,
        now_provider=lambda: FIXED_NOW,
    )
    mismatch_body = _make_event_bytes("evt_drf_auth_403", data={"invoice_id": "inv_a", "is_test": True})
    mismatch_req = factory.post(
        "/webhooks/direct/",
        data=mismatch_body,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=build_webhook_signature_header(live_primary, FIXED_NOW, mismatch_body),
    )
    with pytest.raises(PaymosWebhookAPIException) as exc_info:
        auth.authenticate(mismatch_req)
    assert exc_info.value.status_code == 403
    assert exc_info.value.default_code == "environment_mismatch"
    assert live_store.has_seen("evt_drf_auth_403") is False

    # Dual-v1 matching BOTH whsec_live_* and whsec_test_* also fails closed with 403 PaymosWebhookAPIException
    dual_body = _make_event_bytes("evt_drf_dual_ambig", data={"invoice_id": "inv_d", "is_test": False})
    dual_sig = build_webhook_signature_header(live_primary, FIXED_NOW, dual_body, secondary_secret=test_secret)
    res_dual, matched_dual = verify_webhook_signature_with_matched_secrets(
        dual_body,
        dual_sig,
        live_primary,
        previous_webhook_secret=test_secret,
        now_seconds=FIXED_NOW,
    )
    assert res_dual.valid is True
    assert set(matched_dual) == {live_primary, test_secret}
    dual_req = factory.post(
        "/webhooks/direct/",
        data=dual_body,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=dual_sig,
    )
    with pytest.raises(PaymosWebhookAPIException) as dual_exc:
        auth.authenticate(dual_req)
    assert dual_exc.value.status_code == 403
    assert dual_exc.value.default_code == "environment_mismatch"
    assert live_store.has_seen("evt_drf_dual_ambig") is False

    # 3. Same event_id with matching is_test=False via rotated previous whsec_live_* succeeds -> 200
    ok_live_body = _make_event_bytes("evt_drf_live_nopollute", data={"invoice_id": "inv_1", "is_test": False})
    ok_live_req = factory.post(
        "/webhooks/live/",
        data=ok_live_body,
        content_type="application/json",
        HTTP_X_WEBHOOK_SIGNATURE=build_webhook_signature_header(live_previous, FIXED_NOW, ok_live_body),
    )
    ok_live_resp = LiveWebhookView.as_view()(ok_live_req)
    assert ok_live_resp.status_code == 200
    assert ok_live_resp.data == {"ok": True, "event_id": "evt_drf_live_nopollute", "key_slot": "previous"}
    assert live_store.has_seen("evt_drf_live_nopollute") is True

    # 4. whsec_test_* rejects is_test=False (403) and accepts is_test=True (200)
    test_store = InMemoryPaymosReplayStore()

    class TestWebhookView(PaymosWebhookAPIView):
        paymos_webhook_secret = test_secret
        paymos_replay_store = test_store
        paymos_now_provider = staticmethod(lambda: FIXED_NOW)

        def post(self, request: Any) -> Response:
            return Response({"ok": True, "event_id": request.paymos_event.event_id})

    prod_body = _make_event_bytes("evt_drf_test_1", data={"invoice_id": "inv_t", "is_test": False})
    r_t403 = TestWebhookView.as_view()(
        factory.post(
            "/webhooks/test/",
            data=prod_body,
            content_type="application/json",
            HTTP_X_WEBHOOK_SIGNATURE=build_webhook_signature_header(test_secret, FIXED_NOW, prod_body),
        )
    )
    r_t403.render()
    _assert_problem_headers(r_t403, 403, "environment_mismatch")
    assert test_store.has_seen("evt_drf_test_1") is False

    test_ok_body = _make_event_bytes("evt_drf_test_1", data={"invoice_id": "inv_t", "is_test": True})
    r_tok = TestWebhookView.as_view()(
        factory.post(
            "/webhooks/test/",
            data=test_ok_body,
            content_type="application/json",
            HTTP_X_WEBHOOK_SIGNATURE=build_webhook_signature_header(test_secret, FIXED_NOW, test_ok_body),
        )
    )
    assert r_tok.status_code == 200
    assert test_store.has_seen("evt_drf_test_1") is True

    # 5. Mixed rotation (generic primary + whsec_live_ previous): generic stays backwards compatible
    mixed_store = InMemoryPaymosReplayStore()

    class MixedWebhookView(PaymosWebhookAPIView):
        paymos_webhook_secret = generic_secret
        paymos_previous_webhook_secret = live_previous
        paymos_replay_store = mixed_store
        paymos_now_provider = staticmethod(lambda: FIXED_NOW)

        def post(self, request: Any) -> Response:
            return Response({"ok": True, "event_id": request.paymos_event.event_id})

    no_flag_body = _make_event_bytes("evt_drf_mixed_1", data={"invoice_id": "inv_m"})
    r_m403 = MixedWebhookView.as_view()(
        factory.post(
            "/webhooks/mixed/",
            data=no_flag_body,
            content_type="application/json",
            HTTP_X_WEBHOOK_SIGNATURE=build_webhook_signature_header(live_previous, FIXED_NOW, no_flag_body),
        )
    )
    r_m403.render()
    _assert_problem_headers(r_m403, 403, "environment_mismatch")
    assert mixed_store.has_seen("evt_drf_mixed_1") is False

    r_mok = MixedWebhookView.as_view()(
        factory.post(
            "/webhooks/mixed/",
            data=no_flag_body,
            content_type="application/json",
            HTTP_X_WEBHOOK_SIGNATURE=build_webhook_signature_header(generic_secret, FIXED_NOW, no_flag_body),
        )
    )
    assert r_mok.status_code == 200
    assert mixed_store.has_seen("evt_drf_mixed_1") is True

