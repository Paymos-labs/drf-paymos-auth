"""Django REST Framework authentication, permission, parser, exception handler, and webhook view primitives.

Core DRF components:
- :class:`PaymosWebhookPrincipal`: Authenticated non-DB principal returned as ``request.user``
  (``is_authenticated = True``) carrying ``event_id``, ``event_type``, ``occurred_at``, and ``key_slot``.
- :class:`PaymosWebhookAuthentication`: Authentic DRF :class:`BaseAuthentication` verifying
  ``X-Webhook-Signature`` (``t={unix},v1={64-lower-hex}``) against exact raw request bytes
  BEFORE DRF parses JSON, with ``authenticate_header()`` returning
  ``'HMAC-SHA256 realm="paymos-webhook"'`` so DRF emits HTTP ``401`` (not ``403``).
- :class:`PaymosWebhookEventPermission` & :func:`require_paymos_event_types`: DRF permission
  class verifying ``isinstance(request.auth, PaymosWebhookEvent)`` and optionally restricting
  allowed webhook event types.
- :class:`PaymosWebhookRawParser`: Strict DRF :class:`BaseParser` reusing the already-verified
  event payload without exposing the view to lax JSON parsing.
- :func:`paymos_problem_exception_handler`: RFC 9457 ``ProblemDetails`` DRF exception handler
  emitting ``application/problem+json; charset=utf-8`` with ``X-Content-Type-Options: nosniff``
  and ``Cache-Control: no-store`` (zero exception-message leaks).
- :class:`PaymosWebhookMixin` & :class:`PaymosWebhookAPIView`: Drop-in DRF ``APIView`` base/mixin
  combining strict ``POST``-only (rejecting method overrides -> ``405`` + ``Allow: POST``),
  bounded ``1 MiB`` streaming body capture before Django ``request.body`` buffers (``413``
  before ``415`` ``Content-Encoding``), atomic replay-store lease acquisition with automatic
  ownership-token rollback on unhandled exception or HTTP ``>= 500``, and reified
  ``request.paymos_event`` / ``request.paymos_raw_body``.
"""

from __future__ import annotations

import inspect
import io
import math
import re
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, Union
from urllib.parse import unquote

from django.conf import settings as django_settings
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.core.exceptions import RequestDataTooBig
from django.http import Http404
from django.http.request import UnreadablePostError
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import (
    APIException,
    AuthenticationFailed,
    MethodNotAllowed,
    NotAuthenticated,
    NotFound,
    ParseError,
    PermissionDenied,
    Throttled,
    UnsupportedMediaType,
    ValidationError,
)
from rest_framework.parsers import BaseParser
from rest_framework.permissions import BasePermission
from rest_framework.renderers import JSONRenderer
from rest_framework.views import APIView

from .catalog import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_UNIX_TIMESTAMP,
    MAX_WEBHOOK_BODY_BYTES_UPPER_CAP,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    WEBHOOK_SIGNATURE_HEADER,
    is_webhook_event,
)
from .problem_details import (
    PaymosProblemJSONRenderer,
    PaymosProblemResponse,
    build_problem_details,
    default_code_for_status,
    default_title_for_status,
    is_safe_code,
    problem_response,
)
from .redactor import (
    contains_control_char,
    contains_lone_surrogate,
    redact_and_truncate,
)
from .replay import (
    DjangoCachePaymosReplayStore,
    InMemoryPaymosReplayStore,
    NoopPaymosReplayStore,
    PaymosReplayStore,
)
from .webhook import (
    FORBIDDEN_SIGNATURE_ALIAS_SET,
    PAYMOS_WWW_AUTHENTICATE,
    PaymosWebhookEvent,
    SecretInput,
    WebhookClientDisconnectedError,
    WebhookError,
    WebhookHeaderError,
    WebhookMethodNotAllowedError,
    WebhookPayloadError,
    WebhookPayloadTooLargeError,
    WebhookReplayError,
    WebhookReplayStoreError,
    WebhookVerificationError,
    decode_and_validate_payload,
    has_comma_joined_duplicate_signature,
    is_valid_rfc9110_header_name,
    parse_webhook_signature_header,
    strict_json_loads,
    validate_content_encoding_values,
    validate_transfer_encoding_values,
    validate_webhook_secret_environment_parity,
    verify_webhook_signature_with_matched_secrets,
    webhook_error_to_problem,
    webhook_error_to_response,
)

__all__ = (
    "PAYMOS_AUTHENTICATE_HEADER",
    "PAYMOS_EVENT_META_KEY",
    "PAYMOS_RAW_BODY_META_KEY",
    "PAYMOS_VERIFICATION_META_KEY",
    "PaymosWebhookAPIException",
    "PaymosWebhookAPIView",
    "PaymosWebhookAuthentication",
    "PaymosWebhookAuthenticationFailed",
    "PaymosWebhookEventPermission",
    "PaymosWebhookMixin",
    "PaymosWebhookPrincipal",
    "PaymosWebhookRawParser",
    "SecretResolver",
    "find_paymos_event",
    "get_default_replay_store",
    "get_paymos_event",
    "get_paymos_raw_body",
    "paymos_problem_exception_handler",
    "require_paymos_event_types",
    "reset_default_replay_store",
    "rollback_paymos_replay_lease",
)

PAYMOS_AUTHENTICATE_HEADER = PAYMOS_WWW_AUTHENTICATE
PAYMOS_EVENT_META_KEY = "drf_paymos_auth.webhook_event"
PAYMOS_RAW_BODY_META_KEY = "drf_paymos_auth.webhook_raw_body"
PAYMOS_VERIFICATION_META_KEY = "drf_paymos_auth.webhook_verification"

SecretResolver = Callable[..., Union[SecretInput, None]]

_UNSET = object()
_CANONICAL_HEADER_LOWER = WEBHOOK_SIGNATURE_HEADER.lower()
_HEADER_VALUE_FORBIDDEN_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029]")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+\Z", re.ASCII)
_METHOD_OVERRIDE_HEADERS = frozenset(
    {"x-http-method-override", "x-method-override", "x-http-method"}
)
_METHOD_OVERRIDE_META_KEYS = (
    "HTTP_X_HTTP_METHOD_OVERRIDE",
    "HTTP_X_METHOD_OVERRIDE",
    "HTTP_X_HTTP_METHOD",
)
_READ_CHUNK_SIZE = 8192
_MAX_EMPTY_STREAM_READS = 1024

_DEFAULT_REPLAY_LOCK = threading.Lock()
_DEFAULT_REPLAY_STORE: InMemoryPaymosReplayStore | None = None
_DEFAULT_DJANGO_CACHE_STORE: DjangoCachePaymosReplayStore | None = None


def get_default_replay_store() -> InMemoryPaymosReplayStore:
    """Return the process-wide default thread-safe bounded :class:`InMemoryPaymosReplayStore`."""
    global _DEFAULT_REPLAY_STORE
    with _DEFAULT_REPLAY_LOCK:
        if _DEFAULT_REPLAY_STORE is None:
            _DEFAULT_REPLAY_STORE = InMemoryPaymosReplayStore()
        return _DEFAULT_REPLAY_STORE


def reset_default_replay_store() -> None:
    """Reset the process-wide default replay store (useful for test isolation)."""
    global _DEFAULT_REPLAY_STORE, _DEFAULT_DJANGO_CACHE_STORE
    with _DEFAULT_REPLAY_LOCK:
        _DEFAULT_REPLAY_STORE = None
        _DEFAULT_DJANGO_CACHE_STORE = None


def _get_default_django_cache_store() -> DjangoCachePaymosReplayStore:
    global _DEFAULT_DJANGO_CACHE_STORE
    with _DEFAULT_REPLAY_LOCK:
        if _DEFAULT_DJANGO_CACHE_STORE is None:
            _DEFAULT_DJANGO_CACHE_STORE = DjangoCachePaymosReplayStore()
        return _DEFAULT_DJANGO_CACHE_STORE


# ---------------------------------------------------------------------------
# Non-DB Authenticated Principal
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PaymosWebhookPrincipal:
    """Authenticated non-database DRF principal attached as ``request.user`` for verified webhooks."""

    event_id: str
    event_type: str
    occurred_at: int
    key_slot: str = "primary"

    @property
    def is_authenticated(self) -> bool:
        return True

    @property
    def is_anonymous(self) -> bool:
        return False

    @property
    def is_active(self) -> bool:
        return True

    @property
    def is_staff(self) -> bool:
        return False

    @property
    def is_superuser(self) -> bool:
        return False

    @property
    def pk(self) -> None:
        return None

    @property
    def id(self) -> None:
        return None

    @property
    def username(self) -> str:
        return f"paymos-webhook:{self.event_id}"

    def __repr__(self) -> str:
        safe_id = redact_and_truncate(self.event_id, 128)
        safe_type = redact_and_truncate(self.event_type, 128)
        safe_slot = redact_and_truncate(self.key_slot, 32)
        return (
            f"PaymosWebhookPrincipal(event_id={safe_id!r}, event_type={safe_type!r}, "
            f"occurred_at={self.occurred_at!r}, key_slot={safe_slot!r})"
        )

    def __str__(self) -> str:
        return repr(self)


# ---------------------------------------------------------------------------
# DRF Exception Hierarchy & RFC 9457 Exception Handler
# ---------------------------------------------------------------------------


class PaymosWebhookAPIException(APIException):
    """DRF :class:`APIException` wrapping a fail-closed :class:`WebhookError` and RFC 9457 problem."""

    status_code = 400
    default_detail = "Webhook request rejected."
    default_code = "invalid_webhook"

    def __init__(self, webhook_error: WebhookError) -> None:
        problem = webhook_error_to_problem(webhook_error)
        self.webhook_error = webhook_error
        self.problem = problem
        self.status_code = problem.status
        self.default_code = problem.code or default_code_for_status(problem.status)
        super().__init__(detail=problem.detail, code=self.default_code)


class PaymosWebhookAuthenticationFailed(AuthenticationFailed, PaymosWebhookAPIException):
    """DRF :class:`AuthenticationFailed` emitting HTTP ``401`` with ``WWW-Authenticate``."""

    status_code = 401
    default_detail = "Webhook signature verification failed."
    default_code = "invalid_signature"

    def __init__(self, webhook_error: WebhookVerificationError | None = None) -> None:
        err = webhook_error if webhook_error is not None else WebhookVerificationError()
        problem = webhook_error_to_problem(err)
        self.webhook_error = err
        self.problem = problem
        self.status_code = 401
        self.default_code = "invalid_signature"
        AuthenticationFailed.__init__(self, detail=problem.detail, code="invalid_signature")


def _wrap_webhook_error(exc: WebhookError) -> PaymosWebhookAPIException:
    if isinstance(exc, WebhookVerificationError):
        return PaymosWebhookAuthenticationFailed(exc)
    return PaymosWebhookAPIException(exc)


def _extract_safe_drf_code(exc: APIException, fallback_status: int) -> str:
    raw_code: Any = None
    if callable(getattr(exc, "get_codes", None)):
        raw_code = exc.get_codes()
    if isinstance(raw_code, str) and is_safe_code(raw_code):
        return raw_code
    default_code = getattr(exc, "default_code", None)
    if isinstance(default_code, str) and is_safe_code(default_code):
        return default_code
    return default_code_for_status(fallback_status)


def _fixed_detail_for_drf_exception(exc: APIException, status_code: int) -> str:
    if isinstance(exc, (AuthenticationFailed, NotAuthenticated)):
        return "Webhook signature verification failed."
    if isinstance(exc, PermissionDenied):
        code = _extract_safe_drf_code(exc, status_code)
        if code == "event_type_not_allowed":
            return "Webhook event type is not permitted for this endpoint."
        return "You do not have permission to perform this action."
    if isinstance(exc, MethodNotAllowed):
        return "Webhook endpoint requires HTTP POST."
    if isinstance(exc, UnsupportedMediaType):
        return "Unsupported media type."
    if isinstance(exc, Throttled):
        return "Request was throttled."
    if isinstance(exc, NotFound):
        return "Resource not found."
    if isinstance(exc, (ParseError, ValidationError)):
        return "Request payload failed validation."
    return default_title_for_status(status_code)


def paymos_problem_exception_handler(
    exc: Exception,
    context: Mapping[str, Any] | None = None,
) -> PaymosProblemResponse | None:
    """DRF exception handler converting webhook and DRF errors into RFC 9457 ``ProblemDetails``.

    Always emits ``application/problem+json; charset=utf-8``, ``X-Content-Type-Options: nosniff``,
    and ``Cache-Control: no-store`` with fixed safe static details (never leaks ``str(exc)``).
    Automatically rolls back any active Paymos replay lease on unhandled exceptions, HTTP ``>= 500``,
    or HTTP ``429`` responses.
    """
    req = context.get("request") if isinstance(context, Mapping) else None
    response: PaymosProblemResponse | None = None

    if isinstance(exc, PaymosWebhookAPIException):
        response = webhook_error_to_response(exc.webhook_error)
    elif isinstance(exc, WebhookError):
        response = webhook_error_to_response(exc)
    elif isinstance(exc, RequestDataTooBig):
        response = webhook_error_to_response(WebhookPayloadTooLargeError())
    elif isinstance(exc, Http404):
        response = problem_response(404, "not_found", "Resource not found.")
    elif isinstance(exc, DjangoPermissionDenied):
        response = problem_response(
            403,
            "permission_denied",
            "You do not have permission to perform this action.",
        )
    elif isinstance(exc, APIException):
        raw_status = getattr(exc, "status_code", 500)
        status_code = (
            raw_status
            if (isinstance(raw_status, int) and not isinstance(raw_status, bool) and 400 <= raw_status <= 599)
            else 500
        )
        code = _extract_safe_drf_code(exc, status_code)
        detail = _fixed_detail_for_drf_exception(exc, status_code)
        extra_headers: dict[str, str] = {}
        if status_code == 401:
            extra_headers["WWW-Authenticate"] = PAYMOS_AUTHENTICATE_HEADER
        elif status_code == 405:
            extra_headers["Allow"] = "POST"
        elif isinstance(exc, Throttled) and getattr(exc, "wait", None) is not None:
            wait_val = exc.wait
            if (
                not isinstance(wait_val, bool)
                and isinstance(wait_val, (int, float))
                and math.isfinite(wait_val)
                and wait_val >= 0
            ):
                extra_headers["Retry-After"] = str(int(math.ceil(wait_val)))
        problem = build_problem_details(status_code, code, detail)
        response = problem_response(problem, extra_headers=extra_headers or None)

    if req is not None and (response is None or _should_rollback_status(response)):
        rollback_paymos_replay_lease(req)

    return response


# ---------------------------------------------------------------------------
# WSGI / ASGI Header Inspection, Method Guards & Bounded Streaming Body Capture
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _DjangoHeaderInspection:
    signature_header: str | None
    declared_content_length: int | None
    content_encoding_values: tuple[str, ...]
    has_forbidden_alias: bool
    has_duplicate_signature: bool


def _unwrap_django_request(request: Any) -> Any:
    return getattr(request, "_request", request)


def _decode_raw_header_pair(raw_k: Any, raw_v: Any) -> tuple[str, str]:
    if isinstance(raw_k, (bytes, bytearray)):
        try:
            k_str = bytes(raw_k).decode("ascii")
        except UnicodeDecodeError as exc:
            raise WebhookHeaderError(
                "HTTP header name must be ASCII.",
                reason="invalid_header_name",
                problem_code="invalid_header",
            ) from exc
    elif isinstance(raw_k, str):
        k_str = raw_k
    else:
        raise WebhookHeaderError(
            "HTTP header name must be str or bytes.",
            reason="invalid_header_name",
            problem_code="invalid_header",
        )

    if isinstance(raw_v, (bytes, bytearray)):
        v_str = bytes(raw_v).decode("latin-1")
    elif isinstance(raw_v, str):
        v_str = raw_v
    else:
        raise WebhookHeaderError(
            "HTTP header value must be str or bytes.",
            reason="invalid_header_value",
            problem_code="invalid_header",
        )
    return (k_str, v_str)


def _extract_django_raw_headers(django_request: Any) -> tuple[list[tuple[str, str]], bool]:
    meta = getattr(django_request, "META", None)
    if not isinstance(meta, Mapping):
        meta = {}

    # 1. Explicit raw headers attached by proxy/server/test harness.
    explicit_raw = meta.get("paymos.raw_headers")
    if explicit_raw is None:
        explicit_raw = meta.get("wsgi.raw_headers")
    if explicit_raw is not None:
        if not isinstance(explicit_raw, Sequence) or isinstance(explicit_raw, (str, bytes, bytearray)):
            raise WebhookHeaderError(
                "Raw headers must be a sequence of (name, value) pairs.",
                reason="invalid_header_name",
                problem_code="invalid_header",
            )
        pairs: list[tuple[str, str]] = []
        for item in explicit_raw:
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                raise WebhookHeaderError(
                    "Malformed raw header pair.",
                    reason="invalid_header_name",
                    problem_code="invalid_header",
                )
            pairs.append(_decode_raw_header_pair(item[0], item[1]))
        return pairs, True

    # 2. Native Django ASGIRequest preserves exact uncollapsed headers in scope["headers"].
    scope = getattr(django_request, "scope", None)
    if isinstance(scope, Mapping) and scope.get("headers") is not None:
        asgi_headers = scope["headers"]
        if not isinstance(asgi_headers, Sequence) or isinstance(asgi_headers, (str, bytes, bytearray)):
            raise WebhookHeaderError(
                "ASGI scope headers must be a sequence of (name, value) pairs.",
                reason="invalid_header_name",
                problem_code="invalid_header",
            )
        pairs = []
        for item in asgi_headers:
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                raise WebhookHeaderError(
                    "Malformed ASGI header pair.",
                    reason="invalid_header_name",
                    problem_code="invalid_header",
                )
            pairs.append(_decode_raw_header_pair(item[0], item[1]))
        return pairs, True

    # 3. Standard Django WSGI META dictionary.
    pairs = []
    if "CONTENT_LENGTH" in meta:
        cl_val = meta["CONTENT_LENGTH"]
        if cl_val is not None and cl_val != "":
            if not isinstance(cl_val, str):
                raise WebhookHeaderError(
                    "CONTENT_LENGTH must be a string.",
                    reason="invalid_content_length",
                    problem_code="invalid_content_length",
                )
            pairs.append(("Content-Length", cl_val))
    if "CONTENT_TYPE" in meta:
        ct_val = meta["CONTENT_TYPE"]
        if ct_val is not None and ct_val != "":
            if not isinstance(ct_val, str):
                raise WebhookHeaderError(
                    "CONTENT_TYPE must be a string.",
                    reason="invalid_header_value",
                    problem_code="invalid_header",
                )
            pairs.append(("Content-Type", ct_val))

    for key, val in meta.items():
        if not isinstance(key, str) or not key.startswith("HTTP_"):
            continue
        hdr_name = key[5:].replace("_", "-")
        if not isinstance(val, str):
            raise WebhookHeaderError(
                "HTTP header value must be a string.",
                reason="invalid_header_value",
                problem_code="invalid_header",
            )
        pairs.append((hdr_name, val))
    return pairs, False


def _query_has_method_override(query_str: str) -> bool:
    if not query_str:
        return False
    for pair in re.split(r"[&;]", query_str):
        if not pair:
            continue
        raw_key = pair.split("=", 1)[0]
        if not raw_key:
            continue
        if raw_key.replace("+", " ").strip().lower() == "_method":
            return True
        if "%" in raw_key:
            cur = raw_key
            for _ in range(6):
                nxt = unquote(cur)
                if nxt == cur:
                    break
                if nxt.replace("+", " ").strip().lower() == "_method":
                    return True
                cur = nxt
            else:
                if "%" in cur and unquote(cur) != cur:
                    return True
    return False


def _has_method_override(django_request: Any, raw_pairs: Sequence[tuple[str, str]]) -> bool:
    for name, _ in raw_pairs:
        if name.lower() in _METHOD_OVERRIDE_HEADERS:
            return True
    meta = getattr(django_request, "META", None)
    if isinstance(meta, Mapping):
        for meta_key in _METHOD_OVERRIDE_META_KEYS:
            if meta_key in meta:
                return True
        qs = meta.get("QUERY_STRING")
        if isinstance(qs, str) and _query_has_method_override(qs):
            return True
        for raw_key in ("RAW_URI", "REQUEST_URI"):
            raw_uri = meta.get(raw_key)
            if isinstance(raw_uri, (bytes, bytearray)):
                raw_uri = bytes(raw_uri).decode("latin-1")
            if isinstance(raw_uri, str) and "?" in raw_uri:
                if _query_has_method_override(raw_uri.split("?", 1)[1].split("#", 1)[0]):
                    return True
    scope = getattr(django_request, "scope", None)
    if isinstance(scope, Mapping):
        scope_qs = scope.get("query_string")
        if isinstance(scope_qs, (bytes, bytearray)):
            if _query_has_method_override(bytes(scope_qs).decode("latin-1")):
                return True
        elif isinstance(scope_qs, str) and _query_has_method_override(scope_qs):
            return True
    return False


def _enforce_strict_post_method(request: Any, django_request: Any) -> None:
    meta = getattr(django_request, "META", None)
    raw_method = meta.get("REQUEST_METHOD", "") if isinstance(meta, Mapping) else ""
    req_method = getattr(request, "method", "")
    dj_method = getattr(django_request, "method", "")
    if raw_method != "POST" or req_method != "POST" or dj_method != "POST":
        raise WebhookMethodNotAllowedError()


def _enforce_strict_post_only(request: Any, django_request: Any, raw_pairs: Sequence[tuple[str, str]]) -> None:
    _enforce_strict_post_method(request, django_request)
    if _has_method_override(django_request, raw_pairs):
        raise WebhookMethodNotAllowedError()


def _inspect_headers_pre_body(
    raw_pairs: Sequence[tuple[str, str]],
    *,
    max_body_bytes: int,
) -> _DjangoHeaderInspection:
    """Validate header syntax and CL/TE framing (400/413) BEFORE body read; defer CE(415)/alias/dup."""
    content_length_values: list[str] = []
    transfer_encoding_values: list[str] = []
    content_encoding_values: list[str] = []
    signature_values: list[str] = []
    has_forbidden_alias = False

    for name, value in raw_pairs:
        if not is_valid_rfc9110_header_name(name):
            raise WebhookHeaderError(
                "HTTP header name violates RFC 9110 token syntax.",
                reason="invalid_header_name",
                problem_code="invalid_header",
            )
        if _HEADER_VALUE_FORBIDDEN_RE.search(value) or contains_lone_surrogate(value):
            raise WebhookHeaderError(
                "HTTP header value contains disallowed control characters.",
                reason="invalid_header_value",
                problem_code="invalid_header",
            )
        lower = name.lower()
        if lower == "content-length":
            content_length_values.append(value)
        elif lower == "transfer-encoding":
            transfer_encoding_values.append(value)
        elif lower == "content-encoding":
            content_encoding_values.append(value)
        elif lower in FORBIDDEN_SIGNATURE_ALIAS_SET:
            has_forbidden_alias = True
        elif lower == _CANONICAL_HEADER_LOWER:
            signature_values.append(value)

    # 1. Conflicting Content-Length + Transfer-Encoding -> 400 invalid_content_length.
    if content_length_values and transfer_encoding_values:
        raise WebhookHeaderError(
            "Conflicting Content-Length and Transfer-Encoding headers are not allowed.",
            reason="invalid_content_length",
            problem_code="invalid_content_length",
        )

    # 2. Strict Transfer-Encoding validation (single 'chunked' token only) -> 400.
    if transfer_encoding_values:
        validate_transfer_encoding_values(transfer_encoding_values)

    # 3. Strict Content-Length validation + fast 413 rejection before reading body or checking 415.
    declared_content_length: int | None = None
    if content_length_values:
        if len(content_length_values) > 1:
            raise WebhookHeaderError(
                "Duplicate Content-Length headers are not allowed.",
                reason="duplicate_content_length",
                problem_code="invalid_content_length",
            )
        raw_cl = content_length_values[0]
        if "," in raw_cl or not raw_cl or not _ASCII_DIGITS_RE.fullmatch(raw_cl):
            raise WebhookHeaderError(
                "Content-Length header must contain ASCII digits only.",
                reason="invalid_content_length",
                problem_code="invalid_content_length",
            )
        if len(raw_cl) > 1 and raw_cl.startswith("0"):
            raise WebhookHeaderError(
                "Leading zero-padded Content-Length header is not allowed.",
                reason="invalid_content_length",
                problem_code="invalid_content_length",
            )
        if len(raw_cl) > 18 or int(raw_cl) > max_body_bytes:
            raise WebhookPayloadTooLargeError()
        declared_content_length = int(raw_cl)

    has_duplicate_signature = len(signature_values) > 1 or any(
        has_comma_joined_duplicate_signature(sig) for sig in signature_values
    )

    return _DjangoHeaderInspection(
        signature_header=signature_values[0] if signature_values else None,
        declared_content_length=declared_content_length,
        content_encoding_values=tuple(content_encoding_values),
        has_forbidden_alias=has_forbidden_alias,
        has_duplicate_signature=has_duplicate_signature,
    )


def _fake_payload_remaining(stream: Any) -> int | None:
    """Return remaining byte count for Django's ``FakePayload`` test stream, or ``None``."""
    if type(stream).__name__ == "FakePayload":
        rem = getattr(stream, "_FakePayload__len", None)
        if isinstance(rem, int) and not isinstance(rem, bool) and rem >= 0:
            return rem
    return None


def _is_seekable_in_memory_stream(stream: Any, fake_rem: int | None) -> bool:
    """Return ``True`` iff ``stream`` is provably in-memory/seekable (never a live WSGI socket)."""
    if fake_rem is not None or isinstance(stream, io.BytesIO):
        return True
    seekable_fn = getattr(stream, "seekable", None)
    if callable(seekable_fn):
        try:
            return bool(seekable_fn())
        except Exception:
            return False
    return False


def _read_stream_limited(
    stream: Any,
    *,
    max_body_bytes: int,
    declared_content_length: int | None,
) -> bytes:
    read_fn = getattr(stream, "read", None)
    if not callable(read_fn):
        raise WebhookPayloadError(
            "Request input stream is not readable.",
            reason="invalid_body_framing",
        )

    buf = bytearray()
    empty_reads = 0
    try:
        while True:
            fake_rem = _fake_payload_remaining(stream)
            if fake_rem == 0:
                break

            if declared_content_length is not None:
                if len(buf) < declared_content_length:
                    to_read = declared_content_length - len(buf)
                    if to_read > _READ_CHUNK_SIZE:
                        to_read = _READ_CHUNK_SIZE
                else:
                    # Strictly honor PEP 3333 on non-seekable raw WSGI sockets: NEVER read past
                    # declared Content-Length on live keep-alive sockets. Only probe in-memory /
                    # seekable buffers (BytesIO / FakePayload / seekable streams) for extra bytes.
                    if fake_rem is not None:
                        if len(buf) + fake_rem > max_body_bytes:
                            raise WebhookPayloadTooLargeError()
                        raise WebhookPayloadError(
                            "Webhook request body length does not match Content-Length.",
                            reason="content_length_mismatch",
                        )
                    if not _is_seekable_in_memory_stream(stream, fake_rem):
                        break
                    extra = read_fn(1)
                    if extra is None or extra == b"":
                        break
                    if not isinstance(extra, (bytes, bytearray, memoryview)):
                        raise WebhookPayloadError(
                            "Request input stream yielded non-bytes chunk.",
                            reason="invalid_body_framing",
                        )
                    if len(extra) > 0:
                        if len(buf) + len(extra) > max_body_bytes:
                            raise WebhookPayloadTooLargeError()
                        raise WebhookPayloadError(
                            "Webhook request body length does not match Content-Length.",
                            reason="content_length_mismatch",
                        )
                    break
            else:
                remaining_plus_one = (max_body_bytes - len(buf)) + 1
                to_read = _READ_CHUNK_SIZE if remaining_plus_one > _READ_CHUNK_SIZE else remaining_plus_one

            if fake_rem is not None and to_read > fake_rem:
                to_read = fake_rem
            if to_read <= 0:
                break

            chunk = read_fn(to_read)
            if chunk is None or chunk == b"":
                break
            if not isinstance(chunk, (bytes, bytearray, memoryview)):
                raise WebhookPayloadError(
                    "Request input stream yielded non-bytes chunk.",
                    reason="invalid_body_framing",
                )
            chunk_len = len(chunk)
            if chunk_len == 0:
                empty_reads += 1
                if empty_reads > _MAX_EMPTY_STREAM_READS:
                    raise WebhookPayloadError(
                        "Excessive empty request body chunks.",
                        reason="invalid_body_framing",
                    )
                continue
            empty_reads = 0
            if len(buf) + chunk_len > max_body_bytes:
                raise WebhookPayloadTooLargeError()
            buf.extend(chunk)
    except WebhookError:
        raise
    except RequestDataTooBig as exc:
        raise WebhookPayloadTooLargeError() from exc
    except (OSError, UnreadablePostError) as exc:
        raise WebhookClientDisconnectedError() from exc

    raw_bytes = bytes(buf)
    if declared_content_length is not None and len(raw_bytes) != declared_content_length:
        raise WebhookPayloadError(
            "Webhook request body length does not match Content-Length.",
            reason="content_length_mismatch",
        )
    return raw_bytes


def _read_django_body_limited(
    django_request: Any,
    *,
    max_body_bytes: int,
    declared_content_length: int | None,
) -> bytes:
    """Capture exact raw request bytes incrementally with a hard ``max_body_bytes + 1`` cap.

    Reads directly from ``META['wsgi.input']`` (or ``django_request._stream`` on ASGI)
    BEFORE Django's ``request.body`` property buffers the entire payload into memory.
    """
    if declared_content_length is not None and declared_content_length > max_body_bytes:
        raise WebhookPayloadTooLargeError()

    if hasattr(django_request, "_body"):
        existing = django_request._body
        if not isinstance(existing, (bytes, bytearray, memoryview)):
            raise WebhookPayloadError(
                "Request body must be raw bytes.",
                reason="invalid_body_framing",
            )
        raw_bytes = bytes(existing)
        if len(raw_bytes) > max_body_bytes:
            raise WebhookPayloadTooLargeError()
        if declared_content_length is not None and len(raw_bytes) != declared_content_length:
            raise WebhookPayloadError(
                "Webhook request body length does not match Content-Length.",
                reason="content_length_mismatch",
            )
        return raw_bytes

    meta = getattr(django_request, "META", None)
    wsgi_input = meta.get("wsgi.input") if isinstance(meta, Mapping) else None
    if wsgi_input is not None and not getattr(django_request, "_read_started", False):
        return _read_stream_limited(
            wsgi_input,
            max_body_bytes=max_body_bytes,
            declared_content_length=declared_content_length,
        )

    stream = getattr(django_request, "_stream", None)
    if stream is not None:
        return _read_stream_limited(
            stream,
            max_body_bytes=max_body_bytes,
            declared_content_length=declared_content_length,
        )

    if declared_content_length is not None and declared_content_length > 0:
        raise WebhookPayloadError(
            "Webhook request body length does not match Content-Length.",
            reason="content_length_mismatch",
        )
    return b""


def _rehydrate_django_request(django_request: Any, raw_bytes: bytes) -> None:
    """Rehydrate ``django_request`` so downstream ``request.body`` / ``request.stream`` stay readable."""
    django_request._body = raw_bytes
    django_request._stream = io.BytesIO(raw_bytes)
    django_request._read_started = False
    meta = getattr(django_request, "META", None)
    if isinstance(meta, dict):
        if "wsgi.input" in meta:
            meta["wsgi.input"] = io.BytesIO(raw_bytes)
        meta["CONTENT_LENGTH"] = str(len(raw_bytes))


# ---------------------------------------------------------------------------
# Replay Lease Rollback Helpers
# ---------------------------------------------------------------------------


def _should_rollback_status(obj: Any) -> bool:
    status_code = getattr(obj, "status_code", None)
    if isinstance(status_code, bool) or not isinstance(status_code, int):
        return True
    return status_code >= 500 or status_code == 429


def _safe_release_replay(store: PaymosReplayStore, event_id: str, owner_token: str) -> None:
    try:
        store.release(event_id, owner_token)
    except Exception:
        # Never mask downstream exceptions or HTTP responses on transient rollback errors.
        return


def rollback_paymos_replay_lease(request: Any) -> bool:
    """Release any active Paymos replay lease attached to ``request`` (ownership-token guarded)."""
    django_request = _unwrap_django_request(request)
    lease = getattr(django_request, "_paymos_replay_lease", None)
    if not isinstance(lease, tuple) or len(lease) != 3:
        return False
    store, event_id, owner_token = lease
    setattr(django_request, "_paymos_replay_lease", None)
    if owner_token is None:
        return False
    _safe_release_replay(store, event_id, owner_token)
    return True


# ---------------------------------------------------------------------------
# Reified Request Accessors
# ---------------------------------------------------------------------------


def find_paymos_event(request: Any) -> PaymosWebhookEvent | None:
    """Return the verified :class:`PaymosWebhookEvent` attached to ``request``, or ``None``."""
    direct = getattr(request, "_paymos_webhook_event", None)
    if isinstance(direct, PaymosWebhookEvent):
        return direct
    django_request = _unwrap_django_request(request)
    ev = getattr(django_request, "_paymos_webhook_event", None)
    if isinstance(ev, PaymosWebhookEvent):
        return ev
    meta = getattr(django_request, "META", None)
    if isinstance(meta, Mapping):
        meta_ev = meta.get(PAYMOS_EVENT_META_KEY)
        if isinstance(meta_ev, PaymosWebhookEvent):
            return meta_ev
    auth = getattr(request, "auth", None)
    return auth if isinstance(auth, PaymosWebhookEvent) else None


def get_paymos_event(request: Any) -> PaymosWebhookEvent:
    """Return the verified :class:`PaymosWebhookEvent` attached to ``request`` (fail-closed)."""
    ev = find_paymos_event(request)
    if ev is None:
        raise WebhookVerificationError(
            "No verified Paymos webhook event is attached to this request.",
            reason="missing_verified_event",
        )
    return ev


def get_paymos_raw_body(request: Any) -> bytes:
    """Return the exact verified raw UTF-8 webhook payload bytes attached to ``request``."""
    django_request = _unwrap_django_request(request)
    raw = getattr(django_request, "_paymos_raw_body", None)
    if isinstance(raw, bytes):
        return raw
    meta = getattr(django_request, "META", None)
    if isinstance(meta, Mapping):
        meta_raw = meta.get(PAYMOS_RAW_BODY_META_KEY)
        if isinstance(meta_raw, bytes):
            return meta_raw
    raise WebhookVerificationError(
        "No verified Paymos webhook raw body is attached to this request.",
        reason="missing_verified_body",
    )


# ---------------------------------------------------------------------------
# DRF Strict Raw Parser
# ---------------------------------------------------------------------------


class PaymosWebhookRawParser(BaseParser):
    """DRF parser returning the already-verified Paymos event dict without lax JSON re-parsing."""

    media_type = "*/*"

    def parse(
        self,
        stream: Any,
        media_type: str | None = None,
        parser_context: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        ctx = parser_context or {}
        req = ctx.get("request")
        if req is not None:
            verified = find_paymos_event(req)
            if verified is not None:
                return verified.to_dict()

        try:
            raw_bytes = _read_stream_limited(
                stream,
                max_body_bytes=DEFAULT_MAX_WEBHOOK_BODY_BYTES,
                declared_content_length=None,
            )
        except WebhookError as exc:
            raise _wrap_webhook_error(exc) from exc
        try:
            body_text = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ParseError("Webhook body is not valid UTF-8.") from exc
        json_text = body_text[1:] if body_text.startswith("\ufeff") else body_text
        try:
            parsed = strict_json_loads(json_text)
        except Exception as exc:
            raise ParseError("Webhook body is not valid JSON.") from exc
        if not isinstance(parsed, dict):
            raise ParseError("Webhook payload must be a JSON object.")
        return parsed


# ---------------------------------------------------------------------------
# Dynamic Config & Secret Resolution Helpers
# ---------------------------------------------------------------------------


def _get_view_and_kwargs(request: Any) -> tuple[Any, dict[str, Any]]:
    parser_ctx = getattr(request, "parser_context", None)
    view = parser_ctx.get("view") if isinstance(parser_ctx, Mapping) else None
    url_kwargs: dict[str, Any] = {}
    if isinstance(parser_ctx, Mapping) and isinstance(parser_ctx.get("kwargs"), Mapping):
        url_kwargs.update(parser_ctx["kwargs"])
    elif view is not None and isinstance(getattr(view, "kwargs", None), Mapping):
        url_kwargs.update(view.kwargs)
    else:
        django_request = _unwrap_django_request(request)
        resolver_match = getattr(django_request, "resolver_match", None)
        if resolver_match is not None and isinstance(getattr(resolver_match, "kwargs", None), Mapping):
            url_kwargs.update(resolver_match.kwargs)
    return view, url_kwargs


def _invoke_secret_resolver(
    resolver: Callable[..., Any],
    request: Any,
    url_kwargs: Mapping[str, Any],
) -> Any:
    try:
        sig = inspect.signature(resolver)
    except (TypeError, ValueError):
        return resolver(request)

    params = list(sig.parameters.values())
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params)
    if has_var_kw:
        return resolver(request, **dict(url_kwargs))

    kw_names = {
        p.name
        for p in params[1:]
        if p.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
    }
    matched_kw = {k: v for k, v in url_kwargs.items() if k in kw_names}
    if matched_kw:
        return resolver(request, **matched_kw)
    return resolver(request)


def _view_attr(view: Any, *names: str) -> Any:
    if view is None:
        return _UNSET
    for name in names:
        val = getattr(view, name, _UNSET)
        if val is not _UNSET and val is not None:
            return val
    return _UNSET


def _is_primary_secret_present(candidate: Any) -> bool:
    if candidate is None:
        return False
    if isinstance(candidate, str):
        return candidate != ""
    if isinstance(candidate, Sequence) and not isinstance(candidate, (bytes, bytearray, memoryview)):
        return len(candidate) > 0
    return False


# ---------------------------------------------------------------------------
# Authentic DRF BaseAuthentication
# ---------------------------------------------------------------------------


class PaymosWebhookAuthentication(BaseAuthentication):
    """Django REST Framework ``BaseAuthentication`` verifying Paymos ``X-Webhook-Signature``.

    Verifies the HMAC-SHA256 signature over exact raw request bytes BEFORE DRF parses JSON,
    enforces strict HTTP ``POST``-only, framing checks (``CL+TE``, ``Transfer-Encoding``,
    ``Content-Length``), a bounded streaming body cap (``413`` before ``415``
    ``Content-Encoding``), forbidden signature header alias and duplicate detection,
    fail-closed secret handling with a non-prefixed constant-work dummy HMAC key, strict
    RFC 8259 JSON parsing, and atomic replay-store lease acquisition.

    Returns ``(PaymosWebhookPrincipal, PaymosWebhookEvent)`` on success so ``request.user``
    is an authenticated non-DB principal and ``request.auth`` is the frozen event.
    """

    def __init__(
        self,
        *,
        webhook_secret: Any = _UNSET,
        previous_webhook_secret: Any = _UNSET,
        tolerance_seconds: int | None = None,
        max_body_bytes: int | None = None,
        replay_store: PaymosReplayStore | None = None,
        reject_replays: bool | None = None,
        require_known_event_type: bool | None = None,
        now_provider: Callable[[], int] | None = None,
    ) -> None:
        if tolerance_seconds is not None and (
            isinstance(tolerance_seconds, bool)
            or not isinstance(tolerance_seconds, int)
            or tolerance_seconds < MIN_WEBHOOK_TOLERANCE_SECONDS
            or tolerance_seconds > MAX_WEBHOOK_TOLERANCE_SECONDS
        ):
            raise ValueError(
                f"tolerance_seconds must be an integer between "
                f"{MIN_WEBHOOK_TOLERANCE_SECONDS} and {MAX_WEBHOOK_TOLERANCE_SECONDS}."
            )
        if max_body_bytes is not None and (
            isinstance(max_body_bytes, bool)
            or not isinstance(max_body_bytes, int)
            or max_body_bytes < 1
            or max_body_bytes > MAX_WEBHOOK_BODY_BYTES_UPPER_CAP
        ):
            raise ValueError(
                f"max_body_bytes must be an integer between 1 and {MAX_WEBHOOK_BODY_BYTES_UPPER_CAP}."
            )
        if reject_replays is not None and not isinstance(reject_replays, bool):
            raise ValueError("reject_replays must be a bool.")
        if require_known_event_type is not None and not isinstance(require_known_event_type, bool):
            raise ValueError("require_known_event_type must be a bool.")
        if now_provider is not None and not callable(now_provider):
            raise TypeError("now_provider must be callable or None.")

        self._webhook_secret = webhook_secret
        self._previous_webhook_secret = previous_webhook_secret
        self._tolerance_seconds = tolerance_seconds
        self._max_body_bytes = max_body_bytes
        self._replay_store = replay_store
        self._reject_replays = reject_replays
        self._require_known_event_type = require_known_event_type
        self._now_provider = now_provider

    def authenticate_header(self, request: Any) -> str:
        """Return ``'HMAC-SHA256 realm="paymos-webhook"'`` so DRF emits HTTP 401 (not 403)."""
        return PAYMOS_AUTHENTICATE_HEADER

    def _resolve_max_body_bytes(self, view: Any) -> int:
        raw: Any = self._max_body_bytes
        if raw is None:
            view_val = _view_attr(view, "paymos_max_body_bytes", "max_body_bytes")
            if view_val is not _UNSET:
                raw = view_val
            else:
                raw = getattr(
                    django_settings,
                    "PAYMOS_WEBHOOK_MAX_BODY_BYTES",
                    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
                )
        if (
            isinstance(raw, bool)
            or not isinstance(raw, int)
            or raw < 1
            or raw > MAX_WEBHOOK_BODY_BYTES_UPPER_CAP
        ):
            raise WebhookVerificationError(
                "Webhook signature verification failed.",
                reason="invalid_max_body_bytes",
            )
        return raw

    def _resolve_tolerance_seconds(self, view: Any) -> int:
        raw: Any = self._tolerance_seconds
        if raw is None:
            view_val = _view_attr(view, "paymos_tolerance_seconds", "tolerance_seconds")
            if view_val is not _UNSET:
                raw = view_val
            else:
                raw = getattr(
                    django_settings,
                    "PAYMOS_WEBHOOK_TOLERANCE_SECONDS",
                    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
                )
        if (
            isinstance(raw, bool)
            or not isinstance(raw, int)
            or raw < MIN_WEBHOOK_TOLERANCE_SECONDS
            or raw > MAX_WEBHOOK_TOLERANCE_SECONDS
        ):
            raise WebhookVerificationError(
                "Webhook signature verification failed.",
                reason="invalid_tolerance",
            )
        return raw

    def _resolve_now_seconds(self, view: Any) -> int:
        provider: Any = self._now_provider
        if provider is None:
            view_val = _view_attr(view, "paymos_now_provider", "now_provider")
            if view_val is not _UNSET:
                provider = view_val
            else:
                provider = getattr(django_settings, "PAYMOS_WEBHOOK_NOW_PROVIDER", None)
        if provider is None:
            return int(time.time())
        if not callable(provider):
            raise WebhookVerificationError(
                "Webhook signature verification failed.",
                reason="invalid_timestamp",
            )
        try:
            now_val = provider()
        except Exception as exc:
            raise WebhookVerificationError(
                "Webhook signature verification failed.",
                reason="invalid_timestamp",
            ) from exc
        if (
            isinstance(now_val, bool)
            or not isinstance(now_val, int)
            or now_val <= 0
            or now_val > MAX_UNIX_TIMESTAMP
        ):
            raise WebhookVerificationError(
                "Webhook signature verification failed.",
                reason="invalid_timestamp",
            )
        return now_val

    def _resolve_bool_option(
        self,
        explicit: bool | None,
        view: Any,
        view_attr_names: tuple[str, ...],
        setting_name: str,
        default: bool,
    ) -> bool:
        raw: Any = explicit
        if raw is None:
            view_val = _view_attr(view, *view_attr_names)
            if view_val is not _UNSET:
                raw = view_val
            else:
                raw = getattr(django_settings, setting_name, default)
        if not isinstance(raw, bool):
            raise WebhookVerificationError(
                "Webhook signature verification failed.",
                reason="invalid_config",
            )
        return raw

    def _resolve_replay_store(self, view: Any) -> PaymosReplayStore:
        candidate: Any = self._replay_store
        if candidate is None:
            view_val = _view_attr(view, "paymos_replay_store", "replay_store")
            if view_val is not _UNSET:
                candidate = view_val
            else:
                candidate = getattr(django_settings, "PAYMOS_WEBHOOK_REPLAY_STORE", None)
        if candidate is None:
            return get_default_replay_store()
        if isinstance(candidate, str):
            norm = candidate.strip().lower()
            if norm == "memory":
                return get_default_replay_store()
            if norm == "django_cache":
                return _get_default_django_cache_store()
            if norm == "noop":
                return NoopPaymosReplayStore()
            raise WebhookReplayStoreError()
        if isinstance(candidate, PaymosReplayStore):
            return candidate
        raise WebhookReplayStoreError()

    def _resolve_secrets(
        self,
        request: Any,
        view: Any,
        url_kwargs: Mapping[str, Any],
    ) -> tuple[SecretInput | None, str | None]:
        # 1. Resolve primary secret (authenticator > view.get_webhook_secret > view attr > settings).
        primary: Any
        if self._webhook_secret is not _UNSET:
            primary = self._webhook_secret
        elif view is not None and callable(getattr(view, "get_webhook_secret", None)):
            try:
                primary = _invoke_secret_resolver(view.get_webhook_secret, request, url_kwargs)
            except Exception:
                primary = None
        else:
            view_secret = _view_attr(view, "paymos_webhook_secret", "webhook_secret")
            if view_secret is not _UNSET:
                primary = view_secret
            else:
                primary = getattr(django_settings, "PAYMOS_WEBHOOK_SECRET", None)

        if callable(primary):
            try:
                primary = _invoke_secret_resolver(primary, request, url_kwargs)
            except Exception:
                primary = None

        # Fail closed: if primary is None/empty/()/[]/invalid, IGNORE previous secret completely.
        if not _is_primary_secret_present(primary):
            return None, None

        # 2. Resolve optional rotated previous secret.
        previous: Any
        if self._previous_webhook_secret is not _UNSET:
            previous = self._previous_webhook_secret
        elif view is not None and callable(getattr(view, "get_previous_webhook_secret", None)):
            try:
                previous = _invoke_secret_resolver(
                    view.get_previous_webhook_secret, request, url_kwargs
                )
            except Exception:
                previous = None
        else:
            view_prev = _view_attr(
                view, "paymos_previous_webhook_secret", "previous_webhook_secret"
            )
            if view_prev is not _UNSET:
                previous = view_prev
            else:
                previous = getattr(django_settings, "PAYMOS_PREVIOUS_WEBHOOK_SECRET", None)

        if callable(previous):
            try:
                previous = _invoke_secret_resolver(previous, request, url_kwargs)
            except Exception:
                return None, None

        if previous == "":
            previous = None

        return primary, previous

    def authenticate(self, request: Any) -> tuple[PaymosWebhookPrincipal, PaymosWebhookEvent]:
        """Verify Paymos webhook request and return ``(PaymosWebhookPrincipal, PaymosWebhookEvent)``."""
        django_request = _unwrap_django_request(request)
        view, url_kwargs = _get_view_and_kwargs(request)

        try:
            # 1. Enforce HTTP POST-only BEFORE inspecting raw headers (so GET + bad headers -> 405),
            #    then extract raw headers and reject method overrides.
            _enforce_strict_post_method(request, django_request)
            raw_pairs, _ = _extract_django_raw_headers(django_request)
            _enforce_strict_post_only(request, django_request, raw_pairs)

            # 2. Validate framing headers (CL+TE, TE, CL, fast 413) BEFORE streaming body read.
            max_body_bytes = self._resolve_max_body_bytes(view)
            inspection = _inspect_headers_pre_body(
                raw_pairs,
                max_body_bytes=max_body_bytes,
            )

            # 3. Bounded streaming body capture BEFORE Django buffers request.body (413 before 415).
            raw_bytes = _read_django_body_limited(
                django_request,
                max_body_bytes=max_body_bytes,
                declared_content_length=inspection.declared_content_length,
            )

            # 4. Rehydrate request body/stream so get_webhook_secret(request) & views see exact bytes.
            _rehydrate_django_request(django_request, raw_bytes)
            setattr(django_request, "_paymos_raw_body", raw_bytes)
            setattr(django_request, "paymos_raw_body", raw_bytes)
            if request is not django_request:
                setattr(request, "paymos_raw_body", raw_bytes)

            # 5. Enforce identity-only Content-Encoding (415) AFTER 413 body cap and BEFORE headers/sig.
            if inspection.content_encoding_values:
                validate_content_encoding_values(inspection.content_encoding_values)

            # 6. Reject forbidden signature header aliases and duplicate X-Webhook-Signature (400).
            if inspection.has_forbidden_alias:
                raise WebhookHeaderError(
                    f"Legacy or aliased webhook signature header rejected; use {WEBHOOK_SIGNATURE_HEADER} only.",
                    reason="forbidden_header_alias",
                    problem_code="unsupported_signature_header",
                )
            if inspection.has_duplicate_signature:
                raise WebhookHeaderError(
                    f"Duplicate {WEBHOOK_SIGNATURE_HEADER} headers are not allowed.",
                    reason="duplicate_signature_header",
                    problem_code="duplicate_signature_header",
                )

            # 7. Parse signature header and enforce timestamp tolerance (0..86400s, allowing 0).
            sig_header = inspection.signature_header
            if sig_header is None:
                raise WebhookVerificationError(
                    "Webhook signature verification failed.",
                    reason="missing_signature",
                )
            parsed_sig = parse_webhook_signature_header(sig_header)
            if parsed_sig is None:
                raise WebhookVerificationError(
                    "Webhook signature verification failed.",
                    reason="malformed_header",
                )

            tolerance_seconds = self._resolve_tolerance_seconds(view)
            now_seconds = self._resolve_now_seconds(view)
            if abs(now_seconds - parsed_sig.timestamp) > tolerance_seconds:
                raise WebhookVerificationError(
                    "Webhook signature verification failed.",
                    reason="timestamp_skew",
                )

            # 8. Resolve primary + rotated previous secret fail-closed and verify HMAC in constant time.
            primary_secret, previous_secret = self._resolve_secrets(request, view, url_kwargs)
            result, matched_secrets = verify_webhook_signature_with_matched_secrets(
                raw_bytes,
                sig_header,
                primary_secret,
                previous_webhook_secret=previous_secret,
                tolerance_seconds=tolerance_seconds,
                now_seconds=now_seconds,
                max_body_bytes=max_body_bytes,
            )
            if not result.valid:
                if result.reason == "payload_too_large":
                    raise WebhookPayloadTooLargeError()
                raise WebhookVerificationError(
                    "Webhook signature verification failed.",
                    reason=result.reason or "invalid_signature",
                )

            # 9. Strictly decode UTF-8 / RFC 8259 JSON, validate canonical webhook envelope,
            #    and enforce explicit whsec_live_/whsec_test_ matched secret vs strict boolean
            #    data.is_test parity strictly BEFORE replay-store lease acquisition.
            require_known = self._resolve_bool_option(
                self._require_known_event_type,
                view,
                ("paymos_require_known_event_type", "require_known_event_type"),
                "PAYMOS_WEBHOOK_REQUIRE_KNOWN_EVENT_TYPE",
                False,
            )
            event = decode_and_validate_payload(
                raw_bytes,
                require_known_event_type=require_known,
                signature_timestamp=result.timestamp,
            )
            validate_webhook_secret_environment_parity(event.data, matched_secrets)

            # 10. Atomic replay-store lease acquisition with ownership token.
            reject_replays = self._resolve_bool_option(
                self._reject_replays,
                view,
                ("paymos_reject_replays", "reject_replays"),
                "PAYMOS_WEBHOOK_REJECT_REPLAYS",
                False,
            )
            replay_store = self._resolve_replay_store(view)
            owner_token: str | None = None
            try:
                owner_token = replay_store.try_acquire_lease(event.event_id)
            except Exception as exc:
                raise WebhookReplayStoreError() from exc

            if owner_token is None:
                if reject_replays:
                    raise WebhookReplayError()
                event = replace(event, is_duplicate=True)
            else:
                setattr(django_request, "_paymos_replay_lease", (replay_store, event.event_id, owner_token))

            # 11. Build non-DB principal and reify verified attributes on request.
            if result.matched_secret_index == 0:
                key_slot = "primary"
            elif result.matched_secret_index == 1:
                key_slot = "previous"
            else:
                key_slot = f"slot_{result.matched_secret_index}"

            principal = PaymosWebhookPrincipal(
                event_id=event.event_id,
                event_type=event.event_type,
                occurred_at=event.occurred_at,
                key_slot=key_slot,
            )

            _rehydrate_django_request(django_request, raw_bytes)
            setattr(django_request, "_paymos_webhook_event", event)
            setattr(django_request, "paymos_event", event)
            setattr(django_request, "_paymos_raw_body", raw_bytes)
            setattr(django_request, "paymos_raw_body", raw_bytes)
            if request is not django_request:
                setattr(request, "_paymos_webhook_event", event)
                setattr(request, "paymos_event", event)
                setattr(request, "paymos_raw_body", raw_bytes)
            meta = getattr(django_request, "META", None)
            if isinstance(meta, dict):
                meta[PAYMOS_EVENT_META_KEY] = event
                meta[PAYMOS_RAW_BODY_META_KEY] = raw_bytes
                meta[PAYMOS_VERIFICATION_META_KEY] = result

            return (principal, event)
        except WebhookError as exc:
            raise _wrap_webhook_error(exc) from exc


# ---------------------------------------------------------------------------
# DRF Permission Class & Event-Type Restriction Factory
# ---------------------------------------------------------------------------


def _validate_event_type_list(
    event_types: Sequence[str],
    *,
    strict_catalog: bool = False,
) -> frozenset[str]:
    if not event_types:
        raise ValueError("At least one Paymos webhook event type is required.")
    validated: list[str] = []
    for item in event_types:
        if (
            not isinstance(item, str)
            or not item
            or item != item.strip()
            or len(item) > 256
            or contains_control_char(item)
            or contains_lone_surrogate(item)
        ):
            raise ValueError(
                "Each allowed event type must be a 1..256-char trimmed string without controls."
            )
        if strict_catalog and not is_webhook_event(item):
            raise ValueError(f"Unknown Paymos webhook event type: {item!r}")
        validated.append(item)
    return frozenset(validated)


class PaymosWebhookEventPermission(BasePermission):
    """DRF permission verifying ``request.auth`` is a verified :class:`PaymosWebhookEvent`.

    Optionally restricts accepted ``event_type`` values via :attr:`allowed_event_types`
    (created via :func:`require_paymos_event_types`) or a view's ``paymos_allowed_event_types``
    attribute.
    """

    allowed_event_types: frozenset[str] | None = None
    message = "Verified Paymos webhook authentication is required."
    code = "permission_denied"

    def __init__(self, allowed_event_types: Sequence[str] | None = None) -> None:
        if allowed_event_types is not None:
            self.allowed_event_types = _validate_event_type_list(allowed_event_types)

    def has_permission(self, request: Any, view: Any) -> bool:
        user = getattr(request, "user", None)
        auth = getattr(request, "auth", None)
        if (
            not isinstance(user, PaymosWebhookPrincipal)
            or user.is_authenticated is not True
            or not isinstance(auth, PaymosWebhookEvent)
        ):
            self.message = "Verified Paymos webhook authentication is required."
            self.code = "permission_denied"
            return False

        allowed = self.allowed_event_types
        if allowed is None:
            view_allowed = getattr(view, "paymos_allowed_event_types", None)
            if view_allowed is not None:
                if isinstance(view_allowed, str):
                    allowed = _validate_event_type_list((view_allowed,))
                else:
                    allowed = _validate_event_type_list(tuple(view_allowed))

        if allowed is not None and auth.event_type not in allowed:
            self.message = "Webhook event type is not permitted for this endpoint."
            self.code = "event_type_not_allowed"
            return False

        return True

    def has_object_permission(self, request: Any, view: Any, obj: Any) -> bool:
        return self.has_permission(request, view)


def require_paymos_event_types(
    *event_types: str,
    strict_catalog: bool = False,
) -> type[PaymosWebhookEventPermission]:
    """Return a DRF ``BasePermission`` subclass allowing only the specified Paymos event types."""
    allowed = _validate_event_type_list(event_types, strict_catalog=strict_catalog)
    return type(
        "PaymosRestrictedWebhookEventPermission",
        (PaymosWebhookEventPermission,),
        {
            "allowed_event_types": allowed,
            "__module__": __name__,
        },
    )


# ---------------------------------------------------------------------------
# Drop-in DRF Mixin & APIView
# ---------------------------------------------------------------------------


class PaymosWebhookMixin:
    """Drop-in DRF mixin wiring Paymos webhook verification, RFC 9457 errors, and replay rollback.

    Configures:
    - ``authentication_classes = (PaymosWebhookAuthentication,)``
    - ``permission_classes = (PaymosWebhookEventPermission,)``
    - ``parser_classes = (PaymosWebhookRawParser,)``
    - ``renderer_classes = (JSONRenderer, PaymosProblemJSONRenderer)``
    - ``http_method_names = ["post"]``
    - ``get_exception_handler()`` -> :func:`paymos_problem_exception_handler`
    - Automatic ownership-token replay-lease rollback on unhandled exception or HTTP ``>= 500``.
    """

    authentication_classes: tuple[type[BaseAuthentication], ...] = (PaymosWebhookAuthentication,)
    permission_classes: tuple[type[BasePermission], ...] = (PaymosWebhookEventPermission,)
    parser_classes: tuple[type[BaseParser], ...] = (PaymosWebhookRawParser,)
    renderer_classes: tuple[type[Any], ...] = (JSONRenderer, PaymosProblemJSONRenderer)
    http_method_names: list[str] = ["post"]

    paymos_webhook_secret: Any = None
    paymos_previous_webhook_secret: Any = None
    paymos_tolerance_seconds: int | None = None
    paymos_max_body_bytes: int | None = None
    paymos_replay_store: PaymosReplayStore | None = None
    paymos_reject_replays: bool | None = None
    paymos_require_known_event_type: bool | None = None
    paymos_now_provider: Callable[[], int] | None = None
    paymos_allowed_event_types: Sequence[str] | None = None

    def get_webhook_secret(self, request: Any) -> SecretInput | None:
        """Override to resolve per-tenant or per-route primary ``whsec_*`` webhook secrets.

        Receives the DRF ``request`` with rehydrated ``request.body``, ``request.paymos_raw_body``,
        and populated DRF URL ``self.kwargs`` / ``request.parser_context['kwargs']``.
        """
        if self.paymos_webhook_secret is not None:
            return self.paymos_webhook_secret
        alt = getattr(self, "webhook_secret", None)
        if alt is not None:
            return alt
        return getattr(django_settings, "PAYMOS_WEBHOOK_SECRET", None)

    def get_previous_webhook_secret(self, request: Any) -> str | None:
        """Override to resolve an optional rotated previous ``whsec_*`` webhook secret."""
        if self.paymos_previous_webhook_secret is not None:
            return self.paymos_previous_webhook_secret
        alt = getattr(self, "previous_webhook_secret", None)
        if alt is not None:
            return alt
        return getattr(django_settings, "PAYMOS_PREVIOUS_WEBHOOK_SECRET", None)

    def get_exception_handler(self) -> Callable[..., Any]:
        return paymos_problem_exception_handler

    def perform_content_negotiation(self, request: Any, force: bool = False) -> tuple[Any, str]:
        """Force JSON negotiation so ``Accept: text/html``, ``application/xml``, or ``?format=api`` never short-circuit auth."""
        try:
            return super().perform_content_negotiation(request, force=True)  # type: ignore[misc]
        except Http404:
            renderers = self.get_renderers()  # type: ignore[attr-defined]
            primary = renderers[0] if renderers else JSONRenderer()
            return (primary, primary.media_type)

    def http_method_not_allowed(self, request: Any, *args: Any, **kwargs: Any) -> PaymosProblemResponse:
        return webhook_error_to_response(WebhookMethodNotAllowedError())

    def initial(self, request: Any, *args: Any, **kwargs: Any) -> None:
        django_request = _unwrap_django_request(request)
        try:
            _enforce_strict_post_method(request, django_request)
            raw_pairs, _ = _extract_django_raw_headers(django_request)
            _enforce_strict_post_only(request, django_request, raw_pairs)
        except WebhookError as exc:
            raise _wrap_webhook_error(exc) from exc
        try:
            super().initial(request, *args, **kwargs)  # type: ignore[misc]
        except BaseException:
            # Roll back any replay lease acquired during perform_authentication() if
            # check_permissions() (403) or check_throttles() (429) rejects before post() runs.
            rollback_paymos_replay_lease(request)
            raise

    def dispatch(self, request: Any, *args: Any, **kwargs: Any) -> Any:
        try:
            response = super().dispatch(request, *args, **kwargs)  # type: ignore[misc]
        except BaseException:
            rollback_paymos_replay_lease(request)
            raise

        if _should_rollback_status(response):
            rollback_paymos_replay_lease(request)
        return response


class PaymosWebhookAPIView(PaymosWebhookMixin, APIView):
    """Ready-to-subclass DRF :class:`APIView` for fail-closed Paymos webhook endpoints."""
