"""Wave 51B/51C + Round-1 hardened O(N) redactor and RFC 9457 ProblemDetails tests."""

from __future__ import annotations

import json
import time

import pytest

from drf_paymos_auth import (
    PROBLEM_CONTENT_TYPE,
    REDACTED,
    FieldError,
    PaymosProblemResponse,
    ProblemDetails,
    build_problem_details,
    contains_anchored_secret_prefix,
    is_valid_type_uri,
    mask_key,
    parse_problem_details,
    parse_problem_details_or_fallback,
    problem_response,
    redact_and_truncate,
    redact_secrets,
    sanitize_for_display,
    scrub_control_chars,
)


def _synth_sk_live(suffix: str) -> str:
    return "sk_" + "live_" + suffix


def _synth_bearer() -> str:
    return "Bea" + "rer"


@pytest.mark.parametrize(
    "unit,small_n,large_n",
    [
        ("\x1b]", 5_000, 25_000),
        ("\x1b]\x07", 5_000, 25_000),
        ("\x9d", 5_000, 25_000),
        ("\x1bP", 5_000, 25_000),
        ("\x1b_", 5_000, 25_000),
        ("Basic+foo!+", 1_000, 5_000),
    ],
)
def test_monotonic_watermarks_linear_scaling_and_ceiling(unit: str, small_n: int, large_n: int) -> None:
    suffix = '="' if unit.startswith("Basic") else ""
    small_payload = (unit * small_n) + suffix
    large_payload = (unit * large_n) + suffix

    t_small_start = time.perf_counter()
    scrub_control_chars(small_payload)
    redact_secrets(small_payload)
    t_small = time.perf_counter() - t_small_start

    t_large_start = time.perf_counter()
    scrub_control_chars(large_payload)
    redact_secrets(large_payload)
    t_large = time.perf_counter() - t_large_start

    assert t_large < 0.50, f"Expected O(N) < 500ms on 5x payload, took {t_large * 1000.0:.1f}ms"
    ratio = t_large / max(t_small, 0.002)
    assert ratio < 12.0, f"Expected linear scaling (< 12x for 5x size), got {ratio:.2f}x"


def test_h1_vt100_digit_esc_splices_both_redact_and_sanitize() -> None:
    v1_hex = "a" * 64
    pocs: list[tuple[str, str]] = [
        ("s\x1b7\x1bk\x1b[0m_test_SECRET99", "SECRET99"),
        ("s\x1b8\x1bk\x1b]0;hi\x07_test_SECRET99", "SECRET99"),
        ("Beare" + "\x1b7\x1br mySecretToken999", "mySecretToken999"),
        (f"t=1700000000,v\x1b7\x1b1={v1_hex}", v1_hex),
        ("s%1b7%1bk%1b%5b0m_test_PCTVT99", "PCTVT99"),
        (r"s\u001b7\u001bk\u001b[0m_test_JSONVT99", "JSONVT99"),
    ]
    for raw, needle in pocs:
        out_r = redact_secrets(raw)
        out_s = sanitize_for_display(raw)
        assert needle not in out_r, f"H1 redact_secrets leaked {needle!r} for {raw!r} -> {out_r!r}"
        assert REDACTED in out_r, f"H1 redact_secrets missing REDACTED for {raw!r} -> {out_r!r}"
        assert needle not in out_s, f"H1 sanitize_for_display leaked {needle!r} for {raw!r} -> {out_s!r}"


def test_h2_apc_underscore_preservation_and_osc_st_cooccurrence() -> None:
    pocs: list[tuple[str, str]] = [
        ("pk\x1b]0;hi\x07\x1b_test_OSC_APC99\x1b\\", "OSC_APC99"),
        ("s\x1b=\x1bk\x1b]0;hi\x07\x1b_test_EQ_K_OSC_APC99\x1b\\", "EQ_K_OSC_APC99"),
        ("s\x1b7\x1bk\x1b]0;hi\x07\x1b_test_VT7_K_OSC_APC99\x1b\\", "VT7_K_OSC_APC99"),
        ("pk\x1bPnoise\x1b\\\x1b_test_DCS_APC99\x1b\\", "DCS_APC99"),
        ("pk\x00\x1b]0;hi\x07\x1b_test_NUL_OSC_APC99\x1b\\", "NUL_OSC_APC99"),
        ("pk%1b%5d0;hi%07%1b_test_PCT_APC99%1b%5c", "PCT_APC99"),
        (r"pk\u001b]0;hi\u0007\u001b_test_JSON_APC99\u001b\\", "JSON_APC99"),
        ("pk_\x1b]0;hi\x07\x1bPtest_OSC_DCS99\x1b\\", "OSC_DCS99"),
        ("pk_\x1b]0;hi\x07\x1bXtest_OSC_SOS99\x1b\\", "OSC_SOS99"),
        ("pk_\x1b]0;hi\x07\x1b^test_OSC_PM99\x1b\\", "OSC_PM99"),
        ("pk_\x1b]0;hi\x07\x90test_OSC_C1DCS99\x9c", "OSC_C1DCS99"),
    ]
    for raw, needle in pocs:
        out_r = redact_secrets(raw)
        out_s = sanitize_for_display(raw)
        assert needle not in out_r, f"H2 redact_secrets leaked {needle!r} for {raw!r} -> {out_r!r}"
        assert REDACTED in out_r, f"H2 redact_secrets missing REDACTED for {raw!r} -> {out_r!r}"
        assert needle not in out_s, f"H2 sanitize_for_display leaked {needle!r} for {raw!r} -> {out_s!r}"


def test_r2_h1_reverse_osc_multi_st_families_and_two_byte_esc_combinations() -> None:
    pocs: list[tuple[str, str]] = [
        # Reverse order: DCS/SOS/PM/APC noise + secret inside OSC (BEL & ST)
        ("pk_\x1bPfoo\x1b\\\x1b]test_DCS_OSC99\x07", "DCS_OSC99"),
        ("pk_\x1bXfoo\x1b\\\x1b]test_SOS_OSC99\x07", "SOS_OSC99"),
        ("pk_\x1b^foo\x1b\\\x1b]test_PM_OSC99\x07", "PM_OSC99"),
        ("pk_\x1b_foo\x1b\\\x1b]test_APC_OSC99\x07", "APC_OSC99"),
        ("pk_\x1bPfoo\x1b\\\x1b]test_DCS_OSC_ST99\x1b\\", "DCS_OSC_ST99"),
        # C1 DCS + C1 OSC
        ("pk_\x90foo\x9c\x9dtest_C1DCS_C1OSC99\x9c", "C1DCS_C1OSC99"),
        ("pk_\x90foo\x9c\x9dtest_C1DCS_C1OSCBEL99\x07", "C1DCS_C1OSCBEL99"),
        # Percent-encoded & JSON-escaped reverse variants
        ("pk_%1bPfoo%1b%5c%1b%5dtest_PCT_REV99%07", "PCT_REV99"),
        (r"pk_\u001bPfoo\u001b\\\u001b]test_JSON_REV99\u0007", "JSON_REV99"),
        # 2-byte ESC (\x1b= / \x1b7) + DCS / OSC / C1
        ("pk_\x1b=\x1bPtest_EQ_DCS99\x1b\\", "EQ_DCS99"),
        ("pk_\x1b7\x1b]test_VT7_OSC99\x07", "VT7_OSC99"),
        ("pk_\x1b=\x90test_EQ_C1DCS99\x9c", "EQ_C1DCS99"),
        ("s\x1b7\x1bk_\x1b]test_VT7_K_OSC99\x07", "VT7_K_OSC99"),
        # Distinct ST families co-occurring (DCS + SOS, SOS + PM, PM + APC both with/without '_')
        ("pk_\x1bPfoo\x1b\\\x1bXtest_DCSSOS99\x1b\\", "DCSSOS99"),
        ("pk_\x1bXfoo\x1b\\\x1b^test_SOSPM99\x1b\\", "SOSPM99"),
        ("pk_\x1b^foo\x1b\\\x1b_test_PMAPC99\x1b\\", "PMAPC99"),
        ("pk\x1b^foo\x1b\\\x1b_test_PMAPC_NO_US99\x1b\\", "PMAPC_NO_US99"),
        ("pk_\x1b]0;hi\x07\x1b_test_OSC_APC_BODY99\x1b\\", "OSC_APC_BODY99"),
    ]
    for raw, needle in pocs:
        out_r = redact_secrets(raw)
        out_s = sanitize_for_display(raw)
        assert needle not in out_r, f"R2-H1 redact_secrets leaked {needle!r} for {raw!r} -> {out_r!r}"
        assert REDACTED in out_r, f"R2-H1 redact_secrets missing REDACTED for {raw!r} -> {out_r!r}"
        assert needle not in out_s, f"R2-H1 sanitize_for_display leaked {needle!r} for {raw!r} -> {out_s!r}"

    # Verify mixed multi-family 25k flood stays strictly linear O(N)
    mixed_small = "\x1b]\x1bP\x1bX\x1b^" * 1_250
    mixed_large = "\x1b]\x1bP\x1bX\x1b^" * 6_250
    t0 = time.perf_counter()
    redact_secrets(mixed_small)
    t_small = time.perf_counter() - t0
    t1 = time.perf_counter()
    redact_secrets(mixed_large)
    t_large = time.perf_counter() - t1
    assert t_large < 0.50, f"Mixed 25k flood exceeded 500ms: {t_large * 1000.0:.1f}ms"
    assert (t_large / max(t_small, 0.002)) < 12.0


def test_all_stripped_views_ansi_c1_bare_esc_apc_nf_2byte_and_percent() -> None:
    pocs: list[tuple[str, str]] = [
        # bare \x1b + CSI
        ("s\x1bk\x1b[0m_test_CSI_BARE", "CSI_BARE"),
        # bare \x1b + terminated OSC / DCS / SOS / PM / APC
        ("err \x1b]0;s\x1bk\x1b[0m_test_IN_OSC\x07", "IN_OSC"),
        ("s\x1bk\x1b]0;title\x07_test_AROUND_OSC", "AROUND_OSC"),
        ("s\x1bk\x1bPbody\x1b\\_test_AROUND_DCS", "AROUND_DCS"),
        ("s\x1bk\x1bXbody\x1b\\_test_AROUND_SOS", "AROUND_SOS"),
        ("s\x1bk\x1b^body\x1b\\_test_AROUND_PM", "AROUND_PM"),
        ("s\x1bk\x1b_body\x1b\\_test_AROUND_APC", "AROUND_APC"),
        # \x1b_ + ST (preserving '_' inside credential!)
        ("sk\x1b_test_APC_ST_99\x1b\\", "APC_ST_99"),
        # CSI/nF + \x1b_ + ST
        ("sk\x1b[0m\x1b_test_CSI_APC_99\x1b\\", "CSI_APC_99"),
        ("sk\x1b(B\x1b_test_NF_APC_99\x1b\\", "NF_APC_99"),
        # \x1b= + \x1bk + OSC
        ("s\x1b=\x1bk\x1b]0;noise\x07_test_EQ_K_OSC", "EQ_K_OSC"),
        ("s\x1bk\x1b=\x1b]0;noise\x07_test_K_EQ_OSC", "K_EQ_OSC"),
        # 8-bit C1 CSI / OSC / DCS / ST
        ("key=\x9b31msk\x9b0m_test_C1_CSI", "C1_CSI"),
        ("msg \x9d0;pk_test_C1_OSC\x9c tail", "C1_OSC"),
        ("msg \x90sk_\x1b[0mtest_C1_DCS\x9c tail", "C1_DCS"),
        # percent-encoded ANSI + credential
        ("sk%1b%5b0m_test_PCT_CSI", "PCT_CSI"),
        # combined prefix-gluing + mid-token splice
        ("foo\x1b[31msk_\x1b[0mtest_GLUED99", "GLUED99"),
    ]
    for raw, needle in pocs:
        out_r = redact_secrets(raw)
        out_s = sanitize_for_display(raw)
        assert needle not in out_r, f"Leaked {needle!r} in redact_secrets({raw!r}) -> {out_r!r}"
        assert REDACTED in out_r, f"Missing REDACTED in redact_secrets({raw!r}) -> {out_r!r}"
        assert needle not in out_s, f"Leaked {needle!r} in sanitize_for_display({raw!r}) -> {out_s!r}"

    # Zero false positives on benign identifiers and masked keys
    for benign in ("task_live_1", "orders_live_1", "inv_orders_live_1", "pk_test_****"):
        assert redact_secrets(benign) == benign
        assert sanitize_for_display(benign) == benign


def test_quote_nesting_strict_contractions_possessives_and_odd_backslash_runs() -> None:
    # Symmetric quote-nesting stack
    nested_dq = '{"note":"5\'"} WWW-Authenticate: Basic realm="Paymos"'
    nested_sq = "msg='5\"' WWW-Authenticate: Basic realm='Paymos'"
    assert redact_secrets(nested_dq) == nested_dq
    assert redact_secrets(nested_sq) == nested_sq

    # Strict English contractions (s|t|m|d|re|ve|ll + I'm/d/ve/ll + o'clock) & plural possessive
    for safe_prose in (
        "Don't fail: Basic realm='Paymos'",
        "It's fine: Basic realm='Paymos'",
        "We're ready: Basic realm='Paymos'",
        "You've seen: Basic realm='Paymos'",
        "They'll retry: Basic realm='Paymos'",
        "She'd retry: Basic realm='Paymos'",
        "I'm ready: Basic realm='Paymos'",
        "I'd retry: Basic realm='Paymos'",
        "I've retried: Basic realm='Paymos'",
        "I'll retry: Basic realm='Paymos'",
        "At 5 o'clock: Basic realm='Paymos'",
        "users' header: Basic realm=\"Paymos\"",
    ):
        assert redact_secrets(safe_prose) == safe_prose

    # Single-letter non-contraction prefixes & unclosed quote attacks MUST redact
    for attack in (
        "E'Auth: Basic realm='x'",
        "E's Basic realm='x'",
        "N't Basic realm='x'",
        "I's Basic realm='x'",
        "o's Basic realm='x'",
        "b'Basic realm='",
        "rb's Basic realm='x'",
        'msg="a\'Basic realm=\'"',
        '{"Auth":"Basic realm="}',
        '{"note":"5\'"} {"Auth":"Basic realm="}',
    ):
        out = redact_secrets(attack)
        assert REDACTED in out, f"Expected redaction for {attack!r}, got {out!r}"

    # Odd backslash runs >= 3 (1x, 2x, 3x JSON-escaped challenges + Windows paths)
    for escaped in (
        r'{"h":"Basic realm=\"Paymos\""}',
        r'{"h":"Basic realm=\\\"Paymos\\\""}',
        r'{"h":"Basic realm=\\\\\\\"Paymos\\\\\\\""}',
        r'path=\"C:\\\\\" Basic realm=\"Paymos\"',
        r'path=\\\"C:\\\\\\\\\\\" Basic realm=\\\"Paymos\\\"',
    ):
        assert redact_secrets(escaped) == escaped

    # Raw-only newline reset vs decoded \n escape
    raw_nl = 'msg="unclosed\nWWW-Authenticate: Basic realm="Paymos"'
    assert redact_secrets(raw_nl) == raw_nl
    escaped_nl = 'msg="unclosed\\nBasic realm="ok"'
    assert REDACTED in redact_secrets(escaped_nl)


def test_rfc9110_tchar_guard_explicit_secrets_bare_prefixes_and_truncate() -> None:
    assert redact_secrets("Basic realm=Paymos") == "Basic realm=Paymos"
    assert redact_secrets(f"{_synth_bearer()} error=invalid_token") == f"{_synth_bearer()} error=invalid_token"
    assert REDACTED in redact_secrets("Basic realm=user:pass")
    assert REDACTED in redact_secrets("Basic realm=abc/def")
    assert REDACTED in redact_secrets("HMAC-SHA256 realm=Paymos")
    assert REDACTED in redact_secrets("Token realm=Paymos")

    # Aho-Corasick explicit secrets with \r\n / \r / \n / 1-space / 2-space
    secret = "custom-multiline\r\nsecret-val-99"
    for rendered in (
        "log: custom-multiline\r\nsecret-val-99",
        "log: custom-multiline\nsecret-val-99",
        "log: custom-multiline\rsecret-val-99",
        "log: custom-multiline secret-val-99",
        "log: custom-multiline  secret-val-99",
    ):
        out = redact_secrets(rendered, secrets=(secret,))
        assert "secret-val-99" not in out
        assert REDACTED in out

    # len >= 3 bare pk_/rk_/sk_/rs_
    for bare in ("pk_", "rk_", "sk_", "rs_"):
        assert contains_anchored_secret_prefix(bare) is True
    assert contains_anchored_secret_prefix("pk") is False
    assert contains_anchored_secret_prefix("inv_orders_live_1") is False

    # Hardened redact_and_truncate (ellipsis sanitization + post-concat fail-closed)
    out1 = redact_and_truncate("Payment failed for order 1234567890", 24, ellipsis="sk_test_ELLIPSIS99")
    assert len(out1) <= 24
    assert "ELLIPSIS99" not in out1
    assert "sk_test_" not in out1

    out2 = redact_and_truncate("sk_testabcdefg", 16, ellipsis="_LEAK99")
    assert len(out2) <= 16
    assert "sk_test_LEAK99" not in out2

    live_secret = _synth_sk_live("xyz12345")
    out3 = redact_and_truncate(f"err {live_secret} tail", 10)
    assert len(out3) <= 10
    assert "xyz12345" not in out3
    assert "[RED" not in out3 or out3 == REDACTED

    # >6-pass nested percent encoding fails closed
    deep = "%61"
    for _ in range(6):
        deep = deep.replace("%", "%25")
    assert redact_secrets(f"prefix {deep}") == REDACTED


def test_problem_details_drf_response_parser_type_allowlist_and_sanitized_repr() -> None:
    assert mask_key("pk_test_abcdef123456") == "pk_test_****"
    assert mask_key("whsec_abcdef") == "whsec_****"

    assert is_valid_type_uri("about:blank") is True
    assert is_valid_type_uri("https://paymos.io/docs/errors/codes#invalid_signature") is True
    assert is_valid_type_uri("http://paymos.io/docs/errors/codes") is False
    assert is_valid_type_uri("javascript:alert(1)") is False
    assert is_valid_type_uri("https://evil.example/errors#x") is False

    secret = "whsec_problem_secret_99"
    prob = build_problem_details(
        400,
        "validation_failed",
        f"Invalid secret {secret}",
        field="signature",
        errors=(FieldError(code="field_required", field="address", message=f"Bad {secret}"),),
        secrets=(secret,),
    )
    assert isinstance(prob, ProblemDetails)
    assert secret not in prob.detail
    assert secret not in repr(prob)
    assert secret not in str(prob)
    (first_err,) = prob.errors
    assert secret not in first_err.message
    assert secret not in repr(first_err)

    resp = problem_response(prob, extra_headers={"Allow": "POST", "Authorization": "secret"})
    assert isinstance(resp, PaymosProblemResponse)
    resp.render()
    assert resp.status_code == 400
    assert resp["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert resp["X-Content-Type-Options"] == "nosniff"
    assert resp["Cache-Control"] == "no-store"
    assert resp["Allow"] == "POST"
    assert "Authorization" not in resp
    body_text = resp.content.decode("utf-8")
    assert secret not in body_text
    assert json.loads(body_text)["code"] == "validation_failed"

    # Duplicate keys, excess depth, NaN, bad type rejected by parse_problem_details
    assert parse_problem_details('{"status":400,"code":"a","code":"b"}', expected_status=400) is None
    assert parse_problem_details('{"status":400,"detail":"ok","n":NaN}', expected_status=400) is None
    assert parse_problem_details('{"type":"http://evil.com","status":400,"detail":"ok"}', expected_status=400) is None
    deep_json = '{"status":400,"detail":"ok","x":' + ("[" * 40) + "1" + ("]" * 40) + "}"
    assert parse_problem_details(deep_json, expected_status=400) is None

    fallback = parse_problem_details_or_fallback(502, f"<html>upstream {secret}</html>", secrets=(secret,))
    assert fallback.status == 502
    assert secret not in fallback.detail


def test_m3_problem_details_rejects_json_escaped_lone_surrogates() -> None:
    for bad_json in (
        '{"status":400,"detail":"bad \\ud800 text","code":"validation"}',
        '{"status":400,"detail":"bad \\udc00 text","code":"validation"}',
        '{"status":400,"detail":"ok","code":"validation","\\ud800":"v"}',
        '{"status":400,"detail":"ok","code":"validation","extra":{"nested":["\\udc00"]}}',
    ):
        assert parse_problem_details(bad_json, expected_status=400) is None
        fb = parse_problem_details_or_fallback(400, bad_json)
        assert fb.status == 400
        assert fb.detail == "Paymos API returned HTTP 400 (Bad Request)."


def test_l1_problem_response_strips_case_insensitive_headers_immediately() -> None:
    resp = PaymosProblemResponse(
        data={"type": "about:blank", "title": "Bad Request", "status": 400, "detail": "Invalid."},
        status=400,
        headers={
            "content-type": "text/html",
            "x-content-type-options": "sniff",
            "cache-control": "public, max-age=3600",
            "Allow": "POST",
        },
    )
    # Verified IMMEDIATELY before .render() is ever called!
    assert resp["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert resp["X-Content-Type-Options"] == "nosniff"
    assert resp["Cache-Control"] == "no-store"
    assert resp["Allow"] == "POST"
