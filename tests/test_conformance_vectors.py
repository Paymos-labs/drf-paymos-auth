"""Full 20/20 Paymos SDK conformance vector tests pinned against tests/fixtures/contract.json."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from drf_paymos_auth import (
    API_BASE_URL,
    AUTHORIZATION_HEADER,
    HTTP_ERROR_CATEGORIES,
    REQUEST_TIMESTAMP_HEADER,
    is_valid_checkout_url,
    parse_problem_details,
    parse_webhook_event,
    sha256_body_hash,
    sign_request,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
)

CONTRACT_PATH = Path(__file__).resolve().parent / "fixtures" / "contract.json"
EXPECTED_CONTRACT_SHA256 = "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975"


def _load_contract() -> dict[str, Any]:
    raw = CONTRACT_PATH.read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_CONTRACT_SHA256
    return json.loads(raw.decode("utf-8"))


def test_contract_metadata_and_signing_vectors() -> None:
    contract = _load_contract()
    assert contract["base_url"] == API_BASE_URL == "https://api.paymos.io"
    assert contract["request_signing"]["timestamp_header"] == REQUEST_TIMESTAMP_HEADER

    # 1. POST with JSON body
    post_vec = contract["vectors"]["post_signing"]
    signed_post = sign_request(
        post_vec["api_key"],
        post_vec["api_secret"],
        post_vec["timestamp"],
        post_vec["method"],
        post_vec["path"],
        post_vec["query"],
        post_vec["body"],
    )
    assert signed_post.body_hash == post_vec["body_sha256"]
    assert signed_post.signature == post_vec["signature"]
    assert signed_post.signature == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed_post.authorization == post_vec["authorization"]
    assert signed_post.headers[AUTHORIZATION_HEADER] == post_vec["authorization"]
    assert signed_post.headers[REQUEST_TIMESTAMP_HEADER] == post_vec["timestamp"]

    # 2. POST with empty body (body_hash MUST be "", never sha256(""))
    empty_vec = contract["vectors"]["post_empty_body_signing"]
    assert sha256_body_hash("") == ""
    assert sha256_body_hash(b"") == ""
    assert sha256_body_hash(None) == ""
    signed_empty = sign_request(
        empty_vec["api_key"],
        empty_vec["api_secret"],
        empty_vec["timestamp"],
        empty_vec["method"],
        empty_vec["path"],
        empty_vec["query"],
        empty_vec["body"],
    )
    assert signed_empty.body_hash == ""
    assert signed_empty.signature == empty_vec["signature"]
    assert signed_empty.signature == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert signed_empty.authorization == empty_vec["authorization"]

    # 3. GET with sorted RFC 3986 query parameters (both raw string and mapping input)
    get_vec = contract["vectors"]["get_query_signing"]
    signed_get_str = sign_request(
        get_vec["api_key"],
        get_vec["api_secret"],
        get_vec["timestamp"],
        get_vec["method"],
        get_vec["path"],
        get_vec["query"],
        get_vec["body"],
    )
    assert signed_get_str.signature == get_vec["signature"]
    assert signed_get_str.signature == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="

    signed_get_map = sign_request(
        get_vec["api_key"],
        get_vec["api_secret"],
        get_vec["timestamp"],
        get_vec["method"],
        get_vec["path"],
        {
            "status": ["paid_over", "paid"],
            "project_id": "prj/a",
            "limit": 50,
        },
        None,
    )
    assert signed_get_map.signature == get_vec["signature"]


def test_webhook_vector_and_all_16_ton_webhook_vectors() -> None:
    contract = _load_contract()

    # 4. Canonical multi-v1 webhook vector
    wh = contract["vectors"]["webhook"]
    assert wh["signature"] == "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    detailed = verify_webhook_signature_detailed(
        wh["raw_body"],
        wh["header"],
        wh["secret"],
        tolerance_seconds=wh["tolerance_seconds"],
        now_seconds=wh["now"],
    )
    assert detailed.valid is True
    assert detailed.matched_index == 1
    assert detailed.matched_secret_index == 0
    assert detailed.signature_count == 2
    assert detailed.skew_seconds == 0

    event = parse_webhook_event(
        wh["raw_body"],
        wh["header"],
        wh["secret"],
        tolerance_seconds=wh["tolerance_seconds"],
        now_seconds=wh["now"],
        require_known_event_type=True,
    )
    assert event.event_id == "evt_123"
    assert event.event_type == "invoice.paid"
    assert event.version == 1
    assert event.occurred_at == 1700000000
    assert event.data["invoice_id"] == "inv_123"

    # 5..20. All 16 TON webhook conformance vectors (raw, friendly, v1, v2)
    ton = contract["vectors"]["ton_webhooks"]
    ton_vectors = ton["vectors"]
    assert len(ton_vectors) == 16
    for vec in ton_vectors:
        assert verify_webhook_signature(
            vec["raw_body"],
            vec["header"],
            ton["secret"],
            tolerance_seconds=300,
            now_seconds=ton["now"],
        )
        parsed_event = parse_webhook_event(
            vec["raw_body"],
            vec["header"],
            ton["secret"],
            tolerance_seconds=300,
            now_seconds=ton["now"],
            require_known_event_type=True,
        )
        assert parsed_event.event_id == vec["event_id"]
        assert parsed_event.event_type == vec["event_type"]
        assert parsed_event.version == vec["version"]
        for expectation in vec["expect"]:
            node: Any = parsed_event.data
            for key in expectation["path"]:
                node = node[key]
            assert node == expectation["value"], f"Mismatch in {vec['name']} at {expectation['path']}"


def test_contract_problem_details_errors_and_invoice_checkout_urls() -> None:
    contract = _load_contract()

    # HTTP error category map parity
    for status_str, category in contract["errors"].items():
        assert HTTP_ERROR_CATEGORIES[int(status_str)] == category

    # ProblemDetails flat + multi vectors
    pd_vecs = contract["vectors"]["problem_details"]
    flat = parse_problem_details(json.dumps(pd_vecs["flat"]), expected_status=409)
    assert flat is not None
    assert flat.type == "about:blank"
    assert flat.status == 409
    assert flat.code == "conflict"
    assert flat.field == "client_request_id"
    assert flat.errors == ()

    multi = parse_problem_details(json.dumps(pd_vecs["multi"]), expected_status=400)
    assert multi is not None
    assert multi.type == "about:blank"
    assert multi.status == 400
    assert multi.code == "validation_failed"
    assert multi.field is None
    assert len(multi.errors) == 1
    (field_err,) = multi.errors
    assert field_err.code == "field_required"
    assert field_err.field == "address"
    assert field_err.message == "Required."

    # Invoice payment_url allowlist check
    inv_vecs = contract["vectors"]["invoices"]
    for key in ("create_single_product", "create_multi_product", "legacy_without_products", "null_products"):
        payment_url = inv_vecs[key]["response"]["payment_url"]
        assert is_valid_checkout_url(payment_url) is True
