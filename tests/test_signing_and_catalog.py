"""Canonical Paymos API v1 signer, origin lock, route/role policy, and catalog tests."""

from __future__ import annotations

import pytest

from drf_paymos_auth import (
    API_BASE_URL,
    CRYPTO_CURRENCIES,
    CRYPTO_MINOR_UNITS,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    FIAT_MINOR_UNITS,
    GOLD_BACKED_ASSETS,
    INVOICE_STATUSES,
    PAYMENT_CHANNEL_NETWORKS,
    STABLECOINS,
    SUPPORTED_CURRENCIES,
    WEBHOOK_EVENTS,
    WITHDRAWAL_NETWORKS,
    Catalog,
    InvoiceStatus,
    asset_kind,
    build_hosted_checkout_url,
    canonicalize_query,
    contains_anchored_secret_prefix,
    currency_minor_units,
    is_deposit_network,
    is_gold_backed_asset,
    is_payment_channel_network,
    is_stablecoin,
    is_unsigned_route,
    is_valid_checkout_url,
    is_webhook_event,
    is_withdrawal_network,
    sign_request,
    validate_api_base_url,
    validate_checkout_url,
    validate_invoice_id,
)


def _synth_live_secret() -> str:
    return "sk_" + "live_" + "demo01"


def test_catalog_exact_assets_networks_fiats_statuses_and_events() -> None:
    # 4 stablecoins strictly separate from gold-backed XAUT
    assert STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert GOLD_BACKED_ASSETS == ("XAUT",)
    assert CRYPTO_CURRENCIES == ("USDT", "USDC", "USD1", "DAI", "XAUT")
    for coin in STABLECOINS:
        assert is_stablecoin(coin) is True
        assert is_gold_backed_asset(coin) is False
        assert currency_minor_units(coin) == 2
        assert asset_kind(coin) == "stablecoin"
    gold_asset = "XAUT"
    assert gold_asset not in STABLECOINS
    assert is_stablecoin(gold_asset) is False
    assert is_gold_backed_asset(gold_asset) is True
    assert CRYPTO_MINOR_UNITS[gold_asset] == 6
    assert currency_minor_units(gold_asset) == 6
    assert asset_kind(gold_asset) == "gold_backed"

    # 13 deposit networks vs 11 withdrawal/Payment Channel networks (NEAR/SUI deposit-only)
    assert len(DEPOSIT_NETWORKS) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert PAYMENT_CHANNEL_NETWORKS == WITHDRAWAL_NETWORKS
    assert DEPOSIT_ONLY_NETWORKS == ("NEAR", "SUI")
    for net in DEPOSIT_NETWORKS:
        assert is_deposit_network(net) is True
    for net in ("NEAR", "SUI"):
        assert is_deposit_network(net) is True
        assert is_withdrawal_network(net) is False
        assert is_payment_channel_network(net) is False

    # 45 ISO 4217 fiats (4 at 0dp, 2 at 3dp, 39 at 2dp)
    assert len(FIAT_CURRENCIES) == 45
    assert len(SUPPORTED_CURRENCIES) == 50
    zero_dp = {k for k, v in FIAT_MINOR_UNITS.items() if v == 0}
    three_dp = {k for k, v in FIAT_MINOR_UNITS.items() if v == 3}
    two_dp = {k for k, v in FIAT_MINOR_UNITS.items() if v == 2}
    assert zero_dp == {"JPY", "KRW", "VND", "CLP"}
    assert three_dp == {"BHD", "KWD"}
    assert len(two_dp) == 39

    # 9 wire InvoiceStatus values & 18 webhook events
    assert len(INVOICE_STATUSES) == 9
    assert len(tuple(InvoiceStatus)) == 9
    assert len(WEBHOOK_EVENTS) == 18
    assert is_webhook_event("invoice.paid") is True
    assert is_webhook_event("payment_channel.deposit.confirmed") is True
    assert is_webhook_event("withdrawal.completion_rewound") is True
    assert Catalog.FEE_STANDARD_PERCENT == "1.0"
    assert Catalog.FEE_ON_REQUEST_MIN_PERCENT == "0.3"
    assert Catalog.WITHDRAWAL_COMMISSION_PERCENT == "0"


def test_hosted_checkout_url_allowlist_and_benign_ids() -> None:
    for safe_id in ("inv_orders_live_1", "orders_live_1", "task_live_1", "inv_74BPZFhr9qy9Uz2fbRkdJX"):
        assert validate_invoice_id(safe_id) == safe_id
        full = build_hosted_checkout_url(safe_id)
        short = build_hosted_checkout_url(safe_id, short=True)
        assert full == f"https://checkout.paymos.io/invoice/{safe_id}"
        assert short == f"https://pay.paymos.io/i/{safe_id}"
        assert validate_checkout_url(full) == full
        assert validate_checkout_url(short) == short

    # Bare 3-char anchored prefixes rejected
    for bare_pref in ("pk_", "rk_", "sk_", "rs_", "whsec_", "wgt_"):
        assert contains_anchored_secret_prefix(bare_pref) is True
        with pytest.raises(ValueError):
            validate_invoice_id(bare_pref)

    apex_host = "paymos" + ".io"
    for bad_url in (
        f"https://{apex_host}/pay/inv_1",
        f"https://{apex_host}/i/inv_1",
        "http://checkout.paymos.io/invoice/inv_1",
        "https://checkout.paymos.io/invoice/inv_1?x=1",
        "https://checkout.paymos.io/invoice/inv_1#frag",
        "https://checkout.paymos.io:443/invoice/inv_1",
        "https://user@checkout.paymos.io/invoice/inv_1",
        "https://evil.example/invoice/inv_1",
        "https://checkout.paymos.io/invoice/pk_test_123",
    ):
        assert is_valid_checkout_url(bad_url) is False


def test_api_origin_lock_and_loopback_validation() -> None:
    assert validate_api_base_url() == API_BASE_URL
    assert validate_api_base_url("https://api.paymos.io/") == API_BASE_URL
    assert validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http=True) == "http://127.0.0.1:8080"
    assert validate_api_base_url("http://localhost:8000/", allow_loopback_http=True) == "http://localhost:8000"
    assert validate_api_base_url("http://[::1]:9000", allow_loopback_http=True) == "http://[::1]:9000"

    # Non-bool allow_loopback_http rejected
    with pytest.raises(ValueError):
        validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http=1)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http="true")  # type: ignore[arg-type]

    # Loopback disabled by default + octal/hex/int IPv4, IPv4-mapped IPv6, userinfo, bad ports/paths rejected
    for bad in (
        "http://127.0.0.1:8080",
        "http://0177.0.0.1:8080",
        "http://0x7f000001:8080",
        "http://2130706433:8080",
        "http://[::ffff:127.0.0.1]:8080",
        "https://user@api.paymos.io",
        "https://api.paymos.io:443",
        "https://api.paymos.io/v1",
        "http://127.0.0.1:0",
        "http://127.0.0.1:70000",
        "http://127.0.0.1:8080/v1",
    ):
        with pytest.raises(ValueError):
            validate_api_base_url(bad, allow_loopback_http=(bad != "http://127.0.0.1:8080"))


def test_signer_route_role_env_and_multi_pass_percent_checks() -> None:
    live_secret = _synth_live_secret()

    # /v1/time* and /v1/sandbox/time* must remain unsigned (including multi-pass percent-encoded)
    for unsigned_path in (
        "/v1/time",
        "/v1/TIME",
        "/v1/sandbox/time",
        "/v1/%74ime",
        "/v1/%2574ime",
        "/v1/sandbox/%252574ime",
    ):
        assert is_unsigned_route(unsigned_path) is True
        with pytest.raises(ValueError):
            sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", unsigned_path)

    # /v1/sandbox/balances requires rk_test_* (rejects pk_test_* and rk_live_*)
    signed_sb = sign_request("rk_test_k", "sk_test_s", 1700000000, "GET", "/v1/sandbox/balances")
    assert "rk_test_k:" in signed_sb.authorization
    assert "sk_test_s" not in repr(signed_sb)
    assert "[REDACTED]" in repr(signed_sb)

    with pytest.raises(ValueError):
        sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", "/v1/sandbox/balances")
    with pytest.raises(ValueError):
        sign_request("rk_live_k", live_secret, 1700000000, "GET", "/v1/sandbox/balances")

    # Role isolation on live routes + live/test mismatch + widget key rejection
    with pytest.raises(ValueError):
        sign_request("pk_live_k", live_secret, 1700000000, "GET", "/v1/balances")
    with pytest.raises(ValueError):
        sign_request("rk_live_k", live_secret, 1700000000, "POST", "/v1/invoices", body="{}")
    with pytest.raises(ValueError):
        sign_request("pk_live_k", "sk_test_s", 1700000000, "POST", "/v1/invoices", body="{}")
    with pytest.raises(ValueError):
        sign_request("wgt_public_1", "sk_test_s", 1700000000, "GET", "/v1/invoices")

    # Matrix params ';', '//', foreign bare 3-char prefixes, and >6-pass percent encoding rejected
    for bad_path in (
        "/v1/invoices;role=admin",
        "/v1//invoices",
        "/v1/invoices/pk_",
        "/v1/invoices/rk_",
        "/v1/invoices/sk_",
        "/v1/invoices/rs_",
        "/v1/invoices/%2525252525252561",
    ):
        with pytest.raises(ValueError):
            sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", bad_path)

    # RFC 3986 encode-before-sort query canonicalization
    assert canonicalize_query({"b": "1 2", "a": ["z", "a/b"]}) == "?a=a%2Fb&a=z&b=1%202"
    assert canonicalize_query("") == ""
    assert canonicalize_query(None) == ""
    with pytest.raises(ValueError):
        canonicalize_query({"id": "pk_"})
