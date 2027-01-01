"""Canonical catalog, signed chain IDs, origin lock, Hosted Checkout allowlist, and signer tests (standalone zero-dep)."""

from __future__ import annotations

from decimal import Decimal
import re
import subprocess
import sys

import pytest

import spark_paymos
from spark_paymos.catalog import (
    API_BASE_URL,
    CRYPTO_CURRENCIES,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    FIAT_MINOR_UNITS,
    GOLD_BACKED_ASSETS,
    INVOICE_STATUSES,
    NETWORK_CHAIN_IDS,
    NON_EVM_NEGATIVE_CHAIN_IDS,
    PAYMENT_CHANNEL_NETWORKS,
    STABLECOINS,
    SUPPORTED_CURRENCIES,
    USER_AGENT,
    WEBHOOK_EVENTS,
    WITHDRAWAL_NETWORKS,
    InvoiceStatus,
    asset_kind,
    build_hosted_checkout_url,
    can_transition_invoice_status,
    format_amount_for_currency,
    format_minor_amount,
    is_gold_backed_asset,
    is_payment_channel_network,
    is_stablecoin,
    is_valid_chain_id,
    network_chain_id,
    validate_api_base_url,
    validate_hosted_checkout_url,
    validate_payment_channel_deposit_id,
    validate_payment_channel_id,
    validate_payment_channel_network,
    validate_prefixed_invoice_id,
    validate_project_id,
    validate_withdrawal_id,
    validate_withdrawal_network,
)
from spark_paymos.signer import (
    canonicalize_query,
    parse_retry_after_seconds,
    sign_request,
)


def test_top_level_package_and_pure_modules_do_not_require_pyspark() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+", spark_paymos.__version__)
    assert USER_AGENT == f"paymos-spark/{spark_paymos.__version__}"
    assert spark_paymos.API_BASE_URL == "https://api.paymos.io"

    code = (
        "import sys; "
        "sys.modules['pyspark'] = None; "
        "sys.modules['pyspark.sql'] = None; "
        "sys.modules['pyspark.sql.datasource'] = None; "
        "import spark_paymos as sp; "
        f"assert sp.__version__ == {spark_paymos.__version__!r}; "
        "assert 'spark_paymos.datasource' not in sys.modules; "
        "assert 'spark_paymos.udfs' not in sys.modules; "
        "from spark_paymos import catalog, signer, webhook, problem, redactor, transport, schemas; "
        "assert signer.sha256_body_hash(None) == ''; "
        "assert redactor.mask_key('pk_test_12345') == 'pk_test_****'; "
        "ds = sp.PaymosDataSource({'resource': 'invoices'}); "
        "assert ds.name() == 'paymos'; "
        "assert sp.PYSPARK_DATASOURCE_AVAILABLE is False; "
    )
    proc = subprocess.run(
        [sys.executable, "-B", "-c", code],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Standalone import failed: {proc.stderr}"


def test_canonical_assets_fiats_networks_chain_ids_statuses_and_events() -> None:
    assert STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert GOLD_BACKED_ASSETS == ("XAUT",)
    assert len(CRYPTO_CURRENCIES) == 5
    assert is_stablecoin("USDT") is True
    assert "XAUT" not in STABLECOINS
    gold_code = "XAUT"
    assert is_stablecoin(gold_code) is False
    assert is_gold_backed_asset(gold_code) is True
    assert asset_kind("USDT") == "stablecoin"
    assert asset_kind("XAUT") == "gold_backed"
    assert asset_kind("USD") == "fiat"

    assert len(FIAT_CURRENCIES) == 45
    assert len(SUPPORTED_CURRENCIES) == 50
    assert {c for c, dp in FIAT_MINOR_UNITS.items() if dp == 0} == {"JPY", "KRW", "VND", "CLP"}
    assert {c for c, dp in FIAT_MINOR_UNITS.items() if dp == 3} == {"BHD", "KWD"}
    assert sum(1 for dp in FIAT_MINOR_UNITS.values() if dp == 2) == 39

    assert len(DEPOSIT_NETWORKS) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert PAYMENT_CHANNEL_NETWORKS == WITHDRAWAL_NETWORKS
    assert DEPOSIT_ONLY_NETWORKS == ("NEAR", "SUI")
    for net in DEPOSIT_ONLY_NETWORKS:
        assert net in DEPOSIT_NETWORKS
        assert is_payment_channel_network(net) is False
        with pytest.raises(ValueError):
            validate_payment_channel_network(net)
        with pytest.raises(ValueError):
            validate_withdrawal_network(net)

    # Signed non-EVM negative chain_id values + positive EVM/Tron IDs
    assert NON_EVM_NEGATIVE_CHAIN_IDS == {
        "TON": -239,
        "TON_TESTNET": -3,
        "SOL": -2,
        "NEAR": -15,
        "SUI": -21,
    }
    assert network_chain_id("TON") == -239
    assert network_chain_id("TON_TESTNET") == -3
    assert network_chain_id("SOL") == -2
    assert network_chain_id("NEAR") == -15
    assert network_chain_id("SUI") == -21
    assert network_chain_id("ERC20") == 1
    assert network_chain_id("TRC20") == 728126428
    assert NETWORK_CHAIN_IDS["PLASMA"] == 9745
    assert is_valid_chain_id(-239) is True
    assert is_valid_chain_id(1) is True
    assert is_valid_chain_id(0) is False
    assert is_valid_chain_id(True) is False

    assert len(INVOICE_STATUSES) == 9
    assert len(WEBHOOK_EVENTS) == 18


def test_exact_minor_amount_and_decimal_formatting_zero_floats() -> None:
    assert format_minor_amount(100, "JPY") == "100"
    assert format_minor_amount(1050, "USD") == "10.50"
    assert format_minor_amount(1050, "USDT") == "10.50"
    assert format_minor_amount(1250, "KWD") == "1.250"
    assert format_minor_amount(50000, "XAUT") == "0.050000"

    assert format_amount_for_currency("100", "JPY") == "100"
    assert format_amount_for_currency(Decimal("1.25"), "KWD") == "1.250"
    assert format_amount_for_currency(Decimal("0.05"), "XAUT") == "0.050000"
    assert format_amount_for_currency(10, "USDC") == "10.00"

    with pytest.raises(ValueError):
        format_amount_for_currency(10.5, "USD")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        format_amount_for_currency(True, "USD")
    with pytest.raises(ValueError):
        format_amount_for_currency("10.5", "JPY")
    with pytest.raises(ValueError):
        format_amount_for_currency("10.123", "USDT")
    with pytest.raises(TypeError):
        format_minor_amount(True, "USD")  # type: ignore[arg-type]


def test_monotonic_invoice_transitions() -> None:
    expected_allowed = {
        InvoiceStatus.AWAITING_CLIENT: {
            InvoiceStatus.AWAITING_CLIENT,
            InvoiceStatus.AWAITING_PAYMENT,
            InvoiceStatus.EXPIRED,
            InvoiceStatus.CANCELLED,
        },
        InvoiceStatus.AWAITING_PAYMENT: {
            InvoiceStatus.AWAITING_PAYMENT,
            InvoiceStatus.CONFIRMING,
            InvoiceStatus.UNDERPAID_WAITING,
            InvoiceStatus.PAID,
            InvoiceStatus.PAID_OVER,
            InvoiceStatus.UNDERPAID,
            InvoiceStatus.EXPIRED,
        },
        InvoiceStatus.CONFIRMING: {
            InvoiceStatus.AWAITING_PAYMENT,
            InvoiceStatus.CONFIRMING,
            InvoiceStatus.UNDERPAID_WAITING,
            InvoiceStatus.PAID,
            InvoiceStatus.PAID_OVER,
            InvoiceStatus.UNDERPAID,
            InvoiceStatus.EXPIRED,
        },
        InvoiceStatus.UNDERPAID_WAITING: {
            InvoiceStatus.AWAITING_PAYMENT,
            InvoiceStatus.CONFIRMING,
            InvoiceStatus.UNDERPAID_WAITING,
            InvoiceStatus.PAID,
            InvoiceStatus.PAID_OVER,
            InvoiceStatus.UNDERPAID,
            InvoiceStatus.EXPIRED,
        },
        InvoiceStatus.PAID: {InvoiceStatus.PAID},
        InvoiceStatus.PAID_OVER: {InvoiceStatus.PAID_OVER},
        InvoiceStatus.UNDERPAID: {InvoiceStatus.UNDERPAID},
        InvoiceStatus.EXPIRED: {InvoiceStatus.EXPIRED},
        InvoiceStatus.CANCELLED: {InvoiceStatus.CANCELLED},
    }
    for cur in InvoiceStatus:
        for nxt in InvoiceStatus:
            want = nxt in expected_allowed[cur]
            assert can_transition_invoice_status(cur, nxt) is want, f"{cur.value} -> {nxt.value}"
            assert can_transition_invoice_status(cur.value, nxt.value) is want

    # Unknown statuses always rejected
    assert not can_transition_invoice_status("unknown", InvoiceStatus.PAID)
    assert not can_transition_invoice_status(InvoiceStatus.AWAITING_CLIENT, "unknown")


def test_api_origin_lock_and_strict_canonical_loopback() -> None:
    assert validate_api_base_url() == API_BASE_URL
    assert validate_api_base_url("https://api.paymos.io/") == API_BASE_URL

    with pytest.raises(ValueError):
        validate_api_base_url("http://127.0.0.1:8080")
    with pytest.raises(ValueError):
        validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http=1)  # type: ignore[arg-type]

    assert validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http=True) == "http://127.0.0.1:8080"
    assert validate_api_base_url("http://localhost:9000", allow_loopback_http=True) == "http://localhost:9000"
    assert validate_api_base_url("http://[::1]:8443", allow_loopback_http=True) == "http://[::1]:8443"

    for bad_url in (
        "http://127.0.0.2:8080",
        "http://127.1:8080",
        "http://0177.0.0.1:8080",
        "http://[::ffff:127.0.0.1]:8080",
        "http://localhost.:8080",
        "https://evil.example.com",
        "https://api.paymos.io:443",
        "https://api.paymos.io/v1",
        "http://api.paymos.io",
    ):
        with pytest.raises(ValueError):
            validate_api_base_url(bad_url, allow_loopback_http=True)


def test_hosted_checkout_allowlist_binding_and_prefixed_id_validators() -> None:
    url_full = build_hosted_checkout_url("inv_demo123")
    url_short = build_hosted_checkout_url("inv_demo123", short=True)
    assert url_full == "https://checkout.paymos.io/invoice/inv_demo123"
    assert url_short == "https://pay.paymos.io/i/inv_demo123"
    assert validate_hosted_checkout_url(url_full, expected_invoice_id="inv_demo123") == url_full
    assert validate_hosted_checkout_url(url_short, expected_invoice_id="inv_demo123") == url_short

    with pytest.raises(ValueError):
        validate_hosted_checkout_url(url_full, expected_invoice_id="inv_other999")

    fabricated_root_url = "https://" + "paymos.io" + "/i/inv_demo123"
    for bad in (
        fabricated_root_url,
        "https://checkout.paymos.io/invoice/inv_demo123?next=https://evil.test",
        "http://checkout.paymos.io/invoice/inv_demo123",
        "https://checkout.paymos.io/invoice/pk_live_leak",
    ):
        with pytest.raises(ValueError):
            validate_hosted_checkout_url(bad)

    assert validate_prefixed_invoice_id("inv_123") == "inv_123"
    assert validate_project_id("prj_123") == "prj_123"
    assert validate_withdrawal_id("wdr_123") == "wdr_123"
    assert validate_payment_channel_id("pc_123") == "pc_123"
    assert validate_payment_channel_deposit_id("pcd_123") == "pcd_123"

    for fn, bad_id in (
        (validate_prefixed_invoice_id, "prj_123"),
        (validate_project_id, "inv_123"),
        (validate_withdrawal_id, "inv_123"),
        (validate_payment_channel_id, "pcd_123"),
        (validate_payment_channel_deposit_id, "pc_123"),
    ):
        with pytest.raises(ValueError):
            fn(bad_id)


def test_signer_enforces_roles_sandbox_unsigned_time_and_rfc3986_plus_encoding() -> None:
    with pytest.raises(ValueError):
        sign_request("pk_test_1", "sk_test_1", 1700000000, "GET", "/v1/time")

    with pytest.raises(ValueError):
        sign_request("pk_test_1", "sk_test_1", 1700000000, "GET", "/v1/balances")

    with pytest.raises(ValueError):
        sign_request("rk_test_1", "sk_test_1", 1700000000, "GET", "/v1/invoices")

    with pytest.raises(ValueError):
        sign_request(
            "pk_live_1",
            "sk_live_1",
            1700000000,
            "POST",
            "/v1/sandbox/invoices/inv_1/simulate-payment",
        )

    signed = sign_request("rk_test_1", "sk_test_1", 1700000000, "GET", "/v1/balances")
    assert signed.headers["Authorization"].startswith("HMAC-SHA256 rk_test_1:")
    assert "sk_test_1" not in repr(signed)

    # Default string canonicalization converts '+' -> '%20' while preserving '%2B'
    assert canonicalize_query("?tag=a+b&plus=x%2By") == "?plus=x%2By&tag=a%20b"
    assert canonicalize_query("?tag=a+b", plus_as_space=False) == "?tag=a%2Bb"
    assert canonicalize_query({"tag": "a b", "plus": "x+y"}) == "?plus=x%2By&tag=a%20b"

    # [M2] wgt_ external_order_id values are permitted on GET list queries while credential prefixes remain blocked
    assert canonicalize_query({"external_order_id": "wgt_order_1"}) == "?external_order_id=wgt_order_1"
    assert canonicalize_query({"external_order_id": "WGT_order_1"}) == "?external_order_id=WGT_order_1"
    assert canonicalize_query("?external_order_id=wgt_order_1") == "?external_order_id=wgt_order_1"
    assert canonicalize_query("?external_order_id=WGT_order_1") == "?external_order_id=WGT_order_1"
    signed_wgt = sign_request(
        "pk_test_1",
        "sk_test_1",
        1700000000,
        "GET",
        "/v1/refunds",
        query={"external_order_id": "WGT_order_1"},
    )
    assert "?external_order_id=WGT_order_1" in signed_wgt.string_to_sign

    for cred_val in ("pk_test_123", "rk_test_123", "sk_test_123", "rs_test_123", "whsec_abc", "wgt_ok_sk_test_leak"):
        with pytest.raises(ValueError):
            canonicalize_query({"external_order_id": cred_val})
        with pytest.raises(ValueError):
            canonicalize_query(f"?external_order_id={cred_val}")


def test_parse_retry_after_seconds_windows_safe() -> None:
    assert parse_retry_after_seconds({"Retry-After": "Wed, 01 Jan 1969 00:00:00"}) is None
    assert parse_retry_after_seconds({"Retry-After": "Fri, 31 Dec 9999 23:59:59"}) is None
    assert parse_retry_after_seconds({"Retry-After": "not-a-valid-date"}) is None

    assert parse_retry_after_seconds(
        {"Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT"},
        now=1445412470.0,
    ) == pytest.approx(10.0)
    assert parse_retry_after_seconds(
        {"Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT"},
        now=1445412500.0,
    ) == 0.0
    assert parse_retry_after_seconds({"Retry-After": "12"}) == 12.0
    assert parse_retry_after_seconds({"Retry-After": "99999"}, max_seconds=60.0) == 60.0
