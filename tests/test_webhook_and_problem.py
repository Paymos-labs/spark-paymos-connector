"""Constant-time webhook verification, environment/monetary validation, and RFC 9457 Problem Details tests."""

from __future__ import annotations

import json

import pytest

from spark_paymos import webhook as webhook_mod
from spark_paymos.problem import (
    FieldError,
    build_problem_details,
    is_safe_problem_code,
    parse_problem_details,
    parse_problem_details_or_fallback,
    problem_response_headers,
    validate_problem_type_uri,
)
from spark_paymos.redactor import REDACTED
from spark_paymos.webhook import (
    WebhookHeaderError,
    WebhookMethodNotAllowedError,
    WebhookPayloadError,
    WebhookPayloadTooLargeError,
    WebhookUnsupportedMediaTypeError,
    WebhookVerificationError,
    build_webhook_signature_header,
    parse_webhook_event,
    verify_http_webhook_request,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
    webhook_error_to_problem,
)

SEC_PRIMARY = "whsec_primary_demo_secret"
SEC_SECONDARY = "whsec_secondary_demo_secret"
NOW = 1_700_000_000


def _sample_body(
    *,
    event_type: str = "invoice.paid",
    status: str = "paid",
    is_test: bool = False,
    environment: str | None = None,
    paid_late_at: int | None = None,
    extra_data: dict | None = None,
) -> bytes:
    data: dict = {
        "invoice_id": "inv_demo_1",
        "status": status,
        "is_test": is_test,
        "amount": "15.50",
        "currency": "USDT",
        "network": "TON",
        "chain_id": -239,
    }
    if paid_late_at is not None:
        data["paid_late_at"] = paid_late_at
    if extra_data:
        data.update(extra_data)
    envelope: dict = {
        "event_id": "evt_demo_1",
        "event_type": event_type,
        "version": 1,
        "occurred_at": NOW,
        "data": data,
    }
    if environment is not None:
        envelope["environment"] = environment
    return json.dumps(envelope, separators=(",", ":")).encode("utf-8")


def test_dummy_timing_key_has_no_whsec_prefix() -> None:
    assert not webhook_mod._DUMMY_TIMING_KEY.startswith(b"whsec_")
    assert b"whsec_" not in webhook_mod._DUMMY_TIMING_KEY


def test_dual_secret_rotation_and_primary_fail_closed() -> None:
    body = _sample_body()
    hdr_primary = build_webhook_signature_header(SEC_PRIMARY, NOW, body)
    hdr_secondary = build_webhook_signature_header(SEC_SECONDARY, NOW, body)

    r1 = verify_webhook_signature(
        body, hdr_primary, SEC_PRIMARY, secondary_webhook_secret=SEC_SECONDARY, now_seconds=NOW
    )
    assert r1.valid is True
    assert r1.matched_secret_slot == "primary"

    r2 = verify_webhook_signature(
        body, hdr_secondary, SEC_PRIMARY, secondary_webhook_secret=SEC_SECONDARY, now_seconds=NOW
    )
    assert r2.valid is True
    assert r2.matched_secret_slot == "secondary"

    # Primary secret missing/invalid MUST fail closed even when secondary matches
    bad = verify_webhook_signature_detailed(
        body, hdr_secondary, "", secondary_webhook_secret=SEC_SECONDARY, now_seconds=NOW
    )
    assert bad.valid is False
    assert bad.reason == "invalid_signature"

    # Tolerance 0 allows exact timestamp match, rejects 1s drift
    assert (
        verify_webhook_signature(body, hdr_primary, SEC_PRIMARY, tolerance_seconds=0, now_seconds=NOW).valid
        is True
    )
    with pytest.raises(WebhookVerificationError):
        verify_webhook_signature(body, hdr_primary, SEC_PRIMARY, tolerance_seconds=0, now_seconds=NOW + 1)

    # Tolerance > 86400 rejected
    with pytest.raises(ValueError):
        verify_webhook_signature(body, hdr_primary, SEC_PRIMARY, tolerance_seconds=86401, now_seconds=NOW)


def test_environment_monetary_string_and_fee_percent_invariants() -> None:
    # Matching live environment passes
    live_body = _sample_body(is_test=False, environment="live")
    live_sig = build_webhook_signature_header(SEC_PRIMARY, NOW, live_body)
    ev, _ = parse_webhook_event(
        live_body, live_sig, SEC_PRIMARY, now_seconds=NOW, expected_environment="live"
    )
    assert ev.environment == "live"
    assert ev.is_test is False

    # Sandbox payload rejected when expecting live
    sbx_body = _sample_body(is_test=True, environment="sandbox")
    sbx_sig = build_webhook_signature_header(SEC_PRIMARY, NOW, sbx_body)
    with pytest.raises(WebhookPayloadError):
        parse_webhook_event(sbx_body, sbx_sig, SEC_PRIMARY, now_seconds=NOW, expected_environment="live")

    # Contradictory envelope environment vs data.is_test rejected
    conflict_body = _sample_body(is_test=True, environment="live")
    conflict_sig = build_webhook_signature_header(SEC_PRIMARY, NOW, conflict_body)
    with pytest.raises(WebhookPayloadError):
        parse_webhook_event(conflict_body, conflict_sig, SEC_PRIMARY, now_seconds=NOW)

    # Numeric applied_fee_percent & customer_fee_percent allowed in 0..100, strings-only for money
    deposit_body = _sample_body(
        event_type="payment_channel.deposit.confirmed",
        status="confirmed",
        extra_data={
            "id": "pcd_1",
            "gross": "100.123456",
            "fee": "1.001235",
            "net": "99.122221",
            "applied_fee_percent": 1.0,
            "customer_fee_percent": 0.5,
        },
    )
    deposit_sig = build_webhook_signature_header(SEC_PRIMARY, NOW, deposit_body)
    dep_ev, _ = parse_webhook_event(deposit_body, deposit_sig, SEC_PRIMARY, now_seconds=NOW)
    assert dep_ev.data["applied_fee_percent"] == 1.0
    assert dep_ev.data["chain_id"] == -239

    # Raw numeric monetary fields rejected (including remaining and exchange_rate)
    for money_key in ("amount", "remaining", "exchange_rate"):
        float_amt_body = _sample_body(extra_data={money_key: 15.5})
        float_amt_sig = build_webhook_signature_header(SEC_PRIMARY, NOW, float_amt_body)
        with pytest.raises(WebhookPayloadError):
            parse_webhook_event(float_amt_body, float_amt_sig, SEC_PRIMARY, now_seconds=NOW)

    # String-formatted remaining and exchange_rate accepted
    ok_money_body = _sample_body(extra_data={"remaining": "5.00", "exchange_rate": "1.0001"})
    ok_money_sig = build_webhook_signature_header(SEC_PRIMARY, NOW, ok_money_body)
    ok_ev, _ = parse_webhook_event(ok_money_body, ok_money_sig, SEC_PRIMARY, now_seconds=NOW)
    assert ok_ev.data["remaining"] == "5.00"
    assert ok_ev.data["exchange_rate"] == "1.0001"

    # [H4] Hosted checkout URL validation across ALL webhook event categories
    for url_field in ("payment_url", "hosted_checkout_url", "checkout_url"):
        valid_url_body = _sample_body(
            extra_data={url_field: "https://checkout.paymos.io/invoice/inv_demo_1"}
        )
        valid_url_sig = build_webhook_signature_header(SEC_PRIMARY, NOW, valid_url_body)
        ev_url, _ = parse_webhook_event(valid_url_body, valid_url_sig, SEC_PRIMARY, now_seconds=NOW)
        assert ev_url.data[url_field] == "https://checkout.paymos.io/invoice/inv_demo_1"

        # Foreign host or mismatched invoice_id rejected on invoice events
        for bad_url in (
            "https://evil.example/invoice/inv_demo_1",
            "https://checkout.paymos.io/invoice/inv_other_999",
        ):
            bad_url_body = _sample_body(extra_data={url_field: bad_url})
            bad_url_sig = build_webhook_signature_header(SEC_PRIMARY, NOW, bad_url_body)
            with pytest.raises(WebhookPayloadError):
                parse_webhook_event(bad_url_body, bad_url_sig, SEC_PRIMARY, now_seconds=NOW)

        # Checkout URL fields rejected outright on non-invoice webhook events
        non_inv_url_body = _sample_body(
            event_type="payment_channel.deposit.confirmed",
            status="confirmed",
            extra_data={
                "id": "pcd_1",
                url_field: "https://checkout.paymos.io/invoice/inv_demo_1",
            },
        )
        non_inv_url_sig = build_webhook_signature_header(SEC_PRIMARY, NOW, non_inv_url_body)
        with pytest.raises(WebhookPayloadError):
            parse_webhook_event(non_inv_url_body, non_inv_url_sig, SEC_PRIMARY, now_seconds=NOW)

    # Out-of-range fee percent or zero chain_id rejected
    bad_fee_body = _sample_body(extra_data={"applied_fee_percent": 150.0})
    bad_fee_sig = build_webhook_signature_header(SEC_PRIMARY, NOW, bad_fee_body)
    with pytest.raises(WebhookPayloadError):
        parse_webhook_event(bad_fee_body, bad_fee_sig, SEC_PRIMARY, now_seconds=NOW)

    bad_chain_body = _sample_body(extra_data={"chain_id": 0})
    bad_chain_sig = build_webhook_signature_header(SEC_PRIMARY, NOW, bad_chain_body)
    with pytest.raises(WebhookPayloadError):
        parse_webhook_event(bad_chain_body, bad_chain_sig, SEC_PRIMARY, now_seconds=NOW)


def test_invoice_paid_late_invariant() -> None:
    good_late = _sample_body(
        event_type="invoice.paid_late", status="expired", paid_late_at=NOW + 10
    )
    sig = build_webhook_signature_header(SEC_PRIMARY, NOW, good_late)
    ev, _ = parse_webhook_event(good_late, sig, SEC_PRIMARY, now_seconds=NOW)
    assert ev.is_paid_late is True
    assert ev.data["status"] == "expired"
    assert ev.data["paid_late_at"] == NOW + 10

    # Must NEVER allow status="paid" on invoice.paid_late
    bad_late_paid = _sample_body(
        event_type="invoice.paid_late", status="paid", paid_late_at=NOW + 10
    )
    sig2 = build_webhook_signature_header(SEC_PRIMARY, NOW, bad_late_paid)
    with pytest.raises(WebhookPayloadError):
        parse_webhook_event(bad_late_paid, sig2, SEC_PRIMARY, now_seconds=NOW)

    # [H4] invoice.paid_late must satisfy paid_late_at >= expires_at whenever integer expires_at is present
    good_late_after_exp = _sample_body(
        event_type="invoice.paid_late",
        status="expired",
        paid_late_at=NOW + 10,
        extra_data={"expires_at": NOW + 10},
    )
    sig_eq = build_webhook_signature_header(SEC_PRIMARY, NOW, good_late_after_exp)
    ev_eq, _ = parse_webhook_event(good_late_after_exp, sig_eq, SEC_PRIMARY, now_seconds=NOW)
    assert ev_eq.data["paid_late_at"] == NOW + 10

    bad_late_before_exp = _sample_body(
        event_type="invoice.paid_late",
        status="expired",
        paid_late_at=NOW + 5,
        extra_data={"expires_at": NOW + 10},
    )
    sig_before = build_webhook_signature_header(SEC_PRIMARY, NOW, bad_late_before_exp)
    with pytest.raises(WebhookPayloadError):
        parse_webhook_event(bad_late_before_exp, sig_before, SEC_PRIMARY, now_seconds=NOW)

    # Non-late event must reject non-null paid_late_at
    bad_non_late = _sample_body(
        event_type="invoice.paid", status="paid", paid_late_at=NOW + 10
    )
    sig3 = build_webhook_signature_header(SEC_PRIMARY, NOW, bad_non_late)
    with pytest.raises(WebhookPayloadError):
        parse_webhook_event(bad_non_late, sig3, SEC_PRIMARY, now_seconds=NOW)


def test_http_webhook_framing_precedence_and_problem_mapping() -> None:
    body = _sample_body()
    sig = build_webhook_signature_header(SEC_PRIMARY, NOW, body)

    ev, res = verify_http_webhook_request(
        method="POST",
        headers={"Content-Type": "application/json; charset=utf-8", "X-Webhook-Signature": sig},
        raw_body=body,
        webhook_secret=SEC_PRIMARY,
        now_seconds=NOW,
    )
    assert res.valid is True
    assert ev.event_id == "evt_demo_1"

    # 405 non-POST and _method override
    with pytest.raises(WebhookMethodNotAllowedError) as m_exc:
        verify_http_webhook_request(
            method="GET", headers={}, raw_body=body, webhook_secret=SEC_PRIMARY, now_seconds=NOW
        )
    assert webhook_error_to_problem(m_exc.value).status == 405

    with pytest.raises(WebhookMethodNotAllowedError):
        verify_http_webhook_request(
            method="POST",
            query_string="?_method=DELETE",
            headers={"Content-Type": "application/json", "X-Webhook-Signature": sig},
            raw_body=body,
            webhook_secret=SEC_PRIMARY,
            now_seconds=NOW,
        )

    # 413 payload cap > 1 MiB
    with pytest.raises(WebhookPayloadTooLargeError) as l_exc:
        verify_http_webhook_request(
            method="POST",
            headers={"Content-Type": "application/json", "X-Webhook-Signature": sig},
            raw_body=b"x" * (1_048_576 + 1),
            webhook_secret=SEC_PRIMARY,
            now_seconds=NOW,
        )
    assert webhook_error_to_problem(l_exc.value).status == 413

    # 415 non-identity Content-Encoding & non-JSON Content-Type
    with pytest.raises(WebhookUnsupportedMediaTypeError):
        verify_http_webhook_request(
            method="POST",
            headers={
                "Content-Encoding": "gzip",
                "Content-Type": "application/json",
                "X-Webhook-Signature": sig,
            },
            raw_body=body,
            webhook_secret=SEC_PRIMARY,
            now_seconds=NOW,
        )

    # 400 forbidden legacy alias header
    bad_alias_hdr = "X-" + "Paymos" + "-Signature"
    with pytest.raises(WebhookHeaderError) as h_exc:
        verify_http_webhook_request(
            method="POST",
            headers={"Content-Type": "application/json", bad_alias_hdr: sig},
            raw_body=body,
            webhook_secret=SEC_PRIMARY,
            now_seconds=NOW,
        )
    assert webhook_error_to_problem(h_exc.value).code == "unsupported_signature_header"


def test_problem_details_strict_parsing_headers_and_redaction() -> None:
    assert validate_problem_type_uri("about:blank") is True
    assert validate_problem_type_uri("https://paymos.io/docs/errors/codes#invalid_signature") is True
    assert validate_problem_type_uri("http://paymos.io/docs/errors/codes") is False
    assert validate_problem_type_uri("https://user@paymos.io/x") is False
    assert is_safe_problem_code("invalid_signature") is True
    assert is_safe_problem_code("sk_live_leak") is False

    prob = build_problem_details(
        400,
        "validation_failed",
        "Bad key sk_test_LEAK99",
        errors=(FieldError(code="field_required", field="amount", message="Missing amount"),),
        secrets=("sk_test_LEAK99",),
    )
    assert "LEAK99" not in prob.detail
    assert REDACTED in prob.detail
    assert "LEAK99" not in repr(prob)

    hdrs = problem_response_headers(
        {"Content-Type": "text/html", "X-Custom": "ok", "Authorization": "HMAC-SHA256 pk_test_1:sig"}
    )
    assert hdrs["Content-Type"] == "application/problem+json; charset=utf-8"
    assert hdrs["X-Content-Type-Options"] == "nosniff"
    assert hdrs["Cache-Control"] == "no-store"
    assert "Authorization" not in hdrs
    assert hdrs["X-Custom"] == "ok"

    # Malformed body synthesizes fixed safe fallback without echoing raw HTML/secrets
    fb = parse_problem_details_or_fallback(502, "<html>sk_test_SECRET99</html>", secrets=("sk_test_SECRET99",))
    assert fb.status == 502
    assert "SECRET99" not in fb.detail
    assert "<html>" not in fb.detail
    assert parse_problem_details('{"status":400,"detail":"ok","detail":"dup"}') is None
