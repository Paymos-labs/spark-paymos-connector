"""Pinned 20/20 conformance vector tests against ``tests/fixtures/contract.json`` (standalone zero-dep)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from spark_paymos.catalog import build_refund_payload
from spark_paymos.problem import parse_problem_details
from spark_paymos.signer import sign_request
from spark_paymos.webhook import parse_webhook_event, verify_webhook_signature

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "contract.json"
EXPECTED_CONTRACT_SHA256 = "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975"


def _load_contract() -> dict[str, Any]:
    raw = FIXTURE_PATH.read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_CONTRACT_SHA256
    return json.loads(raw.decode("utf-8"))


def _resolve_path(obj: dict[str, Any], path: list[str]) -> Any:
    cur: Any = obj
    for key in path:
        cur = cur[key]
    return cur


def test_contract_fixture_sha256_matches_canonical_spec() -> None:
    contract = _load_contract()
    assert contract["schema"] == 1
    assert contract["base_url"] == "https://api.paymos.io"


def test_post_signing_vector() -> None:
    vec = _load_contract()["vectors"]["post_signing"]
    signed = sign_request(
        vec["api_key"],
        vec["api_secret"],
        vec["timestamp"],
        vec["method"],
        vec["path"],
        vec["query"],
        vec["body"],
    )
    assert signed.body_hash == vec["body_sha256"]
    assert signed.signature == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed.signature == vec["signature"]
    assert signed.authorization == vec["authorization"]
    assert signed.headers["Authorization"] == f"HMAC-SHA256 {vec['api_key']}:{vec['signature']}"
    assert signed.headers["X-Request-Timestamp"] == vec["timestamp"]


def test_post_empty_body_signing_vector() -> None:
    vec = _load_contract()["vectors"]["post_empty_body_signing"]
    signed = sign_request(
        vec["api_key"],
        vec["api_secret"],
        vec["timestamp"],
        vec["method"],
        vec["path"],
        vec["query"],
        vec["body"],
    )
    assert signed.body_hash == ""
    assert signed.signature == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert signed.signature == vec["signature"]
    assert signed.authorization == vec["authorization"]
    assert signed.string_to_sign.endswith("\n")


def test_get_query_signing_vector() -> None:
    vec = _load_contract()["vectors"]["get_query_signing"]
    signed = sign_request(
        vec["api_key"],
        vec["api_secret"],
        vec["timestamp"],
        vec["method"],
        vec["path"],
        vec["query"],
        vec["body"],
    )
    assert signed.body_hash == ""
    assert signed.signature == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="
    assert signed.signature == vec["signature"]

    signed_from_dict = sign_request(
        vec["api_key"],
        vec["api_secret"],
        vec["timestamp"],
        vec["method"],
        vec["path"],
        {
            "status": ["paid_over", "paid"],
            "project_id": "prj/a",
            "limit": 50,
        },
        None,
    )
    assert signed_from_dict.signature == vec["signature"]


def test_dual_v1_webhook_vector() -> None:
    vec = _load_contract()["vectors"]["webhook"]
    assert vec["signature"] == "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    event, res = parse_webhook_event(
        vec["raw_body"],
        vec["header"],
        vec["secret"],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
        require_known_event_type=True,
    )
    assert res.valid is True
    assert res.matched_index == 1
    assert res.matched_secret_slot == "primary"
    assert res.signature_count == 2
    assert event.event_id == "evt_123"
    assert event.event_type == "invoice.paid"
    assert event.version == 1
    assert event.data["invoice_id"] == "inv_123"


def test_all_16_ton_webhook_vectors() -> None:
    ton = _load_contract()["vectors"]["ton_webhooks"]
    vectors = ton["vectors"]
    assert len(vectors) == 16

    for vec in vectors:
        res = verify_webhook_signature(
            vec["raw_body"],
            vec["header"],
            ton["secret"],
            now_seconds=ton["now"],
        )
        assert res.valid is True, f"TON vector {vec['name']} signature failed"

        event, parsed_res = parse_webhook_event(
            vec["raw_body"],
            vec["header"],
            ton["secret"],
            now_seconds=ton["now"],
            require_known_event_type=True,
        )
        assert parsed_res.valid is True
        assert event.event_id == vec["event_id"]
        assert event.event_type == vec["event_type"]
        assert event.version == vec["version"]
        for expectation in vec["expect"]:
            actual = _resolve_path(event.data, expectation["path"])
            assert actual == expectation["value"], (
                f"TON vector {vec['name']} mismatch at {expectation['path']}"
            )


def test_problem_details_vectors_preserve_top_level_authority() -> None:
    pd_vectors = _load_contract()["vectors"]["problem_details"]

    flat = parse_problem_details(json.dumps(pd_vectors["flat"]), expected_status=409)
    assert flat is not None
    assert flat.status == 409
    assert flat.code == "conflict"
    assert flat.field == "client_request_id"
    assert flat.errors == ()

    multi = parse_problem_details(json.dumps(pd_vectors["multi"]), expected_status=400)
    assert multi is not None
    assert multi.status == 400
    assert multi.code == "validation_failed"
    assert multi.field is None
    assert len(multi.errors) == 1
    (first_err,) = multi.errors
    assert first_err.code == "field_required"
    assert first_err.field == "address"
    assert first_err.message == "Required."


def test_refund_vector_rejects_forbidden_client_fields() -> None:
    ref_vec = _load_contract()["vectors"]["refunds"]["create"]
    payload = build_refund_payload(**ref_vec["body"])
    assert payload == ref_vec["body"]

    # Refunds allow arbitrary external_order_id up to 200 UTF-16 code units (no wgt_ ban)
    wgt_refund = build_refund_payload(
        invoice_id=ref_vec["body"]["invoice_id"],
        mode="overpayment",
        external_order_id="wgt_refund_order_1",
    )
    assert wgt_refund["external_order_id"] == "wgt_refund_order_1"

    for forbidden_field in ref_vec["rejected_fields"]:
        with pytest.raises(ValueError):
            build_refund_payload(
                invoice_id=ref_vec["body"]["invoice_id"],
                mode=ref_vec["body"]["mode"],
                external_order_id=ref_vec["body"]["external_order_id"],
                **{forbidden_field: "forbidden-value"},
            )
