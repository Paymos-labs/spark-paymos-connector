"""Standalone zero-dependency tests for Spark DataSource partitions, readers, streaming watermarks, webhook batching, and settlement helpers."""

from __future__ import annotations

from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import pickle
import threading
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from spark_paymos.datasource import (
    PaymosDataSource,
    PaymosDepositWatermarkPartition,
    PaymosSinglePartition,
    PaymosTimeSlicePartition,
    split_time_range,
)
from spark_paymos.redactor import REDACTED
from spark_paymos.schemas import (
    SCHEMA_SPECS,
    SUPPORTED_SCHEMA_RESOURCES,
    row_from_invoice,
    row_from_payment_channel,
    row_from_payment_channel_deposit,
    row_from_refund,
    row_from_withdrawal,
)
from spark_paymos.transport import PaymosConfigurationError, PaymosError, PaymosValidationError
from spark_paymos.udfs import (
    aggregate_settlements,
    create_verify_webhook_udf,
    reconcile_invoice_states,
    verify_paymos_webhook_batch,
)
from spark_paymos.webhook import build_webhook_signature_header


def _start_server(handler_fn: Any) -> tuple[ThreadingHTTPServer, str]:
    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            status, body = handler_fn(self.path, {k.lower(): v for k, v in self.headers.items()})
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{port}"


def test_schema_specs_never_use_binary_floats_and_use_exact_types() -> None:
    assert set(SCHEMA_SPECS.keys()) == set(SUPPORTED_SCHEMA_RESOURCES)
    for resource, cols in SCHEMA_SPECS.items():
        types_by_name = {name: ltype for name, ltype, _ in cols}
        for name, ltype in types_by_name.items():
            assert "double" not in ltype and "float" not in ltype, f"{resource}.{name} used float!"
        if "chain_id" in types_by_name:
            assert types_by_name["chain_id"] == "long"
        if "is_test" in types_by_name:
            assert types_by_name["is_test"] == "boolean"
        for money_col in ("amount", "fee", "gross", "net", "available"):
            if money_col in types_by_name:
                assert types_by_name[money_col] == "decimal(38,18)"


def test_split_time_range_and_partition_pickling() -> None:
    slices = split_time_range(1000, 1100, 4)
    assert slices == [(1000, 1025), (1025, 1050), (1050, 1075), (1075, 1100)]

    # When span < num_partitions, never produce empty or overlapping slices
    tiny = split_time_range(1000, 1002, 8)
    assert tiny == [(1000, 1001), (1001, 1002)]

    for part in (
        PaymosSinglePartition("balances", 0),
        PaymosTimeSlicePartition("invoices", 1, 1000, 1025),
        PaymosDepositWatermarkPartition(
            start_cursor="c0", end_cursor="c1", confirmed_from=1000, blocked_deposit_id=""
        ),
    ):
        restored = pickle.loads(pickle.dumps(part))
        assert repr(restored) == repr(part)


def test_datasource_batch_partitioning_env_creds_and_secret_scrubbing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TEST_SPARK_PAY_KEY", "pk_test_env_demo")
    monkeypatch.setenv("TEST_SPARK_PAY_SECRET", "sk_test_env_secret_val")
    monkeypatch.setenv("TEST_SPARK_PAYOUT_KEY", "rk_test_env_demo")
    monkeypatch.setenv("TEST_SPARK_PAYOUT_SECRET", "sk_test_env_secret_val")

    seen_slices: list[tuple[int, int]] = []

    def handler(path: str, hdrs: dict[str, str]):
        parsed = urlsplit(path)
        qs = parse_qs(parsed.query)
        if parsed.path == "/v1/invoices":
            cf = int(qs["created_from"][0])
            ct = int(qs["created_to"][0])
            seen_slices.append((cf, ct))
            return 200, {
                "items": [
                    {
                        "invoice_id": f"inv_{cf}",
                        "project_id": "prj_1",
                        "external_order_id": f"ord-{cf}",
                        "status": "paid",
                        "is_final": True,
                        "is_test": True,
                        "amount": "12.50",
                        "currency": "USDT",
                        "network": "TON",
                        "chain_id": -239,
                        "created_at": cf,
                    }
                ],
                "next_cursor": None,
            }
        if parsed.path == "/v1/balances":
            return 200, [
                {"currency": "USDT", "available": "100.00"},
                {"currency": "XAUT", "available": "0.125000"},
            ]
        if parsed.path == "/v1/payment-channels":
            return 200, {
                "items": [
                    {
                        "id": "pc_demo1",
                        "project_id": "prj_1",
                        "external_id": "cust-1",
                        "status": "provisioning",
                        "is_accepting_payments": False,
                        "is_fully_provisioned": False,
                        "is_test": True,
                        "applied_fee_percent": 0.5,
                        "customer_fee_percent": 0,
                        "networks": [{"network": "TON", "chain_id": -239, "status": "provisioning", "tokens": [{"symbol": "USDT"}]}],
                        "created_at": 1700000000,
                        "updated_at": 1700000000,
                    }
                ],
                "next_cursor": None,
            }
        if parsed.path == "/v1/refunds":
            return 200, {
                "items": [
                    {
                        "withdrawal_id": "wdr_ref1",
                        "invoice_id": "inv_1700000000",
                        "project_id": "prj_1",
                        "mode": "full",
                        "type": "refund",
                        "external_order_id": "wgt_refund_99",
                        "status": "completed",
                        "is_final": True,
                        "is_test": True,
                        "amount": "1.123456789012345678",
                        "currency": "USDT",
                        "network": "SOL",
                        "created_at": 1700000100,
                    }
                ],
                "next_cursor": None,
            }
        if parsed.path == "/v1/withdrawals":
            cf = int(qs.get("created_from", ["1700000000"])[0])
            return 200, {
                "items": [
                    {
                        "withdrawal_id": f"wdr_{cf}",
                        "external_order_id": f"po-{cf}",
                        "status": "completed",
                        "is_final": True,
                        "is_test": True,
                        "amount": "50.00",
                        "fee": "0.50",
                        "currency": "USDC",
                        "network": "TON",
                        "destination_address": "UQDemo",
                        "created_at": cf,
                    }
                ],
                "next_cursor": None,
            }
        return 404, {}

    server, base_url = _start_server(handler)
    try:
        ds = PaymosDataSource(
            {
                "resource": "invoices",
                "api_key_env": "TEST_SPARK_PAY_KEY",
                "api_secret_env": "TEST_SPARK_PAY_SECRET",
                "base_url": base_url,
                "allow_loopback_http": "true",
                "created_from": "1700000000",
                "created_to": "1700000400",
                "num_partitions": "4",
            }
        )
        assert ds.name() == "paymos"
        reader = ds.reader(SCHEMA_SPECS["invoices"])
        parts = reader.partitions()
        assert len(parts) == 4
        assert all(isinstance(p, PaymosTimeSlicePartition) for p in parts)

        rows = [row for part in parts for row in reader.read(part)]
        assert len(rows) == 4
        assert sorted(seen_slices) == [
            (1700000000, 1700000100),
            (1700000100, 1700000200),
            (1700000200, 1700000300),
            (1700000300, 1700000400),
        ]
        # Verify exact Decimal & signed negative chain_id in emitted rows
        inv_cols = [c[0] for c in SCHEMA_SPECS["invoices"]]
        row_map = dict(zip(inv_cols, rows[0]))
        assert row_map["amount"] == Decimal("12.50")
        assert row_map["chain_id"] == -239
        assert row_map["asset_kind"] == "stablecoin"
        assert row_map["is_test"] is True

        # Balances with payout env credentials + direct option secret scrubbing
        bal_ds = PaymosDataSource(
            {
                "resource": "balances",
                "api_key": "rk_test_direct_demo",
                "api_secret": "sk_test_direct_secret",
                "base_url": base_url,
                "allow_loopback_http": "true",
            }
        )
        assert "sk_test_direct_secret" not in repr(bal_ds)
        assert "rk_test_direct_demo" not in repr(bal_ds)
        bal_reader = bal_ds.reader(SCHEMA_SPECS["balances"])
        assert "sk_test_direct_secret" not in repr(bal_reader)
        bal_rows = list(bal_reader.read(bal_reader.partitions()[0]))
        assert bal_rows == [
            ("USDT", "stablecoin", Decimal("100.00")),
            ("XAUT", "gold_backed", Decimal("0.125000")),
        ]

        # Payment channels, refunds, and partitioned withdrawals batch reads
        pc_ds = PaymosDataSource(
            {
                "resource": "payment_channels",
                "api_key_env": "TEST_SPARK_PAY_KEY",
                "api_secret_env": "TEST_SPARK_PAY_SECRET",
                "base_url": base_url,
                "allow_loopback_http": "true",
            }
        )
        pc_reader = pc_ds.reader(SCHEMA_SPECS["payment_channels"])
        pc_rows = list(pc_reader.read(pc_reader.partitions()[0]))
        assert len(pc_rows) == 1 and pc_rows[0][0] == "pc_demo1" and pc_rows[0][3] == "provisioning"

        ref_ds = PaymosDataSource(
            {
                "resource": "refunds",
                "api_key_env": "TEST_SPARK_PAY_KEY",
                "api_secret_env": "TEST_SPARK_PAY_SECRET",
                "base_url": base_url,
                "allow_loopback_http": "true",
            }
        )
        ref_reader = ref_ds.reader(SCHEMA_SPECS["refunds"])
        ref_rows = list(ref_reader.read(ref_reader.partitions()[0]))
        ref_map = dict(zip([c[0] for c in SCHEMA_SPECS["refunds"]], ref_rows[0]))
        assert ref_map["amount"] == Decimal("1.123456789012345678")
        assert ref_map["chain_id"] == -2
        assert ref_map["external_order_id"] == "wgt_refund_99"

        wdr_ds = PaymosDataSource(
            {
                "resource": "withdrawals",
                "api_key_env": "TEST_SPARK_PAYOUT_KEY",
                "api_secret_env": "TEST_SPARK_PAYOUT_SECRET",
                "base_url": base_url,
                "allow_loopback_http": "true",
                "created_from": "1700000000",
                "created_to": "1700000200",
                "num_partitions": "2",
            }
        )
        wdr_reader = wdr_ds.reader(SCHEMA_SPECS["withdrawals"])
        wdr_parts = wdr_reader.partitions()
        assert len(wdr_parts) == 2
        wdr_rows = [row for part in wdr_parts for row in wdr_reader.read(part)]
        assert len(wdr_rows) == 2

        # num_partitions > 1 without created_from/created_to fails closed
        bad_ds = PaymosDataSource({"resource": "invoices", "num_partitions": "4"})
        with pytest.raises(PaymosConfigurationError):
            bad_ds.reader(SCHEMA_SPECS["invoices"]).partitions()
    finally:
        server.shutdown()
        server.server_close()


def test_deposit_stream_reader_watermark_progression_blockage_and_replay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TEST_STREAM_KEY", "pk_test_stream")
    monkeypatch.setenv("TEST_STREAM_SECRET", "sk_test_stream_sec")

    poll_state = {"step": 0}

    def handler(path: str, hdrs: dict[str, str]):
        parsed = urlsplit(path)
        qs = parse_qs(parsed.query)
        cursor = qs.get("cursor", [""])[0]
        if cursor == "":
            return 200, {
                "items": [
                    {
                        "id": "pcd_101",
                        "payment_channel_id": "pc_1",
                        "project_id": "prj_1",
                        "status": "confirmed",
                        "is_final": True,
                        "is_test": True,
                        "currency": "USDT",
                        "network": "TON",
                        "chain_id": -239,
                        "gross": "20.00",
                        "fee": "0.20",
                        "net": "19.80",
                        "applied_fee_percent": 1.0,
                        "customer_fee_percent": 0,
                        "confirmed_at": 1_700_000_100,
                    }
                ],
                "next_cursor": "wm_101",
            }
        if cursor == "wm_101":
            poll_state["step"] += 1
            if poll_state["step"] == 1:
                # Blocked pause: next_cursor stays at wm_101
                return 200, {
                    "items": [],
                    "next_cursor": "wm_101",
                    "blocked": {"deposit_id": "pcd_102", "reason": "booked_auth_missing"},
                }
            # Repaired on subsequent poll
            return 200, {
                "items": [
                    {
                        "id": "pcd_102",
                        "payment_channel_id": "pc_1",
                        "project_id": "prj_1",
                        "status": "confirmed",
                        "is_final": True,
                        "is_test": True,
                        "currency": "XAUT",
                        "network": "ERC20",
                        "chain_id": 1,
                        "gross": "0.050000",
                        "fee": "0.000500",
                        "net": "0.049500",
                        "applied_fee_percent": 1.0,
                        "customer_fee_percent": 0,
                        "confirmed_at": 1_700_000_200,
                    }
                ],
                "next_cursor": "wm_102",
            }
        return 200, {"items": [], "next_cursor": cursor}

    server, base_url = _start_server(handler)
    try:
        ds = PaymosDataSource(
            {
                "resource": "payment_channel_deposits",
                "api_key_env": "TEST_STREAM_KEY",
                "api_secret_env": "TEST_STREAM_SECRET",
                "base_url": base_url,
                "allow_loopback_http": "true",
                "confirmed_from": "1700000000",
            }
        )
        stream = ds.streamReader(SCHEMA_SPECS["payment_channel_deposits"])
        start0 = stream.initialOffset()
        assert start0["cursor"] == ""

        # Micro-batch 1: reads pcd_101 and advances watermark to wm_101
        end1 = stream.latestOffset(start0, None)
        assert end1["cursor"] == "wm_101"
        parts1 = stream.partitions(start0, end1)
        assert len(parts1) == 1
        rows1 = list(stream.read(parts1[0]))
        assert len(rows1) == 1
        assert rows1[0][0] == "pcd_101"
        stream.commit(end1)
        assert stream.last_committed_offset == end1

        # Recovery replay test (partition without prefetched JSON replays cleanly from API)
        replay_part = PaymosDepositWatermarkPartition(
            start_cursor="", end_cursor="wm_101", confirmed_from=1_700_000_000
        )
        replayed = list(stream.read(replay_part))
        assert len(replayed) == 1 and replayed[0][0] == "pcd_101"

        # Micro-batch 2: blocked feed holds offset unchanged (zero skipped payments!)
        end2 = stream.latestOffset(end1, None)
        assert end2 == end1
        assert stream.last_blockage == {"deposit_id": "pcd_102", "reason": "booked_auth_missing"}
        assert stream.partitions(end1, end2) == []

        # Micro-batch 3: repaired deposit resumes automatically
        end3 = stream.latestOffset(end1, None)
        assert end3["cursor"] == "wm_102"
        rows3 = list(stream.read(stream.partitions(end1, end3)[0]))
        assert len(rows3) == 1
        assert rows3[0][0] == "pcd_102"
        stream.commit(end3)
        stream.stop()
    finally:
        server.shutdown()
        server.server_close()


def test_webhook_batch_reconciliation_and_exact_settlement_aggregation() -> None:
    primary = "whsec_spark_primary_1"
    secondary = "whsec_spark_secondary_2"
    ts = 1_700_000_000

    valid_paid = json.dumps(
        {
            "event_id": "evt_1",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": ts,
            "data": {
                "invoice_id": "inv_1",
                "status": "paid",
                "is_test": False,
                "amount": "40.25",
                "currency": "USDT",
                "network": "TON",
                "chain_id": -239,
            },
        },
        separators=(",", ":"),
    ).encode()
    valid_late = json.dumps(
        {
            "event_id": "evt_2",
            "event_type": "invoice.paid_late",
            "version": 1,
            "occurred_at": ts + 10,
            "data": {
                "invoice_id": "inv_2",
                "status": "expired",
                "paid_late_at": ts + 10,
                "is_test": False,
                "amount": "0.050000",
                "currency": "XAUT",
                "network": "ERC20",
            },
        },
        separators=(",", ":"),
    ).encode()
    sandbox_ev = json.dumps(
        {
            "event_id": "evt_3",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": ts,
            "data": {"invoice_id": "inv_3", "status": "paid", "is_test": True, "amount": "5.00", "currency": "USDT"},
        },
        separators=(",", ":"),
    ).encode()

    batch = verify_paymos_webhook_batch(
        [
            {"raw_body": valid_paid, "signature_header": build_webhook_signature_header(primary, ts, valid_paid), "received_at": ts},
            {"raw_body": valid_late, "signature_header": build_webhook_signature_header(secondary, ts + 10, valid_late), "received_at": ts + 10},
            {"raw_body": valid_paid, "signature_header": f"t={ts},v1={'0'*64}", "received_at": ts},
            {"raw_body": sandbox_ev, "signature_header": build_webhook_signature_header(primary, ts, sandbox_ev), "received_at": ts},
        ],
        webhook_secret=primary,
        secondary_webhook_secret=secondary,
        expected_environment="live",
    )
    assert len(batch) == 4
    assert batch[0]["valid"] is True
    assert batch[0]["matched_secret_slot"] == "primary"
    assert batch[0]["chain_id"] == -239
    assert batch[0]["amount"] == Decimal("40.25")
    assert batch[1]["valid"] is True
    assert batch[1]["matched_secret_slot"] == "secondary"
    assert batch[1]["is_paid_late"] is True
    assert batch[1]["status"] == "expired"
    assert batch[1]["asset_kind"] == "gold_backed"
    assert batch[2]["valid"] is False
    assert batch[2]["problem_status"] == 401
    assert batch[2]["problem_code"] == "invalid_signature"
    assert primary not in (batch[2]["problem_detail"] or "")
    assert batch[3]["valid"] is False
    assert batch[3]["problem_status"] == 400
    assert batch[3]["problem_code"] == "invalid_payload"

    # Monotonic invoice state reconciliation (preserves expired + paid_late_at, ignores regressions)
    reconciled = reconcile_invoice_states(
        [
            {"invoice_id": "inv_1", "status": "awaiting_payment", "occurred_at": 100, "amount": "40.25", "currency": "USDT", "network": "TON", "is_test": False},
            {"invoice_id": "inv_1", "status": "paid", "occurred_at": 200, "amount": "40.25", "currency": "USDT", "network": "TON", "is_test": False},
            {"invoice_id": "inv_1", "status": "confirming", "occurred_at": 300, "amount": "40.25", "currency": "USDT", "network": "TON", "is_test": False},
            {"invoice_id": "inv_2", "status": "expired", "occurred_at": 150, "amount": "0.050000", "currency": "XAUT", "network": "ERC20", "is_test": False},
            {"invoice_id": "inv_2", "event_type": "invoice.paid_late", "status": "expired", "paid_late_at": 250, "occurred_at": 250, "amount": "0.050000", "currency": "XAUT", "network": "ERC20", "is_test": False},
            {"invoice_id": "inv_2", "status": "paid", "occurred_at": 350, "amount": "0.050000", "currency": "XAUT", "network": "ERC20", "is_test": False},
        ]
    )
    by_id = {r["invoice_id"]: r for r in reconciled}
    assert by_id["inv_1"]["status"] == "paid"
    assert by_id["inv_1"]["ignored_regressions"] == 1
    assert by_id["inv_2"]["status"] == "expired"
    assert by_id["inv_2"]["is_paid_late"] is True
    assert by_id["inv_2"]["paid_late_at"] == 250
    assert by_id["inv_2"]["ignored_regressions"] == 1

    # Settlement aggregation keeps stablecoins strictly separate from gold-backed XAUT
    agg = aggregate_settlements(reconciled, resource="invoices", include_paid_late=True)
    assert len(agg) == 2
    by_cur = {r["currency"]: r for r in agg}
    assert by_cur["USDT"]["asset_kind"] == "stablecoin"
    assert by_cur["USDT"]["net_total"] == Decimal("40.25")
    assert by_cur["USDT"]["late_total"] == Decimal("0")
    assert by_cur["XAUT"]["asset_kind"] == "gold_backed"
    assert by_cur["XAUT"]["net_total"] == Decimal("0")
    assert by_cur["XAUT"]["late_total"] == Decimal("0.050000")
    assert REDACTED != ""


def test_round1_c1_c2_stream_reader_randomized_cursors_confirmed_from_and_checkpoint_replay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TEST_C12_KEY", "pk_test_c12")
    monkeypatch.setenv("TEST_C12_SEC", "sk_test_c12_sec")

    items_db = [
        {
            "id": "pcd_rand_1",
            "payment_channel_id": "pc_r1",
            "project_id": "prj_r1",
            "status": "confirmed",
            "is_final": True,
            "is_test": True,
            "currency": "USDT",
            "network": "TON",
            "chain_id": -239,
            "gross": "11.00",
            "fee": "0.11",
            "net": "10.89",
            "applied_fee_percent": 1.0,
            "customer_fee_percent": 0,
            "confirmed_at": 1_700_000_100,
        },
        {
            "id": "pcd_rand_2",
            "payment_channel_id": "pc_r1",
            "project_id": "prj_r1",
            "status": "confirmed",
            "is_final": True,
            "is_test": True,
            "currency": "USDT",
            "network": "TON",
            "chain_id": -239,
            "gross": "22.00",
            "fee": "0.22",
            "net": "21.78",
            "applied_fee_percent": 1.0,
            "customer_fee_percent": 0,
            "confirmed_at": 1_700_000_200,
        },
        {
            "id": "pcd_rand_3",
            "payment_channel_id": "pc_r1",
            "project_id": "prj_r1",
            "status": "confirmed",
            "is_final": True,
            "is_test": True,
            "currency": "XAUT",
            "network": "ERC20",
            "chain_id": 1,
            "gross": "0.050000",
            "fee": "0.000500",
            "net": "0.049500",
            "applied_fee_percent": 1.0,
            "customer_fee_percent": 0,
            "confirmed_at": 1_700_000_300,
        },
    ]

    nonce = [0]
    state = {"blocked_once": False, "quiet_polls": 0}
    seen_cf: list[str | None] = []

    def _encode_cursor(pos: int) -> str:
        # Fresh randomized ciphertext on EVERY poll just like IDataProtector.Protect()
        nonce[0] += 1
        return f"enc_pos{pos}_nonce{nonce[0]}"

    def _decode_cursor(cur: str) -> int:
        if not cur:
            return 0
        assert cur.startswith("enc_pos")
        return int(cur.split("_")[1].removeprefix("pos"))

    def handler(path: str, hdrs: dict[str, str]):
        parsed = urlsplit(path)
        qs = parse_qs(parsed.query)
        cf_vals = qs.get("confirmed_from")
        seen_cf.append(cf_vals[0] if cf_vals else None)
        # Strict PaymentChannelDepositFeedCursorProtector fingerprint check:
        if cf_vals != ["1700000000"]:
            return 400, {"status": 400, "code": "invalid_cursor", "detail": "confirmed_from mismatch"}

        cur = qs.get("cursor", [""])[0]
        lim = int(qs.get("limit", ["100"])[0])
        pos = _decode_cursor(cur)

        # Simulate blocked pause once at pos == 1 returning fresh randomized next_cursor
        if pos == 1 and not state["blocked_once"]:
            state["blocked_once"] = True
            return 200, {
                "items": [],
                "next_cursor": _encode_cursor(1),
                "blocked": {"deposit_id": "pcd_rand_2", "reason": "booked_auth_missing"},
            }

        if pos >= len(items_db):
            state["quiet_polls"] += 1
            return 200, {"items": [], "next_cursor": _encode_cursor(pos)}

        chunk = items_db[pos : pos + lim]
        return 200, {"items": chunk, "next_cursor": _encode_cursor(pos + len(chunk))}

    class _FakeReadLimit:
        def __init__(self, max_rows: int) -> None:
            self.maxRows = max_rows

    server, base_url = _start_server(handler)
    try:
        opts = {
            "resource": "payment_channel_deposits",
            "api_key_env": "TEST_C12_KEY",
            "api_secret_env": "TEST_C12_SEC",
            "base_url": base_url,
            "allow_loopback_http": "true",
            "confirmed_from": "1700000000",
        }
        ds = PaymosDataSource(opts)
        reader = ds.streamReader(SCHEMA_SPECS["payment_channel_deposits"])
        off0 = reader.initialOffset()

        # Batch 1 with ReadLimit(maxRows=1): reads ONLY pcd_rand_1 and records deterministic stop boundary
        off1 = reader.latestOffset(off0, _FakeReadLimit(1))
        assert off1["last_deposit_id"] == "pcd_rand_1"
        assert off1["row_count"] == 1
        rows1 = list(reader.read(reader.partitions(off0, off1)[0]))
        assert [r[0] for r in rows1] == ["pcd_rand_1"]

        # Checkpoint-restarted fresh reader replaying (off0, off1] with NO prefetched buffer and randomized cursors!
        restarted = PaymosDataSource(opts).streamReader(SCHEMA_SPECS["payment_channel_deposits"])
        replay_parts = restarted.partitions(off0, off1)
        assert len(replay_parts) == 1
        assert replay_parts[0].prefetched_items_json is None
        assert replay_parts[0].stop_deposit_id == "pcd_rand_1"
        assert replay_parts[0].expected_row_count == 1
        replayed = list(restarted.read(replay_parts[0]))
        assert [r[0] for r in replayed] == ["pcd_rand_1"]

        reader.commit(off1)

        # Blocked poll returns fresh randomized ciphertext, yet reader MUST return off1 unchanged (0 empty micro-batches!)
        off_blocked = reader.latestOffset(off1, None)
        assert off_blocked == off1
        assert reader.last_blockage == {"deposit_id": "pcd_rand_2", "reason": "booked_auth_missing"}
        assert reader.partitions(off1, off_blocked) == []

        # Next poll after unblocking fetches remaining 2 items (pcd_rand_2, pcd_rand_3)
        off2 = reader.latestOffset(off1, None)
        assert off2["last_deposit_id"] == "pcd_rand_3"
        assert off2["row_count"] == 2
        rows2 = list(reader.read(reader.partitions(off1, off2)[0]))
        assert [r[0] for r in rows2] == ["pcd_rand_2", "pcd_rand_3"]

        # Quiet poll at head returns fresh randomized ciphertext, yet reader MUST return off2 unchanged (0 empty micro-batches!)
        off_quiet = reader.latestOffset(off2, None)
        assert off_quiet == off2
        assert state["quiet_polls"] == 1
        assert all(v == "1700000000" for v in seen_cf)
    finally:
        server.shutdown()
        server.server_close()


def test_round1_h2_m3_l1_options_scrubbing_exception_boundary_ascii_ints_and_driver_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "sk_test_never_leak_plan_99"
    key = "pk_test_never_leak_key_99"
    ds = PaymosDataSource(
        {
            "resource": "invoices",
            "api_key": key,
            "api_secret": secret,
        }
    )
    # [H2] Public Spark self.options must NEVER retain raw credentials
    assert secret not in str(ds.options)
    assert key not in str(ds.options)
    assert ds.options["api_secret"] == REDACTED
    assert ds.options["api_key"] == "pk_test_****"

    # [H2] Fail-closed secret-redacting exception boundaries on partitions(), read(), and latestOffset()
    reader = ds.reader(SCHEMA_SPECS["invoices"])
    monkeypatch.setattr(
        "spark_paymos.datasource._build_client_from_options",
        lambda _opts: (_ for _ in ()).throw(RuntimeError(f"boom {secret} {key}")),
    )
    with pytest.raises(PaymosError) as read_exc:
        list(reader.read(PaymosSinglePartition("invoices", 0)))
    assert secret not in str(read_exc.value)
    assert key not in str(read_exc.value)
    assert REDACTED in str(read_exc.value)

    stream_ds = PaymosDataSource(
        {
            "resource": "payment_channel_deposits",
            "api_key": key,
            "api_secret": secret,
        }
    )
    stream_reader = stream_ds.streamReader(SCHEMA_SPECS["payment_channel_deposits"])
    with pytest.raises(PaymosError) as stream_exc:
        stream_reader.latestOffset(stream_reader.initialOffset(), None)
    assert secret not in str(stream_exc.value)
    assert key not in str(stream_exc.value)

    # [H2] create_verify_webhook_udf requires at least one of webhook_secret or webhook_secret_env
    with pytest.raises(ValueError, match="webhook_secret"):
        create_verify_webhook_udf()

    # [M3] Unicode non-ASCII digits ('²', '٢') rejected with ValueError / PaymosConfigurationError
    for bad_int in ("²", "٢", "1²3", "＋10"):
        with pytest.raises(ValueError):
            PaymosDataSource({"resource": "invoices", "limit": bad_int}).reader(SCHEMA_SPECS["invoices"])
        with pytest.raises(PaymosConfigurationError):
            PaymosDataSource({"resource": "invoices", "num_partitions": bad_int}).reader(
                SCHEMA_SPECS["invoices"]
            )

    # [L1] num_partitions > 1 fails fast on driver for non-sliced resources
    for non_sliced in ("refunds", "payment_channels", "payment_channel_deposits", "balances"):
        r = PaymosDataSource({"resource": non_sliced, "num_partitions": "2"}).reader(
            SCHEMA_SPECS[non_sliced]
        )
        with pytest.raises(PaymosConfigurationError, match="only supported"):
            r.partitions()

    # [L1] created_from < created_to validated in partitions() even when num_partitions == 1
    for sliced in ("invoices", "withdrawals"):
        r_bad = PaymosDataSource(
            {
                "resource": sliced,
                "created_from": "1700000500",
                "created_to": "1700000500",
                "num_partitions": "1",
            }
        ).reader(SCHEMA_SPECS[sliced])
        with pytest.raises(PaymosValidationError, match="strictly less"):
            r_bad.partitions()


def test_round1_m1_decimal_bounds_and_strict_bool_is_test() -> None:
    base_inv = {
        "invoice_id": "inv_m1",
        "status": "paid",
        "is_test": False,
        "amount": "10.00",
        "currency": "USDT",
    }
    # Max legal Decimal(38, 18): 20 int digits + 18 frac digits
    ok_inv = dict(base_inv, amount="9" * 20 + "." + "9" * 18)
    assert row_from_invoice(ok_inv)[8] == Decimal("9" * 20 + "." + "9" * 18)

    # 21 integer digits or 19 fractional digits rejected
    with pytest.raises(ValueError, match="integer digits"):
        row_from_invoice(dict(base_inv, amount="1" + "0" * 20))
    with pytest.raises(ValueError, match="fractional digits"):
        row_from_invoice(dict(base_inv, amount="0." + "0" * 18 + "1"))

    # Decimal(10, 4) bounds on applied_fee_percent
    base_pc = {
        "id": "pc_m1",
        "status": "active",
        "is_test": False,
        "applied_fee_percent": 1.25,
    }
    assert row_from_payment_channel(base_pc)[7] == Decimal("1.25")
    with pytest.raises(ValueError, match="fractional digits"):
        row_from_payment_channel(dict(base_pc, applied_fee_percent="1.12345"))
    with pytest.raises(ValueError, match="integer digits"):
        row_from_payment_channel(dict(base_pc, applied_fee_percent="1000000"))

    # Strict bool enforcement for is_test across all 5 row builders (never bool("false") == True)
    for bad_bool in ("false", "true", 0, 1, None):
        with pytest.raises(ValueError, match="strict boolean"):
            row_from_invoice(dict(base_inv, is_test=bad_bool))
        with pytest.raises(ValueError, match="strict boolean"):
            row_from_payment_channel(dict(base_pc, is_test=bad_bool))
        with pytest.raises(ValueError, match="strict boolean"):
            row_from_payment_channel_deposit(
                {"id": "pcd_m1", "status": "confirmed", "is_test": bad_bool, "gross": "1.00"}
            )
        with pytest.raises(ValueError, match="strict boolean"):
            row_from_refund(
                {"withdrawal_id": "wdr_m1", "status": "completed", "is_test": bad_bool, "amount": "1.00"}
            )
        with pytest.raises(ValueError, match="strict boolean"):
            row_from_withdrawal(
                {"withdrawal_id": "wdr_m2", "status": "completed", "is_test": bad_bool, "amount": "1.00"}
            )


def test_round1_h5_reconcile_immutable_metadata_on_regression_write_once_paid_late_and_reorg() -> None:
    reconciled = reconcile_invoice_states(
        [
            # Valid paid invoice followed by spoofed regression attempting to alter amount/currency/network/ts
            {
                "invoice_id": "inv_meta",
                "status": "awaiting_payment",
                "occurred_at": 100,
                "amount": "50.00",
                "currency": "USDT",
                "network": "TON",
                "is_test": False,
            },
            {
                "invoice_id": "inv_meta",
                "status": "paid",
                "occurred_at": 200,
                "amount": "50.00",
                "currency": "USDT",
                "network": "TON",
                "is_test": False,
            },
            {
                "invoice_id": "inv_meta",
                "status": "awaiting_payment",
                "occurred_at": 999,
                "amount": "999999.00",
                "currency": "XAUT",
                "network": "ERC20",
                "is_test": True,
            },
            # Invalid direct jump awaiting_client -> paid must be ignored without mutating metadata
            {
                "invoice_id": "inv_jump",
                "status": "awaiting_client",
                "occurred_at": 100,
                "amount": "10.00",
                "currency": "USDC",
                "network": "POLYGON",
                "is_test": False,
            },
            {
                "invoice_id": "inv_jump",
                "status": "paid",
                "occurred_at": 200,
                "amount": "99.00",
                "currency": "XAUT",
                "network": "ERC20",
                "is_test": True,
            },
            # Reorg confirming -> awaiting_payment -> paid is allowed per Invoice.cs
            {
                "invoice_id": "inv_reorg",
                "status": "confirming",
                "occurred_at": 100,
                "amount": "20.00",
                "currency": "USDT",
                "network": "TON",
                "is_test": False,
            },
            {
                "invoice_id": "inv_reorg",
                "status": "awaiting_payment",
                "occurred_at": 150,
                "amount": "20.00",
                "currency": "USDT",
                "network": "TON",
                "is_test": False,
            },
            {
                "invoice_id": "inv_reorg",
                "status": "paid",
                "occurred_at": 200,
                "amount": "20.00",
                "currency": "USDT",
                "network": "TON",
                "is_test": False,
            },
            # Late payment: paid_late_at < expires_at ignored; first valid paid_late_at is write-once
            {
                "invoice_id": "inv_late_wo",
                "status": "expired",
                "expires_at": 500,
                "occurred_at": 500,
                "amount": "15.00",
                "currency": "USDT",
                "network": "TON",
                "is_test": False,
            },
            {
                "invoice_id": "inv_late_wo",
                "event_type": "invoice.paid_late",
                "status": "expired",
                "expires_at": 500,
                "paid_late_at": 450,  # invalid: earlier than expires_at
                "occurred_at": 550,
                "amount": "777.00",
                "currency": "XAUT",
                "network": "ERC20",
                "is_test": True,
            },
            {
                "invoice_id": "inv_late_wo",
                "event_type": "invoice.paid_late",
                "status": "expired",
                "expires_at": 500,
                "paid_late_at": 600,  # first valid late payment timestamp
                "occurred_at": 600,
                "amount": "15.00",
                "currency": "USDT",
                "network": "TON",
                "is_test": False,
            },
            {
                "invoice_id": "inv_late_wo",
                "event_type": "invoice.paid_late",
                "status": "expired",
                "expires_at": 500,
                "paid_late_at": 900,  # duplicate late event MUST NOT overwrite write-once 600
                "occurred_at": 900,
                "amount": "15.00",
                "currency": "USDT",
                "network": "TON",
                "is_test": False,
            },
        ]
    )
    by_id = {r["invoice_id"]: r for r in reconciled}

    assert by_id["inv_meta"]["status"] == "paid"
    assert by_id["inv_meta"]["amount"] == Decimal("50.00")
    assert by_id["inv_meta"]["currency"] == "USDT"
    assert by_id["inv_meta"]["asset_kind"] == "stablecoin"
    assert by_id["inv_meta"]["network"] == "TON"
    assert by_id["inv_meta"]["is_test"] is False
    assert by_id["inv_meta"]["last_occurred_at"] == 200
    assert by_id["inv_meta"]["ignored_regressions"] == 1

    assert by_id["inv_jump"]["status"] == "awaiting_client"
    assert by_id["inv_jump"]["amount"] == Decimal("10.00")
    assert by_id["inv_jump"]["currency"] == "USDC"
    assert by_id["inv_jump"]["network"] == "POLYGON"
    assert by_id["inv_jump"]["is_test"] is False
    assert by_id["inv_jump"]["last_occurred_at"] == 100
    assert by_id["inv_jump"]["ignored_regressions"] == 1

    assert by_id["inv_reorg"]["status"] == "paid"
    assert by_id["inv_reorg"]["ignored_regressions"] == 0

    assert by_id["inv_late_wo"]["status"] == "expired"
    assert by_id["inv_late_wo"]["is_paid_late"] is True
    assert by_id["inv_late_wo"]["paid_late_at"] == 600
    assert by_id["inv_late_wo"]["amount"] == Decimal("15.00")
    assert by_id["inv_late_wo"]["currency"] == "USDT"
    assert by_id["inv_late_wo"]["ignored_regressions"] == 1
