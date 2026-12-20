"""Live Apache Spark 4.0 PySpark ``local[2]`` end-to-end integration tests.

Automatically skipped when ``pyspark`` is not installed so the zero-dependency
standalone test suite passes in pure-Python environments; always executed in the
Spark 4.0 CI job and Docker verification container.
"""

from __future__ import annotations

from base64 import b64encode
from decimal import Decimal
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

pyspark = pytest.importorskip("pyspark")
from pyspark.sql import SparkSession  # noqa: E402
from pyspark.sql.datasource import DataSource  # noqa: E402
from pyspark.sql.types import BooleanType, DecimalType, LongType, StringType, StructField, StructType  # noqa: E402

from spark_paymos import (  # noqa: E402
    PaymosDataSource,
    aggregate_settlements,
    reconcile_invoice_states,
    verify_webhooks_dataframe,
)
from spark_paymos.webhook import build_webhook_signature_header  # noqa: E402

pytestmark = pytest.mark.pyspark


def _verify_wire_hmac(
    *,
    method: str,
    target: str,
    headers: dict[str, str],
    body: bytes,
    api_key: str,
    api_secret: str,
) -> bool:
    auth = headers.get("authorization", "")
    ts = headers.get("x-request-timestamp", "")
    if not auth.startswith(f"HMAC-SHA256 {api_key}:") or not ts:
        return False
    provided_sig = auth.split(":", 1)[1]
    path, sep, qs = target.partition("?")
    query_str = f"?{qs}" if sep else ""
    body_hash = hashlib.sha256(body).hexdigest() if body else ""
    canonical = f"{ts}\n{method.upper()}\n{path}\n{query_str}\n{body_hash}"
    expected_sig = b64encode(
        hmac.new(api_secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).digest()
    ).decode("ascii")
    return hmac.compare_digest(provided_sig, expected_sig)


@pytest.fixture(scope="module")
def spark_session() -> Any:
    # Populate test executor env vars BEFORE launching Spark JVM/worker daemons so
    # spawned Python workers inherit them cleanly without embedding secrets in options.
    os.environ["SPARK_E2E_PAY_KEY"] = "pk_test_spark_e2e"
    os.environ["SPARK_E2E_PAYOUT_KEY"] = "rk_test_spark_e2e"
    os.environ["SPARK_E2E_API_SECRET"] = "sk_test_spark_e2e_sec"
    os.environ["SPARK_E2E_WH_SECRET"] = "whsec_spark_e2e_primary"
    os.environ["SPARK_E2E_WH_PREV"] = "whsec_spark_e2e_prev"

    spark = (
        SparkSession.builder.master("local[2]")
        .appName("spark-paymos-connector-e2e")
        .config("spark.ui.enabled", "false")
        .config("spark.sql.shuffle.partitions", "2")
        .getOrCreate()
    )
    spark.dataSource.register(PaymosDataSource)
    yield spark
    spark.stop()


def _start_live_paymos_mock(pay_key: str, payout_key: str, secret: str) -> tuple[ThreadingHTTPServer, str]:
    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            parsed = urlsplit(self.path)
            qs = parse_qs(parsed.query)

            if parsed.path in ("/v1/balances", "/v1/withdrawals"):
                ok = _verify_wire_hmac(
                    method="GET", target=self.path, headers=hdrs, body=b"", api_key=payout_key, api_secret=secret
                )
            else:
                ok = _verify_wire_hmac(
                    method="GET", target=self.path, headers=hdrs, body=b"", api_key=pay_key, api_secret=secret
                )
            if not ok:
                self._send_json(401, {"status": 401, "code": "authentication", "detail": "Invalid HMAC"})
                return

            if parsed.path == "/v1/invoices":
                cf = int(qs.get("created_from", ["1700000000"])[0])
                is_first = cf < 1_700_000_100
                item = (
                    {
                        "invoice_id": f"inv_{cf}",
                        "project_id": "prj_spark1",
                        "external_order_id": f"ord-{cf}",
                        "status": "paid",
                        "is_final": True,
                        "is_test": True,
                        "amount": "25.50",
                        "currency": "USDT",
                        "network": "TON",
                        "chain_id": -239,
                        "created_at": cf,
                    }
                    if is_first
                    else {
                        "invoice_id": f"inv_{cf}",
                        "project_id": "prj_spark1",
                        "external_order_id": f"ord-{cf}",
                        "status": "expired",
                        "is_final": True,
                        "is_test": True,
                        "amount": "0.050000",
                        "currency": "XAUT",
                        "network": "ERC20",
                        "chain_id": 1,
                        "created_at": cf,
                        "paid_late_at": cf + 60,
                    }
                )
                self._send_json(200, {"items": [item], "next_cursor": None})
                return

            if parsed.path == "/v1/balances":
                self._send_json(
                    200,
                    [
                        {"currency": "USDT", "available": "250.75"},
                        {"currency": "XAUT", "available": "0.125000"},
                    ],
                )
                return

            if parsed.path == "/v1/payment-channel-deposits":
                if qs.get("confirmed_from") != ["1700000000"]:
                    self._send_json(
                        400,
                        {"status": 400, "code": "invalid_cursor", "detail": "confirmed_from mismatch"},
                    )
                    return
                cursor = qs.get("cursor", [""])[0]
                if cursor == "":
                    self._send_json(
                        200,
                        {
                            "items": [
                                {
                                    "id": "pcd_spark_1",
                                    "payment_channel_id": "pc_spark_1",
                                    "project_id": "prj_spark1",
                                    "status": "confirmed",
                                    "is_final": True,
                                    "is_test": True,
                                    "currency": "USDT",
                                    "network": "TON",
                                    "chain_id": -239,
                                    "gross": "100.123456",
                                    "fee": "1.001235",
                                    "net": "99.122221",
                                    "applied_fee_percent": 1.0,
                                    "customer_fee_percent": 0,
                                    "block_height": 12345,
                                    "confirmed_at": 1_700_000_500,
                                }
                            ],
                            "next_cursor": "wm_spark_1_nonce1",
                        },
                    )
                    return
                # Return fresh randomized ciphertext even on empty page (IDataProtector behavior)
                self._send_json(
                    200,
                    {"items": [], "next_cursor": f"wm_spark_empty_{int(time.time() * 1000)}"},
                )
                return

            self._send_json(404, {"status": 404, "code": "not_found", "detail": "Not found"})

        def _send_json(self, status: int, obj: Any) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{port}"


def test_pyspark4_datasource_batch_streaming_and_webhook_dataframe_e2e(
    spark_session: Any,
    tmp_path: Path,
) -> None:
    assert issubclass(PaymosDataSource, DataSource)

    pay_key = os.environ["SPARK_E2E_PAY_KEY"]
    payout_key = os.environ["SPARK_E2E_PAYOUT_KEY"]
    api_secret = os.environ["SPARK_E2E_API_SECRET"]
    wh_secret = os.environ["SPARK_E2E_WH_SECRET"]
    wh_secret_prev = os.environ["SPARK_E2E_WH_PREV"]

    server, base_url = _start_live_paymos_mock(pay_key, payout_key, api_secret)
    try:
        # 1. Batch invoices with 3 parallel time-range partitions & exact Decimal/Long types
        inv_df = (
            spark_session.read.format("paymos")
            .option("resource", "invoices")
            .option("api_key_env", "SPARK_E2E_PAY_KEY")
            .option("api_secret_env", "SPARK_E2E_API_SECRET")
            .option("base_url", base_url)
            .option("allow_loopback_http", "true")
            .option("created_from", "1700000000")
            .option("created_to", "1700000300")
            .option("num_partitions", "3")
            .load()
        )
        assert inv_df.schema["amount"].dataType == DecimalType(38, 18)
        assert inv_df.schema["chain_id"].dataType == LongType()
        assert inv_df.schema["is_test"].dataType == BooleanType()

        inv_rows = {r["invoice_id"]: r for r in inv_df.collect()}
        assert len(inv_rows) == 3
        assert inv_rows["inv_1700000000"]["chain_id"] == -239
        assert inv_rows["inv_1700000000"]["amount"] == Decimal("25.500000000000000000")
        assert inv_rows["inv_1700000100"]["status"] == "expired"
        assert inv_rows["inv_1700000100"]["paid_late_at"] == 1_700_000_160
        assert inv_rows["inv_1700000100"]["asset_kind"] == "gold_backed"

        # Reconcile and aggregate directly on live Spark DataFrames
        reconciled_df = reconcile_invoice_states(inv_df)
        assert reconciled_df.count() == 3
        agg_df = aggregate_settlements(inv_df, resource="invoices", include_paid_late=True)
        agg_by_cur = {r["currency"]: r for r in agg_df.collect()}
        assert agg_by_cur["USDT"]["asset_kind"] == "stablecoin"
        assert agg_by_cur["USDT"]["net_total"] == Decimal("25.500000000000000000")
        assert agg_by_cur["XAUT"]["asset_kind"] == "gold_backed"
        assert agg_by_cur["XAUT"]["late_total"] == Decimal("0.100000000000000000")

        # 2. Batch balances with Payout key (rk_*)
        bal_df = (
            spark_session.read.format("paymos")
            .option("resource", "balances")
            .option("api_key_env", "SPARK_E2E_PAYOUT_KEY")
            .option("api_secret_env", "SPARK_E2E_API_SECRET")
            .option("base_url", base_url)
            .option("allow_loopback_http", "true")
            .load()
        )
        assert bal_df.schema["available"].dataType == DecimalType(38, 18)
        bals = {r["currency"]: (r["asset_kind"], r["available"]) for r in bal_df.collect()}
        assert bals["USDT"] == ("stablecoin", Decimal("250.750000000000000000"))
        assert bals["XAUT"] == ("gold_backed", Decimal("0.125000000000000000"))

        # 3. Structured Streaming over Paymos's monotonic payment-channel deposit watermark feed
        dep_stream = (
            spark_session.readStream.format("paymos")
            .option("resource", "payment_channel_deposits")
            .option("api_key_env", "SPARK_E2E_PAY_KEY")
            .option("api_secret_env", "SPARK_E2E_API_SECRET")
            .option("base_url", base_url)
            .option("allow_loopback_http", "true")
            .option("confirmed_from", "1700000000")
            .load()
        )
        ckpt_dir = str(tmp_path / "deposit_ckpt")
        query = (
            dep_stream.writeStream.format("memory")
            .queryName("paymos_deposits_e2e")
            .option("checkpointLocation", ckpt_dir)
            .trigger(availableNow=True)
            .start()
        )
        query.awaitTermination(timeout=60)
        streamed = spark_session.sql("SELECT * FROM paymos_deposits_e2e").collect()
        assert len(streamed) == 1
        assert streamed[0]["id"] == "pcd_spark_1"
        assert streamed[0]["chain_id"] == -239
        assert streamed[0]["net"] == Decimal("99.122221000000000000")

        # 4. Spark DataFrame webhook verification with dead-letter RFC 9457 columns
        ts = 1_700_000_000
        body_ok = json.dumps(
            {
                "event_id": "evt_spark_1",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": ts,
                "data": {
                    "invoice_id": "inv_spark_1",
                    "status": "paid",
                    "is_test": False,
                    "amount": "19.99",
                    "currency": "USDT",
                    "network": "TON",
                    "chain_id": -239,
                },
            },
            separators=(",", ":"),
        )
        sig_ok = build_webhook_signature_header(wh_secret_prev, ts, body_ok)
        raw_schema = StructType(
            [
                StructField("raw_body", StringType(), True),
                StructField("signature_header", StringType(), True),
                StructField("received_at", LongType(), True),
            ]
        )
        raw_df = spark_session.createDataFrame(
            [
                (body_ok, sig_ok, ts),
                (body_ok, f"t={ts},v1={'f'*64}", ts),
            ],
            schema=raw_schema,
        )
        verified_df = verify_webhooks_dataframe(
            raw_df,
            webhook_secret_env="SPARK_E2E_WH_SECRET",
            secondary_webhook_secret_env="SPARK_E2E_WH_PREV",
            expected_environment="live",
        )
        v_rows = verified_df.collect()
        assert len(v_rows) == 2
        good_row = next(r for r in v_rows if r["valid"])
        bad_row = next(r for r in v_rows if not r["valid"])
        assert good_row["event_id"] == "evt_spark_1"
        assert good_row["matched_secret_slot"] == "secondary"
        assert good_row["chain_id"] == -239
        assert good_row["amount"] == Decimal("19.990000000000000000")
        assert bad_row["problem_status"] == 401
        assert bad_row["problem_code"] == "invalid_signature"
        assert wh_secret not in (bad_row["problem_detail"] or "")

        # 5. [L2] Column-overlap guard & column_prefix on verify_webhooks_dataframe
        overlap_schema = StructType(
            [
                StructField("raw_body", StringType(), True),
                StructField("signature_header", StringType(), True),
                StructField("received_at", LongType(), True),
                StructField("status", StringType(), True),
            ]
        )
        overlap_df = spark_session.createDataFrame([(body_ok, sig_ok, ts, "raw_status")], schema=overlap_schema)
        with pytest.raises(ValueError, match="overlap"):
            verify_webhooks_dataframe(
                overlap_df,
                webhook_secret_env="SPARK_E2E_WH_SECRET",
                secondary_webhook_secret_env="SPARK_E2E_WH_PREV",
                expected_environment="live",
            )
        prefixed_df = verify_webhooks_dataframe(
            overlap_df,
            webhook_secret_env="SPARK_E2E_WH_SECRET",
            secondary_webhook_secret_env="SPARK_E2E_WH_PREV",
            expected_environment="live",
            column_prefix="wh_",
        )
        p_rows = prefixed_df.collect()
        assert len(p_rows) == 1
        assert p_rows[0]["status"] == "raw_status"
        assert p_rows[0]["wh_valid"] is True
        assert p_rows[0]["wh_status"] == "paid"

        # 6. [M4] Prove aggregate_settlements and reconcile_invoice_states execute distributedly WITHOUT driver .collect()
        from pyspark.sql import DataFrame

        orig_collect = DataFrame.collect

        def _forbid_collect(self: Any) -> Any:
            raise AssertionError("Distributed Spark helper must NEVER call .collect() on driver!")

        DataFrame.collect = _forbid_collect  # type: ignore[method-assign]
        try:
            dist_agg_df = aggregate_settlements(inv_df, resource="invoices", include_paid_late=True)
            dist_dep_agg_df = aggregate_settlements(
                spark_session.sql("SELECT * FROM paymos_deposits_e2e"),
                resource="payment_channel_deposits",
            )
            dist_rec_df = reconcile_invoice_states(inv_df)
        finally:
            DataFrame.collect = orig_collect  # type: ignore[method-assign]

        assert dist_agg_df.schema["net_total"].dataType == DecimalType(38, 18)
        assert dist_dep_agg_df.schema["net_total"].dataType == DecimalType(38, 18)
        dep_agg_rows = dist_dep_agg_df.collect()
        assert len(dep_agg_rows) == 1
        assert dep_agg_rows[0]["currency"] == "USDT"
        assert dep_agg_rows[0]["net_total"] == Decimal("99.122221000000000000")
        assert dist_rec_df.count() == 3
    finally:
        server.shutdown()
        server.server_close()
