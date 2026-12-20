"""Spark DataFrame & pure-Python webhook verification, monotonic invoice reconciliation, and exact Decimal settlement helpers.

Security & accounting guarantees:
- Constant-time ``X-Webhook-Signature`` verification with dual-secret rotation and
  environment enforcement (``"live"`` vs ``"sandbox"``).
- Dead-letter rows capture fixed, non-oracle RFC 9457 ``problem_status``,
  ``problem_code``, and ``problem_detail`` without throwing away bad records or
  leaking raw secrets into Spark UI / executor logs.
- ``reconcile_invoice_states`` enforces Paymos's 9-state monotonic invoice lifecycle
  and preserves terminal ``expired`` / ``underpaid`` + ``paid_late_at`` on
  ``invoice.paid_late`` (never promotes late payments to ``"paid"``).
- ``aggregate_settlements`` uses exact ``Decimal`` arithmetic (zero binary floats)
  and strictly separates the 4 stablecoins (``USDT``, ``USDC``, ``USD1``, ``DAI``)
  from gold-backed ``XAUT`` and fiat currencies.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from decimal import Decimal, InvalidOperation
import json
import os
from typing import Any

from .catalog import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    FIAT_CURRENCIES,
    GOLD_BACKED_ASSETS,
    LATE_PAYMENT_ALLOWED_STATUSES,
    MAX_UNIX_TIMESTAMP,
    SETTLED_INVOICE_STATUSES,
    STABLECOINS,
    asset_kind,
    can_transition_invoice_status,
    invoice_status_category,
    is_invoice_status,
    is_valid_chain_id,
    network_chain_id,
)
from .redactor import contains_control_char, contains_lone_surrogate
from .schemas import SCHEMA_SPECS, verified_webhooks_schema
from .webhook import (
    ALLOWED_WEBHOOK_ENVIRONMENTS,
    WebhookError,
    parse_webhook_event,
    webhook_error_to_problem,
)

__all__ = (
    "aggregate_settlements",
    "create_verify_webhook_udf",
    "reconcile_invoice_states",
    "verify_paymos_webhook_batch",
    "verify_paymos_webhook_row",
    "verify_webhooks_dataframe",
)

_VERIFIED_WEBHOOK_FIELDS: tuple[str, ...] = tuple(
    spec[0] for spec in SCHEMA_SPECS["verified_webhooks"]
)
_SETTLED_SET = frozenset(SETTLED_INVOICE_STATUSES)
_LATE_ALLOWED_SET = frozenset(LATE_PAYMENT_ALLOWED_STATUSES)


def _to_decimal_or_none(value: Any) -> Decimal | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, Decimal):
        return value if value.is_finite() else None
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        try:
            dec = Decimal(stripped)
        except InvalidOperation:
            return None
        return dec if dec.is_finite() else None
    return None


def _extract_webhook_fields(data: Mapping[str, Any]) -> tuple[
    str | None,
    str | None,
    int | None,
    str | None,
    str | None,
    str | None,
    int | None,
    Decimal | None,
]:
    payment = data.get("payment") if isinstance(data.get("payment"), Mapping) else None

    resource_id = None
    for key in ("invoice_id", "withdrawal_id", "id"):
        val = data.get(key)
        if isinstance(val, str) and val:
            resource_id = val
            break

    status = data.get("status") if isinstance(data.get("status"), str) else None
    raw_late = data.get("paid_late_at")
    paid_late_at = raw_late if (isinstance(raw_late, int) and not isinstance(raw_late, bool)) else None

    currency = data.get("currency") if isinstance(data.get("currency"), str) else None
    if currency is None and payment is not None and isinstance(payment.get("currency"), str):
        currency = payment["currency"]

    network = data.get("network") if isinstance(data.get("network"), str) else None
    if network is None and payment is not None and isinstance(payment.get("network"), str):
        network = payment["network"]

    chain_id: int | None = None
    if is_valid_chain_id(data.get("chain_id")):
        chain_id = int(data["chain_id"])
    elif payment is not None and is_valid_chain_id(payment.get("chain_id")):
        chain_id = int(payment["chain_id"])
    else:
        chain_id = network_chain_id(network)

    amount = None
    for amt_key in ("amount", "net", "gross"):
        if amt_key in data and data[amt_key] is not None:
            amount = _to_decimal_or_none(data[amt_key])
            if amount is not None:
                break
    if amount is None and payment is not None:
        for amt_key in ("expected", "received", "paid"):
            if amt_key in payment and payment[amt_key] is not None:
                amount = _to_decimal_or_none(payment[amt_key])
                if amount is not None:
                    break

    kind = asset_kind(currency) if currency is not None else None
    return resource_id, status, paid_late_at, currency, kind, network, chain_id, amount


def verify_paymos_webhook_row(
    raw_body: bytes | bytearray | str | None,
    signature_header: str | None,
    received_at: int | None,
    *,
    webhook_secret: str | None,
    secondary_webhook_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    expected_environment: str | None = None,
    require_known_event_type: bool = True,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> tuple[Any, ...]:
    """Verify one raw Paymos webhook row into a canonical ``verified_webhooks`` tuple (with RFC 9457 dead-letter fields)."""
    if expected_environment is not None and expected_environment not in ALLOWED_WEBHOOK_ENVIRONMENTS:
        raise ValueError("expected_environment must be 'live', 'sandbox', or None.")

    if raw_body is None:
        return (
            False,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            False,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            400,
            "invalid_payload",
            "Webhook payload is malformed.",
        )

    now_sec: int | None
    if received_at is None:
        now_sec = None
    elif isinstance(received_at, bool) or not isinstance(received_at, int) or received_at < 1:
        return (
            False,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            False,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            400,
            "invalid_clock",
            "Webhook received_at must be a positive Unix integer timestamp.",
        )
    else:
        now_sec = received_at

    try:
        event, res = parse_webhook_event(
            raw_body,
            signature_header,
            webhook_secret,
            secondary_webhook_secret=secondary_webhook_secret,
            tolerance_seconds=tolerance_seconds,
            now_seconds=now_sec,
            max_body_bytes=max_body_bytes,
            require_known_event_type=require_known_event_type,
            expected_environment=expected_environment,
        )
    except WebhookError as exc:
        problem = webhook_error_to_problem(exc)
        return (
            False,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            False,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            problem.status,
            problem.code,
            problem.detail,
        )
    except ValueError:
        return (
            False,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            False,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            400,
            "invalid_webhook",
            "Webhook verification configuration or input is invalid.",
        )

    (
        resource_id,
        status,
        paid_late_at,
        currency,
        kind,
        network,
        chain_id,
        amount,
    ) = _extract_webhook_fields(event.data)

    data_json = json.dumps(event.data, separators=(",", ":"), ensure_ascii=False)
    return (
        True,
        event.event_id,
        event.event_type,
        event.version,
        event.occurred_at,
        res.timestamp,
        res.matched_secret_slot,
        event.is_test,
        event.is_paid_late,
        resource_id,
        status,
        paid_late_at,
        currency,
        kind,
        network,
        chain_id,
        amount,
        data_json,
        None,
        None,
        None,
    )


def verify_paymos_webhook_batch(
    rows: Iterable[Mapping[str, Any] | tuple[Any, Any, Any]],
    *,
    webhook_secret: str | None,
    secondary_webhook_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    expected_environment: str | None = None,
    require_known_event_type: bool = True,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    as_tuples: bool = False,
) -> list[Any]:
    """Verify a batch of raw webhook rows, emitting verified rows and scrubbed RFC 9457 dead-letter rows."""
    results: list[Any] = []
    for entry in rows:
        if isinstance(entry, Mapping):
            raw_body = entry.get("raw_body")
            sig_hdr = entry.get("signature_header")
            recv_at = entry.get("received_at")
        else:
            raw_body, sig_hdr, recv_at = entry

        row_tuple = verify_paymos_webhook_row(
            raw_body,
            sig_hdr,
            recv_at,
            webhook_secret=webhook_secret,
            secondary_webhook_secret=secondary_webhook_secret,
            tolerance_seconds=tolerance_seconds,
            expected_environment=expected_environment,
            require_known_event_type=require_known_event_type,
            max_body_bytes=max_body_bytes,
        )
        if as_tuples:
            results.append(row_tuple)
        else:
            results.append(dict(zip(_VERIFIED_WEBHOOK_FIELDS, row_tuple)))
    return results


def create_verify_webhook_udf(
    *,
    webhook_secret: str | None = None,
    secondary_webhook_secret: str | None = None,
    webhook_secret_env: str | None = None,
    secondary_webhook_secret_env: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    expected_environment: str | None = None,
    require_known_event_type: bool = True,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> Any:
    """Create a PySpark UDF returning :func:`verified_webhooks_schema` for DataFrame webhook verification.

    Prefer passing ``webhook_secret_env`` (e.g. ``"PAYMOS_WEBHOOK_SECRET"``) so secrets
    are resolved from Spark executor environment variables rather than serialized in UDF closures.
    """
    if webhook_secret is None and webhook_secret_env is None:
        raise ValueError("Specify either 'webhook_secret' or 'webhook_secret_env'.")
    if webhook_secret is not None and webhook_secret_env is not None:
        raise ValueError("Specify either 'webhook_secret' or 'webhook_secret_env', not both.")
    if webhook_secret_env is not None and (
        not isinstance(webhook_secret_env, str) or not webhook_secret_env.strip()
    ):
        raise ValueError("webhook_secret_env must be a non-empty environment variable name.")
    if secondary_webhook_secret is not None and secondary_webhook_secret_env is not None:
        raise ValueError(
            "Specify either 'secondary_webhook_secret' or 'secondary_webhook_secret_env', not both."
        )
    if secondary_webhook_secret_env is not None and (
        not isinstance(secondary_webhook_secret_env, str)
        or not secondary_webhook_secret_env.strip()
    ):
        raise ValueError(
            "secondary_webhook_secret_env must be a non-empty environment variable name."
        )
    if expected_environment is not None and expected_environment not in ALLOWED_WEBHOOK_ENVIRONMENTS:
        raise ValueError("expected_environment must be 'live', 'sandbox', or None.")

    try:
        from pyspark.sql.functions import udf
    except ImportError as exc:
        raise ImportError(
            "PySpark >= 4.0 is required for create_verify_webhook_udf. "
            "Install with: pip install 'spark-paymos-connector[spark]'"
        ) from exc

    import inspect

    schema = verified_webhooks_schema()

    def _verify(raw_body: Any, signature_header: Any, received_at: Any) -> tuple[Any, ...]:
        primary = (
            os.environ.get(webhook_secret_env, "")
            if webhook_secret_env is not None
            else webhook_secret
        )
        secondary = (
            os.environ.get(secondary_webhook_secret_env, "")
            if secondary_webhook_secret_env is not None
            else secondary_webhook_secret
        )
        return verify_paymos_webhook_row(
            raw_body,
            signature_header,
            received_at,
            webhook_secret=primary,
            secondary_webhook_secret=secondary or None,
            tolerance_seconds=tolerance_seconds,
            expected_environment=expected_environment,
            require_known_event_type=require_known_event_type,
            max_body_bytes=max_body_bytes,
        )

    if "useArrow" in inspect.signature(udf).parameters:
        return udf(_verify, returnType=schema, useArrow=False)
    return udf(_verify, returnType=schema)


def verify_webhooks_dataframe(
    df: Any,
    *,
    raw_body_col: str = "raw_body",
    signature_header_col: str = "signature_header",
    received_at_col: str = "received_at",
    webhook_secret: str | None = None,
    secondary_webhook_secret: str | None = None,
    webhook_secret_env: str | None = None,
    secondary_webhook_secret_env: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    expected_environment: str | None = None,
    require_known_event_type: bool = True,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    result_col: str = "_paymos_verified",
    column_prefix: str = "",
) -> Any:
    """Apply constant-time Paymos webhook verification to a PySpark DataFrame and expand structured columns.

    Raises :class:`ValueError` if any output column name collides with an existing column in ``df``
    (use ``column_prefix`` to namespace expanded verification columns when needed).
    """
    if (
        not isinstance(column_prefix, str)
        or contains_control_char(column_prefix)
        or contains_lone_surrogate(column_prefix)
    ):
        raise ValueError("column_prefix must be a control-free string.")
    if (
        not isinstance(result_col, str)
        or not result_col
        or contains_control_char(result_col)
        or contains_lone_surrogate(result_col)
    ):
        raise ValueError("result_col must be a non-empty control-free string.")

    try:
        from pyspark.sql.functions import col
    except ImportError as exc:
        raise ImportError(
            "PySpark >= 4.0 is required for verify_webhooks_dataframe. "
            "Install with: pip install 'spark-paymos-connector[spark]'"
        ) from exc

    existing_cols = list(df.columns)
    existing_set = set(existing_cols)
    if result_col in existing_set:
        raise ValueError(
            f"Input DataFrame already contains temporary column {result_col!r}; specify a distinct result_col."
        )
    output_col_names = [f"{column_prefix}{field_name}" for field_name in _VERIFIED_WEBHOOK_FIELDS]
    overlap = sorted(existing_set.intersection(output_col_names))
    if overlap:
        raise ValueError(
            f"Expanded webhook verification columns overlap existing DataFrame columns: {', '.join(overlap)}. "
            "Drop/rename the conflicting columns or pass column_prefix=..."
        )

    verify_udf = create_verify_webhook_udf(
        webhook_secret=webhook_secret,
        secondary_webhook_secret=secondary_webhook_secret,
        webhook_secret_env=webhook_secret_env,
        secondary_webhook_secret_env=secondary_webhook_secret_env,
        tolerance_seconds=tolerance_seconds,
        expected_environment=expected_environment,
        require_known_event_type=require_known_event_type,
        max_body_bytes=max_body_bytes,
    )
    with_struct = df.withColumn(
        result_col,
        verify_udf(col(raw_body_col), col(signature_header_col), col(received_at_col)),
    )
    select_exprs = [col(c) for c in existing_cols] + [
        col(f"{result_col}.{field_name}").alias(f"{column_prefix}{field_name}")
        for field_name in _VERIFIED_WEBHOOK_FIELDS
    ]
    return with_struct.select(*select_exprs)


def _is_spark_dataframe(obj: Any) -> bool:
    cls = type(obj)
    return cls.__name__ == "DataFrame" and cls.__module__.startswith("pyspark.sql")


def _extract_record_dict(rec: Any) -> dict[str, Any]:
    if isinstance(rec, Mapping):
        return dict(rec)
    if hasattr(rec, "asDict") and callable(rec.asDict):
        return dict(rec.asDict(recursive=False))
    raise TypeError("Records must be mappings or PySpark Row instances.")


def _extract_observation_ts(rec: Mapping[str, Any]) -> int:
    for key in ("occurred_at", "updated_at", "completed_at", "created_at"):
        val = rec.get(key)
        if isinstance(val, int) and not isinstance(val, bool):
            return int(val)
    return 0


def _reconcile_single_invoice(
    inv_id: str,
    events: list[tuple[int, int, Mapping[str, Any]]],
) -> dict[str, Any] | None:
    ordered_events = sorted(events, key=lambda t: (t[0], t[1]))
    current_status: str | None = None
    paid_late_at: int | None = None
    expires_at: int | None = None
    last_ts = 0
    currency: str | None = None
    network: str | None = None
    is_test: bool | None = None
    amount: Decimal | None = None
    ignored_regressions = 0

    def _apply_accepted_metadata(ts_val: int, rec_map: Mapping[str, Any]) -> None:
        nonlocal last_ts, currency, network, is_test, amount, expires_at
        if rec_map.get("currency") is not None:
            currency = str(rec_map["currency"])
        if rec_map.get("network") is not None:
            network = str(rec_map["network"])
        if isinstance(rec_map.get("is_test"), bool):
            is_test = rec_map["is_test"]
        parsed_amt = _to_decimal_or_none(rec_map.get("amount"))
        if parsed_amt is not None:
            amount = parsed_amt
        raw_exp = rec_map.get("expires_at")
        if (
            isinstance(raw_exp, int)
            and not isinstance(raw_exp, bool)
            and 1 <= raw_exp <= MAX_UNIX_TIMESTAMP
        ):
            expires_at = raw_exp
        if ts_val > last_ts:
            last_ts = ts_val

    for ts, _idx, rec in ordered_events:
        status = rec.get("status")
        event_type = rec.get("event_type")
        rec_late = rec.get("paid_late_at")
        raw_exp = rec.get("expires_at")
        eff_expires = (
            raw_exp
            if (
                isinstance(raw_exp, int)
                and not isinstance(raw_exp, bool)
                and 1 <= raw_exp <= MAX_UNIX_TIMESTAMP
            )
            else expires_at
        )

        is_late_event = event_type == "invoice.paid_late" or (
            isinstance(rec_late, int) and not isinstance(rec_late, bool) and rec_late >= 1
        )
        if is_late_event:
            valid_late_ts = (
                isinstance(rec_late, int)
                and not isinstance(rec_late, bool)
                and 1 <= rec_late <= MAX_UNIX_TIMESTAMP
            )
            valid_after_expiry = (
                eff_expires is None or (valid_late_ts and rec_late >= eff_expires)
            )
            if (
                status in _LATE_ALLOWED_SET
                and valid_late_ts
                and valid_after_expiry
                and (current_status is None or can_transition_invoice_status(current_status, status))
            ):
                current_status = str(status)
                # paid_late_at is write-once: preserve the first valid late payment timestamp.
                if paid_late_at is None:
                    paid_late_at = rec_late
                _apply_accepted_metadata(ts, rec)
            else:
                ignored_regressions += 1
            continue

        if not is_invoice_status(status):
            continue

        if current_status is None or can_transition_invoice_status(current_status, status):
            current_status = str(status)
            _apply_accepted_metadata(ts, rec)
        else:
            # Never mutate row metadata on ignored regressions / invalid transitions.
            ignored_regressions += 1

    if current_status is None:
        return None

    return {
        "invoice_id": inv_id,
        "status": current_status,
        "status_category": invoice_status_category(current_status),
        "is_paid_late": bool(
            current_status in _LATE_ALLOWED_SET and paid_late_at is not None
        ),
        "paid_late_at": paid_late_at,
        "currency": currency,
        "asset_kind": asset_kind(currency) if currency is not None else None,
        "network": network,
        "is_test": is_test,
        "amount": amount,
        "last_occurred_at": last_ts,
        "ignored_regressions": ignored_regressions,
    }


def _reconcile_spark_partition(rows_iter: Iterable[Any]) -> Iterable[tuple[Any, ...]]:
    """Distributed Spark partition reducer for :func:`reconcile_invoice_states` (zero driver ``.collect()``)."""
    grouped: dict[str, list[tuple[int, int, dict[str, Any]]]] = {}
    for row in rows_iter:
        rec = _extract_record_dict(row)
        inv_id = rec.get("_paymos_inv_key") or rec.get("invoice_id") or rec.get("resource_id")
        if not isinstance(inv_id, str) or not inv_id:
            continue
        seq_val = rec.get("_paymos_seq")
        seq_idx = int(seq_val) if isinstance(seq_val, int) and not isinstance(seq_val, bool) else 0
        ts_val = _extract_observation_ts(rec)
        grouped.setdefault(inv_id, []).append((ts_val, seq_idx, rec))

    for inv_id in sorted(grouped.keys()):
        result = _reconcile_single_invoice(inv_id, grouped[inv_id])
        if result is not None:
            yield (
                result["invoice_id"],
                result["status"],
                result["status_category"],
                result["is_paid_late"],
                result["paid_late_at"],
                result["currency"],
                result["asset_kind"],
                result["network"],
                result["is_test"],
                result["amount"],
                result["last_occurred_at"],
                result["ignored_regressions"],
            )


def reconcile_invoice_states(records: Any) -> Any:
    """Reconcile invoice observations enforcing Paymos's exact 9-state invoice lifecycle.

    Accepts either an iterable of dicts/rows (returning ``list[dict[str, Any]]``)
    or a PySpark ``DataFrame`` (returning a reconciled PySpark ``DataFrame`` computed
    distributedly across executors without calling ``.collect()`` on the driver).

    Invariants enforced:
    - Exact ``Invoice.cs`` transition table (``awaiting_client`` -> ``awaiting_payment``/``expired``/``cancelled``;
      ``awaiting_payment`` -> ``confirming``/``underpaid_waiting``/terminal; ``confirming``/``underpaid_waiting``
      can revert to ``awaiting_payment`` on reorg or advance to terminal; terminals immutable).
    - Ignored regressions never mutate ``amount``, ``currency``, ``asset_kind``, ``network``,
      ``is_test``, or ``last_occurred_at``.
    - ``invoice.paid_late`` preserves terminal ``expired`` or ``underpaid`` status, enforces
      ``paid_late_at >= expires_at`` when ``expires_at`` is present, and keeps ``paid_late_at``
      write-once (never promotes late payments to ``"paid"``).
    """
    if _is_spark_dataframe(records):
        from pyspark.sql import functions as F
        from pyspark.sql.types import (
            BooleanType,
            DecimalType,
            LongType,
            StringType,
            StructField,
            StructType,
        )

        out_schema = StructType(
            [
                StructField("invoice_id", StringType(), False),
                StructField("status", StringType(), False),
                StructField("status_category", StringType(), False),
                StructField("is_paid_late", BooleanType(), False),
                StructField("paid_late_at", LongType(), True),
                StructField("currency", StringType(), True),
                StructField("asset_kind", StringType(), True),
                StructField("network", StringType(), True),
                StructField("is_test", BooleanType(), True),
                StructField("amount", DecimalType(38, 18), True),
                StructField("last_occurred_at", LongType(), False),
                StructField("ignored_regressions", LongType(), False),
            ]
        )

        cols = set(records.columns)
        if "invoice_id" in cols and "resource_id" in cols:
            key_expr = F.coalesce(F.col("invoice_id").cast("string"), F.col("resource_id").cast("string"))
        elif "invoice_id" in cols:
            key_expr = F.col("invoice_id").cast("string")
        elif "resource_id" in cols:
            key_expr = F.col("resource_id").cast("string")
        else:
            return records.sparkSession.createDataFrame([], schema=out_schema)

        prepared = (
            records.withColumn("_paymos_inv_key", key_expr)
            .filter(F.col("_paymos_inv_key").isNotNull() & (F.col("_paymos_inv_key") != F.lit("")))
            .withColumn("_paymos_seq", F.monotonically_increasing_id())
            .repartition(F.col("_paymos_inv_key"))
        )
        rdd = prepared.rdd.mapPartitions(_reconcile_spark_partition)
        return records.sparkSession.createDataFrame(rdd, schema=out_schema).orderBy("invoice_id")

    raw_items = [_extract_record_dict(r) for r in records]
    grouped: dict[str, list[tuple[int, int, Mapping[str, Any]]]] = {}
    for seq_idx, rec in enumerate(raw_items):
        inv_id = rec.get("invoice_id") or rec.get("resource_id")
        if not isinstance(inv_id, str) or not inv_id:
            continue
        ts_val = _extract_observation_ts(rec)
        grouped.setdefault(inv_id, []).append((ts_val, seq_idx, rec))

    reconciled: list[dict[str, Any]] = []
    for inv_id in sorted(grouped.keys()):
        item = _reconcile_single_invoice(inv_id, grouped[inv_id])
        if item is not None:
            reconciled.append(item)
    return reconciled


def aggregate_settlements(
    records: Any,
    *,
    resource: str = "invoices",
    include_paid_late: bool = True,
) -> Any:
    """Compute exact ``Decimal`` settlement totals separating stablecoins from gold-backed ``XAUT``.

    Supports both ``"invoices"`` (summing settled ``paid``/``paid_over`` amounts plus
    separate ``late_total`` for ``paid_late_at > 0`` rows) and
    ``"payment_channel_deposits"`` (summing ``confirmed`` ``gross``, ``fee``, and ``net``).
    Accepts either an iterable of dicts/rows or a PySpark ``DataFrame`` (executed natively
    in distributed Spark SQL with ``DecimalType(38, 18)`` and zero driver ``.collect()``).
    """
    if resource not in ("invoices", "payment_channel_deposits"):
        raise ValueError("resource must be 'invoices' or 'payment_channel_deposits'.")

    if _is_spark_dataframe(records):
        from pyspark.sql import functions as F
        from pyspark.sql.types import DecimalType

        cols = set(records.columns)
        dec_type = DecimalType(38, 18)
        zero_dec = F.lit(0).cast(dec_type)

        cur_col = F.upper(F.trim(F.col("currency").cast("string")))
        kind_col = (
            F.when(cur_col.isin(*STABLECOINS), F.lit("stablecoin"))
            .when(cur_col.isin(*GOLD_BACKED_ASSETS), F.lit("gold_backed"))
            .when(cur_col.isin(*FIAT_CURRENCIES), F.lit("fiat"))
            .otherwise(F.lit("unknown"))
        )
        if "network" in cols:
            net_trimmed = F.trim(F.col("network").cast("string"))
            net_col = F.upper(
                F.when(net_trimmed.isNotNull() & (net_trimmed != F.lit("")), net_trimmed).otherwise(
                    F.lit("UNSPECIFIED")
                )
            )
        else:
            net_col = F.lit("UNSPECIFIED")

        if "is_test" in cols:
            is_test_col = F.coalesce(F.col("is_test").cast("boolean"), F.lit(False))
        else:
            is_test_col = F.lit(False)

        status_col = F.coalesce(F.col("status").cast("string"), F.lit(""))

        base_df = records.filter(cur_col.isNotNull() & (cur_col != F.lit(""))).select(
            cur_col.alias("currency"),
            kind_col.alias("asset_kind"),
            net_col.alias("network"),
            is_test_col.alias("is_test"),
            status_col.alias("_status"),
            *(
                [
                    F.col("amount").cast(dec_type).alias("_amount"),
                    (
                        F.col("paid_late_at").cast("long")
                        if "paid_late_at" in cols
                        else F.lit(None).cast("long")
                    ).alias("_paid_late_at"),
                ]
                if resource == "invoices"
                else [
                    F.col("gross").cast(dec_type).alias("_gross"),
                    (
                        F.col("fee").cast(dec_type)
                        if "fee" in cols
                        else zero_dec
                    ).alias("_fee"),
                    F.col("net").cast(dec_type).alias("_net"),
                ]
            ),
        )

        if resource == "invoices":
            is_settled = F.col("_status").isin(*SETTLED_INVOICE_STATUSES)
            is_late = (
                F.col("_status").isin(*LATE_PAYMENT_ALLOWED_STATUSES)
                & F.col("_paid_late_at").isNotNull()
                & (F.col("_paid_late_at") >= F.lit(1))
            )
            cond = is_settled | (F.lit(bool(include_paid_late)) & is_late)
            filtered = base_df.filter(F.col("_amount").isNotNull() & cond)
            return (
                filtered.groupBy("currency", "asset_kind", "network", "is_test")
                .agg(
                    F.sum(F.when(is_settled, F.lit(1)).otherwise(F.lit(0)))
                    .cast("long")
                    .alias("settled_count"),
                    F.sum(F.when((~is_settled) & is_late, F.lit(1)).otherwise(F.lit(0)))
                    .cast("long")
                    .alias("late_count"),
                    F.coalesce(
                        F.sum(F.when(is_settled, F.col("_amount")).otherwise(zero_dec)),
                        zero_dec,
                    )
                    .cast(dec_type)
                    .alias("gross_total"),
                    zero_dec.alias("fee_total"),
                    F.coalesce(
                        F.sum(F.when(is_settled, F.col("_amount")).otherwise(zero_dec)),
                        zero_dec,
                    )
                    .cast(dec_type)
                    .alias("net_total"),
                    F.coalesce(
                        F.sum(F.when((~is_settled) & is_late, F.col("_amount")).otherwise(zero_dec)),
                        zero_dec,
                    )
                    .cast(dec_type)
                    .alias("late_total"),
                )
                .orderBy("currency", "asset_kind", "network", "is_test")
            )

        filtered = base_df.filter(
            (F.col("_status") == F.lit("confirmed"))
            & F.col("_gross").isNotNull()
            & F.col("_net").isNotNull()
        )
        return (
            filtered.groupBy("currency", "asset_kind", "network", "is_test")
            .agg(
                F.count(F.lit(1)).cast("long").alias("settled_count"),
                F.lit(0).cast("long").alias("late_count"),
                F.coalesce(F.sum(F.col("_gross")), zero_dec).cast(dec_type).alias("gross_total"),
                F.coalesce(F.sum(F.coalesce(F.col("_fee"), zero_dec)), zero_dec)
                .cast(dec_type)
                .alias("fee_total"),
                F.coalesce(F.sum(F.col("_net")), zero_dec).cast(dec_type).alias("net_total"),
                zero_dec.alias("late_total"),
            )
            .orderBy("currency", "asset_kind", "network", "is_test")
        )

    raw_items = [_extract_record_dict(r) for r in records]
    buckets: dict[tuple[str, str, str, bool], dict[str, Any]] = {}

    for rec in raw_items:
        currency_raw = rec.get("currency")
        if not isinstance(currency_raw, str) or not currency_raw.strip():
            continue
        currency = currency_raw.strip().upper()
        kind = asset_kind(currency)
        network = str(rec.get("network") or "UNSPECIFIED").upper()
        is_test = bool(rec.get("is_test", False))
        status = str(rec.get("status") or "")

        key = (currency, kind, network, is_test)

        if resource == "invoices":
            is_settled = status in _SETTLED_SET
            raw_late = rec.get("paid_late_at")
            is_late = (
                status in _LATE_ALLOWED_SET
                and isinstance(raw_late, int)
                and not isinstance(raw_late, bool)
                and raw_late >= 1
            )
            if not is_settled and not (include_paid_late and is_late):
                continue
            amt = _to_decimal_or_none(rec.get("amount"))
            if amt is None:
                continue
            bucket = buckets.setdefault(
                key,
                {
                    "currency": currency,
                    "asset_kind": kind,
                    "network": network,
                    "is_test": is_test,
                    "settled_count": 0,
                    "late_count": 0,
                    "gross_total": Decimal("0"),
                    "fee_total": Decimal("0"),
                    "net_total": Decimal("0"),
                    "late_total": Decimal("0"),
                },
            )
            if is_settled:
                bucket["settled_count"] += 1
                bucket["gross_total"] += amt
                bucket["net_total"] += amt
            elif is_late:
                bucket["late_count"] += 1
                bucket["late_total"] += amt
        else:
            if status != "confirmed":
                continue
            gross = _to_decimal_or_none(rec.get("gross"))
            fee = _to_decimal_or_none(rec.get("fee")) or Decimal("0")
            net = _to_decimal_or_none(rec.get("net"))
            if gross is None or net is None:
                continue
            bucket = buckets.setdefault(
                key,
                {
                    "currency": currency,
                    "asset_kind": kind,
                    "network": network,
                    "is_test": is_test,
                    "settled_count": 0,
                    "late_count": 0,
                    "gross_total": Decimal("0"),
                    "fee_total": Decimal("0"),
                    "net_total": Decimal("0"),
                    "late_total": Decimal("0"),
                },
            )
            bucket["settled_count"] += 1
            bucket["gross_total"] += gross
            bucket["fee_total"] += fee
            bucket["net_total"] += net

    return [buckets[k] for k in sorted(buckets.keys())]
