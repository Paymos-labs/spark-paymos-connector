"""Canonical exact-precision Paymos schemas and row mappers for Apache Spark 4.0 DataFrames.

Design guarantees:
- Importable cleanly in standalone zero-dependency Python without ``pyspark`` installed.
- Monetary columns (``amount``, ``fee``, ``gross``, ``net``, ``available``) ALWAYS use
  exact ``DecimalType(38, 18)`` — NEVER binary ``DoubleType`` or ``FloatType``.
- Fee percentages (``applied_fee_percent``, ``customer_fee_percent``) use exact
  ``DecimalType(10, 4)``.
- ``chain_id`` uses signed 64-bit ``LongType`` supporting Paymos's negative non-EVM
  chain IDs (``TON = -239``, ``TON_TESTNET = -3``, ``SOL = -2``, ``NEAR = -15``,
  ``SUI = -21``) alongside positive EVM and Tron chain IDs.
- Unix timestamps use ``LongType`` and ``is_test`` uses ``BooleanType``.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
import re
from types import MappingProxyType
from typing import Any

from .catalog import (
    asset_kind,
    invoice_status_category,
    is_valid_chain_id,
    network_chain_id,
)

__all__ = (
    "SUPPORTED_BATCH_RESOURCES",
    "SUPPORTED_SCHEMA_RESOURCES",
    "SUPPORTED_STREAM_RESOURCES",
    "SCHEMA_SPECS",
    "balances_schema",
    "build_spark_schema",
    "extract_schema_field_names",
    "invoices_schema",
    "payment_channel_deposits_schema",
    "payment_channels_schema",
    "project_row_to_schema",
    "refunds_schema",
    "row_for_resource",
    "row_from_balance",
    "row_from_invoice",
    "row_from_payment_channel",
    "row_from_payment_channel_deposit",
    "row_from_refund",
    "row_from_withdrawal",
    "verified_webhooks_schema",
    "withdrawals_schema",
)

SUPPORTED_BATCH_RESOURCES: tuple[str, ...] = (
    "invoices",
    "payment_channels",
    "payment_channel_deposits",
    "refunds",
    "withdrawals",
    "balances",
)
SUPPORTED_STREAM_RESOURCES: tuple[str, ...] = ("payment_channel_deposits",)
SUPPORTED_SCHEMA_RESOURCES: tuple[str, ...] = SUPPORTED_BATCH_RESOURCES + ("verified_webhooks",)

# Each field entry is (column_name, logical_type, nullable).
# Logical types: "string", "boolean", "long", "decimal(38,18)", "decimal(10,4)".
SCHEMA_SPECS: Mapping[str, tuple[tuple[str, str, bool], ...]] = MappingProxyType(
    {
        "invoices": (
            ("invoice_id", "string", False),
            ("project_id", "string", True),
            ("external_order_id", "string", True),
            ("client_id", "string", True),
            ("status", "string", False),
            ("status_category", "string", False),
            ("is_final", "boolean", True),
            ("is_test", "boolean", False),
            ("amount", "decimal(38,18)", True),
            ("currency", "string", True),
            ("asset_kind", "string", True),
            ("network", "string", True),
            ("chain_id", "long", True),
            ("hosted_checkout_url", "string", True),
            ("created_at", "long", True),
            ("expires_at", "long", True),
            ("completed_at", "long", True),
            ("paid_late_at", "long", True),
        ),
        "payment_channel_deposits": (
            ("id", "string", False),
            ("payment_channel_id", "string", True),
            ("project_id", "string", True),
            ("payment_channel_external_id", "string", True),
            ("status", "string", False),
            ("is_final", "boolean", True),
            ("is_test", "boolean", False),
            ("currency", "string", True),
            ("asset_kind", "string", True),
            ("network", "string", True),
            ("chain_id", "long", True),
            ("contract_address", "string", True),
            ("gross", "decimal(38,18)", True),
            ("fee", "decimal(38,18)", True),
            ("net", "decimal(38,18)", True),
            ("applied_fee_percent", "decimal(10,4)", True),
            ("customer_fee_percent", "decimal(10,4)", True),
            ("tx_hash", "string", True),
            ("transfer_id", "string", True),
            ("source_address", "string", True),
            ("destination_address", "string", True),
            ("block_height", "long", True),
            ("first_included_block_timestamp", "long", True),
            ("explorer_url", "string", True),
            ("created_at", "long", True),
            ("updated_at", "long", True),
            ("confirmed_at", "long", True),
        ),
        "payment_channels": (
            ("id", "string", False),
            ("project_id", "string", True),
            ("external_id", "string", True),
            ("status", "string", False),
            ("is_accepting_payments", "boolean", True),
            ("is_fully_provisioned", "boolean", True),
            ("is_test", "boolean", False),
            ("applied_fee_percent", "decimal(10,4)", True),
            ("customer_fee_percent", "decimal(10,4)", True),
            ("networks_json", "string", True),
            ("created_at", "long", True),
            ("updated_at", "long", True),
        ),
        "refunds": (
            ("withdrawal_id", "string", False),
            ("invoice_id", "string", True),
            ("project_id", "string", True),
            ("mode", "string", True),
            ("type", "string", True),
            ("external_order_id", "string", True),
            ("status", "string", False),
            ("is_final", "boolean", True),
            ("is_test", "boolean", False),
            ("amount", "decimal(38,18)", True),
            ("fee", "decimal(38,18)", True),
            ("currency", "string", True),
            ("asset_kind", "string", True),
            ("network", "string", True),
            ("chain_id", "long", True),
            ("destination_address", "string", True),
            ("first_sender", "string", True),
            ("tx_hash", "string", True),
            ("explorer_url", "string", True),
            ("created_at", "long", True),
            ("completed_at", "long", True),
            ("failed_at", "long", True),
            ("cancelled_at", "long", True),
        ),
        "withdrawals": (
            ("withdrawal_id", "string", False),
            ("external_order_id", "string", True),
            ("status", "string", False),
            ("is_final", "boolean", True),
            ("is_test", "boolean", False),
            ("amount", "decimal(38,18)", True),
            ("fee", "decimal(38,18)", True),
            ("currency", "string", True),
            ("asset_kind", "string", True),
            ("network", "string", True),
            ("chain_id", "long", True),
            ("destination_address", "string", True),
            ("created_at", "long", True),
            ("completed_at", "long", True),
            ("failed_at", "long", True),
            ("cancelled_at", "long", True),
        ),
        "balances": (
            ("currency", "string", False),
            ("asset_kind", "string", False),
            ("available", "decimal(38,18)", False),
        ),
        "verified_webhooks": (
            ("valid", "boolean", False),
            ("event_id", "string", True),
            ("event_type", "string", True),
            ("version", "long", True),
            ("occurred_at", "long", True),
            ("signature_timestamp", "long", True),
            ("matched_secret_slot", "string", True),
            ("is_test", "boolean", True),
            ("is_paid_late", "boolean", False),
            ("resource_id", "string", True),
            ("status", "string", True),
            ("paid_late_at", "long", True),
            ("currency", "string", True),
            ("asset_kind", "string", True),
            ("network", "string", True),
            ("chain_id", "long", True),
            ("amount", "decimal(38,18)", True),
            ("data_json", "string", True),
            ("problem_status", "long", True),
            ("problem_code", "string", True),
            ("problem_detail", "string", True),
        ),
    }
)

_RFC3339_RE = re.compile(
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]{1,9}))?(?:([Zz])|([+-])([0-9]{2}):([0-9]{2}))\Z",
    re.ASCII,
)


def _spark_type_for_logical(logical: str) -> Any:
    try:
        from pyspark.sql.types import BooleanType, DecimalType, LongType, StringType
    except ImportError as exc:
        raise ImportError(
            "PySpark >= 4.0 is required to construct Spark StructType schemas. "
            "Install with: pip install 'spark-paymos-connector[spark]'"
        ) from exc

    if logical == "string":
        return StringType()
    if logical == "boolean":
        return BooleanType()
    if logical == "long":
        return LongType()
    if logical == "decimal(38,18)":
        return DecimalType(38, 18)
    if logical == "decimal(10,4)":
        return DecimalType(10, 4)
    raise ValueError(f"Unsupported logical schema type: {logical!r}")


def build_spark_schema(resource: str) -> Any:
    """Build an explicit PySpark ``StructType`` schema for ``resource`` (never uses floats for money)."""
    if resource not in SCHEMA_SPECS:
        raise ValueError(
            f"Unsupported Paymos Spark resource {resource!r}. "
            f"Expected one of: {', '.join(SUPPORTED_SCHEMA_RESOURCES)}."
        )
    try:
        from pyspark.sql.types import StructField, StructType
    except ImportError as exc:
        raise ImportError(
            "PySpark >= 4.0 is required to construct Spark StructType schemas. "
            "Install with: pip install 'spark-paymos-connector[spark]'"
        ) from exc

    return StructType(
        [
            StructField(name, _spark_type_for_logical(logical), nullable)
            for name, logical, nullable in SCHEMA_SPECS[resource]
        ]
    )


def invoices_schema() -> Any:
    """Return explicit PySpark ``StructType`` for Paymos ``invoices``."""
    return build_spark_schema("invoices")


def payment_channel_deposits_schema() -> Any:
    """Return explicit PySpark ``StructType`` for Paymos ``payment_channel_deposits``."""
    return build_spark_schema("payment_channel_deposits")


def payment_channels_schema() -> Any:
    """Return explicit PySpark ``StructType`` for Paymos ``payment_channels``."""
    return build_spark_schema("payment_channels")


def refunds_schema() -> Any:
    """Return explicit PySpark ``StructType`` for Paymos ``refunds``."""
    return build_spark_schema("refunds")


def withdrawals_schema() -> Any:
    """Return explicit PySpark ``StructType`` for Paymos ``withdrawals``."""
    return build_spark_schema("withdrawals")


def balances_schema() -> Any:
    """Return explicit PySpark ``StructType`` for Paymos ``balances``."""
    return build_spark_schema("balances")


def verified_webhooks_schema() -> Any:
    """Return explicit PySpark ``StructType`` for verified Paymos webhook DataFrame rows."""
    return build_spark_schema("verified_webhooks")


def _validate_decimal_bounds(
    dec: Decimal,
    *,
    precision: int,
    scale: int,
    field_label: str = "Decimal field",
) -> Decimal:
    if not dec.is_finite():
        raise ValueError(f"{field_label} must be a finite decimal.")
    tup = dec.as_tuple()
    exp = int(tup.exponent)  # safe because dec.is_finite() is True
    digits = tup.digits
    frac_digits = max(0, -exp)
    if frac_digits > scale:
        raise ValueError(
            f"{field_label} has {frac_digits} fractional digits, exceeding Decimal({precision}, {scale}) limit ({scale})."
        )
    first_nz = 0
    while first_nz < len(digits) and digits[first_nz] == 0:
        first_nz += 1
    if first_nz < len(digits):
        sig_len = len(digits) - first_nz
        int_digits = max(0, sig_len + exp)
        max_int_digits = precision - scale
        if int_digits > max_int_digits:
            raise ValueError(
                f"{field_label} has {int_digits} integer digits, exceeding Decimal({precision}, {scale}) limit ({max_int_digits})."
            )
    return dec


def _to_decimal_or_none(value: Any, *, field_label: str = "Amount") -> Decimal | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"{field_label} must be a decimal string or Decimal, never bool.")
    if isinstance(value, Decimal):
        return _validate_decimal_bounds(value, precision=38, scale=18, field_label=field_label)
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            raise ValueError(f"{field_label} must not be an empty decimal string.")
        try:
            dec = Decimal(stripped)
        except InvalidOperation as exc:
            raise ValueError(f"{field_label} is not a valid decimal string.") from exc
        return _validate_decimal_bounds(dec, precision=38, scale=18, field_label=field_label)
    raise ValueError(f"{field_label} must be a decimal string or Decimal (never float/int).")


def _to_fee_percent_decimal_or_none(value: Any, *, field_label: str = "Fee percent") -> Decimal | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"{field_label} must be a finite numeric value or decimal string, never bool.")
    if isinstance(value, Decimal):
        return _validate_decimal_bounds(value, precision=10, scale=4, field_label=field_label)
    if isinstance(value, (int, float)):
        try:
            dec = Decimal(str(value))
        except InvalidOperation as exc:
            raise ValueError(f"{field_label} is not a valid finite decimal.") from exc
        return _validate_decimal_bounds(dec, precision=10, scale=4, field_label=field_label)
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            raise ValueError(f"{field_label} must not be an empty string.")
        try:
            dec = Decimal(stripped)
        except InvalidOperation as exc:
            raise ValueError(f"{field_label} is not a valid decimal string.") from exc
        return _validate_decimal_bounds(dec, precision=10, scale=4, field_label=field_label)
    raise ValueError(f"{field_label} must be numeric, Decimal, or decimal string.")


def _require_strict_bool(item: Mapping[str, Any], key: str) -> bool:
    val = item.get(key)
    if not isinstance(val, bool):
        raise ValueError(f"Field '{key}' must be a strict boolean.")
    return val


def _to_unix_long_or_none(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        m = _RFC3339_RE.fullmatch(value.strip())
        if m is None:
            return None
        year, month, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
        hour, minute, second = int(m.group(4)), int(m.group(5)), int(m.group(6))
        if m.group(8) is not None:
            tz = timezone.utc
        else:
            sign = 1 if m.group(9) == "+" else -1
            tz = timezone(timedelta(hours=sign * int(m.group(10)), minutes=sign * int(m.group(11))))
        try:
            return int(datetime(year, month, day, hour, minute, second, tzinfo=tz).timestamp())
        except ValueError:
            return None
    return None


def _to_bool_or_none(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _to_str_or_none(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _resolve_chain_id(item: Mapping[str, Any], network: str | None) -> int | None:
    raw = item.get("chain_id")
    if is_valid_chain_id(raw):
        return int(raw)
    payment = item.get("payment")
    if isinstance(payment, Mapping):
        p_chain = payment.get("chain_id")
        if is_valid_chain_id(p_chain):
            return int(p_chain)
    return network_chain_id(network)


def row_from_invoice(item: Mapping[str, Any]) -> tuple[Any, ...]:
    """Convert a validated Paymos invoice dict into an exact-precision row tuple."""
    status = str(item.get("status") or "")
    currency = _to_str_or_none(item.get("currency"))
    payment = item.get("payment") if isinstance(item.get("payment"), Mapping) else None
    network = _to_str_or_none(item.get("network"))
    if network is None and payment is not None:
        network = _to_str_or_none(payment.get("network"))
    checkout_url = _to_str_or_none(item.get("hosted_checkout_url")) or _to_str_or_none(
        item.get("payment_url")
    )
    return (
        str(item["invoice_id"]),
        _to_str_or_none(item.get("project_id")),
        _to_str_or_none(item.get("external_order_id")),
        _to_str_or_none(item.get("client_id")),
        status,
        invoice_status_category(status),
        _to_bool_or_none(item.get("is_final")),
        _require_strict_bool(item, "is_test"),
        _to_decimal_or_none(item.get("amount"), field_label="amount"),
        currency,
        asset_kind(currency) if currency is not None else None,
        network,
        _resolve_chain_id(item, network),
        checkout_url,
        _to_unix_long_or_none(item.get("created_at")),
        _to_unix_long_or_none(item.get("expires_at")),
        _to_unix_long_or_none(item.get("completed_at")),
        _to_unix_long_or_none(item.get("paid_late_at")),
    )


def row_from_payment_channel_deposit(item: Mapping[str, Any]) -> tuple[Any, ...]:
    """Convert a validated Paymos payment channel deposit dict into an exact-precision row tuple."""
    currency = _to_str_or_none(item.get("currency"))
    network = _to_str_or_none(item.get("network"))
    block_height = item.get("block_height")
    clean_block = (
        block_height
        if (isinstance(block_height, int) and not isinstance(block_height, bool))
        else None
    )
    return (
        str(item["id"]),
        _to_str_or_none(item.get("payment_channel_id")),
        _to_str_or_none(item.get("project_id")),
        _to_str_or_none(item.get("payment_channel_external_id")),
        str(item.get("status") or ""),
        _to_bool_or_none(item.get("is_final")),
        _require_strict_bool(item, "is_test"),
        currency,
        asset_kind(currency) if currency is not None else None,
        network,
        _resolve_chain_id(item, network),
        _to_str_or_none(item.get("contract_address")),
        _to_decimal_or_none(item.get("gross"), field_label="gross"),
        _to_decimal_or_none(item.get("fee"), field_label="fee"),
        _to_decimal_or_none(item.get("net"), field_label="net"),
        _to_fee_percent_decimal_or_none(
            item.get("applied_fee_percent"), field_label="applied_fee_percent"
        ),
        _to_fee_percent_decimal_or_none(
            item.get("customer_fee_percent"), field_label="customer_fee_percent"
        ),
        _to_str_or_none(item.get("tx_hash")),
        _to_str_or_none(item.get("transfer_id")),
        _to_str_or_none(item.get("source_address")),
        _to_str_or_none(item.get("destination_address")),
        clean_block,
        _to_unix_long_or_none(item.get("first_included_block_timestamp")),
        _to_str_or_none(item.get("explorer_url")),
        _to_unix_long_or_none(item.get("created_at")),
        _to_unix_long_or_none(item.get("updated_at")),
        _to_unix_long_or_none(item.get("confirmed_at")),
    )


def row_from_payment_channel(item: Mapping[str, Any]) -> tuple[Any, ...]:
    """Convert a validated Paymos payment channel dict into an exact-precision row tuple."""
    networks = item.get("networks")
    networks_json = (
        json.dumps(networks, separators=(",", ":"), ensure_ascii=False)
        if networks is not None
        else None
    )
    return (
        str(item["id"]),
        _to_str_or_none(item.get("project_id")),
        _to_str_or_none(item.get("external_id")),
        str(item.get("status") or ""),
        _to_bool_or_none(item.get("is_accepting_payments")),
        _to_bool_or_none(item.get("is_fully_provisioned")),
        _require_strict_bool(item, "is_test"),
        _to_fee_percent_decimal_or_none(
            item.get("applied_fee_percent"), field_label="applied_fee_percent"
        ),
        _to_fee_percent_decimal_or_none(
            item.get("customer_fee_percent"), field_label="customer_fee_percent"
        ),
        networks_json,
        _to_unix_long_or_none(item.get("created_at")),
        _to_unix_long_or_none(item.get("updated_at")),
    )


def row_from_refund(item: Mapping[str, Any]) -> tuple[Any, ...]:
    """Convert a validated Paymos refund dict into an exact-precision row tuple."""
    currency = _to_str_or_none(item.get("currency"))
    network = _to_str_or_none(item.get("network"))
    return (
        str(item["withdrawal_id"]),
        _to_str_or_none(item.get("invoice_id")),
        _to_str_or_none(item.get("project_id")),
        _to_str_or_none(item.get("mode")),
        _to_str_or_none(item.get("type")),
        _to_str_or_none(item.get("external_order_id")),
        str(item.get("status") or ""),
        _to_bool_or_none(item.get("is_final")),
        _require_strict_bool(item, "is_test"),
        _to_decimal_or_none(item.get("amount"), field_label="amount"),
        _to_decimal_or_none(item.get("fee"), field_label="fee"),
        currency,
        asset_kind(currency) if currency is not None else None,
        network,
        _resolve_chain_id(item, network),
        _to_str_or_none(item.get("destination_address")),
        _to_str_or_none(item.get("first_sender")),
        _to_str_or_none(item.get("tx_hash")),
        _to_str_or_none(item.get("explorer_url")),
        _to_unix_long_or_none(item.get("created_at")),
        _to_unix_long_or_none(item.get("completed_at")),
        _to_unix_long_or_none(item.get("failed_at")),
        _to_unix_long_or_none(item.get("cancelled_at")),
    )


def row_from_withdrawal(item: Mapping[str, Any]) -> tuple[Any, ...]:
    """Convert a validated Paymos withdrawal dict into an exact-precision row tuple."""
    currency = _to_str_or_none(item.get("currency"))
    network = _to_str_or_none(item.get("network"))
    return (
        str(item["withdrawal_id"]),
        _to_str_or_none(item.get("external_order_id")),
        str(item.get("status") or ""),
        _to_bool_or_none(item.get("is_final")),
        _require_strict_bool(item, "is_test"),
        _to_decimal_or_none(item.get("amount"), field_label="amount"),
        _to_decimal_or_none(item.get("fee"), field_label="fee"),
        currency,
        asset_kind(currency) if currency is not None else None,
        network,
        _resolve_chain_id(item, network),
        _to_str_or_none(item.get("destination_address")),
        _to_unix_long_or_none(item.get("created_at")),
        _to_unix_long_or_none(item.get("completed_at")),
        _to_unix_long_or_none(item.get("failed_at")),
        _to_unix_long_or_none(item.get("cancelled_at")),
    )


def row_from_balance(item: Mapping[str, Any]) -> tuple[Any, ...]:
    """Convert a validated Paymos balance dict into an exact-precision row tuple."""
    currency = str(item["currency"])
    avail = _to_decimal_or_none(item["available"])
    if avail is None:
        raise ValueError("Balance available amount must be a valid decimal string.")
    return (currency, asset_kind(currency), avail)


_ROW_BUILDERS = {
    "invoices": row_from_invoice,
    "payment_channel_deposits": row_from_payment_channel_deposit,
    "payment_channels": row_from_payment_channel,
    "refunds": row_from_refund,
    "withdrawals": row_from_withdrawal,
    "balances": row_from_balance,
}


def row_for_resource(resource: str, item: Mapping[str, Any]) -> tuple[Any, ...]:
    """Convert a Paymos API item mapping into the canonical row tuple for ``resource``."""
    builder = _ROW_BUILDERS.get(resource)
    if builder is None:
        raise ValueError(f"Unsupported Paymos batch resource: {resource!r}")
    return builder(item)


def extract_schema_field_names(schema: Any) -> tuple[str, ...] | None:
    """Extract ordered field names from a PySpark ``StructType`` or pure-Python spec sequence."""
    if schema is None:
        return None
    if hasattr(schema, "fieldNames") and callable(schema.fieldNames):
        return tuple(str(name) for name in schema.fieldNames())
    if isinstance(schema, Sequence) and not isinstance(schema, (str, bytes, bytearray)):
        names: list[str] = []
        for entry in schema:
            if isinstance(entry, tuple) and len(entry) >= 1 and isinstance(entry[0], str):
                names.append(entry[0])
            elif isinstance(entry, str):
                names.append(entry)
            else:
                return None
        return tuple(names)
    return None


def project_row_to_schema(
    resource: str,
    full_row: tuple[Any, ...],
    requested_fields: tuple[str, ...] | None,
) -> tuple[Any, ...]:
    """Project a full canonical row tuple onto ``requested_fields`` when a subset/reordered schema is used."""
    canonical_names = tuple(spec[0] for spec in SCHEMA_SPECS[resource])
    if requested_fields is None or requested_fields == canonical_names:
        return full_row
    index_by_name = {name: idx for idx, name in enumerate(canonical_names)}
    return tuple(full_row[index_by_name[name]] if name in index_by_name else None for name in requested_fields)
