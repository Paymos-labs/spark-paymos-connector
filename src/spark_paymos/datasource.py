"""Authentic Apache Spark 4.0 Python DataSource API connector for Paymos Merchant API v1.

Usage with Apache Spark 4.0+:

.. code-block:: python

    from pyspark.sql import SparkSession
    from spark_paymos import PaymosDataSource

    spark = SparkSession.builder.appName("paymos-ledger").getOrCreate()
    spark.dataSource.register(PaymosDataSource)

    # Batch ingestion with parallel time-range partitioning:
    invoices_df = (
        spark.read.format("paymos")
        .option("resource", "invoices")
        .option("api_key_env", "PAYMOS_API_KEY")
        .option("api_secret_env", "PAYMOS_API_SECRET")
        .option("created_from", "1700000000")
        .option("created_to", "1700086400")
        .option("num_partitions", "4")
        .load()
    )

    # Structured Streaming on Paymos's monotonic payment-channel deposit watermark feed:
    deposits_stream = (
        spark.readStream.format("paymos")
        .option("resource", "payment_channel_deposits")
        .option("api_key_env", "PAYMOS_API_KEY")
        .option("api_secret_env", "PAYMOS_API_SECRET")
        .load()
    )
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
import json
import os
import re
from typing import Any

from .catalog import (
    API_BASE_URL,
    DEFAULT_MAX_PAGES,
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_LIST_UNIX_TIMESTAMP,
)
from .redactor import REDACTED, mask_key, redact_secrets, sanitize_for_display
from .schemas import (
    SCHEMA_SPECS,
    SUPPORTED_BATCH_RESOURCES,
    SUPPORTED_STREAM_RESOURCES,
    build_spark_schema,
    extract_schema_field_names,
    project_row_to_schema,
    row_for_resource,
)
from .transport import (
    DEFAULT_MAX_RETRIES,
    MAX_ALLOWED_PAGES,
    PaymosClient,
    PaymosConfigurationError,
    PaymosError,
    PaymosValidationError,
)

try:
    from pyspark.sql.datasource import (
        DataSource as _SparkDataSourceBase,
        DataSourceReader as _SparkDataSourceReaderBase,
        DataSourceStreamReader as _SparkDataSourceStreamReaderBase,
        InputPartition as _SparkInputPartitionBase,
    )

    PYSPARK_DATASOURCE_AVAILABLE = True
except ImportError:
    PYSPARK_DATASOURCE_AVAILABLE = False

    class _SparkInputPartitionBase:  # type: ignore[no-redef]
        """Pure-Python fallback base for ``pyspark.sql.datasource.InputPartition``."""

        def __init__(self, value: Any = None) -> None:
            self.value = value

    class _SparkDataSourceBase:  # type: ignore[no-redef]
        """Pure-Python fallback base for ``pyspark.sql.datasource.DataSource``."""

        def __init__(self, options: Mapping[str, str]) -> None:
            self.options = dict(options)

    class _SparkDataSourceReaderBase:  # type: ignore[no-redef]
        """Pure-Python fallback base for ``pyspark.sql.datasource.DataSourceReader``."""

    class _SparkDataSourceStreamReaderBase:  # type: ignore[no-redef]
        """Pure-Python fallback base for ``pyspark.sql.datasource.DataSourceStreamReader``."""


__all__ = (
    "DEFAULT_API_KEY_ENV",
    "DEFAULT_API_SECRET_ENV",
    "MAX_NUM_PARTITIONS",
    "PYSPARK_DATASOURCE_AVAILABLE",
    "PaymosDataSource",
    "PaymosDataSourceReader",
    "PaymosDepositStreamReader",
    "PaymosDepositWatermarkPartition",
    "PaymosSinglePartition",
    "PaymosTimeSlicePartition",
    "split_time_range",
)

DEFAULT_API_KEY_ENV = "PAYMOS_API_KEY"
DEFAULT_API_SECRET_ENV = "PAYMOS_API_SECRET"
MAX_NUM_PARTITIONS = 64
DEFAULT_MAX_PAGES_PER_BATCH = 10

_SENSITIVE_OPTION_KEYS = frozenset({"api_key", "api_secret", "webhook_secret", "secondary_webhook_secret"})
_ASCII_INT_RE = re.compile(r"^-?[0-9]+\Z", re.ASCII)


def _extract_configured_secrets(options: Mapping[str, str]) -> tuple[str, ...]:
    secrets: list[str] = []
    for key in _SENSITIVE_OPTION_KEYS:
        val = options.get(key)
        if isinstance(val, str) and val:
            secrets.append(val)
    key_env = (options.get("api_key_env") or DEFAULT_API_KEY_ENV).strip()
    secret_env = (options.get("api_secret_env") or DEFAULT_API_SECRET_ENV).strip()
    for env_name in (key_env, secret_env):
        if env_name:
            env_val = os.environ.get(env_name)
            if env_val:
                secrets.append(env_val)
    return tuple(secrets)


def _raise_scrubbed_datasource_error(exc: Exception, options: Mapping[str, str]) -> None:
    """Fail-closed exception boundary guaranteeing zero secret leakage into Spark driver/executor logs."""
    secrets = _extract_configured_secrets(options)
    if isinstance(exc, PaymosError):
        msg = str(exc)
        if not any(s and s in msg for s in secrets):
            raise exc
        safe = sanitize_for_display(msg, secrets)
        if isinstance(exc, PaymosValidationError):
            raise PaymosValidationError(safe, secrets=secrets) from None
        if isinstance(exc, PaymosConfigurationError):
            raise PaymosConfigurationError(safe, secrets=secrets) from None
        raise PaymosError(safe, secrets=secrets) from None
    safe = sanitize_for_display(f"{type(exc).__name__}: {exc}", secrets)
    raise PaymosError(f"Paymos Spark DataSource error: {safe}", secrets=secrets) from None


def _normalize_options(options: Mapping[str, Any] | None) -> dict[str, str]:
    normalized: dict[str, str] = {}
    if not options:
        return normalized
    for k, v in options.items():
        if v is None:
            continue
        normalized[str(k).strip().lower()] = str(v)
    return normalized


def _scrub_options_for_repr(options: Mapping[str, str]) -> dict[str, str]:
    safe: dict[str, str] = {}
    for k, v in options.items():
        lk = k.lower()
        if lk == "api_key":
            safe[k] = mask_key(v)
        elif lk in _SENSITIVE_OPTION_KEYS or "secret" in lk or "token" in lk:
            safe[k] = REDACTED
        else:
            safe[k] = redact_secrets(v)
    return safe


def _parse_bool_option(raw: str | None, name: str, *, default: bool = False) -> bool:
    if raw is None or raw == "":
        return default
    lowered = raw.strip().lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    raise PaymosConfigurationError(f"Spark option '{name}' must be 'true' or 'false'.")


def _parse_int_option(
    raw: str | None,
    name: str,
    *,
    default: int | None = None,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int | None:
    if raw is None or raw == "":
        return default
    stripped = raw.strip()
    if not _ASCII_INT_RE.fullmatch(stripped):
        raise PaymosConfigurationError(f"Spark option '{name}' must be a valid ASCII integer.")
    val = int(stripped)
    if min_val is not None and val < min_val:
        raise PaymosConfigurationError(f"Spark option '{name}' must be >= {min_val}.")
    if max_val is not None and val > max_val:
        raise PaymosConfigurationError(f"Spark option '{name}' must be <= {max_val}.")
    return val


def _parse_float_option(
    raw: str | None,
    name: str,
    *,
    default: float,
    min_val: float,
) -> float:
    if raw is None or raw == "":
        return default
    try:
        val = float(raw.strip())
    except ValueError as exc:
        raise PaymosConfigurationError(f"Spark option '{name}' must be a valid number.") from exc
    if not (val >= min_val) or val == float("inf"):
        raise PaymosConfigurationError(f"Spark option '{name}' must be a finite number >= {min_val}.")
    return val


def _parse_status_option(raw: str | None) -> list[str] | None:
    if raw is None or not raw.strip():
        return None
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    if not parts:
        raise PaymosValidationError("Spark option 'status' must not be empty.")
    return parts


def _resolve_credentials(options: Mapping[str, str]) -> tuple[str, str]:
    """Resolve Paymos API credentials from env var names or direct Spark options (never logging secrets)."""
    direct_key = options.get("api_key")
    direct_secret = options.get("api_secret")
    key_env = options.get("api_key_env")
    secret_env = options.get("api_secret_env")

    if direct_key is not None and key_env is not None:
        raise PaymosConfigurationError("Specify either 'api_key' or 'api_key_env', not both.")
    if direct_secret is not None and secret_env is not None:
        raise PaymosConfigurationError("Specify either 'api_secret' or 'api_secret_env', not both.")

    if direct_key is not None:
        api_key = direct_key
    else:
        env_name = key_env.strip() if key_env else DEFAULT_API_KEY_ENV
        api_key = os.environ.get(env_name, "")
        if not api_key:
            raise PaymosConfigurationError(
                f"Paymos API key not found in environment variable {env_name!r}."
            )

    if direct_secret is not None:
        api_secret = direct_secret
    else:
        env_name = secret_env.strip() if secret_env else DEFAULT_API_SECRET_ENV
        api_secret = os.environ.get(env_name, "")
        if not api_secret:
            raise PaymosConfigurationError(
                f"Paymos API secret not found in environment variable {env_name!r}."
            )

    return api_key, api_secret


def _build_client_from_options(options: Mapping[str, str]) -> PaymosClient:
    api_key, api_secret = _resolve_credentials(options)
    base_url = options.get("base_url") or API_BASE_URL
    allow_loopback_http = _parse_bool_option(
        options.get("allow_loopback_http"), "allow_loopback_http", default=False
    )
    timeout_seconds = _parse_float_option(
        options.get("timeout_seconds"),
        "timeout_seconds",
        default=DEFAULT_TIMEOUT_SECONDS,
        min_val=0.05,
    )
    max_retries = _parse_int_option(
        options.get("max_retries"),
        "max_retries",
        default=DEFAULT_MAX_RETRIES,
        min_val=0,
        max_val=10,
    )
    max_response_bytes = _parse_int_option(
        options.get("max_response_bytes"),
        "max_response_bytes",
        default=DEFAULT_MAX_RESPONSE_BYTES,
        min_val=64,
        max_val=DEFAULT_MAX_RESPONSE_BYTES,
    )
    project_id = options.get("project_id") or None
    return PaymosClient(
        api_key,
        api_secret,
        project_id=project_id,
        base_url=base_url,
        allow_loopback_http=allow_loopback_http,
        timeout_seconds=timeout_seconds,
        max_response_bytes=max_response_bytes or DEFAULT_MAX_RESPONSE_BYTES,
        max_retries=max_retries if max_retries is not None else DEFAULT_MAX_RETRIES,
    )


def split_time_range(
    created_from: int,
    created_to: int,
    num_partitions: int,
) -> list[tuple[int, int]]:
    """Split ``[created_from, created_to)`` into non-overlapping contiguous Unix-second slices."""
    if isinstance(created_from, bool) or not isinstance(created_from, int):
        raise PaymosValidationError("created_from must be an integer Unix timestamp.")
    if isinstance(created_to, bool) or not isinstance(created_to, int):
        raise PaymosValidationError("created_to must be an integer Unix timestamp.")
    if isinstance(num_partitions, bool) or not isinstance(num_partitions, int):
        raise PaymosValidationError("num_partitions must be an integer.")
    if not (0 <= created_from < created_to <= MAX_LIST_UNIX_TIMESTAMP):
        raise PaymosValidationError(
            f"Require 0 <= created_from < created_to <= {MAX_LIST_UNIX_TIMESTAMP}."
        )
    if not (1 <= num_partitions <= MAX_NUM_PARTITIONS):
        raise PaymosValidationError(
            f"num_partitions must be between 1 and {MAX_NUM_PARTITIONS}."
        )
    span = created_to - created_from
    count = min(num_partitions, span)
    slices: list[tuple[int, int]] = []
    for i in range(count):
        s_start = created_from + (span * i) // count
        s_end = created_from + (span * (i + 1)) // count
        slices.append((s_start, s_end))
    return slices


class PaymosSinglePartition(_SparkInputPartitionBase):
    """Picklable single-slice partition for Paymos batch ingestion."""

    def __init__(self, resource: str, partition_index: int = 0) -> None:
        super().__init__(partition_index)
        self.resource = resource
        self.partition_index = partition_index

    def __repr__(self) -> str:
        return (
            f"PaymosSinglePartition(resource={self.resource!r}, "
            f"partition_index={self.partition_index!r})"
        )


class PaymosTimeSlicePartition(_SparkInputPartitionBase):
    """Picklable non-overlapping time-range partition ``[created_from, created_to)``."""

    def __init__(
        self,
        resource: str,
        partition_index: int,
        created_from: int,
        created_to: int,
    ) -> None:
        super().__init__((partition_index, created_from, created_to))
        self.resource = resource
        self.partition_index = partition_index
        self.created_from = created_from
        self.created_to = created_to

    def __repr__(self) -> str:
        return (
            f"PaymosTimeSlicePartition(resource={self.resource!r}, "
            f"partition_index={self.partition_index!r}, "
            f"created_from={self.created_from!r}, created_to={self.created_to!r})"
        )


class PaymosDepositWatermarkPartition(_SparkInputPartitionBase):
    """Picklable Structured Streaming partition for Paymos's confirmed deposit watermark feed."""

    def __init__(
        self,
        *,
        start_cursor: str,
        end_cursor: str,
        confirmed_from: int | None = None,
        blocked_deposit_id: str = "",
        stop_deposit_id: str = "",
        expected_row_count: int = 0,
        prefetched_items_json: str | None = None,
    ) -> None:
        super().__init__((start_cursor, end_cursor, stop_deposit_id, expected_row_count))
        self.start_cursor = start_cursor
        self.end_cursor = end_cursor
        self.confirmed_from = confirmed_from
        self.blocked_deposit_id = blocked_deposit_id
        self.stop_deposit_id = stop_deposit_id
        self.expected_row_count = expected_row_count
        self.prefetched_items_json = prefetched_items_json

    def __repr__(self) -> str:
        return (
            f"PaymosDepositWatermarkPartition(start_cursor={redact_secrets(self.start_cursor)!r}, "
            f"end_cursor={redact_secrets(self.end_cursor)!r}, "
            f"stop_deposit_id={self.stop_deposit_id!r}, "
            f"expected_row_count={self.expected_row_count!r}, "
            f"blocked_deposit_id={self.blocked_deposit_id!r})"
        )


class PaymosDataSourceReader(_SparkDataSourceReaderBase):
    """Apache Spark 4.0 batch ``DataSourceReader`` for Paymos Merchant API v1 resources."""

    def __init__(self, options: Mapping[str, str], schema: Any) -> None:
        self._options = _normalize_options(options)
        self._resource = (self._options.get("resource") or "invoices").strip().lower()
        if self._resource not in SUPPORTED_BATCH_RESOURCES:
            raise PaymosConfigurationError(
                f"Unsupported Paymos batch resource {self._resource!r}. "
                f"Expected one of: {', '.join(SUPPORTED_BATCH_RESOURCES)}."
            )
        self._requested_fields = extract_schema_field_names(schema)
        self._limit = _parse_int_option(
            self._options.get("limit"), "limit", default=100, min_val=1, max_val=100
        ) or 100
        self._max_pages = _parse_int_option(
            self._options.get("max_pages"),
            "max_pages",
            default=DEFAULT_MAX_PAGES,
            min_val=1,
            max_val=MAX_ALLOWED_PAGES,
        ) or DEFAULT_MAX_PAGES
        self._num_partitions = _parse_int_option(
            self._options.get("num_partitions"),
            "num_partitions",
            default=1,
            min_val=1,
            max_val=MAX_NUM_PARTITIONS,
        ) or 1

    def __repr__(self) -> str:
        return (
            f"PaymosDataSourceReader(resource={self._resource!r}, "
            f"num_partitions={self._num_partitions!r}, "
            f"options={_scrub_options_for_repr(self._options)!r})"
        )

    def __str__(self) -> str:
        return repr(self)

    def partitions(self) -> list[Any]:
        """Plan parallel non-overlapping time-range partitions for ``invoices`` / ``withdrawals``, or a single partition."""
        try:
            if self._resource not in ("invoices", "withdrawals") and self._num_partitions > 1:
                raise PaymosConfigurationError(
                    f"num_partitions > 1 is only supported for 'invoices' and 'withdrawals', "
                    f"not {self._resource!r}."
                )
            if self._resource in ("invoices", "withdrawals"):
                created_from = _parse_int_option(
                    self._options.get("created_from"),
                    "created_from",
                    min_val=0,
                    max_val=MAX_LIST_UNIX_TIMESTAMP,
                )
                created_to = _parse_int_option(
                    self._options.get("created_to"),
                    "created_to",
                    min_val=0,
                    max_val=MAX_LIST_UNIX_TIMESTAMP,
                )
                if created_from is not None and created_to is not None and created_from >= created_to:
                    raise PaymosValidationError(
                        "Spark option 'created_from' must be strictly less than 'created_to'."
                    )
                if self._num_partitions > 1:
                    if created_from is None or created_to is None:
                        raise PaymosConfigurationError(
                            "num_partitions > 1 requires both 'created_from' and 'created_to' Unix timestamp options."
                        )
                    slices = split_time_range(created_from, created_to, self._num_partitions)
                    return [
                        PaymosTimeSlicePartition(self._resource, idx, s_start, s_end)
                        for idx, (s_start, s_end) in enumerate(slices)
                    ]
            return [PaymosSinglePartition(self._resource, 0)]
        except Exception as exc:
            _raise_scrubbed_datasource_error(exc, self._options)
            raise  # unreachable

    def read(self, partition: Any) -> Iterator[tuple[Any, ...]]:
        """Execute partitioned read on Spark executor and yield exact-precision row tuples."""
        opts = self._options
        resource = self._resource
        try:
            with _build_client_from_options(opts) as client:
                if resource == "invoices":
                    if isinstance(partition, PaymosTimeSlicePartition):
                        c_from: int | None = partition.created_from
                        c_to: int | None = partition.created_to
                        cursor = None
                    else:
                        c_from = _parse_int_option(
                            opts.get("created_from"), "created_from", min_val=0, max_val=MAX_LIST_UNIX_TIMESTAMP
                        )
                        c_to = _parse_int_option(
                            opts.get("created_to"), "created_to", min_val=0, max_val=MAX_LIST_UNIX_TIMESTAMP
                        )
                        cursor = opts.get("cursor") or None
                    items_iter = client.iter_invoices(
                        project_id=opts.get("project_id") or None,
                        status=_parse_status_option(opts.get("status")),
                        external_order_id=opts.get("external_order_id") or None,
                        created_from=c_from,
                        created_to=c_to,
                        limit=self._limit,
                        cursor=cursor,
                        max_pages=self._max_pages,
                    )
                    for item in items_iter:
                        yield project_row_to_schema(
                            resource, row_for_resource(resource, item), self._requested_fields
                        )
                    return

                if resource == "payment_channels":
                    for item in client.iter_payment_channels(
                        project_id=opts.get("project_id") or None,
                        status=_parse_status_option(opts.get("status")),
                        external_id=opts.get("external_id") or None,
                        cursor=opts.get("cursor") or None,
                        limit=self._limit,
                        max_pages=self._max_pages,
                    ):
                        yield project_row_to_schema(
                            resource, row_for_resource(resource, item), self._requested_fields
                        )
                    return

                if resource == "payment_channel_deposits":
                    confirmed_from = _parse_int_option(
                        opts.get("confirmed_from"),
                        "confirmed_from",
                        min_val=0,
                        max_val=MAX_LIST_UNIX_TIMESTAMP,
                    )
                    for item in client.iter_payment_channel_deposits(
                        project_id=opts.get("project_id") or None,
                        payment_channel_id=opts.get("payment_channel_id") or None,
                        confirmed_from=confirmed_from,
                        cursor=opts.get("cursor") or None,
                        limit=self._limit,
                        max_pages=self._max_pages,
                    ):
                        yield project_row_to_schema(
                            resource, row_for_resource(resource, item), self._requested_fields
                        )
                    return

                if resource == "refunds":
                    for item in client.iter_refunds(
                        invoice_id=opts.get("invoice_id") or None,
                        status=_parse_status_option(opts.get("status")),
                        created_from=opts.get("created_from") or None,
                        created_to=opts.get("created_to") or None,
                        cursor=opts.get("cursor") or None,
                        limit=self._limit,
                        max_pages=self._max_pages,
                    ):
                        yield project_row_to_schema(
                            resource, row_for_resource(resource, item), self._requested_fields
                        )
                    return

                if resource == "withdrawals":
                    if isinstance(partition, PaymosTimeSlicePartition):
                        w_from: int | None = partition.created_from
                        w_to: int | None = partition.created_to
                        cursor = None
                    else:
                        w_from = _parse_int_option(
                            opts.get("created_from"), "created_from", min_val=0, max_val=MAX_LIST_UNIX_TIMESTAMP
                        )
                        w_to = _parse_int_option(
                            opts.get("created_to"), "created_to", min_val=0, max_val=MAX_LIST_UNIX_TIMESTAMP
                        )
                        cursor = opts.get("cursor") or None
                    for item in client.iter_withdrawals(
                        limit=self._limit,
                        cursor=cursor,
                        status=_parse_status_option(opts.get("status")),
                        external_order_id=opts.get("external_order_id") or None,
                        created_from=w_from,
                        created_to=w_to,
                        max_pages=self._max_pages,
                    ):
                        yield project_row_to_schema(
                            resource, row_for_resource(resource, item), self._requested_fields
                        )
                    return

                if resource == "balances":
                    for item in client.get_balances():
                        yield project_row_to_schema(
                            resource, row_for_resource(resource, item), self._requested_fields
                        )
                    return

                raise PaymosConfigurationError(f"Unsupported Paymos batch resource: {resource!r}")
        except Exception as exc:
            _raise_scrubbed_datasource_error(exc, opts)
            raise  # unreachable


class PaymosDepositStreamReader(_SparkDataSourceStreamReaderBase):
    """Apache Spark 4.0 ``DataSourceStreamReader`` on Paymos's monotonic deposit watermark feed.

    Polls ``GET /v1/payment-channel-deposits`` advancing checkpointable ``next_cursor``
    watermarks while handling ``blocked`` feed pauses without skipping unreadable rows.
    """

    def __init__(self, options: Mapping[str, str], schema: Any) -> None:
        self._options = _normalize_options(options)
        resource = (self._options.get("resource") or "payment_channel_deposits").strip().lower()
        if resource not in SUPPORTED_STREAM_RESOURCES:
            raise PaymosConfigurationError(
                f"Paymos Structured Streaming supports only {SUPPORTED_STREAM_RESOURCES}, not {resource!r}."
            )
        self._resource = resource
        self._requested_fields = extract_schema_field_names(schema)
        self._initial_cursor = (self._options.get("cursor") or "").strip()
        self._confirmed_from = _parse_int_option(
            self._options.get("confirmed_from"),
            "confirmed_from",
            min_val=0,
            max_val=MAX_LIST_UNIX_TIMESTAMP,
        )
        self._limit = _parse_int_option(
            self._options.get("limit"), "limit", default=100, min_val=1, max_val=100
        ) or 100
        self._max_pages_per_batch = _parse_int_option(
            self._options.get("max_pages_per_batch"),
            "max_pages_per_batch",
            default=DEFAULT_MAX_PAGES_PER_BATCH,
            min_val=1,
            max_val=MAX_ALLOWED_PAGES,
        ) or DEFAULT_MAX_PAGES_PER_BATCH

        self._current_offset: dict[str, Any] = self.initialOffset()
        self._buffered_batches: dict[tuple[str, str], str] = {}
        self.last_committed_offset: dict[str, Any] | None = None
        self.last_blockage: dict[str, Any] | None = None

    def __repr__(self) -> str:
        return (
            f"PaymosDepositStreamReader(resource={self._resource!r}, "
            f"options={_scrub_options_for_repr(self._options)!r})"
        )

    def __str__(self) -> str:
        return repr(self)

    def initialOffset(self) -> dict[str, Any]:
        """Return initial JSON-serializable watermark offset dictionary for Spark checkpointing."""
        return {
            "cursor": self._initial_cursor,
            "confirmed_from": self._confirmed_from if self._confirmed_from is not None else -1,
            "batch_id": 0,
            "blocked_deposit_id": "",
            "last_deposit_id": "",
            "row_count": 0,
        }

    def latestOffset(
        self,
        start: dict[str, Any] | None = None,
        limit: Any = None,
    ) -> dict[str, Any]:
        """Poll Paymos's confirmed deposit watermark feed and compute the next checkpoint offset."""
        try:
            base_offset = dict(start) if start is not None else dict(self._current_offset)
            start_cursor = str(base_offset.get("cursor") or "")
            raw_cf = base_offset.get("confirmed_from", -1)
            confirmed_from = (
                int(raw_cf)
                if isinstance(raw_cf, int) and not isinstance(raw_cf, bool) and raw_cf >= 0
                else None
            )
            batch_id = int(base_offset.get("batch_id", 0))

            max_rows: int | None = None
            if limit is not None and hasattr(limit, "maxRows"):
                raw_max = getattr(limit, "maxRows")
                if isinstance(raw_max, int) and not isinstance(raw_max, bool) and raw_max > 0:
                    max_rows = raw_max

            with _build_client_from_options(self._options) as client:
                # Always forward confirmed_from because Paymos binds it into the cursor fingerprint.
                batch = client.fetch_deposit_feed_batch(
                    project_id=self._options.get("project_id") or None,
                    payment_channel_id=self._options.get("payment_channel_id") or None,
                    confirmed_from=confirmed_from,
                    cursor=start_cursor or None,
                    limit=self._limit,
                    max_pages=self._max_pages_per_batch,
                    max_rows=max_rows,
                )

            self.last_blockage = dict(batch.blocked) if batch.blocked is not None else None

            # Paymos issues a fresh randomized IDataProtector next_cursor on EVERY poll even when
            # items == [] or blocked != None. Always return base_offset unchanged when zero rows
            # arrived so Spark emits 0 empty micro-batches and stays frozen during blockage pauses.
            if len(batch.items) == 0:
                return base_offset

            next_cursor = batch.next_cursor if batch.next_cursor is not None else start_cursor
            blocked_id = (
                str(batch.blocked.get("deposit_id") or "")
                if isinstance(batch.blocked, Mapping)
                else ""
            )
            last_deposit_id = str(batch.items[-1]["id"])
            row_count = len(batch.items)

            end_offset: dict[str, Any] = {
                "cursor": next_cursor,
                "confirmed_from": confirmed_from if confirmed_from is not None else -1,
                "batch_id": batch_id + 1,
                "blocked_deposit_id": blocked_id,
                "last_deposit_id": last_deposit_id,
                "row_count": row_count,
            }
            self._buffered_batches[(start_cursor, next_cursor)] = json.dumps(
                list(batch.items), separators=(",", ":"), ensure_ascii=False
            )
            self._current_offset = dict(end_offset)
            return end_offset
        except Exception as exc:
            _raise_scrubbed_datasource_error(exc, self._options)
            raise  # unreachable

    def partitions(
        self,
        start: dict[str, Any],
        end: dict[str, Any],
    ) -> list[PaymosDepositWatermarkPartition]:
        """Create picklable watermark partition(s) covering ``(start, end]``."""
        try:
            if start == end:
                return []
            start_cursor = str(start.get("cursor") or "")
            end_cursor = str(end.get("cursor") or "")
            raw_cf = start.get("confirmed_from", -1)
            confirmed_from = (
                int(raw_cf)
                if isinstance(raw_cf, int) and not isinstance(raw_cf, bool) and raw_cf >= 0
                else None
            )
            blocked_id = str(end.get("blocked_deposit_id") or "")
            stop_deposit_id = str(end.get("last_deposit_id") or "")
            raw_row_count = end.get("row_count", 0)
            expected_row_count = (
                int(raw_row_count)
                if isinstance(raw_row_count, int)
                and not isinstance(raw_row_count, bool)
                and raw_row_count > 0
                else 0
            )
            cached_json = self._buffered_batches.get((start_cursor, end_cursor))
            return [
                PaymosDepositWatermarkPartition(
                    start_cursor=start_cursor,
                    end_cursor=end_cursor,
                    confirmed_from=confirmed_from,
                    blocked_deposit_id=blocked_id,
                    stop_deposit_id=stop_deposit_id,
                    expected_row_count=expected_row_count,
                    prefetched_items_json=cached_json,
                )
            ]
        except Exception as exc:
            _raise_scrubbed_datasource_error(exc, self._options)
            raise  # unreachable

    def read(self, partition: PaymosDepositWatermarkPartition) -> Iterator[tuple[Any, ...]]:
        """Yield exact-precision deposit rows for ``partition`` (replaying deterministically on recovery)."""
        try:
            if partition.prefetched_items_json is not None:
                raw_items = json.loads(partition.prefetched_items_json)
            else:
                with _build_client_from_options(self._options) as client:
                    # Replay deterministically via stop_deposit_id / expected_row_count (never relying
                    # on comparing randomized IDataProtector cursor ciphertexts) and always forward confirmed_from.
                    batch = client.fetch_deposit_feed_batch(
                        project_id=self._options.get("project_id") or None,
                        payment_channel_id=self._options.get("payment_channel_id") or None,
                        confirmed_from=partition.confirmed_from,
                        cursor=partition.start_cursor or None,
                        limit=self._limit,
                        max_pages=self._max_pages_per_batch,
                        stop_deposit_id=partition.stop_deposit_id or None,
                        max_rows=partition.expected_row_count if partition.expected_row_count > 0 else None,
                    )
                raw_items = list(batch.items)

            for item in raw_items:
                yield project_row_to_schema(
                    "payment_channel_deposits",
                    row_for_resource("payment_channel_deposits", item),
                    self._requested_fields,
                )
        except Exception as exc:
            _raise_scrubbed_datasource_error(exc, self._options)
            raise  # unreachable

    def commit(self, end: dict[str, Any]) -> None:
        """Record committed Spark checkpoint offset and release prefetched driver batch memory."""
        self.last_committed_offset = dict(end)
        self._current_offset = dict(end)
        end_cursor = str(end.get("cursor") or "")
        for key in list(self._buffered_batches.keys()):
            if key[1] == end_cursor:
                self._buffered_batches.pop(key, None)

    def stop(self) -> None:
        """Release any driver-side buffered batch state on query shutdown."""
        self._buffered_batches.clear()


class PaymosDataSource(_SparkDataSourceBase):
    """Apache Spark 4.0 Python ``DataSource`` registered under short name ``"paymos"``."""

    def __init__(self, options: Mapping[str, str]) -> None:
        clean = _normalize_options(options)
        # Never expose raw api_key / api_secret in public self.options (Spark UI / physical plans).
        super().__init__(_scrub_options_for_repr(clean))
        self._normalized_options = clean
        self._resource = (clean.get("resource") or "invoices").strip().lower()
        if self._resource not in SUPPORTED_BATCH_RESOURCES:
            raise PaymosConfigurationError(
                f"Unsupported Paymos DataSource resource {self._resource!r}. "
                f"Expected one of: {', '.join(SUPPORTED_BATCH_RESOURCES)}."
            )

    def __repr__(self) -> str:
        return (
            f"PaymosDataSource(resource={self._resource!r}, "
            f"options={_scrub_options_for_repr(self._normalized_options)!r})"
        )

    def __str__(self) -> str:
        return repr(self)

    @classmethod
    def name(cls) -> str:
        """Short format name for ``spark.read.format('paymos')`` and ``spark.readStream.format('paymos')``."""
        return "paymos"

    def schema(self) -> Any:
        """Return explicit exact-precision PySpark ``StructType`` (or pure-Python spec if PySpark is absent)."""
        if PYSPARK_DATASOURCE_AVAILABLE:
            return build_spark_schema(self._resource)
        return SCHEMA_SPECS[self._resource]

    def reader(self, schema: Any) -> PaymosDataSourceReader:
        """Create a batch :class:`PaymosDataSourceReader` for ``spark.read.format('paymos')``."""
        return PaymosDataSourceReader(self._normalized_options, schema)

    def streamReader(self, schema: Any) -> PaymosDepositStreamReader:
        """Create a Structured Streaming :class:`PaymosDepositStreamReader` for ``spark.readStream.format('paymos')``."""
        return PaymosDepositStreamReader(self._normalized_options, schema)
