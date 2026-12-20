"""Apache Spark 4.0 Python DataSource API & zero-dependency core for the Paymos Merchant API v1.

Pure-Python core modules (:mod:`spark_paymos.catalog`, :mod:`spark_paymos.signer`,
:mod:`spark_paymos.webhook`, :mod:`spark_paymos.problem`, :mod:`spark_paymos.redactor`,
:mod:`spark_paymos.transport`, :mod:`spark_paymos.schemas`) have zero third-party
dependencies and import cleanly without ``pyspark`` installed.

Spark-facing modules (:mod:`spark_paymos.datasource` and :mod:`spark_paymos.udfs`)
are loaded lazily via PEP 562 ``__getattr__`` so standalone environments never
import ``pyspark`` unless explicitly requested.
"""

from __future__ import annotations

import importlib
from typing import Any

from ._version import __version__
from .catalog import (
    API_BASE_URL,
    API_HOST,
    CRYPTO_CURRENCIES,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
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
    Catalog,
    InvoiceStatus,
    asset_kind,
    build_hosted_checkout_url,
    build_refund_payload,
    can_transition_invoice_status,
    format_amount_for_currency,
    format_minor_amount,
    network_chain_id,
    validate_api_base_url,
    validate_hosted_checkout_url,
)
from .problem import (
    FieldError,
    ProblemDetails,
    build_problem_details,
    parse_problem_details,
    parse_problem_details_or_fallback,
    problem_response_headers,
)
from .redactor import (
    REDACTED,
    KeyEnvironment,
    KeyMetadata,
    KeyRole,
    classify_api_key,
    mask_key,
    redact_and_truncate,
    redact_secrets,
    sanitize_for_display,
    scrub_control_chars,
    validate_api_secret,
    validate_credential_pair,
    validate_webhook_secret,
)
from .schemas import (
    SCHEMA_SPECS,
    SUPPORTED_BATCH_RESOURCES,
    SUPPORTED_SCHEMA_RESOURCES,
    SUPPORTED_STREAM_RESOURCES,
    balances_schema,
    build_spark_schema,
    invoices_schema,
    payment_channel_deposits_schema,
    payment_channels_schema,
    refunds_schema,
    verified_webhooks_schema,
    withdrawals_schema,
)
from .signer import (
    SignedRequest,
    build_string_to_sign,
    canonicalize_query,
    sha256_body_hash,
    sign_request,
)
from .transport import (
    DepositFeedBatch,
    PaymosApiError,
    PaymosAuthError,
    PaymosClient,
    PaymosConfigurationError,
    PaymosError,
    PaymosHttpError,
    PaymosRedirectError,
    PaymosResponseTooLargeError,
    PaymosTimeoutError,
    PaymosValidationError,
    validate_balances_response,
)
from .webhook import (
    PaymosWebhookEvent,
    WebhookError,
    WebhookHeaderError,
    WebhookMethodNotAllowedError,
    WebhookPayloadError,
    WebhookPayloadTooLargeError,
    WebhookUnsupportedMediaTypeError,
    WebhookVerificationError,
    WebhookVerificationResult,
    build_webhook_signature_header,
    parse_webhook_event,
    sign_webhook_payload,
    strict_json_loads,
    verify_http_webhook_request,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
    webhook_error_to_problem,
)

_LAZY_SUBMODULES: dict[str, str] = {
    "datasource": "spark_paymos.datasource",
    "udfs": "spark_paymos.udfs",
}

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "PYSPARK_DATASOURCE_AVAILABLE": ("spark_paymos.datasource", "PYSPARK_DATASOURCE_AVAILABLE"),
    "PaymosDataSource": ("spark_paymos.datasource", "PaymosDataSource"),
    "PaymosDataSourceReader": ("spark_paymos.datasource", "PaymosDataSourceReader"),
    "PaymosDepositStreamReader": ("spark_paymos.datasource", "PaymosDepositStreamReader"),
    "PaymosDepositWatermarkPartition": ("spark_paymos.datasource", "PaymosDepositWatermarkPartition"),
    "PaymosSinglePartition": ("spark_paymos.datasource", "PaymosSinglePartition"),
    "PaymosTimeSlicePartition": ("spark_paymos.datasource", "PaymosTimeSlicePartition"),
    "split_time_range": ("spark_paymos.datasource", "split_time_range"),
    "aggregate_settlements": ("spark_paymos.udfs", "aggregate_settlements"),
    "create_verify_webhook_udf": ("spark_paymos.udfs", "create_verify_webhook_udf"),
    "reconcile_invoice_states": ("spark_paymos.udfs", "reconcile_invoice_states"),
    "verify_paymos_webhook_batch": ("spark_paymos.udfs", "verify_paymos_webhook_batch"),
    "verify_paymos_webhook_row": ("spark_paymos.udfs", "verify_paymos_webhook_row"),
    "verify_webhooks_dataframe": ("spark_paymos.udfs", "verify_webhooks_dataframe"),
}

__all__ = (
    "__version__",
    "API_BASE_URL",
    "API_HOST",
    "CRYPTO_CURRENCIES",
    "DEPOSIT_NETWORKS",
    "DEPOSIT_ONLY_NETWORKS",
    "FIAT_CURRENCIES",
    "GOLD_BACKED_ASSETS",
    "INVOICE_STATUSES",
    "NETWORK_CHAIN_IDS",
    "NON_EVM_NEGATIVE_CHAIN_IDS",
    "PAYMENT_CHANNEL_NETWORKS",
    "PYSPARK_DATASOURCE_AVAILABLE",
    "REDACTED",
    "SCHEMA_SPECS",
    "STABLECOINS",
    "SUPPORTED_BATCH_RESOURCES",
    "SUPPORTED_CURRENCIES",
    "SUPPORTED_SCHEMA_RESOURCES",
    "SUPPORTED_STREAM_RESOURCES",
    "USER_AGENT",
    "WEBHOOK_EVENTS",
    "WITHDRAWAL_NETWORKS",
    "Catalog",
    "DepositFeedBatch",
    "FieldError",
    "InvoiceStatus",
    "KeyEnvironment",
    "KeyMetadata",
    "KeyRole",
    "PaymosApiError",
    "PaymosAuthError",
    "PaymosClient",
    "PaymosConfigurationError",
    "PaymosDataSource",
    "PaymosDataSourceReader",
    "PaymosDepositStreamReader",
    "PaymosDepositWatermarkPartition",
    "PaymosError",
    "PaymosHttpError",
    "PaymosRedirectError",
    "PaymosResponseTooLargeError",
    "PaymosSinglePartition",
    "PaymosTimeSlicePartition",
    "PaymosTimeoutError",
    "PaymosValidationError",
    "PaymosWebhookEvent",
    "ProblemDetails",
    "SignedRequest",
    "WebhookError",
    "WebhookHeaderError",
    "WebhookMethodNotAllowedError",
    "WebhookPayloadError",
    "WebhookPayloadTooLargeError",
    "WebhookUnsupportedMediaTypeError",
    "WebhookVerificationError",
    "WebhookVerificationResult",
    "aggregate_settlements",
    "asset_kind",
    "balances_schema",
    "build_hosted_checkout_url",
    "build_problem_details",
    "build_refund_payload",
    "build_spark_schema",
    "build_string_to_sign",
    "build_webhook_signature_header",
    "can_transition_invoice_status",
    "canonicalize_query",
    "classify_api_key",
    "create_verify_webhook_udf",
    "datasource",
    "format_amount_for_currency",
    "format_minor_amount",
    "invoices_schema",
    "mask_key",
    "network_chain_id",
    "parse_problem_details",
    "parse_problem_details_or_fallback",
    "parse_webhook_event",
    "payment_channel_deposits_schema",
    "payment_channels_schema",
    "problem_response_headers",
    "reconcile_invoice_states",
    "redact_and_truncate",
    "redact_secrets",
    "refunds_schema",
    "sanitize_for_display",
    "scrub_control_chars",
    "sha256_body_hash",
    "sign_request",
    "sign_webhook_payload",
    "split_time_range",
    "strict_json_loads",
    "udfs",
    "validate_api_base_url",
    "validate_api_secret",
    "validate_balances_response",
    "validate_credential_pair",
    "validate_hosted_checkout_url",
    "validate_webhook_secret",
    "verified_webhooks_schema",
    "verify_http_webhook_request",
    "verify_paymos_webhook_batch",
    "verify_paymos_webhook_row",
    "verify_webhook_signature",
    "verify_webhook_signature_detailed",
    "verify_webhooks_dataframe",
    "webhook_error_to_problem",
    "withdrawals_schema",
)


def __getattr__(name: str) -> Any:
    if name in _LAZY_SUBMODULES:
        mod = importlib.import_module(_LAZY_SUBMODULES[name])
        globals()[name] = mod
        return mod
    if name in _LAZY_EXPORTS:
        mod_name, attr_name = _LAZY_EXPORTS[name]
        mod = importlib.import_module(mod_name)
        val = getattr(mod, attr_name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals().keys()) | set(__all__))
