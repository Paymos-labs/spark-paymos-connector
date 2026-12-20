"""Canonical Paymos Merchant API v1 catalog, signed chain IDs, minor-unit formatter, origin lock, and Checkout allowlist.

Zero-drift alignment with the Paymos Merchant API v1 contract:
- Single shared API host (``https://api.paymos.io``) for both Production and Sandbox
  (canonical ``http://127.0.0.1[:port]``, ``http://localhost[:port]``, and
  ``http://[::1][:port]`` allowed ONLY when strict ``bool`` ``allow_loopback_http is True``).
- Strict Hosted Checkout URL allowlist (``https://checkout.paymos.io/invoice/{id}``
  and ``https://pay.paymos.io/i/{id}``) with optional binding to ``expected_invoice_id``.
- 4 stablecoins (``USDT``, ``USDC``, ``USD1``, ``DAI``; 2 invoice decimals) kept
  strictly separate from gold-backed ``XAUT`` (6 invoice decimals).
- 13 mainnet invoice deposit networks vs 11 withdrawal / Payment Channel networks
  (``NEAR`` and ``SUI`` are deposit-only).
- Signed non-EVM ``chain_id`` values (``TON = -239``, ``TON_TESTNET = -3``,
  ``SOL = -2``, ``NEAR = -15``, ``SUI = -21``) alongside positive EVM and Tron chain IDs.
- 45 ISO 4217 fiat invoicing currencies with exact 0dp/2dp/3dp minor units.
- 9 canonical wire ``InvoiceStatus`` values with monotonic transition enforcement.
- 18 canonical webhook event types (``invoice.paid_late`` preserves terminal
  ``status`` in ``("expired", "underpaid")`` with ``paid_late_at`` set — never ``"paid"``).
- Custodial processing model with standard 1.0% incoming fee (down to 0.3% on request
  for high-volume merchants) and zero Paymos withdrawal commission (disclosed subsidised
  network fee only).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from decimal import Decimal, InvalidOperation, Overflow, localcontext
from enum import Enum
from types import MappingProxyType
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from ._version import __version__
from .redactor import (
    MAX_DECODE_PASSES,
    contains_anchored_secret_prefix,
    contains_control_char,
    contains_lone_surrogate,
    redact_secrets,
)

__all__ = (
    "API_BASE_URL",
    "API_HOST",
    "AUTHORIZATION_HEADER",
    "AUTHORIZATION_SCHEME",
    "AUTHORIZATION_SCHEME_PREFIX",
    "CHECKOUT_HOSTS",
    "CHECKOUT_INVOICE_PREFIX",
    "CRYPTO_CURRENCIES",
    "CRYPTO_MINOR_UNITS",
    "DEFAULT_MAX_PAGES",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DEFAULT_MAX_WEBHOOK_BODY_BYTES",
    "DEFAULT_TIMEOUT_SECONDS",
    "DEFAULT_WEBHOOK_TOLERANCE_SECONDS",
    "DEPOSIT_NETWORKS",
    "DEPOSIT_ONLY_NETWORKS",
    "ERROR_CODES_DOCS_URL",
    "FEE_ON_REQUEST_MIN_PERCENT",
    "FEE_STANDARD_PERCENT",
    "FIAT_CURRENCIES",
    "FIAT_MINOR_UNITS",
    "GOLD_BACKED_ASSETS",
    "HTTP_ERROR_CATEGORIES",
    "HTTP_STATUS_TITLES",
    "INVOICE_CREATE_ALLOWED_FIELDS",
    "INVOICE_STATUS_CATEGORIES",
    "INVOICE_STATUSES",
    "INVOICE_WEBHOOK_EVENTS",
    "LATE_PAYMENT_ALLOWED_STATUSES",
    "MAX_LIST_UNIX_TIMESTAMP",
    "MAX_UNIX_TIMESTAMP",
    "MAX_URL_LENGTH",
    "MAX_WEBHOOK_TOLERANCE_SECONDS",
    "MIN_WEBHOOK_TOLERANCE_SECONDS",
    "NETWORK_CHAIN_IDS",
    "NETWORK_METADATA",
    "NON_EVM_NEGATIVE_CHAIN_IDS",
    "OPEN_INVOICE_STATUSES",
    "PACKAGE_VERSION",
    "PAY_INVOICE_PREFIX",
    "PAYMENT_CHANNEL_CREATE_ALLOWED_FIELDS",
    "PAYMENT_CHANNEL_DEPOSIT_STATUSES",
    "PAYMENT_CHANNEL_NETWORKS",
    "PAYMENT_CHANNEL_STATUSES",
    "PAYMENT_CHANNEL_WEBHOOK_EVENTS",
    "PROBLEM_CONTENT_TYPE",
    "PROBLEM_TYPE_PREFIX",
    "REFUND_CREATE_ALLOWED_FIELDS",
    "REFUND_MODES",
    "REQUEST_TIMESTAMP_HEADER",
    "SETTLED_INVOICE_STATUSES",
    "STABLECOINS",
    "SUPPORTED_CURRENCIES",
    "SUPPORTED_CURRENCY_MINOR_UNITS",
    "TERMINAL_INVOICE_STATUSES",
    "USER_AGENT",
    "WEBHOOK_EVENTS",
    "WEBHOOK_SIGNATURE_HEADER",
    "WITHDRAWAL_COMMISSION_PERCENT",
    "WITHDRAWAL_CREATE_ALLOWED_FIELDS",
    "WITHDRAWAL_NETWORKS",
    "WITHDRAWAL_STATUSES",
    "WITHDRAWAL_WEBHOOK_EVENTS",
    "Catalog",
    "InvoiceStatus",
    "asset_kind",
    "build_hosted_checkout_url",
    "build_refund_payload",
    "can_transition_invoice_status",
    "currency_minor_units",
    "encode_path_segment",
    "format_amount_for_currency",
    "format_minor_amount",
    "http_error_category",
    "inspect_multi_pass_percent",
    "invoice_status_category",
    "is_crypto_currency",
    "is_deposit_network",
    "is_deposit_only_network",
    "is_fiat_currency",
    "is_gold_backed_asset",
    "is_invoice_status",
    "is_payment_channel_network",
    "is_settled_invoice_status",
    "is_stablecoin",
    "is_supported_currency",
    "is_terminal_invoice_status",
    "is_valid_chain_id",
    "is_valid_checkout_url",
    "is_valid_decimal_amount",
    "is_valid_hosted_checkout_url",
    "is_valid_non_negative_decimal_amount",
    "is_webhook_event",
    "is_withdrawal_network",
    "network_chain_id",
    "normalize_strict_loopback_authority",
    "rfc3986_encode",
    "validate_api_base_url",
    "validate_api_path",
    "validate_checkout_url",
    "validate_hosted_checkout_url",
    "validate_invoice_id",
    "validate_payment_channel_deposit_id",
    "validate_payment_channel_id",
    "validate_payment_channel_network",
    "validate_prefixed_invoice_id",
    "validate_project_id",
    "validate_resource_id",
    "validate_withdrawal_id",
    "validate_withdrawal_network",
)

PACKAGE_VERSION = __version__
USER_AGENT = f"paymos-spark/{PACKAGE_VERSION}"

# Single canonical API host shared by BOTH Production (pk_live_*/rk_live_*) and
# Sandbox (pk_test_*/rk_test_*).
API_HOST = "api.paymos.io"
API_BASE_URL = f"https://{API_HOST}"

CHECKOUT_HOSTS: tuple[str, ...] = ("checkout.paymos.io", "pay.paymos.io")
CHECKOUT_INVOICE_PREFIX = "https://checkout.paymos.io/invoice/"
PAY_INVOICE_PREFIX = "https://pay.paymos.io/i/"

AUTHORIZATION_HEADER = "Authorization"
AUTHORIZATION_SCHEME = "HMAC-SHA256"
AUTHORIZATION_SCHEME_PREFIX = "HMAC-SHA256 "
REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp"
WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature"

PROBLEM_CONTENT_TYPE = "application/problem+json; charset=utf-8"
ERROR_CODES_DOCS_URL = "https://paymos.io/docs/errors/codes"
PROBLEM_TYPE_PREFIX = f"{ERROR_CODES_DOCS_URL}#"

DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_PAGES = 100
DEFAULT_MAX_RESPONSE_BYTES = 1_048_576  # 1 MiB
DEFAULT_MAX_WEBHOOK_BODY_BYTES = 1_048_576  # 1 MiB
DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300
MIN_WEBHOOK_TOLERANCE_SECONDS = 0
MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400
MAX_UNIX_TIMESTAMP = 999_999_999_999
MAX_LIST_UNIX_TIMESTAMP = 253_402_300_799  # 9999-12-31T23:59:59Z
MAX_URL_LENGTH = 2048

# Canonical fee constants (decimal strings to preserve exact precision).
FEE_STANDARD_PERCENT = "1.0"
FEE_ON_REQUEST_MIN_PERCENT = "0.3"
WITHDRAWAL_COMMISSION_PERCENT = "0"

REFUND_MODES: tuple[str, ...] = ("full", "overpayment")

INVOICE_CREATE_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "project_id",
        "amount",
        "currency",
        "external_order_id",
        "network",
        "customer_fee_percent",
        "client_id",
        "products",
    }
)
PAYMENT_CHANNEL_CREATE_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {"project_id", "external_id"}
)
WITHDRAWAL_CREATE_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {"destination_address", "network", "currency", "amount", "external_order_id"}
)
REFUND_CREATE_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {"invoice_id", "mode", "external_order_id"}
)

# 4 supported stablecoins (2 invoice decimal places).
STABLECOINS: tuple[str, ...] = ("USDT", "USDC", "USD1", "DAI")

# 1 supported gold-backed asset (6 invoice decimal places; strictly separate from stablecoins).
GOLD_BACKED_ASSETS: tuple[str, ...] = ("XAUT",)

# All 5 supported crypto assets (4 stablecoins + 1 gold-backed asset).
CRYPTO_CURRENCIES: tuple[str, ...] = STABLECOINS + GOLD_BACKED_ASSETS

CRYPTO_MINOR_UNITS: Mapping[str, int] = MappingProxyType(
    {
        "USDT": 2,
        "USDC": 2,
        "USD1": 2,
        "DAI": 2,
        "XAUT": 6,
    }
)

# Canonical 45 ISO 4217 fiat invoicing currencies mapped to exact minor units:
# - 4 zero-decimal currencies: JPY, KRW, VND, CLP
# - 2 three-decimal currencies: BHD, KWD
# - 39 two-decimal currencies
FIAT_MINOR_UNITS: Mapping[str, int] = MappingProxyType(
    {
        # 0 decimals (4)
        "JPY": 0,
        "KRW": 0,
        "VND": 0,
        "CLP": 0,
        # 3 decimals (2)
        "BHD": 3,
        "KWD": 3,
        # 2 decimals (39)
        "USD": 2,
        "EUR": 2,
        "GBP": 2,
        "CHF": 2,
        "CAD": 2,
        "AUD": 2,
        "NZD": 2,
        "PLN": 2,
        "CZK": 2,
        "DKK": 2,
        "SEK": 2,
        "NOK": 2,
        "HUF": 2,
        "RUB": 2,
        "UAH": 2,
        "GEL": 2,
        "CNY": 2,
        "HKD": 2,
        "INR": 2,
        "IDR": 2,
        "MYR": 2,
        "PHP": 2,
        "THB": 2,
        "PKR": 2,
        "SGD": 2,
        "BRL": 2,
        "MXN": 2,
        "ARS": 2,
        "TRY": 2,
        "AED": 2,
        "ILS": 2,
        "NGN": 2,
        "ZAR": 2,
        "BDT": 2,
        "BMD": 2,
        "LKR": 2,
        "MMK": 2,
        "SAR": 2,
        "TWD": 2,
    }
)

FIAT_CURRENCIES: tuple[str, ...] = tuple(FIAT_MINOR_UNITS.keys())

SUPPORTED_CURRENCY_MINOR_UNITS: Mapping[str, int] = MappingProxyType(
    {**FIAT_MINOR_UNITS, **CRYPTO_MINOR_UNITS}
)
SUPPORTED_CURRENCIES: tuple[str, ...] = FIAT_CURRENCIES + CRYPTO_CURRENCIES

# 13 mainnet invoice deposit networks.
DEPOSIT_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "SUI",
    "PLASMA",
)

# 11 mainnet withdrawal and Payment Channel networks (NEAR and SUI are deposit-only).
WITHDRAWAL_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
)
PAYMENT_CHANNEL_NETWORKS: tuple[str, ...] = WITHDRAWAL_NETWORKS
DEPOSIT_ONLY_NETWORKS: tuple[str, ...] = ("NEAR", "SUI")

# Exact signed chain_id values (signed 64-bit integers; negative values for non-EVM chains).
NETWORK_CHAIN_IDS: Mapping[str, int] = MappingProxyType(
    {
        "TRC20": 728126428,
        "ERC20": 1,
        "BEP20": 56,
        "POLYGON": 137,
        "ARBITRUM": 42161,
        "OPTIMISM": 10,
        "BASE": 8453,
        "TON": -239,
        "TON_TESTNET": -3,
        "AVAX": 43114,
        "SOL": -2,
        "NEAR": -15,
        "SUI": -21,
        "PLASMA": 9745,
    }
)

NON_EVM_NEGATIVE_CHAIN_IDS: Mapping[str, int] = MappingProxyType(
    {
        "TON": -239,
        "TON_TESTNET": -3,
        "SOL": -2,
        "NEAR": -15,
        "SUI": -21,
    }
)

NETWORK_METADATA: Mapping[str, Mapping[str, Any]] = MappingProxyType(
    {
        "TRC20": MappingProxyType({"display_name": "Tron", "address_group": "Tron", "withdrawal": True, "chain_id": 728126428}),
        "ERC20": MappingProxyType({"display_name": "Ethereum", "address_group": "EVM", "withdrawal": True, "chain_id": 1}),
        "BEP20": MappingProxyType({"display_name": "BNB Smart Chain", "address_group": "EVM", "withdrawal": True, "chain_id": 56}),
        "POLYGON": MappingProxyType({"display_name": "Polygon", "address_group": "EVM", "withdrawal": True, "chain_id": 137}),
        "ARBITRUM": MappingProxyType({"display_name": "Arbitrum", "address_group": "EVM", "withdrawal": True, "chain_id": 42161}),
        "OPTIMISM": MappingProxyType({"display_name": "Optimism", "address_group": "EVM", "withdrawal": True, "chain_id": 10}),
        "BASE": MappingProxyType({"display_name": "Base", "address_group": "EVM", "withdrawal": True, "chain_id": 8453}),
        "TON": MappingProxyType({"display_name": "TON", "address_group": "TON", "withdrawal": True, "chain_id": -239}),
        "AVAX": MappingProxyType({"display_name": "Avalanche", "address_group": "EVM", "withdrawal": True, "chain_id": 43114}),
        "SOL": MappingProxyType({"display_name": "Solana", "address_group": "Solana", "withdrawal": True, "chain_id": -2}),
        "NEAR": MappingProxyType({"display_name": "NEAR", "address_group": "NEAR", "withdrawal": False, "chain_id": -15}),
        "SUI": MappingProxyType({"display_name": "Sui", "address_group": "Sui", "withdrawal": False, "chain_id": -21}),
        "PLASMA": MappingProxyType({"display_name": "Plasma", "address_group": "EVM", "withdrawal": True, "chain_id": 9745}),
    }
)


class InvoiceStatus(str, Enum):
    """Canonical 9 Paymos invoice wire statuses."""

    AWAITING_CLIENT = "awaiting_client"
    AWAITING_PAYMENT = "awaiting_payment"
    CONFIRMING = "confirming"
    UNDERPAID_WAITING = "underpaid_waiting"
    PAID = "paid"
    PAID_OVER = "paid_over"
    UNDERPAID = "underpaid"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


INVOICE_STATUSES: tuple[str, ...] = tuple(item.value for item in InvoiceStatus)
OPEN_INVOICE_STATUSES: tuple[str, ...] = (
    "awaiting_client",
    "awaiting_payment",
    "confirming",
    "underpaid_waiting",
)
SETTLED_INVOICE_STATUSES: tuple[str, ...] = ("paid", "paid_over")
TERMINAL_INVOICE_STATUSES: tuple[str, ...] = (
    "paid",
    "paid_over",
    "underpaid",
    "expired",
    "cancelled",
)
LATE_PAYMENT_ALLOWED_STATUSES: tuple[str, ...] = ("expired", "underpaid")

INVOICE_STATUS_CATEGORIES: Mapping[str, str] = MappingProxyType(
    {
        "awaiting_client": "open",
        "awaiting_payment": "open",
        "confirming": "open",
        "underpaid_waiting": "open",
        "paid": "settled",
        "paid_over": "settled",
        "underpaid": "failed",
        "expired": "failed",
        "cancelled": "failed",
    }
)

INVOICE_ALLOWED_TRANSITIONS: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "awaiting_client": frozenset(
            {"awaiting_client", "awaiting_payment", "expired", "cancelled"}
        ),
        "awaiting_payment": frozenset(
            {
                "awaiting_payment",
                "confirming",
                "underpaid_waiting",
                "paid",
                "paid_over",
                "underpaid",
                "expired",
            }
        ),
        "confirming": frozenset(
            {
                "awaiting_payment",
                "confirming",
                "underpaid_waiting",
                "paid",
                "paid_over",
                "underpaid",
                "expired",
            }
        ),
        "underpaid_waiting": frozenset(
            {
                "awaiting_payment",
                "confirming",
                "underpaid_waiting",
                "paid",
                "paid_over",
                "underpaid",
                "expired",
            }
        ),
        "paid": frozenset({"paid"}),
        "paid_over": frozenset({"paid_over"}),
        "underpaid": frozenset({"underpaid"}),
        "expired": frozenset({"expired"}),
        "cancelled": frozenset({"cancelled"}),
    }
)

WITHDRAWAL_STATUSES: tuple[str, ...] = (
    "created",
    "pending_review",
    "signed",
    "cancelling",
    "completed",
    "failed",
    "cancelled",
)

PAYMENT_CHANNEL_STATUSES: tuple[str, ...] = ("active", "blocked", "provisioning")
PAYMENT_CHANNEL_DEPOSIT_STATUSES: tuple[str, ...] = ("confirming", "reorged", "confirmed")

# Canonical 18 Paymos webhook event types:
# 9 invoice + 3 payment channel + 6 withdrawal (refunds deliver via withdrawal.* with type="refund").
INVOICE_WEBHOOK_EVENTS: tuple[str, ...] = (
    "invoice.awaiting_payment",
    "invoice.confirming",
    "invoice.underpaid_waiting",
    "invoice.paid",
    "invoice.paid_over",
    "invoice.underpaid",
    "invoice.expired",
    "invoice.cancelled",
    "invoice.paid_late",
)

PAYMENT_CHANNEL_WEBHOOK_EVENTS: tuple[str, ...] = (
    "payment_channel.deposit.confirming",
    "payment_channel.deposit.confirmed",
    "payment_channel.deposit.reorged",
)

WITHDRAWAL_WEBHOOK_EVENTS: tuple[str, ...] = (
    "withdrawal.created",
    "withdrawal.processing",
    "withdrawal.completed",
    "withdrawal.failed",
    "withdrawal.cancelled",
    "withdrawal.completion_rewound",
)

WEBHOOK_EVENTS: tuple[str, ...] = (
    INVOICE_WEBHOOK_EVENTS + PAYMENT_CHANNEL_WEBHOOK_EVENTS + WITHDRAWAL_WEBHOOK_EVENTS
)

HTTP_ERROR_CATEGORIES: Mapping[int, str] = MappingProxyType(
    {
        400: "validation",
        401: "authentication",
        403: "permission",
        404: "not_found",
        409: "conflict",
        410: "gone",
        429: "rate_limit",
        500: "server",
        503: "unavailable",
    }
)

HTTP_STATUS_TITLES: Mapping[int, str] = MappingProxyType(
    {
        400: "Bad Request",
        401: "Unauthorized",
        403: "Forbidden",
        404: "Not Found",
        405: "Method Not Allowed",
        409: "Conflict",
        410: "Gone",
        413: "Payload Too Large",
        415: "Unsupported Media Type",
        422: "Unprocessable Content",
        429: "Too Many Requests",
        500: "Internal Server Error",
        502: "Bad Gateway",
        503: "Service Unavailable",
        504: "Gateway Timeout",
    }
)

_STABLECOIN_SET = frozenset(STABLECOINS)
_GOLD_BACKED_SET = frozenset(GOLD_BACKED_ASSETS)
_CRYPTO_SET = frozenset(CRYPTO_CURRENCIES)
_FIAT_SET = frozenset(FIAT_CURRENCIES)
_DEPOSIT_NETWORK_SET = frozenset(DEPOSIT_NETWORKS)
_WITHDRAWAL_NETWORK_SET = frozenset(WITHDRAWAL_NETWORKS)
_DEPOSIT_ONLY_NETWORK_SET = frozenset(DEPOSIT_ONLY_NETWORKS)
_INVOICE_STATUS_SET = frozenset(INVOICE_STATUSES)
_TERMINAL_INVOICE_STATUS_SET = frozenset(TERMINAL_INVOICE_STATUSES)
_SETTLED_INVOICE_STATUS_SET = frozenset(SETTLED_INVOICE_STATUSES)
_WEBHOOK_EVENT_SET = frozenset(WEBHOOK_EVENTS)

_CHECKOUT_URL_RE = re.compile(
    r"^https://(?:checkout\.paymos\.io/invoice|pay\.paymos\.io/i)/([A-Za-z0-9][A-Za-z0-9_-]{0,127})\Z",
    re.ASCII,
)
_RESOURCE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z", re.ASCII)
_PREFIXED_INVOICE_ID_RE = re.compile(r"^inv_[A-Za-z0-9_-]{1,124}\Z", re.ASCII)
_PREFIXED_PROJECT_ID_RE = re.compile(r"^prj_[A-Za-z0-9_-]{1,124}\Z", re.ASCII)
_PREFIXED_WITHDRAWAL_ID_RE = re.compile(r"^wdr_[A-Za-z0-9_-]{1,124}\Z", re.ASCII)
_PREFIXED_PAYMENT_CHANNEL_ID_RE = re.compile(r"^pc_[A-Za-z0-9_-]{1,125}\Z", re.ASCII)
_PREFIXED_PAYMENT_CHANNEL_DEPOSIT_ID_RE = re.compile(r"^pcd_[A-Za-z0-9_-]{1,124}\Z", re.ASCII)
_PRINTABLE_ASCII_PATH_RE = re.compile(r"^/[\x21-\x7e]*\Z", re.ASCII)
_BAD_PERCENT_ESCAPE_RE = re.compile(r"%(?![0-9A-Fa-f]{2})", re.ASCII)
_ENCODED_FORBIDDEN_PATH_RE = re.compile(
    r"%(?:2e|2f|3b|5c|00|0a|0d|3f|23|0[0-9a-f]|1[0-9a-f]|7f)",
    re.IGNORECASE | re.ASCII,
)
_FORBIDDEN_BASE_URL_CHARS = frozenset('\\?#%@;{}|^<>"\'`')
_NON_NEGATIVE_DECIMAL_RE = re.compile(r"^(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?\Z", re.ASCII)
_POSITIVE_DIGIT_RE = re.compile(r"[1-9]", re.ASCII)


# ---------------------------------------------------------------------------
# Catalog predicate helpers & exact string/Decimal amount formatting
# ---------------------------------------------------------------------------


def is_stablecoin(currency: Any) -> bool:
    """Return ``True`` iff ``currency`` is one of the 4 Paymos stablecoins (never ``XAUT``)."""
    return isinstance(currency, str) and currency in _STABLECOIN_SET


def is_gold_backed_asset(currency: Any) -> bool:
    """Return ``True`` iff ``currency`` is Paymos's gold-backed asset (``XAUT``)."""
    return isinstance(currency, str) and currency in _GOLD_BACKED_SET


def is_crypto_currency(currency: Any) -> bool:
    """Return ``True`` iff ``currency`` is one of the 5 supported crypto assets."""
    return isinstance(currency, str) and currency in _CRYPTO_SET


def is_fiat_currency(currency: Any) -> bool:
    """Return ``True`` iff ``currency`` is one of the 45 supported ISO 4217 fiat codes."""
    return isinstance(currency, str) and currency in _FIAT_SET


def is_supported_currency(currency: Any) -> bool:
    """Return ``True`` iff ``currency`` is in Paymos's 50-currency allowlist."""
    return isinstance(currency, str) and currency in SUPPORTED_CURRENCY_MINOR_UNITS


def currency_minor_units(currency: Any) -> int | None:
    """Return exact invoice decimal places for ``currency``, or ``None`` if unsupported."""
    if not isinstance(currency, str):
        return None
    return SUPPORTED_CURRENCY_MINOR_UNITS.get(currency)


def network_chain_id(network: Any) -> int | None:
    """Return canonical signed ``chain_id`` for ``network`` (including negative non-EVM IDs)."""
    if not isinstance(network, str) or not network.strip():
        return None
    return NETWORK_CHAIN_IDS.get(network.strip().upper())


def is_valid_chain_id(chain_id: Any) -> bool:
    """Return ``True`` iff ``chain_id`` is a valid non-zero signed 64-bit integer."""
    if isinstance(chain_id, bool) or not isinstance(chain_id, int):
        return False
    return chain_id != 0 and -(2**63) <= chain_id <= (2**63 - 1)


def format_minor_amount(minor_units_amount: int, currency: str) -> str:
    """Format an integer minor-unit count as a canonical fixed-decimal Paymos amount string."""
    if isinstance(minor_units_amount, bool) or not isinstance(minor_units_amount, int):
        raise TypeError("minor_units_amount must be an integer.")
    if minor_units_amount < 0:
        raise ValueError("minor_units_amount must be non-negative.")
    decimals = currency_minor_units(currency)
    if decimals is None:
        raise ValueError(f"Unsupported Paymos currency: {currency!r}")
    if decimals == 0:
        return str(minor_units_amount)
    digits = str(minor_units_amount).zfill(decimals + 1)
    return f"{digits[:-decimals]}.{digits[-decimals:]}"


def is_valid_non_negative_decimal_amount(value: Any) -> bool:
    """Validate a non-negative decimal string (1..20 integer digits, 0..18 fractional digits)."""
    return isinstance(value, str) and bool(_NON_NEGATIVE_DECIMAL_RE.fullmatch(value))


def is_valid_decimal_amount(value: Any) -> bool:
    """Validate a strictly positive decimal string without surrounding whitespace."""
    return is_valid_non_negative_decimal_amount(value) and bool(_POSITIVE_DIGIT_RE.search(value))


def format_amount_for_currency(amount: Decimal | str | int, currency: str) -> str:
    """Format and validate a strictly positive invoice amount to exact currency minor units (zero floats)."""
    if not isinstance(currency, str) or not is_supported_currency(currency.strip().upper()):
        raise ValueError(
            "Unsupported currency: must be one of Paymos's 45 ISO 4217 fiats, "
            "4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT."
        )
    clean_currency = currency.strip().upper()
    minor_units = SUPPORTED_CURRENCY_MINOR_UNITS[clean_currency]

    if isinstance(amount, bool):
        raise ValueError("amount must be a Decimal, str, or int (never float or bool).")
    if isinstance(amount, float):
        raise ValueError("amount must never be a binary float; pass a Decimal, str, or int.")
    if isinstance(amount, str):
        if not amount or amount != amount.strip() or not is_valid_decimal_amount(amount):
            raise ValueError("amount must be a strictly positive decimal string.")
        try:
            dec = Decimal(amount)
        except InvalidOperation as exc:
            raise ValueError("amount is not a valid decimal number.") from exc
    elif isinstance(amount, Decimal):
        dec = amount
    elif isinstance(amount, int):
        if amount <= 0 or amount >= 10**20:
            raise ValueError("amount must be a positive integer within supported magnitude bounds.")
        dec = Decimal(amount)
    else:
        raise ValueError("amount must be a Decimal, str, or int.")

    if not dec.is_finite():
        raise ValueError("amount must be a finite decimal number.")
    tup = dec.as_tuple()
    exp = tup.exponent
    if (
        not isinstance(exp, int)
        or exp < -18
        or exp > 20
        or len(tup.digits) > 38
        or dec.adjusted() > 20
    ):
        raise ValueError("amount exceeds supported decimal precision or magnitude bounds.")
    if dec <= 0:
        raise ValueError("amount must be strictly greater than zero.")

    quant = Decimal(1) if minor_units == 0 else Decimal(1).scaleb(-minor_units)
    try:
        with localcontext() as ctx:
            ctx.prec = 50
            normalized = dec.normalize()
            exponent = normalized.as_tuple().exponent
            if isinstance(exponent, int) and (-exponent) > minor_units:
                raise ValueError(
                    f"amount exceeds maximum {minor_units} decimal places for {clean_currency}."
                )
            formatted = f"{dec.quantize(quant):f}"
    except (InvalidOperation, Overflow) as exc:
        raise ValueError("amount could not be formatted within decimal bounds.") from exc

    if not is_valid_decimal_amount(formatted):
        raise ValueError("Formatted amount is not a valid positive decimal string.")
    return formatted


def asset_kind(currency: Any) -> str:
    """Classify ``currency`` as ``'stablecoin'``, ``'gold_backed'``, ``'fiat'``, or ``'unknown'``."""
    if is_stablecoin(currency):
        return "stablecoin"
    if is_gold_backed_asset(currency):
        return "gold_backed"
    if is_fiat_currency(currency):
        return "fiat"
    return "unknown"


def is_deposit_network(network: Any) -> bool:
    """Return ``True`` iff ``network`` is one of the 13 invoice deposit networks."""
    return isinstance(network, str) and network in _DEPOSIT_NETWORK_SET


def is_withdrawal_network(network: Any) -> bool:
    """Return ``True`` iff ``network`` is one of the 11 withdrawal networks."""
    return isinstance(network, str) and network in _WITHDRAWAL_NETWORK_SET


def is_payment_channel_network(network: Any) -> bool:
    """Return ``True`` iff ``network`` is one of the 11 Payment Channel networks."""
    return is_withdrawal_network(network)


def is_deposit_only_network(network: Any) -> bool:
    """Return ``True`` iff ``network`` is deposit-only (``NEAR`` or ``SUI``)."""
    return isinstance(network, str) and network in _DEPOSIT_ONLY_NETWORK_SET


def validate_payment_channel_network(network: str) -> str:
    """Validate that ``network`` is one of the 11 Payment Channel networks (rejects ``NEAR`` and ``SUI``)."""
    if not isinstance(network, str) or not network.strip():
        raise ValueError("Payment Channel network must be a non-empty string.")
    clean = network.strip().upper()
    if clean in _DEPOSIT_ONLY_NETWORK_SET:
        raise ValueError(
            f"Network {clean} is deposit-only and does not support Payment Channels."
        )
    if clean not in _WITHDRAWAL_NETWORK_SET:
        raise ValueError(
            "network must be one of the 11 supported Paymos Payment Channel networks."
        )
    return clean


def validate_withdrawal_network(network: str) -> str:
    """Validate that ``network`` is one of the 11 withdrawal networks (rejects ``NEAR`` and ``SUI``)."""
    if not isinstance(network, str) or not network.strip():
        raise ValueError("Withdrawal network must be a non-empty string.")
    clean = network.strip().upper()
    if clean in _DEPOSIT_ONLY_NETWORK_SET:
        raise ValueError(
            f"Network {clean} is deposit-only and does not support withdrawals."
        )
    if clean not in _WITHDRAWAL_NETWORK_SET:
        raise ValueError("network must be one of the 11 supported Paymos withdrawal networks.")
    return clean


def is_invoice_status(status: Any) -> bool:
    """Return ``True`` iff ``status`` is one of the 9 canonical ``InvoiceStatus`` values."""
    val = status.value if isinstance(status, InvoiceStatus) else status
    return isinstance(val, str) and val in _INVOICE_STATUS_SET


def is_terminal_invoice_status(status: Any) -> bool:
    """Return ``True`` iff ``status`` is one of the 5 terminal invoice statuses."""
    val = status.value if isinstance(status, InvoiceStatus) else status
    return isinstance(val, str) and val in _TERMINAL_INVOICE_STATUS_SET


def is_settled_invoice_status(status: Any) -> bool:
    """Return ``True`` iff ``status`` is a settled terminal status (``paid`` or ``paid_over``)."""
    val = status.value if isinstance(status, InvoiceStatus) else status
    return isinstance(val, str) and val in _SETTLED_INVOICE_STATUS_SET


def invoice_status_category(status: Any) -> str:
    """Map an ``InvoiceStatus`` value to ``'open'``, ``'settled'``, ``'failed'``, or ``'unknown'``."""
    val = status.value if isinstance(status, InvoiceStatus) else status
    if not isinstance(val, str):
        return "unknown"
    return INVOICE_STATUS_CATEGORIES.get(val, "unknown")


def can_transition_invoice_status(current: Any, next_status: Any) -> bool:
    """Enforce Paymos canonical invoice status transition table (terminals immutable)."""
    cur = current.value if isinstance(current, InvoiceStatus) else current
    nxt = next_status.value if isinstance(next_status, InvoiceStatus) else next_status
    if not isinstance(cur, str) or not isinstance(nxt, str):
        return False
    allowed = INVOICE_ALLOWED_TRANSITIONS.get(cur)
    if allowed is None:
        return False
    return nxt in allowed


def is_webhook_event(event_type: Any) -> bool:
    """Return ``True`` iff ``event_type`` is one of the 18 canonical webhook event types."""
    return isinstance(event_type, str) and event_type in _WEBHOOK_EVENT_SET


def http_error_category(status_code: int) -> str | None:
    """Return canonical Paymos contract error category for ``status_code``, or ``None``."""
    if isinstance(status_code, bool) or not isinstance(status_code, int):
        return None
    return HTTP_ERROR_CATEGORIES.get(status_code)


class Catalog:
    """Read-only namespace bundling Paymos canonical assets, networks, chain IDs, fiats, statuses, and webhook events."""

    API_BASE_URL = API_BASE_URL
    API_HOST = API_HOST
    CHECKOUT_HOSTS = CHECKOUT_HOSTS
    CHECKOUT_INVOICE_PREFIX = CHECKOUT_INVOICE_PREFIX
    PAY_INVOICE_PREFIX = PAY_INVOICE_PREFIX

    FEE_STANDARD_PERCENT = FEE_STANDARD_PERCENT
    FEE_ON_REQUEST_MIN_PERCENT = FEE_ON_REQUEST_MIN_PERCENT
    WITHDRAWAL_COMMISSION_PERCENT = WITHDRAWAL_COMMISSION_PERCENT

    STABLECOINS = STABLECOINS
    GOLD_BACKED_ASSETS = GOLD_BACKED_ASSETS
    CRYPTO_CURRENCIES = CRYPTO_CURRENCIES
    CRYPTO_MINOR_UNITS = CRYPTO_MINOR_UNITS

    FIAT_CURRENCIES = FIAT_CURRENCIES
    FIAT_MINOR_UNITS = FIAT_MINOR_UNITS
    SUPPORTED_CURRENCIES = SUPPORTED_CURRENCIES
    SUPPORTED_CURRENCY_MINOR_UNITS = SUPPORTED_CURRENCY_MINOR_UNITS

    DEPOSIT_NETWORKS = DEPOSIT_NETWORKS
    WITHDRAWAL_NETWORKS = WITHDRAWAL_NETWORKS
    PAYMENT_CHANNEL_NETWORKS = PAYMENT_CHANNEL_NETWORKS
    DEPOSIT_ONLY_NETWORKS = DEPOSIT_ONLY_NETWORKS
    NETWORK_CHAIN_IDS = NETWORK_CHAIN_IDS
    NON_EVM_NEGATIVE_CHAIN_IDS = NON_EVM_NEGATIVE_CHAIN_IDS
    NETWORK_METADATA = NETWORK_METADATA

    INVOICE_STATUSES = INVOICE_STATUSES
    OPEN_INVOICE_STATUSES = OPEN_INVOICE_STATUSES
    SETTLED_INVOICE_STATUSES = SETTLED_INVOICE_STATUSES
    TERMINAL_INVOICE_STATUSES = TERMINAL_INVOICE_STATUSES
    LATE_PAYMENT_ALLOWED_STATUSES = LATE_PAYMENT_ALLOWED_STATUSES
    INVOICE_STATUS_CATEGORIES = INVOICE_STATUS_CATEGORIES
    WITHDRAWAL_STATUSES = WITHDRAWAL_STATUSES
    PAYMENT_CHANNEL_STATUSES = PAYMENT_CHANNEL_STATUSES
    PAYMENT_CHANNEL_DEPOSIT_STATUSES = PAYMENT_CHANNEL_DEPOSIT_STATUSES
    REFUND_MODES = REFUND_MODES

    INVOICE_WEBHOOK_EVENTS = INVOICE_WEBHOOK_EVENTS
    PAYMENT_CHANNEL_WEBHOOK_EVENTS = PAYMENT_CHANNEL_WEBHOOK_EVENTS
    WITHDRAWAL_WEBHOOK_EVENTS = WITHDRAWAL_WEBHOOK_EVENTS
    WEBHOOK_EVENTS = WEBHOOK_EVENTS

    HTTP_ERROR_CATEGORIES = HTTP_ERROR_CATEGORIES
    HTTP_STATUS_TITLES = HTTP_STATUS_TITLES

    is_stablecoin = staticmethod(is_stablecoin)
    is_gold_backed_asset = staticmethod(is_gold_backed_asset)
    is_crypto_currency = staticmethod(is_crypto_currency)
    is_fiat_currency = staticmethod(is_fiat_currency)
    is_supported_currency = staticmethod(is_supported_currency)
    currency_minor_units = staticmethod(currency_minor_units)
    network_chain_id = staticmethod(network_chain_id)
    is_valid_chain_id = staticmethod(is_valid_chain_id)
    format_minor_amount = staticmethod(format_minor_amount)
    format_amount_for_currency = staticmethod(format_amount_for_currency)
    asset_kind = staticmethod(asset_kind)
    is_deposit_network = staticmethod(is_deposit_network)
    is_withdrawal_network = staticmethod(is_withdrawal_network)
    is_payment_channel_network = staticmethod(is_payment_channel_network)
    is_deposit_only_network = staticmethod(is_deposit_only_network)
    is_invoice_status = staticmethod(is_invoice_status)
    is_terminal_invoice_status = staticmethod(is_terminal_invoice_status)
    is_settled_invoice_status = staticmethod(is_settled_invoice_status)
    invoice_status_category = staticmethod(invoice_status_category)
    can_transition_invoice_status = staticmethod(can_transition_invoice_status)
    is_webhook_event = staticmethod(is_webhook_event)
    http_error_category = staticmethod(http_error_category)


# ---------------------------------------------------------------------------
# Strict API origin, loopback, path, ID, and Hosted Checkout URL validation
# ---------------------------------------------------------------------------


_VALID_PERCENT_RUN_RE = re.compile(r"(?:%[0-9A-Fa-f]{2})+", re.ASCII)


def _unquote_strict_or_none(value: str) -> str | None:
    try:
        return unquote(value, errors="strict")
    except UnicodeDecodeError:
        return None


def _unquote_valid_runs_strict_or_none(value: str) -> str | None:
    """Decode ONLY valid ``%XX`` byte runs with strict UTF-8 validation, preserving bare ``%``."""
    if _VALID_PERCENT_RUN_RE.search(value) is None:
        return value

    def _repl(match: re.Match[str]) -> str:
        raw = bytes.fromhex(match.group(0).replace("%", ""))
        return raw.decode("utf-8", errors="strict")

    try:
        return _VALID_PERCENT_RUN_RE.sub(_repl, value)
    except UnicodeDecodeError:
        return None


def inspect_multi_pass_percent(
    value: str,
    *,
    max_passes: int = MAX_DECODE_PASSES,
) -> tuple[tuple[str, ...], bool]:
    """Decode percent-encoding up to ``max_passes`` rounds, returning ``(passes, exceeded)``."""
    if not isinstance(value, str):
        raise ValueError("Value must be a string.")
    if contains_lone_surrogate(value):
        raise ValueError("Value must be valid UTF-8.")

    passes: list[str] = [value]
    if "%" not in value:
        return tuple(passes), False

    current = value
    for pass_idx in range(max_passes):
        if pass_idx == 0:
            if _BAD_PERCENT_ESCAPE_RE.search(current):
                raise ValueError("Malformed percent-encoding sequence.")
            decoded = _unquote_strict_or_none(current)
        else:
            decoded = _unquote_valid_runs_strict_or_none(current)
        if decoded is None:
            raise ValueError("Invalid UTF-8 sequence in percent-encoding.")
        if decoded == current:
            return tuple(passes), False
        passes.append(decoded)
        current = decoded

    if "%" in current:
        probe = _unquote_valid_runs_strict_or_none(current)
        if probe is None:
            raise ValueError("Invalid UTF-8 sequence in percent-encoding.")
        if probe != current:
            return tuple(passes), True

    return tuple(passes), False


def rfc3986_encode(value: str) -> str:
    """RFC 3986 percent-encode ``value`` (leaving only unreserved ``-._~`` unescaped)."""
    if not isinstance(value, str):
        raise TypeError("URI component must be a string.")
    if contains_lone_surrogate(value):
        raise ValueError("URI component must be valid UTF-8.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("URI component must be valid UTF-8.") from exc
    return quote(value, safe="-._~")


def encode_path_segment(segment: str) -> str:
    """Validate and RFC 3986-encode a single non-empty API path segment."""
    if not isinstance(segment, str) or not segment.strip():
        raise ValueError("Path segment must be a non-empty string.")
    clean = segment.strip()
    if (
        clean in (".", "..")
        or "/" in clean
        or "\\" in clean
        or "?" in clean
        or "#" in clean
        or ";" in clean
        or contains_control_char(clean)
        or contains_lone_surrogate(clean)
    ):
        raise ValueError("Path segment contains disallowed characters.")
    if contains_anchored_secret_prefix(clean):
        raise ValueError("Path segment must not contain Paymos credentials.")
    return rfc3986_encode(clean)


def validate_resource_id(resource_id: str, *, prefix: str | None = None) -> str:
    """Strictly validate a Paymos resource ID (1..128 ASCII ``[A-Za-z0-9][A-Za-z0-9_-]*``)."""
    if not isinstance(resource_id, str) or not _RESOURCE_ID_RE.fullmatch(resource_id):
        raise ValueError(
            "resource_id must be 1 to 128 ASCII letters, digits, underscores, or hyphens."
        )
    if contains_anchored_secret_prefix(resource_id) or redact_secrets(resource_id) != resource_id:
        raise ValueError("resource_id must never contain Paymos API or webhook keys.")
    if prefix is not None:
        if (
            not isinstance(prefix, str)
            or not resource_id.startswith(prefix)
            or len(resource_id) <= len(prefix)
        ):
            raise ValueError(
                f"resource_id must start with {prefix!r} followed by at least 1 character."
            )
    return resource_id


def validate_invoice_id(invoice_id: str) -> str:
    """Strictly validate a Paymos invoice identifier (1..128 safe ASCII characters)."""
    return validate_resource_id(invoice_id)


def validate_prefixed_invoice_id(invoice_id: str) -> str:
    """Strictly validate an ``inv_*`` Paymos invoice identifier."""
    clean = validate_invoice_id(invoice_id)
    if not _PREFIXED_INVOICE_ID_RE.fullmatch(clean):
        raise ValueError(
            "invoice_id must start with 'inv_' followed by 1..124 identifier characters."
        )
    return clean


def validate_project_id(project_id: str) -> str:
    """Strictly validate a ``prj_*`` Paymos project identifier."""
    clean = validate_resource_id(project_id)
    if not _PREFIXED_PROJECT_ID_RE.fullmatch(clean):
        raise ValueError(
            "project_id must start with 'prj_' followed by 1..124 identifier characters."
        )
    return clean


def validate_withdrawal_id(withdrawal_id: str) -> str:
    """Strictly validate a ``wdr_*`` Paymos withdrawal or refund identifier."""
    clean = validate_resource_id(withdrawal_id)
    if not _PREFIXED_WITHDRAWAL_ID_RE.fullmatch(clean):
        raise ValueError(
            "withdrawal_id must start with 'wdr_' followed by 1..124 identifier characters."
        )
    return clean


def validate_payment_channel_id(channel_id: str) -> str:
    """Strictly validate a ``pc_*`` Paymos Payment Channel identifier."""
    clean = validate_resource_id(channel_id)
    if not _PREFIXED_PAYMENT_CHANNEL_ID_RE.fullmatch(clean):
        raise ValueError(
            "channel_id must start with 'pc_' followed by 1..125 identifier characters."
        )
    return clean


def validate_payment_channel_deposit_id(deposit_id: str) -> str:
    """Strictly validate a ``pcd_*`` Paymos Payment Channel deposit identifier."""
    clean = validate_resource_id(deposit_id)
    if not _PREFIXED_PAYMENT_CHANNEL_DEPOSIT_ID_RE.fullmatch(clean):
        raise ValueError(
            "deposit_id must start with 'pcd_' followed by 1..124 identifier characters."
        )
    return clean


def build_hosted_checkout_url(invoice_id: str, *, short: bool = False) -> str:
    """Construct an allowlisted Paymos Hosted Checkout URL from a validated ``invoice_id``."""
    clean_id = validate_invoice_id(invoice_id)
    prefix = PAY_INVOICE_PREFIX if short else CHECKOUT_INVOICE_PREFIX
    return f"{prefix}{clean_id}"


def validate_checkout_url(
    url: str,
    *,
    expected_invoice_id: str | None = None,
) -> str:
    """Strictly allowlist Paymos Hosted Checkout redirect URLs, optionally bound to ``expected_invoice_id``.

    Permits ONLY:
    - ``https://checkout.paymos.io/invoice/{id}``
    - ``https://pay.paymos.io/i/{id}``
    """
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
        raise ValueError(
            "Checkout URL must match https://checkout.paymos.io/invoice/{id} "
            "or https://pay.paymos.io/i/{id}."
        )
    if not url.isascii() or contains_control_char(url):
        raise ValueError("Checkout URL must be printable ASCII without controls.")

    match = _CHECKOUT_URL_RE.fullmatch(url)
    if match is None:
        raise ValueError(
            "Checkout URL must strictly match https://checkout.paymos.io/invoice/{id} "
            "or https://pay.paymos.io/i/{id} with no query, fragment, port, userinfo, "
            "percent-encoding, or path traversal."
        )

    invoice_id = match.group(1)
    validate_invoice_id(invoice_id)
    if expected_invoice_id is not None:
        clean_expected = validate_invoice_id(expected_invoice_id)
        if invoice_id != clean_expected:
            raise ValueError(
                "Checkout URL invoice identifier does not match the returned invoice_id."
            )

    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.netloc not in CHECKOUT_HOSTS
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port is not None
        or parsed.query != ""
        or parsed.fragment != ""
    ):
        raise ValueError("Checkout URL failed structural Hosted Checkout host validation.")

    return url


validate_hosted_checkout_url = validate_checkout_url


def is_valid_checkout_url(url: str, *, expected_invoice_id: str | None = None) -> bool:
    """Return ``True`` iff ``url`` passes strict Hosted Checkout URL allowlist validation."""
    try:
        validate_checkout_url(url, expected_invoice_id=expected_invoice_id)
        return True
    except ValueError:
        return False


is_valid_hosted_checkout_url = is_valid_checkout_url


def _is_canonical_port(port_str: str) -> bool:
    if not port_str or len(port_str) > 5 or port_str[0] == "0":
        return False
    if not port_str.isascii() or not port_str.isdigit():
        return False
    port = int(port_str)
    return 1 <= port <= 65535


def normalize_strict_loopback_authority(authority: str) -> str | None:
    """Validate and normalize a strict canonical loopback authority without scheme or path.

    Permits ONLY ``127.0.0.1[:port]``, ``localhost[:port]``, and ``[::1][:port]``.
    """
    if not isinstance(authority, str) or not authority:
        return None

    if authority.startswith("["):
        if authority == "[::1]":
            return "[::1]"
        if authority.startswith("[::1]:"):
            port_str = authority[len("[::1]:") :]
            if _is_canonical_port(port_str):
                return f"[::1]:{port_str}"
        return None

    host = authority
    port_str = ""
    if ":" in authority:
        host, port_str = authority.split(":", 1)
        if ":" in port_str or not _is_canonical_port(port_str):
            return None

    if host.lower() == "localhost":
        return f"localhost:{port_str}" if port_str else "localhost"

    if host == "127.0.0.1":
        return f"127.0.0.1:{port_str}" if port_str else "127.0.0.1"

    return None


def validate_api_base_url(
    base_url: str = API_BASE_URL,
    *,
    allow_loopback_http: bool = False,
) -> str:
    """Validate and normalize the Paymos API origin (strictly locked to ``https://api.paymos.io``)."""
    if allow_loopback_http is not True and allow_loopback_http is not False:
        raise ValueError("allow_loopback_http must be a strict bool (True or False).")
    if not isinstance(base_url, str) or not base_url or len(base_url) > MAX_URL_LENGTH:
        raise ValueError(f"base_url must be {API_BASE_URL}.")
    if not base_url.isascii() or base_url != base_url.strip() or contains_control_char(base_url):
        raise ValueError("base_url must be printable ASCII without whitespace or controls.")
    if any(ch in _FORBIDDEN_BASE_URL_CHARS for ch in base_url):
        raise ValueError(
            "base_url must not contain userinfo, query, fragment, percent-escapes, or backslashes."
        )

    lower_prefix = base_url[:8].lower()
    if lower_prefix == "https://":
        rest = base_url[8:]
        slash_idx = rest.find("/")
        if slash_idx != -1:
            authority = rest[:slash_idx]
            path_part = rest[slash_idx:]
        else:
            authority = rest
            path_part = ""
        if path_part not in ("", "/"):
            raise ValueError("API base_url must be a root origin without a path prefix.")
        if ":" in authority or "[" in authority or "]" in authority or authority.endswith("."):
            raise ValueError(
                "API base_url must not specify an explicit port, trailing dot, or IP literal for api.paymos.io."
            )
        if authority.lower() == API_HOST:
            return API_BASE_URL
        raise ValueError(f"Untrusted API base_url rejected: locked to {API_BASE_URL}.")

    if allow_loopback_http is True and base_url[:7].lower() == "http://":
        rest = base_url[7:]
        slash_idx = rest.find("/")
        if slash_idx != -1:
            authority = rest[:slash_idx]
            path_part = rest[slash_idx:]
        else:
            authority = rest
            path_part = ""
        if path_part not in ("", "/"):
            raise ValueError("Loopback API base_url must be a root origin without a path prefix.")
        normalized = normalize_strict_loopback_authority(authority)
        if normalized is None:
            raise ValueError("Untrusted loopback API base_url rejected.")
        candidate = f"http://{normalized}"
        parsed = urlsplit(candidate)
        if (
            parsed.scheme != "http"
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query != ""
            or parsed.fragment != ""
            or parsed.path not in ("", "/")
        ):
            raise ValueError("Loopback API base_url failed structural validation.")
        return candidate

    raise ValueError(
        f"Untrusted API base_url rejected: Paymos Merchant API requests are strictly locked "
        f"to {API_BASE_URL} (loopback HTTP requires explicit allow_loopback_http=True)."
    )


def validate_api_path(path: str) -> str:
    """Validate a Paymos API request path against traversal, matrix params (';'), and smuggling."""
    if (
        not isinstance(path, str)
        or not path
        or len(path) > MAX_URL_LENGTH
        or not _PRINTABLE_ASCII_PATH_RE.fullmatch(path)
        or "//" in path
        or any(ch in path for ch in ("?", "#", "\\", ";"))
        or _BAD_PERCENT_ESCAPE_RE.search(path)
        or _ENCODED_FORBIDDEN_PATH_RE.search(path)
    ):
        raise ValueError(
            "Request path must start with '/' and contain printable ASCII without duplicate "
            "slashes, dot traversal, matrix parameters (';'), backslashes, '?', '#', whitespace, "
            "or encoded controls."
        )

    for segment in path.split("/"):
        if segment in (".", ".."):
            raise ValueError("Request path must not contain dot traversal segments.")
        passes, exceeded = inspect_multi_pass_percent(segment)
        if exceeded:
            raise ValueError("Request path contains excessive nested percent-encoding.")
        for decoded in passes:
            if (
                decoded in (".", "..")
                or "/" in decoded
                or "\\" in decoded
                or "?" in decoded
                or "#" in decoded
                or ";" in decoded
                or contains_control_char(decoded)
            ):
                raise ValueError("Request path contains disallowed percent-encoded characters.")
            if contains_anchored_secret_prefix(decoded):
                raise ValueError("Request path must not contain Paymos credentials.")

    full_passes, full_exceeded = inspect_multi_pass_percent(path)
    if full_exceeded:
        raise ValueError("Request path contains excessive nested percent-encoding.")
    for decoded_path in full_passes:
        if (
            "//" in decoded_path
            or "\\" in decoded_path
            or "?" in decoded_path
            or "#" in decoded_path
            or ";" in decoded_path
            or contains_control_char(decoded_path)
        ):
            raise ValueError("Request path contains disallowed percent-encoded delimiters.")
        if contains_anchored_secret_prefix(decoded_path):
            raise ValueError("Request path must not contain Paymos credentials.")
        for seg in decoded_path.split("/"):
            if seg in (".", ".."):
                raise ValueError("Request path contains percent-encoded dot traversal.")

    return path


_MAX_REFUND_EXTERNAL_ORDER_ID_UTF16 = 200
_REFUND_MODE_SET = frozenset(REFUND_MODES)


def build_refund_payload(
    *,
    invoice_id: str,
    external_order_id: str,
    mode: str = "full",
    **extra: Any,
) -> dict[str, str]:
    """Build strict server-calculated ``POST /v1/refunds`` payload (pure Python, zero-dep).

    Sends strictly ``{ invoice_id, mode, external_order_id }`` and rejects client-calculated
    fields such as ``amount``, ``currency``, ``network``, ``destination_address``, ``address``,
    or ``parts``.
    """
    if extra:
        bad = ", ".join(sorted(str(k) for k in extra.keys()))
        raise ValueError(
            f"POST /v1/refunds is server-calculated and rejects unexpected field(s): {bad}."
        )
    clean_invoice_id = validate_prefixed_invoice_id(invoice_id)
    if not isinstance(mode, str) or mode not in _REFUND_MODE_SET:
        raise ValueError("mode must be 'full' or 'overpayment'.")
    if (
        not isinstance(external_order_id, str)
        or "\x00" in external_order_id
        or contains_control_char(external_order_id)
        or contains_lone_surrogate(external_order_id)
        or not external_order_id.strip()
    ):
        raise ValueError(
            f"external_order_id is required and must be 1..{_MAX_REFUND_EXTERNAL_ORDER_ID_UTF16} UTF-16 code units."
        )
    clean_order_id = external_order_id.strip()
    if (len(clean_order_id.encode("utf-16-le")) // 2) > _MAX_REFUND_EXTERNAL_ORDER_ID_UTF16:
        raise ValueError(
            f"external_order_id is required and must be 1..{_MAX_REFUND_EXTERNAL_ORDER_ID_UTF16} UTF-16 code units."
        )
    body = {
        "invoice_id": clean_invoice_id,
        "mode": mode,
        "external_order_id": clean_order_id,
    }
    if set(body.keys()) != REFUND_CREATE_ALLOWED_FIELDS:
        raise ValueError("Refund payload failed strict 3-field allowlist.")
    return body
