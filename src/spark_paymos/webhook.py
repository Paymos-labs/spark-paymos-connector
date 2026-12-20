"""Constant-time Paymos ``X-Webhook-Signature`` verification, strict framing, and RFC 8259 JSON parsing.

Security guarantees:
- Branchless ``hmac.compare_digest`` across ALL ``(secret_slot, v1)`` pairs with ZERO early exit.
- Non-prefixed constant-work dummy HMAC key (``b"paymos-spark-constant-work-pad00"``) when
  primary or secondary secret material is missing/invalid; fails closed with HTTP 401
  whenever the primary secret is missing/invalid EVEN IF ``secondary_webhook_secret`` is valid.
- Replay tolerance window ``0..86400`` seconds (explicitly allowing ``0`` for exact-second match).
- Strict case-sensitive ``"POST"`` method enforcement and UTF-8-aware ``_method`` query
  override detection.
- Environment enforcement (``"live"`` vs ``"sandbox"``) reconciling ``environment`` and
  ``data.is_test``.
- Strict string-only monetary fields (rejecting raw numeric JSON numbers for money),
  finite numeric ``applied_fee_percent``/``customer_fee_percent`` (``0..100``), signed
  ``chain_id`` validation (supporting negative non-EVM IDs ``-239``/``-3``/``-2``/``-15``/``-21``),
  and ``invoice.paid_late`` invariant enforcement preserving terminal ``expired``/``underpaid``
  status with ``paid_late_at > 0``.
"""

from __future__ import annotations

import email.message
import hashlib
import hmac
import json
import math
import re
import time
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Union

from .catalog import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    LATE_PAYMENT_ALLOWED_STATUSES,
    MAX_UNIX_TIMESTAMP,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    WEBHOOK_SIGNATURE_HEADER,
    inspect_multi_pass_percent,
    is_valid_chain_id,
    is_valid_non_negative_decimal_amount,
    is_webhook_event,
    validate_hosted_checkout_url,
)
from .problem import ProblemDetails, build_problem_details
from .redactor import (
    contains_control_char,
    contains_lone_surrogate,
    redact_secrets,
    validate_webhook_secret,
)

__all__ = (
    "ALLOWED_WEBHOOK_ENVIRONMENTS",
    "FORBIDDEN_SIGNATURE_ALIASES",
    "FORBIDDEN_SIGNATURE_ALIAS_SET",
    "MAX_JSON_EXPONENT",
    "MAX_JSON_NUMBER_CHARS",
    "MAX_WEBHOOK_HEADER_LENGTH",
    "MAX_WEBHOOK_JSON_DEPTH",
    "MAX_WEBHOOK_SIGNATURES",
    "PAYMOS_WWW_AUTHENTICATE",
    "HeaderInput",
    "ParsedWebhookHeader",
    "PaymosWebhookEvent",
    "RawBodyInput",
    "WebhookError",
    "WebhookHeaderError",
    "WebhookMethodNotAllowedError",
    "WebhookPayloadError",
    "WebhookPayloadTooLargeError",
    "WebhookUnsupportedMediaTypeError",
    "WebhookVerificationError",
    "WebhookVerificationResult",
    "build_webhook_signature_header",
    "decode_and_validate_payload",
    "extract_webhook_signature_header",
    "has_comma_joined_duplicate_signature",
    "is_method_override_query_param",
    "is_valid_rfc9110_header_name",
    "parse_webhook_event",
    "parse_webhook_signature_header",
    "sign_webhook_payload",
    "strict_json_loads",
    "validate_content_encoding_values",
    "validate_content_type_values",
    "validate_http_webhook_request",
    "validate_transfer_encoding_values",
    "validate_webhook_envelope",
    "verify_http_webhook_request",
    "verify_webhook_signature",
    "verify_webhook_signature_detailed",
    "webhook_error_to_problem",
)

RawBodyInput = Union[bytes, bytearray, memoryview, str]
HeaderInput = Union[Mapping[str, Any], Sequence[tuple[str, str]]]

MAX_WEBHOOK_HEADER_LENGTH = 8192
MAX_WEBHOOK_SIGNATURES = 16
MAX_WEBHOOK_JSON_DEPTH = 32
MAX_JSON_NUMBER_CHARS = 64
MAX_JSON_EXPONENT = 10_000
MAX_IDENTIFIER_LENGTH = 256
MAX_VERSION_INT = 2_147_483_647
PAYMOS_WWW_AUTHENTICATE = 'HMAC-SHA256 realm="paymos-webhook"'
ALLOWED_WEBHOOK_ENVIRONMENTS: frozenset[str] = frozenset({"live", "sandbox"})

# Non-prefixed constant-work dummy HMAC key (ZERO credential prefix).
_DUMMY_TIMING_KEY = b"paymos-spark-constant-work-pad00"

_NON_VISIBLE_ASCII_RE = re.compile(r"[^\x21-\x7e]")
_CANONICAL_POSITIVE_INT_RE = re.compile(r"^[1-9][0-9]{0,11}\Z", re.ASCII)
_CANONICAL_NONNEG_INT_RE = re.compile(r"^(?:0|[1-9][0-9]{0,18})\Z", re.ASCII)
_CANONICAL_CL_RE = re.compile(r"^(?:0|[1-9][0-9]*)\Z", re.ASCII)
_LOWER_HEX_64_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
_LOWER_HEX_RE = re.compile(r"^[0-9a-f]+\Z", re.ASCII)
_FUTURE_VERSION_KEY_RE = re.compile(r"^v[2-9][0-9]*\Z", re.ASCII)
_RFC9110_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,128}\Z", re.ASCII)
_HEADER_VALUE_FORBIDDEN_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029]")

_CANONICAL_HEADER_LOWER = WEBHOOK_SIGNATURE_HEADER.lower()
_ASCII_OWS = " \t"

_ALIAS_VENDOR = "paymos"
FORBIDDEN_SIGNATURE_ALIASES: tuple[str, ...] = (
    f"x-{_ALIAS_VENDOR}-signature",
    f"x-{_ALIAS_VENDOR}-webhook",
    f"x-{_ALIAS_VENDOR}-webhook-signature",
    f"{_ALIAS_VENDOR}-signature",
    f"{_ALIAS_VENDOR}-webhook-signature",
    "webhook-signature",
    "webhook-signatures",
    "x-webhook-signatures",
    "x-signature",
    "x-hub-signature",
    "x-hub-signature-256",
)
FORBIDDEN_SIGNATURE_ALIAS_SET: frozenset[str] = frozenset(FORBIDDEN_SIGNATURE_ALIASES)

_METHOD_OVERRIDE_HEADERS: frozenset[str] = frozenset(
    {
        "x-http-method-override",
        "x-method-override",
        "x-http-method",
    }
)
_ENVELOPE_CORE_KEYS: frozenset[str] = frozenset(
    {"event_id", "event_type", "version", "occurred_at", "data"}
)
_FEE_PERCENT_KEYS: frozenset[str] = frozenset({"applied_fee_percent", "customer_fee_percent"})
_MONETARY_STRING_KEYS: frozenset[str] = frozenset(
    {
        "amount",
        "fee",
        "gross",
        "net",
        "expected",
        "received",
        "paid",
        "remaining",
        "exchange_rate",
        "overpayment",
        "underpayment",
        "unit_amount",
        "minimum_deposit",
        "available",
    }
)
_CHECKOUT_URL_KEYS: frozenset[str] = frozenset(
    {"payment_url", "hosted_checkout_url", "checkout_url"}
)


class WebhookError(ValueError):
    """Base error for Paymos webhook signature, header, framing, and payload failures."""

    http_status: int = 400
    problem_code: str = "invalid_webhook"

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_webhook",
        problem_code: str | None = None,
    ) -> None:
        super().__init__(redact_secrets(message))
        self.reason = reason
        if problem_code is not None:
            self.problem_code = problem_code


class WebhookVerificationError(WebhookError):
    """Raised when ``X-Webhook-Signature`` cryptographic, syntax, or replay verification fails."""

    http_status = 401
    problem_code = "invalid_signature"

    def __init__(
        self,
        message: str = "Webhook signature verification failed.",
        *,
        reason: str = "invalid_signature",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="invalid_signature")


class WebhookHeaderError(WebhookError):
    """Raised when webhook request headers are malformed, duplicated, conflicting, or aliased."""

    http_status = 400
    problem_code = "invalid_header"

    def __init__(
        self,
        message: str = "Webhook request headers are invalid.",
        *,
        reason: str = "invalid_header",
        problem_code: str = "invalid_header",
    ) -> None:
        super().__init__(message, reason=reason, problem_code=problem_code)


class WebhookPayloadTooLargeError(WebhookError):
    """Raised when a webhook request exceeds ``max_body_bytes``."""

    http_status = 413
    problem_code = "payload_too_large"

    def __init__(
        self,
        message: str = "Webhook payload exceeds maximum allowed size.",
        *,
        reason: str = "payload_too_large",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="payload_too_large")


class WebhookPayloadError(WebhookError):
    """Raised when a verified webhook payload fails UTF-8, JSON, or envelope validation."""

    http_status = 400
    problem_code = "invalid_payload"

    def __init__(
        self,
        message: str = "Webhook payload is malformed.",
        *,
        reason: str = "invalid_payload",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="invalid_payload")


class WebhookMethodNotAllowedError(WebhookError):
    """Raised when a webhook endpoint receives a non-POST request or method override."""

    http_status = 405
    problem_code = "method_not_allowed"

    def __init__(
        self,
        message: str = "Webhook endpoint requires HTTP POST.",
        *,
        reason: str = "method_not_allowed",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="method_not_allowed")


class WebhookUnsupportedMediaTypeError(WebhookError):
    """Raised when Content-Encoding is non-identity or Content-Type is not application/json."""

    http_status = 415
    problem_code = "unsupported_media_type"

    def __init__(
        self,
        message: str = "Unsupported Content-Encoding or Content-Type for Paymos webhook.",
        *,
        reason: str = "unsupported_media_type",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="unsupported_media_type")


@dataclass(frozen=True)
class ParsedWebhookHeader:
    """Parsed Paymos ``X-Webhook-Signature`` header."""

    timestamp: int
    timestamp_str: str
    signatures: tuple[str, ...]
    digests: tuple[bytes, ...]


@dataclass(frozen=True)
class WebhookVerificationResult:
    """Structured fail-closed webhook signature verification result."""

    valid: bool
    reason: str | None = None
    message: str = ""
    timestamp: int | None = None
    matched_index: int | None = None
    matched_secret_slot: str | None = None
    signature_count: int = 0
    skew_seconds: int | None = None


@dataclass(frozen=True)
class PaymosWebhookEvent:
    """Typed, immutable Paymos webhook event verified from exact raw UTF-8 bytes."""

    event_id: str
    event_type: str
    version: int
    occurred_at: int
    data: dict[str, Any]
    raw_body: bytes = field(default=b"", repr=False)
    signature_timestamp: int | None = None
    matched_secret_slot: str | None = None
    extra: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}), repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.extra, MappingProxyType):
            object.__setattr__(self, "extra", MappingProxyType(dict(self.extra)))

    @property
    def is_known_event_type(self) -> bool:
        """Return ``True`` iff ``event_type`` is one of the 18 canonical Paymos webhook events."""
        return is_webhook_event(self.event_type)

    @property
    def is_test(self) -> bool | None:
        """Return ``data['is_test']`` when present as a boolean, else ``None``."""
        raw = self.data.get("is_test")
        if isinstance(raw, bool):
            return raw
        env = self.extra.get("environment")
        if env == "sandbox":
            return True
        if env == "live":
            return False
        return None

    @property
    def environment(self) -> str | None:
        """Return ``'sandbox'`` or ``'live'`` when determinable from payload, else ``None``."""
        test_flag = self.is_test
        if test_flag is True:
            return "sandbox"
        if test_flag is False:
            return "live"
        return None

    @property
    def is_paid_late(self) -> bool:
        """Return ``True`` iff this event carries a canonical ``invoice.paid_late`` late-payment fact."""
        if self.event_type != "invoice.paid_late":
            return False
        status = self.data.get("status")
        paid_late_at = self.data.get("paid_late_at")
        return (
            status in LATE_PAYMENT_ALLOWED_STATUSES
            and isinstance(paid_late_at, int)
            and not isinstance(paid_late_at, bool)
            and paid_late_at >= 1
        )

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = dict(self.extra)
        result.update(
            {
                "event_id": self.event_id,
                "event_type": self.event_type,
                "version": self.version,
                "occurred_at": self.occurred_at,
                "data": dict(self.data),
            }
        )
        return result


_FIXED_HEADER_PROBLEMS: Mapping[str, tuple[str, str]] = MappingProxyType(
    {
        "unsupported_signature_header": (
            "unsupported_signature_header",
            "Legacy or aliased webhook signature headers are not accepted; use X-Webhook-Signature only.",
        ),
        "duplicate_signature_header": (
            "duplicate_signature_header",
            "Duplicate X-Webhook-Signature headers are not allowed.",
        ),
        "invalid_content_length": (
            "invalid_content_length",
            "Request Content-Length header is invalid or conflicting.",
        ),
        "invalid_transfer_encoding": (
            "invalid_transfer_encoding",
            "Request Transfer-Encoding header is invalid.",
        ),
        "invalid_framing": (
            "invalid_framing",
            "Conflicting or invalid HTTP framing headers are not permitted.",
        ),
        "invalid_header": (
            "invalid_header",
            "Request contains malformed HTTP headers.",
        ),
    }
)


def webhook_error_to_problem(exc: WebhookError) -> ProblemDetails:
    """Map a :class:`WebhookError` to a fixed, non-oracle RFC 9457 :class:`ProblemDetails`."""
    if isinstance(exc, WebhookPayloadTooLargeError):
        return build_problem_details(
            413,
            "payload_too_large",
            "Webhook payload exceeds maximum allowed size.",
        )
    if isinstance(exc, WebhookMethodNotAllowedError):
        return build_problem_details(
            405,
            "method_not_allowed",
            "Webhook endpoint requires HTTP POST.",
        )
    if isinstance(exc, WebhookUnsupportedMediaTypeError):
        return build_problem_details(
            415,
            "unsupported_media_type",
            "Webhook Content-Encoding must be identity and Content-Type must be application/json.",
        )
    if isinstance(exc, WebhookHeaderError):
        code, detail = _FIXED_HEADER_PROBLEMS.get(
            exc.problem_code,
            ("invalid_header", "Request contains malformed HTTP headers."),
        )
        return build_problem_details(400, code, detail)
    if isinstance(exc, WebhookPayloadError):
        return build_problem_details(
            400,
            "invalid_payload",
            "Webhook payload is malformed.",
        )
    return build_problem_details(
        401,
        "invalid_signature",
        "Webhook signature verification failed.",
    )


def is_valid_rfc9110_header_name(name: Any) -> bool:
    """Return ``True`` iff ``name`` is a valid RFC 9110 HTTP field-name token."""
    return isinstance(name, str) and bool(_RFC9110_HEADER_NAME_RE.fullmatch(name))


def has_comma_joined_duplicate_signature(value: str) -> bool:
    """Return ``True`` in O(N) time if ``value`` contains >= 2 comma-separated ``t=`` parts."""
    if not isinstance(value, str) or "," not in value:
        return False
    t_count = 0
    for part in value.split(","):
        key, sep, _ = part.partition("=")
        if sep and key.strip(_ASCII_OWS) == "t":
            t_count += 1
            if t_count >= 2:
                return True
    return False


def is_method_override_query_param(raw_query: str | None) -> bool:
    """Detect ``_method`` query overrides across ``&``/``;`` and multi-pass UTF-8 percent-decoding."""
    if raw_query is None or raw_query == "":
        return False
    if not isinstance(raw_query, str) or contains_lone_surrogate(raw_query):
        return True
    if "?" in raw_query:
        q = raw_query.split("?", 1)[1].split("#", 1)[0]
    else:
        q = raw_query.split("#", 1)[0]
    if not q:
        return False
    for seg in re.split(r"[&;]", q):
        if not seg:
            continue
        raw_key = seg.split("=", 1)[0]
        if raw_key.lower() == "_method":
            return True
        if "%" not in raw_key:
            continue
        try:
            passes, exceeded = inspect_multi_pass_percent(raw_key)
        except ValueError:
            return True
        if exceeded:
            return True
        for candidate in passes:
            if candidate.lower() == "_method":
                return True
    return False


def validate_content_encoding_values(values: Sequence[str]) -> None:
    """Strictly allow absence or a single ``identity`` Content-Encoding token (ASCII OWS only)."""
    if not values:
        return
    tokens: list[str] = []
    for raw_ce in values:
        if (
            not isinstance(raw_ce, str)
            or contains_lone_surrogate(raw_ce)
            or contains_control_char(raw_ce)
        ):
            raise WebhookUnsupportedMediaTypeError(reason="unsupported_content_encoding")
        for part in raw_ce.split(","):
            tok = part.strip(_ASCII_OWS)
            if not tok or not tok.isascii() or tok.lower() != "identity":
                raise WebhookUnsupportedMediaTypeError(reason="unsupported_content_encoding")
            tokens.append(tok.lower())
    if len(tokens) != 1 or tokens[0] != "identity":
        raise WebhookUnsupportedMediaTypeError(reason="unsupported_content_encoding")


def validate_content_type_values(values: Sequence[str]) -> None:
    """Strictly require a single ``application/json`` Content-Type (optional ``charset=utf-8``)."""
    if len(values) != 1:
        raise WebhookUnsupportedMediaTypeError(reason="unsupported_content_type")
    val = values[0]
    if (
        not isinstance(val, str)
        or not val
        or contains_lone_surrogate(val)
        or contains_control_char(val)
        or "," in val
    ):
        raise WebhookUnsupportedMediaTypeError(reason="unsupported_content_type")
    parts = val.split(";")
    media_type = parts[0].strip(_ASCII_OWS)
    if not media_type.isascii() or media_type.lower() != "application/json":
        raise WebhookUnsupportedMediaTypeError(reason="unsupported_content_type")
    seen_charset = False
    for raw_param in parts[1:]:
        param = raw_param.strip(_ASCII_OWS)
        if not param or "=" not in param:
            raise WebhookUnsupportedMediaTypeError(reason="unsupported_content_type")
        p_name, p_val = param.split("=", 1)
        p_name = p_name.strip(_ASCII_OWS)
        p_val = p_val.strip(_ASCII_OWS)
        if len(p_val) >= 2 and p_val.startswith('"') and p_val.endswith('"'):
            p_val = p_val[1:-1]
        if (
            seen_charset
            or not p_name.isascii()
            or not p_val.isascii()
            or p_name.lower() != "charset"
            or p_val.lower() != "utf-8"
        ):
            raise WebhookUnsupportedMediaTypeError(reason="unsupported_content_type")
        seen_charset = True


def validate_transfer_encoding_values(values: Sequence[str]) -> None:
    """Strictly allow only a single ``chunked`` Transfer-Encoding token (ASCII OWS only)."""
    tokens: list[str] = []
    for raw_te in values:
        if not isinstance(raw_te, str):
            raise WebhookHeaderError(
                "Transfer-Encoding header must be a string.",
                reason="invalid_transfer_encoding",
                problem_code="invalid_transfer_encoding",
            )
        for part in raw_te.split(","):
            tok = part.strip(_ASCII_OWS)
            if not tok or not tok.isascii() or tok.lower() != "chunked":
                raise WebhookHeaderError(
                    "Transfer-Encoding must be strictly 'chunked'.",
                    reason="invalid_transfer_encoding",
                    problem_code="invalid_transfer_encoding",
                )
            tokens.append(tok.lower())
    if len(tokens) != 1 or tokens[0] != "chunked":
        raise WebhookHeaderError(
            "Transfer-Encoding must specify a single 'chunked' token.",
            reason="invalid_transfer_encoding",
            problem_code="invalid_transfer_encoding",
        )


def _iter_header_pairs(headers: HeaderInput) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if isinstance(headers, email.message.Message):
        for raw_name, raw_val in headers.items():
            if not isinstance(raw_name, str) or not isinstance(raw_val, str):
                raise WebhookHeaderError("HTTP header names and values must be strings.")
            pairs.append((raw_name, raw_val))
        return pairs

    if isinstance(headers, Mapping):
        for raw_name, raw_val in headers.items():
            if not isinstance(raw_name, str):
                raise WebhookHeaderError("HTTP header name must be a string.")
            if isinstance(raw_val, str):
                pairs.append((raw_name, raw_val))
            elif isinstance(raw_val, Sequence) and not isinstance(raw_val, (bytes, bytearray)):
                for item in raw_val:
                    if not isinstance(item, str):
                        raise WebhookHeaderError("HTTP header value must be a string.")
                    pairs.append((raw_name, item))
            else:
                raise WebhookHeaderError("HTTP header value must be a string.")
        return pairs

    if isinstance(headers, Sequence) and not isinstance(headers, (str, bytes, bytearray)):
        for entry in headers:
            if (
                not isinstance(entry, tuple)
                or len(entry) != 2
                or not isinstance(entry[0], str)
                or not isinstance(entry[1], str)
            ):
                raise WebhookHeaderError("HTTP header pairs must be (name, value) string tuples.")
            pairs.append((entry[0], entry[1]))
        return pairs

    raise WebhookHeaderError("HTTP headers must be a mapping or sequence of (name, value) tuples.")


def extract_webhook_signature_header(
    headers: HeaderInput,
    *,
    reject_non_identity_content_encoding: bool = False,
) -> str:
    """Strictly extract the single ``X-Webhook-Signature`` header with RFC 9110 validation."""
    pairs = _iter_header_pairs(headers)
    matched_values: list[str] = []
    content_encoding_values: list[str] = []
    has_forbidden_alias = False

    for name, value in pairs:
        if not is_valid_rfc9110_header_name(name):
            raise WebhookHeaderError(
                "HTTP header name violates RFC 9110 token syntax.",
                reason="invalid_header_name",
                problem_code="invalid_header",
            )
        if _HEADER_VALUE_FORBIDDEN_RE.search(value) or contains_lone_surrogate(value):
            raise WebhookHeaderError(
                "HTTP header value contains disallowed control characters.",
                reason="invalid_header_value",
                problem_code="invalid_header",
            )
        lower_name = name.lower()
        if lower_name == "content-encoding":
            content_encoding_values.append(value)
        elif lower_name in FORBIDDEN_SIGNATURE_ALIAS_SET:
            has_forbidden_alias = True
        elif lower_name == _CANONICAL_HEADER_LOWER:
            matched_values.append(value)

    if reject_non_identity_content_encoding and content_encoding_values:
        validate_content_encoding_values(content_encoding_values)

    if has_forbidden_alias:
        raise WebhookHeaderError(
            f"Rejected non-canonical signature header alias; use {WEBHOOK_SIGNATURE_HEADER} only.",
            reason="forbidden_header_alias",
            problem_code="unsupported_signature_header",
        )
    if len(matched_values) > 1 or any(
        has_comma_joined_duplicate_signature(val) for val in matched_values
    ):
        raise WebhookHeaderError(
            f"Duplicate {WEBHOOK_SIGNATURE_HEADER} headers are not allowed.",
            reason="duplicate_signature_header",
            problem_code="duplicate_signature_header",
        )
    if not matched_values:
        raise WebhookVerificationError(
            f"Missing {WEBHOOK_SIGNATURE_HEADER} header.",
            reason="missing_signature",
        )
    return matched_values[0]


def validate_http_webhook_request(
    *,
    method: str,
    headers: HeaderInput,
    raw_body: RawBodyInput,
    query_string: str = "",
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> tuple[bytes, str]:
    """Enforce strict webhook HTTP framing precedence."""
    if (
        isinstance(max_body_bytes, bool)
        or not isinstance(max_body_bytes, int)
        or not (1 <= max_body_bytes <= DEFAULT_MAX_WEBHOOK_BODY_BYTES)
    ):
        raise ValueError(
            f"max_body_bytes must be an integer between 1 and {DEFAULT_MAX_WEBHOOK_BODY_BYTES}."
        )

    if not isinstance(method, str) or method != "POST":
        raise WebhookMethodNotAllowedError()
    if is_method_override_query_param(query_string):
        raise WebhookMethodNotAllowedError(reason="method_override_query")

    pairs = _iter_header_pairs(headers)
    for name, _val in pairs:
        if name.lower() in _METHOD_OVERRIDE_HEADERS:
            raise WebhookMethodNotAllowedError(reason="method_override_header")

    body_bytes, too_large = _to_required_bytes_bounded(raw_body, max_bytes=max_body_bytes)
    if too_large:
        raise WebhookPayloadTooLargeError()
    if body_bytes is None:
        raise WebhookPayloadError("Webhook raw body must be bytes or valid UTF-8 string.")

    te_vals: list[str] = []
    cl_vals: list[str] = []
    ce_vals: list[str] = []
    ct_vals: list[str] = []
    sig_vals: list[str] = []
    has_alias = False

    for name, val in pairs:
        lower = name.lower()
        if lower in FORBIDDEN_SIGNATURE_ALIAS_SET:
            has_alias = True
        elif lower == "transfer-encoding":
            te_vals.append(val)
        elif lower == "content-length":
            cl_vals.append(val)
        elif lower == "content-encoding":
            ce_vals.append(val)
        elif lower == "content-type":
            ct_vals.append(val)
        elif lower == _CANONICAL_HEADER_LOWER:
            sig_vals.append(val)

    if len(body_bytes) > max_body_bytes:
        raise WebhookPayloadTooLargeError()
    if (
        not te_vals
        and len(cl_vals) == 1
        and _CANONICAL_CL_RE.fullmatch(cl_vals[0])
        and (len(cl_vals[0]) > 18 or int(cl_vals[0]) > max_body_bytes)
    ):
        raise WebhookPayloadTooLargeError()

    validate_content_encoding_values(ce_vals)

    for name, val in pairs:
        if not is_valid_rfc9110_header_name(name):
            raise WebhookHeaderError(
                "HTTP header name violates RFC 9110 token syntax.",
                reason="invalid_header_name",
                problem_code="invalid_header",
            )
        if _HEADER_VALUE_FORBIDDEN_RE.search(val) or contains_lone_surrogate(val):
            raise WebhookHeaderError(
                "HTTP header value contains disallowed control characters.",
                reason="invalid_header_value",
                problem_code="invalid_header",
            )

    if te_vals and cl_vals:
        raise WebhookHeaderError(
            "Conflicting Content-Length and Transfer-Encoding headers are not permitted.",
            reason="cl_te_conflict",
            problem_code="invalid_framing",
        )
    if te_vals:
        validate_transfer_encoding_values(te_vals)
    if cl_vals:
        if len(cl_vals) > 1:
            raise WebhookHeaderError(
                "Duplicate Content-Length headers are not permitted.",
                reason="duplicate_content_length",
                problem_code="invalid_content_length",
            )
        cl_raw = cl_vals[0]
        if "," in cl_raw or not _CANONICAL_NONNEG_INT_RE.fullmatch(cl_raw):
            raise WebhookHeaderError(
                "Content-Length must be a canonical non-negative integer.",
                reason="invalid_content_length",
                problem_code="invalid_content_length",
            )
        if int(cl_raw) != len(body_bytes):
            raise WebhookHeaderError(
                "Webhook body length does not match declared Content-Length.",
                reason="content_length_mismatch",
                problem_code="invalid_content_length",
            )
    if has_alias:
        raise WebhookHeaderError(
            f"Rejected non-canonical signature header alias; use {WEBHOOK_SIGNATURE_HEADER} only.",
            reason="forbidden_header_alias",
            problem_code="unsupported_signature_header",
        )
    if len(sig_vals) > 1 or any(has_comma_joined_duplicate_signature(v) for v in sig_vals):
        raise WebhookHeaderError(
            f"Duplicate {WEBHOOK_SIGNATURE_HEADER} headers are not allowed.",
            reason="duplicate_signature_header",
            problem_code="duplicate_signature_header",
        )

    validate_content_type_values(ct_vals)

    if not sig_vals:
        raise WebhookVerificationError(
            f"Missing {WEBHOOK_SIGNATURE_HEADER} header.",
            reason="missing_signature",
        )
    return body_bytes, sig_vals[0]


def _to_required_bytes_bounded(
    body: Any,
    *,
    max_bytes: int | None = None,
) -> tuple[bytes | None, bool]:
    """Convert ``body`` to ``bytes`` while enforcing ``max_bytes`` BEFORE copy/encode."""
    if isinstance(body, memoryview):
        if max_bytes is not None and body.nbytes > max_bytes:
            return None, True
        return bytes(body), False
    if isinstance(body, (bytes, bytearray)):
        if max_bytes is not None and len(body) > max_bytes:
            return None, True
        return bytes(body), False
    if isinstance(body, str):
        if max_bytes is not None and len(body) > max_bytes:
            return None, True
        if contains_lone_surrogate(body):
            return None, False
        try:
            encoded = body.encode("utf-8")
        except UnicodeEncodeError:
            return None, False
        if max_bytes is not None and len(encoded) > max_bytes:
            return None, True
        return encoded, False
    return None, False


def _to_required_bytes(body: Any) -> bytes | None:
    body_bytes, _ = _to_required_bytes_bounded(body, max_bytes=None)
    return body_bytes


def parse_webhook_signature_header(header: str | None) -> ParsedWebhookHeader | None:
    """Strictly parse ``X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...]``."""
    if (
        not isinstance(header, str)
        or not header
        or len(header) > MAX_WEBHOOK_HEADER_LENGTH
        or _NON_VISIBLE_ASCII_RE.search(header)
    ):
        return None

    timestamp: int | None = None
    timestamp_str = ""
    timestamp_count = 0
    signatures: list[str] = []
    digests: list[bytes] = []

    parts = header.split(",")
    if len(parts) > 64:
        return None

    for part in parts:
        if not part:
            return None
        key, sep, value = part.partition("=")
        if not sep or not key or not value or "=" in value:
            return None

        if key == "t":
            timestamp_count += 1
            if timestamp_count > 1 or not _CANONICAL_POSITIVE_INT_RE.fullmatch(value):
                return None
            ts_val = int(value)
            if ts_val < 1 or ts_val > MAX_UNIX_TIMESTAMP:
                return None
            timestamp = ts_val
            timestamp_str = value
        elif key == "v1":
            if len(signatures) >= MAX_WEBHOOK_SIGNATURES:
                return None
            if not _LOWER_HEX_64_RE.fullmatch(value):
                return None
            signatures.append(value)
            digests.append(bytes.fromhex(value))
        else:
            if not (
                _FUTURE_VERSION_KEY_RE.fullmatch(key)
                and len(value) >= 2
                and (len(value) % 2 == 0)
                and _LOWER_HEX_RE.fullmatch(value)
            ):
                return None

    if timestamp is None or not digests:
        return None
    return ParsedWebhookHeader(
        timestamp=timestamp,
        timestamp_str=timestamp_str,
        signatures=tuple(signatures),
        digests=tuple(digests),
    )


def sign_webhook_payload(
    webhook_secret: str,
    timestamp: int,
    raw_body: RawBodyInput,
) -> str:
    """Compute Paymos ``v1`` lowercase hex HMAC-SHA256 over ``{t}.{raw_utf8_body}``."""
    clean_secret = validate_webhook_secret(webhook_secret)
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, int)
        or not (1 <= timestamp <= MAX_UNIX_TIMESTAMP)
    ):
        raise ValueError("Webhook timestamp must be a positive Unix integer.")
    body_bytes = _to_required_bytes(raw_body)
    if body_bytes is None:
        raise ValueError("Webhook raw body must be bytes or valid UTF-8 string.")
    signed_payload = f"{timestamp}.".encode("ascii") + body_bytes
    return hmac.new(clean_secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()


def build_webhook_signature_header(
    webhook_secret: str,
    timestamp: int,
    raw_body: RawBodyInput,
    *,
    secondary_webhook_secret: str | None = None,
) -> str:
    """Build a valid ``X-Webhook-Signature: t={ts},v1={sig}[,v1={sig2}]`` header."""
    sig = sign_webhook_payload(webhook_secret, timestamp, raw_body)
    header = f"t={timestamp},v1={sig}"
    if secondary_webhook_secret is not None and secondary_webhook_secret != "":
        sig2 = sign_webhook_payload(secondary_webhook_secret, timestamp, raw_body)
        header = f"{header},v1={sig2}"
    return header


def _match_digests_branchless(
    digests: tuple[bytes, ...],
    expected_digest: bytes,
) -> tuple[int, int]:
    """Compare ``expected_digest`` against EVERY candidate digest without short-circuiting."""
    matched = 0
    first_idx = -1
    for idx, candidate in enumerate(digests):
        eq = 1 if hmac.compare_digest(expected_digest, candidate) else 0
        take = eq & (1 ^ matched)
        mask = -take
        first_idx = (idx & mask) | (first_idx & ~mask)
        matched |= eq
    return matched, first_idx


def _prepare_secret_slot(candidate: Any) -> tuple[bytes, int]:
    """Return ``(key_bytes, active_bit)`` substituting non-prefixed dummy key when absent/invalid."""
    if not isinstance(candidate, str) or not candidate:
        return _DUMMY_TIMING_KEY, 0
    try:
        clean = validate_webhook_secret(candidate)
        return clean.encode("utf-8"), 1
    except ValueError:
        return _DUMMY_TIMING_KEY, 0


def _resolve_secondary_secret(
    secondary_webhook_secret: str | None,
    previous_secret: str | None,
) -> tuple[str | None, bool]:
    """Resolve optional secondary secret, returning ``(value, conflict)``."""
    if (
        secondary_webhook_secret is not None
        and previous_secret is not None
        and secondary_webhook_secret != previous_secret
    ):
        return None, True
    if secondary_webhook_secret is not None:
        return secondary_webhook_secret, False
    return previous_secret, False


def verify_webhook_signature_detailed(
    raw_body: RawBodyInput,
    signature_header: str | None,
    webhook_secret: str | None,
    *,
    secondary_webhook_secret: str | None = None,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> WebhookVerificationResult:
    """Verify Paymos ``X-Webhook-Signature`` in branchless constant time with zero secret oracle."""
    if (
        isinstance(max_body_bytes, bool)
        or not isinstance(max_body_bytes, int)
        or not (1 <= max_body_bytes <= DEFAULT_MAX_WEBHOOK_BODY_BYTES)
    ):
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_max_body",
            message="max_body_bytes must be between 1 and 1 MiB.",
        )

    body_bytes, too_large = _to_required_bytes_bounded(raw_body, max_bytes=max_body_bytes)
    if too_large:
        return WebhookVerificationResult(
            valid=False,
            reason="payload_too_large",
            message="Webhook payload exceeds maximum allowed size.",
        )
    if body_bytes is None:
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_body_encoding",
            message="Webhook body must be bytes or valid UTF-8 string.",
        )

    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, int)
        or not (MIN_WEBHOOK_TOLERANCE_SECONDS <= tolerance_seconds <= MAX_WEBHOOK_TOLERANCE_SECONDS)
    ):
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_tolerance",
            message="tolerance_seconds must be an integer between 0 and 86400.",
        )

    ref_now = int(time.time()) if now_seconds is None else now_seconds
    if (
        isinstance(ref_now, bool)
        or not isinstance(ref_now, int)
        or not (1 <= ref_now <= MAX_UNIX_TIMESTAMP)
    ):
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_clock",
            message="now_seconds must be a positive Unix integer.",
        )

    if not isinstance(signature_header, str) or not signature_header:
        return WebhookVerificationResult(
            valid=False,
            reason="missing_signature",
            message="Missing X-Webhook-Signature header.",
        )

    parsed = parse_webhook_signature_header(signature_header)
    if parsed is None:
        return WebhookVerificationResult(
            valid=False,
            reason="malformed_header",
            message="Malformed X-Webhook-Signature header.",
        )

    age = ref_now - parsed.timestamp
    skew = abs(age)
    if age > tolerance_seconds:
        return WebhookVerificationResult(
            valid=False,
            reason="timestamp_expired",
            message="Webhook timestamp is older than tolerance_seconds.",
            timestamp=parsed.timestamp,
            signature_count=len(parsed.digests),
            skew_seconds=skew,
        )
    if -age > tolerance_seconds:
        return WebhookVerificationResult(
            valid=False,
            reason="timestamp_in_future",
            message="Webhook timestamp exceeds future tolerance_seconds.",
            timestamp=parsed.timestamp,
            signature_count=len(parsed.digests),
            skew_seconds=skew,
        )

    primary_key, primary_valid = _prepare_secret_slot(webhook_secret)
    effective_secondary, conflict = _resolve_secondary_secret(
        secondary_webhook_secret, previous_secret
    )
    if conflict:
        sec_key, sec_valid = _DUMMY_TIMING_KEY, 0
        config_ok = 0
    else:
        has_sec_arg = effective_secondary is not None and effective_secondary != ""
        if has_sec_arg:
            sec_key, sec_valid = _prepare_secret_slot(effective_secondary)
            config_ok = primary_valid & sec_valid
        else:
            sec_key, sec_valid = _DUMMY_TIMING_KEY, 0
            config_ok = primary_valid

    signed_payload = f"{parsed.timestamp_str}.".encode("ascii") + body_bytes

    primary_digest = hmac.new(primary_key, signed_payload, hashlib.sha256).digest()
    sec_digest = hmac.new(sec_key, signed_payload, hashlib.sha256).digest()

    p_matched, p_idx = _match_digests_branchless(parsed.digests, primary_digest)
    s_matched, s_idx = _match_digests_branchless(parsed.digests, sec_digest)

    p_hit = p_matched & config_ok
    s_hit = s_matched & config_ok & sec_valid & (1 ^ p_hit)
    any_hit = p_hit | s_hit

    if any_hit == 1:
        matched_slot = "primary" if p_hit == 1 else "secondary"
        matched_idx = p_idx if p_hit == 1 else s_idx
        return WebhookVerificationResult(
            valid=True,
            reason=None,
            message="Webhook signature verified.",
            timestamp=parsed.timestamp,
            matched_index=matched_idx,
            matched_secret_slot=matched_slot,
            signature_count=len(parsed.digests),
            skew_seconds=skew,
        )

    return WebhookVerificationResult(
        valid=False,
        reason="invalid_signature",
        message="Webhook signature verification failed.",
        timestamp=parsed.timestamp,
        signature_count=len(parsed.digests),
        skew_seconds=skew,
    )


def verify_webhook_signature(
    raw_body: RawBodyInput,
    signature_header: str | None,
    webhook_secret: str | None,
    *,
    secondary_webhook_secret: str | None = None,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> WebhookVerificationResult:
    """Verify ``X-Webhook-Signature`` or raise :class:`WebhookError` on failure."""
    res = verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        webhook_secret,
        secondary_webhook_secret=secondary_webhook_secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    )
    if res.valid:
        return res
    if res.reason == "payload_too_large":
        raise WebhookPayloadTooLargeError()
    if res.reason in ("invalid_max_body", "invalid_tolerance", "invalid_clock"):
        raise ValueError(res.message)
    if res.reason == "invalid_body_encoding":
        raise WebhookPayloadError(res.message, reason="invalid_body_encoding")
    raise WebhookVerificationError(
        "Webhook signature verification failed.",
        reason=res.reason or "invalid_signature",
    )


# ---------------------------------------------------------------------------
# Strict RFC 8259 JSON parser & webhook envelope validation
# ---------------------------------------------------------------------------


def _reject_json_constant(token: str) -> Any:
    raise WebhookPayloadError(f"Non-standard JSON constant not permitted: {token}")


def _strict_parse_int(token: str) -> int:
    if len(token) > MAX_JSON_NUMBER_CHARS:
        raise WebhookPayloadError("JSON integer token exceeds maximum allowed length.")
    return int(token)


def _strict_parse_float(token: str) -> float:
    if len(token) > MAX_JSON_NUMBER_CHARS:
        raise WebhookPayloadError("JSON numeric token exceeds maximum allowed length.")
    e_idx = token.find("e")
    if e_idx == -1:
        e_idx = token.find("E")
    if e_idx != -1:
        exp_str = token[e_idx + 1 :]
        if exp_str.startswith(("+", "-")):
            exp_str = exp_str[1:]
        if not exp_str or len(exp_str) > 5 or int(exp_str) > MAX_JSON_EXPONENT:
            raise WebhookPayloadError("JSON numeric exponent exceeds maximum allowed bound.")
    val = float(token)
    if not math.isfinite(val):
        raise WebhookPayloadError("JSON float overflowed to non-finite value.")
    return val


def _reject_raw_json_float(token: str) -> Any:
    raise WebhookPayloadError(f"Raw JSON float not permitted: {token}")


def _check_json_depth(text: str) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch in ("{", "["):
                depth += 1
                if depth > MAX_WEBHOOK_JSON_DEPTH:
                    raise WebhookPayloadError("JSON nesting depth exceeds maximum allowed limit.")
            elif ch in ("}", "]"):
                if depth > 0:
                    depth -= 1


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise WebhookPayloadError("Duplicate JSON object key is not permitted.")
        obj[key] = val
    return obj


def strict_json_loads(
    raw_body: RawBodyInput,
    *,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    reject_floats: bool = False,
) -> Any:
    """Strictly decode UTF-8 and parse RFC 8259 JSON rejecting oversized bodies, BOM, duplicates, depth > 32, lone surrogates, and NaN/Infinity."""
    if (
        isinstance(max_body_bytes, bool)
        or not isinstance(max_body_bytes, int)
        or not (1 <= max_body_bytes <= DEFAULT_MAX_WEBHOOK_BODY_BYTES)
    ):
        raise ValueError(
            f"max_body_bytes must be an integer between 1 and {DEFAULT_MAX_WEBHOOK_BODY_BYTES}."
        )
    body_bytes, too_large = _to_required_bytes_bounded(raw_body, max_bytes=max_body_bytes)
    if too_large:
        raise WebhookPayloadTooLargeError()
    if body_bytes is None:
        raise WebhookPayloadError("JSON body must be valid UTF-8.")
    if body_bytes.startswith(b"\xef\xbb\xbf"):
        raise WebhookPayloadError("UTF-8 BOM is not permitted in JSON payload.")
    try:
        text = body_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise WebhookPayloadError("JSON payload is not valid UTF-8.") from exc
    if not text.strip():
        raise WebhookPayloadError("JSON payload must not be empty.")
    if contains_lone_surrogate(text):
        raise WebhookPayloadError("JSON payload must not contain lone UTF-16 surrogates.")

    _check_json_depth(text)
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
            parse_int=_strict_parse_int,
            parse_float=_reject_raw_json_float if reject_floats else _strict_parse_float,
        )
    except WebhookPayloadError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise WebhookPayloadError("Payload is not valid RFC 8259 JSON.") from exc

    stack: list[tuple[Any, int]] = [(parsed, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, str):
            if contains_lone_surrogate(node):
                raise WebhookPayloadError("Lone UTF-16 surrogate in JSON string value.")
        elif isinstance(node, dict):
            next_depth = depth + 1
            if next_depth > MAX_WEBHOOK_JSON_DEPTH:
                raise WebhookPayloadError("JSON nesting depth exceeds maximum allowed limit.")
            for k, v in node.items():
                if isinstance(k, str) and contains_lone_surrogate(k):
                    raise WebhookPayloadError("Lone UTF-16 surrogate in JSON object key.")
                stack.append((v, next_depth))
        elif isinstance(node, list):
            next_depth = depth + 1
            if next_depth > MAX_WEBHOOK_JSON_DEPTH:
                raise WebhookPayloadError("JSON nesting depth exceeds maximum allowed limit.")
            for item in node:
                stack.append((item, next_depth))
    return parsed


def _contains_unicode_format_char(value: str) -> bool:
    return any(unicodedata.category(ch) == "Cf" for ch in value)


def _is_valid_webhook_identifier(value: Any) -> bool:
    return (
        isinstance(value, str)
        and 1 <= len(value) <= MAX_IDENTIFIER_LENGTH
        and value == value.strip()
        and not contains_control_char(value)
        and not contains_lone_surrogate(value)
        and not _contains_unicode_format_char(value)
    )


def _validate_webhook_data_fields(
    obj: Any,
    *,
    is_invoice_event: bool = False,
    invoice_id: str | None = None,
) -> None:
    """Enforce string-only monetary fields, numeric 0..100 fee percents, signed chain_id, and checkout URL allowlist."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in _CHECKOUT_URL_KEYS:
                if v is not None:
                    if not is_invoice_event:
                        raise WebhookPayloadError(
                            f"Webhook field '{k}' is disallowed on non-invoice webhook events."
                        )
                    if not isinstance(v, str):
                        raise WebhookPayloadError(
                            f"Webhook checkout URL field '{k}' must be a string."
                        )
                    if not isinstance(invoice_id, str) or not invoice_id:
                        raise WebhookPayloadError(
                            f"Webhook checkout URL field '{k}' requires a valid data.invoice_id."
                        )
                    try:
                        validate_hosted_checkout_url(v, expected_invoice_id=invoice_id)
                    except ValueError as exc:
                        raise WebhookPayloadError(
                            f"Invalid Paymos hosted checkout URL in webhook field '{k}': {exc}"
                        ) from exc
            elif k in _FEE_PERCENT_KEYS:
                if v is not None and (
                    isinstance(v, bool)
                    or not isinstance(v, (int, float))
                    or not math.isfinite(float(v))
                    or not (0.0 <= float(v) <= 100.0)
                ):
                    raise WebhookPayloadError(
                        f"Webhook field '{k}' must be a finite numeric percentage in 0..100 or null."
                    )
            elif k in _MONETARY_STRING_KEYS:
                if v is not None and (
                    isinstance(v, (int, float, bool))
                    or not is_valid_non_negative_decimal_amount(v)
                ):
                    raise WebhookPayloadError(
                        f"Webhook monetary field '{k}' must be a non-negative decimal string (never numeric)."
                    )
            elif k == "chain_id":
                if v is not None and not is_valid_chain_id(v):
                    raise WebhookPayloadError(
                        "Webhook chain_id must be a non-zero signed integer or null."
                    )
            elif isinstance(v, float):
                raise WebhookPayloadError(
                    f"Webhook payload contains disallowed raw binary float for field '{k}'."
                )
            elif isinstance(v, (dict, list)):
                _validate_webhook_data_fields(
                    v, is_invoice_event=is_invoice_event, invoice_id=invoice_id
                )
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, float):
                raise WebhookPayloadError("Webhook payload contains disallowed raw binary float in list.")
            if isinstance(item, (dict, list)):
                _validate_webhook_data_fields(
                    item, is_invoice_event=is_invoice_event, invoice_id=invoice_id
                )


def validate_webhook_envelope(
    payload: Any,
    *,
    raw_body: bytes = b"",
    signature_timestamp: int | None = None,
    matched_secret_slot: str | None = None,
    require_known_event_type: bool = False,
    expected_environment: str | None = None,
) -> PaymosWebhookEvent:
    """Validate required Paymos webhook envelope fields, monetary/fee types, environment, and ``invoice.paid_late`` invariants."""
    if expected_environment is not None and expected_environment not in ALLOWED_WEBHOOK_ENVIRONMENTS:
        raise ValueError("expected_environment must be 'live', 'sandbox', or None.")

    if not isinstance(payload, dict):
        raise WebhookPayloadError("Webhook JSON payload must be an object.")

    event_id = payload.get("event_id")
    if not _is_valid_webhook_identifier(event_id):
        raise WebhookPayloadError(
            "Webhook event_id must be a trimmed non-empty control-free string (1..256 chars)."
        )

    event_type = payload.get("event_type")
    if not _is_valid_webhook_identifier(event_type):
        raise WebhookPayloadError(
            "Webhook event_type must be a trimmed non-empty control-free string (1..256 chars)."
        )
    if require_known_event_type and not is_webhook_event(event_type):
        raise WebhookPayloadError("Unsupported Paymos webhook event_type.")

    version = payload.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or not (1 <= version <= MAX_VERSION_INT):
        raise WebhookPayloadError("Webhook version must be a positive 32-bit integer.")

    occurred_at = payload.get("occurred_at")
    if (
        isinstance(occurred_at, bool)
        or not isinstance(occurred_at, int)
        or not (1 <= occurred_at <= MAX_UNIX_TIMESTAMP)
    ):
        raise WebhookPayloadError("Webhook occurred_at must be a positive Unix timestamp.")

    data = payload.get("data")
    if not isinstance(data, dict):
        raise WebhookPayloadError("Webhook data must be a JSON object.")

    # Validate environment consistency ("live" vs "sandbox") and optional expected_environment.
    raw_env = payload.get("environment")
    if raw_env is not None:
        if not isinstance(raw_env, str) or raw_env not in ALLOWED_WEBHOOK_ENVIRONMENTS:
            raise WebhookPayloadError("Webhook environment must be 'live' or 'sandbox'.")

    raw_is_test = data.get("is_test")
    if raw_is_test is not None and not isinstance(raw_is_test, bool):
        raise WebhookPayloadError("Webhook data.is_test must be a boolean when present.")

    if raw_env is not None and raw_is_test is not None:
        if (raw_env == "sandbox") != raw_is_test:
            raise WebhookPayloadError(
                "Webhook envelope environment contradicts data.is_test."
            )

    resolved_env: str | None = None
    if raw_is_test is not None:
        resolved_env = "sandbox" if raw_is_test else "live"
    elif raw_env is not None:
        resolved_env = raw_env

    if expected_environment is not None and resolved_env != expected_environment:
        raise WebhookPayloadError(
            f"Webhook environment mismatch: expected {expected_environment!r}."
        )

    # Strict string-only monetary fields, numeric 0..100 fee percents, signed chain_id, and checkout URL allowlist.
    is_invoice_event = event_type.startswith("invoice.")
    raw_invoice_id = data.get("invoice_id")
    invoice_id_for_url = raw_invoice_id if isinstance(raw_invoice_id, str) else None
    _validate_webhook_data_fields(
        data,
        is_invoice_event=is_invoice_event,
        invoice_id=invoice_id_for_url,
    )

    # Enforce canonical invoice.paid_late invariant: terminal status stays 'expired' or 'underpaid'
    # with positive Unix timestamp paid_late_at set — NEVER 'paid'. Non-late events MUST NOT carry
    # a non-null paid_late_at.
    if event_type == "invoice.paid_late":
        late_status = data.get("status")
        late_at = data.get("paid_late_at")
        if late_status not in LATE_PAYMENT_ALLOWED_STATUSES:
            raise WebhookPayloadError(
                "invoice.paid_late must preserve terminal status 'expired' or 'underpaid' (never 'paid')."
            )
        if (
            isinstance(late_at, bool)
            or not isinstance(late_at, int)
            or not (1 <= late_at <= MAX_UNIX_TIMESTAMP)
        ):
            raise WebhookPayloadError(
                "invoice.paid_late must include a positive Unix timestamp in data.paid_late_at."
            )
        raw_expires_at = data.get("expires_at")
        if raw_expires_at is not None:
            if (
                isinstance(raw_expires_at, bool)
                or not isinstance(raw_expires_at, int)
                or not (1 <= raw_expires_at <= MAX_UNIX_TIMESTAMP)
            ):
                raise WebhookPayloadError(
                    "invoice.paid_late data.expires_at must be a positive Unix timestamp when present."
                )
            if late_at < raw_expires_at:
                raise WebhookPayloadError(
                    "invoice.paid_late data.paid_late_at must be >= data.expires_at."
                )
    elif data.get("paid_late_at") is not None:
        raise WebhookPayloadError(
            "data.paid_late_at must be null or omitted on non-'invoice.paid_late' webhook events."
        )

    extra = {k: v for k, v in payload.items() if k not in _ENVELOPE_CORE_KEYS}
    return PaymosWebhookEvent(
        event_id=event_id,
        event_type=event_type,
        version=version,
        occurred_at=occurred_at,
        data=data,
        raw_body=raw_body,
        signature_timestamp=signature_timestamp,
        matched_secret_slot=matched_secret_slot,
        extra=extra,
    )


def decode_and_validate_payload(
    raw_body: RawBodyInput,
    *,
    signature_timestamp: int | None = None,
    matched_secret_slot: str | None = None,
    require_known_event_type: bool = False,
    expected_environment: str | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> PaymosWebhookEvent:
    """Parse strict RFC 8259 JSON and validate the Paymos webhook event envelope."""
    if expected_environment is not None and expected_environment not in ALLOWED_WEBHOOK_ENVIRONMENTS:
        raise ValueError("expected_environment must be 'live', 'sandbox', or None.")
    if (
        isinstance(max_body_bytes, bool)
        or not isinstance(max_body_bytes, int)
        or not (1 <= max_body_bytes <= DEFAULT_MAX_WEBHOOK_BODY_BYTES)
    ):
        raise ValueError(
            f"max_body_bytes must be an integer between 1 and {DEFAULT_MAX_WEBHOOK_BODY_BYTES}."
        )
    body_bytes, too_large = _to_required_bytes_bounded(raw_body, max_bytes=max_body_bytes)
    if too_large:
        raise WebhookPayloadTooLargeError()
    if body_bytes is None:
        raise WebhookPayloadError("Webhook payload must be valid UTF-8.")
    parsed = strict_json_loads(body_bytes, max_body_bytes=max_body_bytes)
    return validate_webhook_envelope(
        parsed,
        raw_body=body_bytes,
        signature_timestamp=signature_timestamp,
        matched_secret_slot=matched_secret_slot,
        require_known_event_type=require_known_event_type,
        expected_environment=expected_environment,
    )


def parse_webhook_event(
    raw_body: RawBodyInput,
    signature_header: str | None,
    webhook_secret: str | None,
    *,
    secondary_webhook_secret: str | None = None,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    require_known_event_type: bool = False,
    expected_environment: str | None = None,
) -> tuple[PaymosWebhookEvent, WebhookVerificationResult]:
    """Verify ``X-Webhook-Signature`` BEFORE parsing strict JSON and validating the webhook envelope."""
    if expected_environment is not None and expected_environment not in ALLOWED_WEBHOOK_ENVIRONMENTS:
        raise ValueError("expected_environment must be 'live', 'sandbox', or None.")
    res = verify_webhook_signature(
        raw_body,
        signature_header,
        webhook_secret,
        secondary_webhook_secret=secondary_webhook_secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    )
    event = decode_and_validate_payload(
        raw_body,
        signature_timestamp=res.timestamp,
        matched_secret_slot=res.matched_secret_slot,
        require_known_event_type=require_known_event_type,
        expected_environment=expected_environment,
        max_body_bytes=max_body_bytes,
    )
    return event, res


def verify_http_webhook_request(
    *,
    method: str,
    headers: HeaderInput,
    raw_body: RawBodyInput,
    webhook_secret: str | None,
    secondary_webhook_secret: str | None = None,
    previous_secret: str | None = None,
    query_string: str = "",
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    require_known_event_type: bool = False,
    expected_environment: str | None = None,
) -> tuple[PaymosWebhookEvent, WebhookVerificationResult]:
    """Execute full Paymos HTTP webhook framing, signature verification, and strict JSON parsing."""
    if expected_environment is not None and expected_environment not in ALLOWED_WEBHOOK_ENVIRONMENTS:
        raise ValueError("expected_environment must be 'live', 'sandbox', or None.")
    body_bytes, sig_header = validate_http_webhook_request(
        method=method,
        headers=headers,
        raw_body=raw_body,
        query_string=query_string,
        max_body_bytes=max_body_bytes,
    )
    return parse_webhook_event(
        body_bytes,
        sig_header,
        webhook_secret,
        secondary_webhook_secret=secondary_webhook_secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
        require_known_event_type=require_known_event_type,
        expected_environment=expected_environment,
    )
