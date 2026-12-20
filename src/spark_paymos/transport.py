"""Zero-dependency hardened Python stdlib HTTPS client for Paymos Merchant API v1.

Security & transport guarantees:
- Built exclusively on Python stdlib ``http.client`` + ``socket`` + ``ssl`` with
  zero third-party runtime dependencies.
- Pinned-IP socket connection per attempt (resolves DNS once, rejects non-global
  IPs for ``https://api.paymos.io`` to defeat DNS rebinding/SSRF, and requires
  strict loopback IPs when explicit ``bool`` ``allow_loopback_http is True``).
- Enforces TLS 1.2+ with certificate verification and hostname verification
  (``CERT_REQUIRED`` + ``check_hostname=True`` + SNI ``server_hostname``).
- Fail-closed ``redirects=0`` (raises :class:`PaymosRedirectError` on any HTTP
  3xx before reading body bytes), zero environment proxy leakage, and zero cookies.
- Streaming ``<= 1 MiB`` raw wire byte cap plus bounded ``zlib`` decompression
  cap (defeating gzip/deflate decompression bombs) and monotonic wall-clock deadline.
- Automatic ``429 Retry-After`` (GET/HEAD/OPTIONS/POST) and ``5xx`` / transient
  transport retries (GET/HEAD/OPTIONS) with fresh HMAC-SHA256 timestamps on each retry.
- Strict RFC 8259 JSON decoding, route-to-key role enforcement (``pk_*`` vs ``rk_*``
  vs unsigned ``GET /v1/time``), and full read/watermark pagination for Apache Spark
  batch and Structured Streaming ingestion.
"""

from __future__ import annotations

import http.client
import io
import ipaddress
import json
import math
import re
import socket
import ssl
import time
import zlib
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

from .catalog import (
    API_BASE_URL,
    DEFAULT_MAX_PAGES,
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_TIMEOUT_SECONDS,
    INVOICE_STATUSES,
    LATE_PAYMENT_ALLOWED_STATUSES,
    MAX_LIST_UNIX_TIMESTAMP,
    MAX_UNIX_TIMESTAMP,
    PAYMENT_CHANNEL_STATUSES,
    USER_AGENT,
    WITHDRAWAL_STATUSES,
    encode_path_segment,
    is_crypto_currency,
    is_invoice_status,
    is_payment_channel_network,
    is_valid_chain_id,
    is_valid_non_negative_decimal_amount,
    is_withdrawal_network,
    validate_api_base_url,
    validate_api_path,
    validate_hosted_checkout_url,
    validate_payment_channel_deposit_id,
    validate_payment_channel_id,
    validate_prefixed_invoice_id,
    validate_project_id,
    validate_withdrawal_id,
)
from .problem import (
    _SENSITIVE_HEADER_RE,
    ProblemDetails,
    parse_problem_details_or_fallback,
)
from .redactor import (
    KeyEnvironment,
    KeyRole,
    contains_anchored_secret_prefix,
    contains_control_char,
    contains_lone_surrogate,
    redact_secrets,
    sanitize_for_display,
    validate_credential_pair,
)
from .signer import (
    canonicalize_query,
    is_unsigned_route,
    parse_retry_after_seconds,
    sign_request,
    utf16_len,
    validate_key_for_route,
)
from .webhook import WebhookError, strict_json_loads

__all__ = (
    "DEFAULT_BASE_DELAY_SECONDS",
    "DEFAULT_MAX_RETRIES",
    "MAX_ALLOWED_PAGES",
    "MAX_RETRY_DELAY_SECONDS",
    "MAX_SERVER_TIME_SECONDS",
    "MIN_SERVER_TIME_SECONDS",
    "DepositFeedBatch",
    "PaymosApiError",
    "PaymosAuthError",
    "PaymosClient",
    "PaymosConfigurationError",
    "PaymosError",
    "PaymosHttpError",
    "PaymosRedirectError",
    "PaymosResponseTooLargeError",
    "PaymosTimeoutError",
    "PaymosValidationError",
    "validate_balances_response",
)

DEFAULT_MAX_RETRIES = 2
DEFAULT_BASE_DELAY_SECONDS = 0.150
MAX_RETRY_DELAY_SECONDS = 30.0
MAX_ALLOWED_PAGES = 1000
_STREAM_CHUNK_BYTES = 8192

MIN_SERVER_TIME_SECONDS = 1_577_836_800  # 2020-01-01T00:00:00Z
MAX_SERVER_TIME_SECONDS = 4_102_444_800  # 2100-01-01T00:00:00Z
_MAX_REFUND_EXTERNAL_ORDER_ID_UTF16 = 200
_PAYMENT_CHANNEL_ALLOWED_FLOAT_KEYS = frozenset({"applied_fee_percent", "customer_fee_percent"})
_DEPOSIT_DECIMAL_AMOUNT_FIELDS = ("gross", "fee", "net")
_REFUND_DECIMAL_AMOUNT_FIELDS = ("amount", "fee")

_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+\Z", re.ASCII)
_CURRENCY_CODE_RE = re.compile(r"^[A-Z0-9]{2,16}\Z", re.ASCII)
_RFC3339_RE = re.compile(
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]{1,9}))?(?:([Zz])|([+-])([0-9]{2}):([0-9]{2}))\Z",
    re.ASCII,
)
_INVOICE_STATUS_SET = frozenset(INVOICE_STATUSES)
_WITHDRAWAL_STATUS_SET = frozenset(WITHDRAWAL_STATUSES)
_PAYMENT_CHANNEL_STATUS_SET = frozenset(PAYMENT_CHANNEL_STATUSES)


class PaymosError(Exception):
    """Base exception for all ``spark-paymos-connector`` errors (always secret-redacted)."""

    def __init__(self, message: str, *, secrets: Sequence[str] = ()) -> None:
        self._safe_message = sanitize_for_display(str(message), secrets)
        super().__init__(self._safe_message)

    def __str__(self) -> str:
        return self._safe_message

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self._safe_message!r})"


class PaymosConfigurationError(PaymosError, ValueError):
    """Raised when client configuration, origin, or transport security invariants fail."""


class PaymosValidationError(PaymosConfigurationError):
    """Raised when request arguments, IDs, filters, or payloads fail validation."""


class PaymosAuthError(PaymosError):
    """Raised when an API key role or environment does not match the target Paymos route."""


class PaymosTimeoutError(PaymosError):
    """Raised when a Paymos API request exceeds its monotonic wall-clock deadline."""


class PaymosResponseTooLargeError(PaymosError):
    """Raised when an upstream HTTP response exceeds ``max_response_bytes``."""


class PaymosHttpError(PaymosError):
    """Represents a rejected HTTP response (3xx redirect or 4xx/5xx RFC 9457 error) from Paymos."""

    def __init__(
        self,
        status: int,
        raw_body: str = "",
        headers: Mapping[str, str] | None = None,
        *,
        secrets: Sequence[str] = (),
        message_override: str | None = None,
    ) -> None:
        self.status = status
        safe_headers: dict[str, str] = {}
        for k, v in (headers or {}).items():
            lower_k = str(k).lower()
            if _SENSITIVE_HEADER_RE.fullmatch(lower_k):
                continue
            safe_headers[lower_k] = redact_secrets(str(v), secrets)
        self.headers: dict[str, str] = safe_headers

        if 400 <= status <= 599:
            self.problem: ProblemDetails | None = parse_problem_details_or_fallback(
                status,
                raw_body,
                secrets=secrets,
            )
            self.code: str | None = self.problem.code
            self.field: str | None = self.problem.field
            self.title: str = self.problem.title
            self.detail: str = self.problem.detail
            self.trace_id: str | None = self.problem.trace_id
            self.errors = self.problem.errors
            summary = message_override or self.problem.to_safe_summary()
        else:
            self.problem = None
            self.code = "unexpected_redirect" if (300 <= status <= 399) else "unexpected_http_status"
            self.field = None
            self.title = f"HTTP {status}"
            self.detail = message_override or f"Paymos API returned unexpected HTTP status {status}."
            self.trace_id = None
            self.errors = ()
            summary = self.detail

        super().__init__(summary, secrets=secrets)

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(status={self.status!r}, "
            f"code={self.code!r}, detail={self.detail!r})"
        )

    @property
    def retry_after_seconds(self) -> float | None:
        return parse_retry_after_seconds(self.headers)


class PaymosRedirectError(PaymosHttpError):
    """Raised when the upstream endpoint returns an HTTP 3xx redirect (never followed)."""

    def __init__(
        self,
        status: int,
        headers: Mapping[str, str] | None = None,
        *,
        secrets: Sequence[str] = (),
    ) -> None:
        super().__init__(
            status,
            "",
            headers=headers,
            secrets=secrets,
            message_override=f"Paymos API rejected unexpected HTTP redirect ({status}).",
        )


PaymosApiError = PaymosHttpError


@dataclass(frozen=True)
class DepositFeedBatch:
    """Bounded batch fetched from Paymos's monotonic ``GET /v1/payment-channel-deposits`` watermark feed."""

    items: tuple[dict[str, Any], ...]
    next_cursor: str | None
    blocked: dict[str, Any] | None
    pages_fetched: int


@dataclass(frozen=True)
class _WireResponse:
    status: int
    body: str
    headers: Mapping[str, str]


def _build_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


_DEFAULT_SSL_CONTEXT = _build_ssl_context()


_DENIED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)
_DENIED_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "::ffff:0:0:0/96",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/32",
        "2001:2::/48",
        "2001:db8::/32",
        "2002::/16",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)


def _check_global_ip_object(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    if isinstance(ip_obj, ipaddress.IPv4Address):
        for net in _DENIED_IPV4_NETWORKS:
            if ip_obj in net:
                raise PaymosConfigurationError(
                    "HTTPS API transport refused non-global resolved IP address (SSRF/DNS-rebinding protection)."
                )
    else:
        for net in _DENIED_IPV6_NETWORKS:
            if ip_obj in net:
                raise PaymosConfigurationError(
                    "HTTPS API transport refused non-global resolved IP address (SSRF/DNS-rebinding protection)."
                )
        if ip_obj.ipv4_mapped is not None:
            _check_global_ip_object(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None:
            _check_global_ip_object(ip_obj.sixtofour)
        if ip_obj.teredo is not None:
            server_ip, client_ip = ip_obj.teredo
            _check_global_ip_object(server_ip)
            _check_global_ip_object(client_ip)

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    ):
        raise PaymosConfigurationError(
            "HTTPS API transport refused non-global resolved IP address (SSRF/DNS-rebinding protection)."
        )


def _validate_resolved_ip(ip_text: str, *, require_loopback: bool) -> None:
    try:
        ip_obj = ipaddress.ip_address(ip_text)
    except ValueError as exc:
        raise PaymosConfigurationError("Resolved host address is not a valid IP literal.") from exc

    if require_loopback:
        check_obj = (
            ip_obj.ipv4_mapped
            if (isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None)
            else ip_obj
        )
        if not check_obj.is_loopback:
            raise PaymosConfigurationError(
                "Loopback HTTP transport refused non-loopback resolved IP address."
            )
        return

    _check_global_ip_object(ip_obj)


def _connect_pinned_socket(
    host: str,
    port: int,
    *,
    require_loopback: bool,
    overall_deadline: float,
    monotonic: Callable[[], float],
) -> socket.socket:
    """Resolve DNS once, validate every candidate IP, and connect directly to the pinned IP."""
    rem = overall_deadline - monotonic()
    if rem <= 0.0:
        raise PaymosTimeoutError("Paymos API request exceeded monotonic wall-clock deadline.")

    try:
        addr_infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise PaymosError(f"DNS resolution failed for Paymos API host: {type(exc).__name__}") from exc

    if not addr_infos:
        raise PaymosError("DNS resolution returned no stream addresses for Paymos API host.")

    # Fail closed if ANY returned record violates IP pinning policy.
    for _family, _socktype, _proto, _canon, sockaddr in addr_infos:
        _validate_resolved_ip(str(sockaddr[0]), require_loopback=require_loopback)

    last_err: OSError | None = None
    for family, socktype, proto, _canon, sockaddr in addr_infos:
        rem = overall_deadline - monotonic()
        if rem <= 0.0:
            raise PaymosTimeoutError("Paymos API request exceeded monotonic wall-clock deadline.")
        sock: socket.socket | None = None
        try:
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(rem)
            sock.connect(sockaddr)
            return sock
        except socket.timeout as exc:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            raise PaymosTimeoutError("Paymos API socket connection timed out.") from exc
        except OSError as exc:
            last_err = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            continue

    if last_err is not None:
        raise last_err
    raise OSError("Unable to connect to Paymos API host.")


class _DeadlineSocket:
    """Socket proxy enforcing a strict monotonic wall-clock deadline before EVERY recv/send/makefile I/O call.

    Defeats Slowloris header-trickle and body-trickle attacks where a peer drips 1 byte per
    interval shorter than the socket timeout.
    """

    def __init__(
        self,
        sock: socket.socket,
        *,
        overall_deadline: float,
        monotonic: Callable[[], float],
    ) -> None:
        self._sock = sock
        self._overall_deadline = overall_deadline
        self._monotonic = monotonic
        self._io_refs: int = 0
        self._closed: bool = False

    def _enforce_deadline(self) -> float:
        rem = self._overall_deadline - self._monotonic()
        if rem <= 0.0:
            raise PaymosTimeoutError("Paymos API request exceeded monotonic wall-clock deadline.")
        self._sock.settimeout(rem)
        return rem

    def recv(self, bufsize: int, flags: int = 0) -> bytes:
        self._enforce_deadline()
        return self._sock.recv(bufsize, flags)

    def recv_into(self, buffer: Any, nbytes: int = 0, flags: int = 0) -> int:
        self._enforce_deadline()
        return self._sock.recv_into(buffer, nbytes, flags)

    def recvfrom(self, bufsize: int, flags: int = 0) -> Any:
        self._enforce_deadline()
        return self._sock.recvfrom(bufsize, flags)

    def recvfrom_into(self, buffer: Any, nbytes: int = 0, flags: int = 0) -> Any:
        self._enforce_deadline()
        return self._sock.recvfrom_into(buffer, nbytes, flags)

    def send(self, data: Any, flags: int = 0) -> int:
        self._enforce_deadline()
        return self._sock.send(data, flags)

    def sendall(self, data: Any, flags: int = 0) -> None:
        view = memoryview(data)
        total = len(view)
        sent = 0
        while sent < total:
            self._enforce_deadline()
            n = self._sock.send(view[sent:], flags)
            if n <= 0:
                raise OSError("Socket connection broken during sendall.")
            sent += n

    def makefile(self, mode: str = "r", buffering: int | None = None, **kwargs: Any) -> Any:
        self._enforce_deadline()
        if mode == "rb" and not kwargs:
            self._io_refs += 1
            try:
                raw = socket.SocketIO(self, "rb")  # type: ignore[arg-type]
                buf_size = io.DEFAULT_BUFFER_SIZE if buffering is None else buffering
                if buf_size == 0:
                    return raw
                return io.BufferedReader(raw, buf_size)
            except Exception:
                self._decref_socketios()
                raise
        return self._sock.makefile(mode, buffering=buffering, **kwargs)

    def settimeout(self, value: float | None) -> None:
        rem = self._overall_deadline - self._monotonic()
        if rem <= 0.0:
            raise PaymosTimeoutError("Paymos API request exceeded monotonic wall-clock deadline.")
        if value is None or value > rem:
            self._sock.settimeout(rem)
        else:
            self._sock.settimeout(value)

    def _incref(self) -> None:
        self._io_refs += 1

    def _decref_socketios(self) -> None:
        if self._io_refs > 0:
            self._io_refs -= 1
        if self._closed and self._io_refs <= 0:
            self._sock.close()

    def close(self) -> None:
        self._closed = True
        if self._io_refs <= 0:
            self._sock.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Hardened stdlib HTTP connection pinned to validated loopback IP addresses (zero env proxy)."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        overall_deadline: float,
        monotonic: Callable[[], float],
    ) -> None:
        rem = max(0.001, overall_deadline - monotonic())
        super().__init__(host=host, port=port, timeout=rem)
        self._overall_deadline = overall_deadline
        self._monotonic = monotonic

    def connect(self) -> None:
        raw_sock = _connect_pinned_socket(
            self.host,
            self.port,
            require_loopback=True,
            overall_deadline=self._overall_deadline,
            monotonic=self._monotonic,
        )
        self.sock = _DeadlineSocket(  # type: ignore[assignment]
            raw_sock,
            overall_deadline=self._overall_deadline,
            monotonic=self._monotonic,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Hardened stdlib HTTPS connection pinned to validated global IPs with TLS 1.2+ + SNI."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        ssl_context: ssl.SSLContext,
        overall_deadline: float,
        monotonic: Callable[[], float],
    ) -> None:
        rem = max(0.001, overall_deadline - monotonic())
        super().__init__(host=host, port=port, timeout=rem, context=ssl_context)
        self._ssl_ctx = ssl_context
        self._overall_deadline = overall_deadline
        self._monotonic = monotonic

    def connect(self) -> None:
        raw_sock = _connect_pinned_socket(
            self.host,
            self.port,
            require_loopback=False,
            overall_deadline=self._overall_deadline,
            monotonic=self._monotonic,
        )
        rem = self._overall_deadline - self._monotonic()
        if rem <= 0.0:
            try:
                raw_sock.close()
            except OSError:
                pass
            raise PaymosTimeoutError("Paymos API TLS handshake exceeded monotonic deadline.")
        try:
            raw_sock.settimeout(rem)
            tls_sock = self._ssl_ctx.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            try:
                raw_sock.close()
            except OSError:
                pass
            raise
        self.sock = _DeadlineSocket(  # type: ignore[assignment]
            tls_sock,
            overall_deadline=self._overall_deadline,
            monotonic=self._monotonic,
        )


def _get_header_list(headers: http.client.HTTPMessage, target_lower: str) -> list[str]:
    result: list[str] = []
    for k, v in headers.items():
        if k.lower() == target_lower:
            result.append(v)
    return result


def _parse_content_encoding(headers: http.client.HTTPMessage) -> str:
    tokens: list[str] = []
    for raw_val in _get_header_list(headers, "content-encoding"):
        for part in str(raw_val).split(","):
            tok = part.strip().lower()
            if tok:
                tokens.append(tok)
    if not tokens:
        return "identity"
    if len(tokens) > 1:
        raise PaymosError("Unsupported stacked Content-Encoding in Paymos API response.")
    enc = tokens[0]
    if enc in ("identity", "gzip", "x-gzip", "deflate"):
        return enc
    raise PaymosError(f"Unsupported Content-Encoding in Paymos API response: {enc!r}.")


class _BoundedResponseDecoder:
    """Streaming wire-byte and decompression-bomb cap (default <= 1 MiB)."""

    def __init__(
        self,
        headers: http.client.HTTPMessage,
        *,
        max_response_bytes: int,
        auto_decompress: bool,
    ) -> None:
        self._max_response_bytes = max_response_bytes
        self._buf = bytearray()
        self._raw_bytes_read = 0
        self._decompressor: Any = None
        self._deflate_fallback_allowed = False
        self._deflate_probe = bytearray()

        for raw_cl in _get_header_list(headers, "content-length"):
            stripped_cl = raw_cl.strip()
            if stripped_cl.isascii() and stripped_cl.isdigit():
                significant = stripped_cl.lstrip("0") or "0"
                if len(significant) > 18 or int(significant) > max_response_bytes:
                    raise PaymosResponseTooLargeError(
                        f"Paymos API response exceeded maximum allowed size of {max_response_bytes} bytes."
                    )

        encoding = _parse_content_encoding(headers)
        if encoding != "identity" and not auto_decompress:
            raise PaymosError(
                "Paymos API returned compressed Content-Encoding while auto_decompress=False."
            )

        if encoding in ("gzip", "x-gzip"):
            self._decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif encoding == "deflate":
            self._decompressor = zlib.decompressobj(zlib.MAX_WBITS)
            self._deflate_fallback_allowed = True

    def feed(self, chunk: bytes) -> None:
        if not chunk:
            return
        self._raw_bytes_read += len(chunk)
        if self._raw_bytes_read > self._max_response_bytes:
            raise PaymosResponseTooLargeError(
                f"Paymos API response exceeded maximum allowed size of {self._max_response_bytes} bytes."
            )

        if self._decompressor is None:
            if len(self._buf) + len(chunk) > self._max_response_bytes:
                raise PaymosResponseTooLargeError(
                    f"Paymos API response exceeded maximum allowed size of {self._max_response_bytes} bytes."
                )
            self._buf.extend(chunk)
            return

        remaining_out = (self._max_response_bytes + 1) - len(self._buf)
        if self._deflate_fallback_allowed:
            self._deflate_probe.extend(chunk)
        try:
            out = self._decompressor.decompress(chunk, remaining_out)
        except zlib.error as exc:
            if self._deflate_fallback_allowed and len(self._buf) == 0:
                self._deflate_fallback_allowed = False
                replay_bytes = bytes(self._deflate_probe)
                self._deflate_probe.clear()
                self._decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                try:
                    out = self._decompressor.decompress(replay_bytes, remaining_out)
                except zlib.error as raw_exc:
                    raise PaymosError("Failed to decompress Paymos API response.") from raw_exc
            else:
                raise PaymosError("Failed to decompress Paymos API response.") from exc
        else:
            if self._deflate_fallback_allowed and (len(out) > 0 or self._decompressor.eof):
                self._deflate_fallback_allowed = False
                self._deflate_probe.clear()

        if len(self._buf) + len(out) > self._max_response_bytes or self._decompressor.unconsumed_tail:
            raise PaymosResponseTooLargeError(
                f"Paymos API response exceeded maximum allowed size of {self._max_response_bytes} bytes."
            )
        self._buf.extend(out)

    def finish(self) -> str:
        if self._decompressor is not None:
            try:
                tail = self._decompressor.flush()
            except zlib.error as exc:
                if self._deflate_fallback_allowed and len(self._buf) == 0 and self._deflate_probe:
                    self._deflate_fallback_allowed = False
                    replay_bytes = bytes(self._deflate_probe)
                    self._deflate_probe.clear()
                    self._decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                    try:
                        out = self._decompressor.decompress(
                            replay_bytes, self._max_response_bytes + 1
                        )
                        if (
                            len(out) > self._max_response_bytes
                            or self._decompressor.unconsumed_tail
                        ):
                            raise PaymosResponseTooLargeError(
                                f"Paymos API response exceeded maximum allowed size of {self._max_response_bytes} bytes."
                            )
                        self._buf.extend(out)
                        tail = self._decompressor.flush()
                    except zlib.error as raw_exc:
                        raise PaymosError(
                            "Failed to finish decompressing Paymos API response."
                        ) from raw_exc
                else:
                    raise PaymosError("Failed to finish decompressing Paymos API response.") from exc
            if (
                self._deflate_fallback_allowed
                and len(self._buf) == 0
                and len(tail) == 0
                and self._deflate_probe
                and not self._decompressor.eof
            ):
                self._deflate_fallback_allowed = False
                replay_bytes = bytes(self._deflate_probe)
                self._deflate_probe.clear()
                self._decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                try:
                    out = self._decompressor.decompress(
                        replay_bytes, self._max_response_bytes + 1
                    )
                    if (
                        len(out) > self._max_response_bytes
                        or self._decompressor.unconsumed_tail
                    ):
                        raise PaymosResponseTooLargeError(
                            f"Paymos API response exceeded maximum allowed size of {self._max_response_bytes} bytes."
                        )
                    self._buf.extend(out)
                    tail = self._decompressor.flush()
                except zlib.error as raw_exc:
                    raise PaymosError(
                        "Failed to finish decompressing Paymos API response."
                    ) from raw_exc
            if len(self._buf) + len(tail) > self._max_response_bytes:
                raise PaymosResponseTooLargeError(
                    f"Paymos API response exceeded maximum allowed size of {self._max_response_bytes} bytes."
                )
            self._buf.extend(tail)
            if self._raw_bytes_read > 0 and not self._decompressor.eof:
                raise PaymosError("Paymos API returned a truncated compressed response.")
            if self._decompressor.unused_data:
                raise PaymosError("Paymos API returned unexpected trailing compressed data.")

        try:
            return bytes(self._buf).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise PaymosError("Paymos API returned non-UTF-8 response bytes.") from exc


def _execute_stdlib_request(
    *,
    scheme: str,
    host: str,
    port: int,
    method: str,
    target_path_query: str,
    headers: Mapping[str, str],
    body: bytes | None,
    ssl_context: ssl.SSLContext,
    overall_deadline: float,
    max_response_bytes: int,
    auto_decompress: bool,
    monotonic: Callable[[], float],
    secrets: Sequence[str] = (),
) -> _WireResponse:
    """Execute one hardened stdlib HTTP/HTTPS request with pinned IP, redirects=0, and streaming byte cap."""
    rem = overall_deadline - monotonic()
    if rem <= 0.0:
        raise PaymosTimeoutError("Paymos API request exceeded monotonic wall-clock deadline.")

    send_headers = dict(headers)
    send_headers["Accept-Encoding"] = "gzip, deflate" if auto_decompress else "identity"
    send_headers["Connection"] = "close"

    conn: http.client.HTTPConnection
    if scheme == "https":
        conn = _PinnedHTTPSConnection(
            host,
            port,
            ssl_context=ssl_context,
            overall_deadline=overall_deadline,
            monotonic=monotonic,
        )
    else:
        conn = _PinnedHTTPConnection(
            host,
            port,
            overall_deadline=overall_deadline,
            monotonic=monotonic,
        )

    resp: http.client.HTTPResponse | None = None
    try:
        conn.connect()
        rem = overall_deadline - monotonic()
        if rem <= 0.0:
            raise PaymosTimeoutError("Paymos API request exceeded monotonic wall-clock deadline.")
        if conn.sock is not None:
            conn.sock.settimeout(rem)

        conn.request(method, target_path_query, body=body, headers=send_headers)

        rem = overall_deadline - monotonic()
        if rem <= 0.0:
            raise PaymosTimeoutError("Paymos API request exceeded monotonic wall-clock deadline.")
        if conn.sock is not None:
            conn.sock.settimeout(rem)

        resp = conn.getresponse()
        status = int(resp.status)
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}

        # Fail closed on ANY 3xx redirect BEFORE reading body bytes.
        if 300 <= status <= 399:
            raise PaymosRedirectError(status, headers=resp_headers, secrets=secrets)

        decoder = _BoundedResponseDecoder(
            resp.msg,
            max_response_bytes=max_response_bytes,
            auto_decompress=auto_decompress,
        )

        chunk_size = min(_STREAM_CHUNK_BYTES, max_response_bytes + 1)
        while True:
            rem = overall_deadline - monotonic()
            if rem <= 0.0:
                raise PaymosTimeoutError("Paymos API request exceeded monotonic wall-clock deadline.")
            if conn.sock is not None:
                conn.sock.settimeout(rem)
            chunk = resp.read(chunk_size)
            if not chunk:
                break
            decoder.feed(chunk)

        body_text = decoder.finish()
        return _WireResponse(status=status, body=body_text, headers=resp_headers)
    except (socket.timeout, TimeoutError) as exc:
        raise PaymosTimeoutError("Paymos API request timed out.") from exc
    finally:
        if resp is not None:
            try:
                resp.close()
            except OSError:
                pass
        try:
            conn.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Filter & response validators
# ---------------------------------------------------------------------------


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or "\x00" in value
        or contains_control_char(value)
        or contains_lone_surrogate(value)
    ):
        raise PaymosValidationError(f"Parameter '{field_name}' must be a non-empty valid string.")
    return value.strip()


def _optional_str_filter(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    return _require_non_empty_str(value, field_name)


def _validate_optional_chain_id(value: Any, *, endpoint_label: str) -> None:
    """Validate optional ``chain_id`` allowing negative non-EVM IDs (-239/-3/-2/-15/-21) and positive EVM IDs."""
    if value is None:
        return
    if not is_valid_chain_id(value):
        raise PaymosError(
            f"{endpoint_label} returned invalid chain_id (must be a non-zero signed integer or null)."
        )


def validate_balances_response(data: Any) -> list[dict[str, str]]:
    """Strictly validate ``GET /v1/balances`` top-level JSON array ``[{currency, available}]``."""
    if not isinstance(data, list):
        raise PaymosError(
            "Paymos GET /v1/balances response must be a top-level JSON array of {currency, available} objects."
        )
    validated: list[dict[str, str]] = []
    for item in data:
        if not isinstance(item, dict):
            raise PaymosError("Each entry in GET /v1/balances must be a JSON object.")
        raw_currency = item.get("currency")
        raw_available = item.get("available")
        if (
            not isinstance(raw_currency, str)
            or not _CURRENCY_CODE_RE.fullmatch(raw_currency)
            or contains_anchored_secret_prefix(raw_currency)
        ):
            raise PaymosError("Malformed balance item: currency must be an uppercase ASCII asset code.")
        if isinstance(raw_available, (float, int, bool)) or not is_valid_non_negative_decimal_amount(
            raw_available
        ):
            raise PaymosError(
                "Malformed balance item: available must be a non-negative decimal string (never a raw float)."
            )
        validated.append({"currency": raw_currency, "available": raw_available})
    return validated


def _validate_server_time_payload(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise PaymosError("Paymos /v1/time response must be a JSON object.")
    server_time = data.get("server_time")
    if (
        isinstance(server_time, bool)
        or not isinstance(server_time, int)
        or not (MIN_SERVER_TIME_SECONDS <= server_time <= MAX_SERVER_TIME_SECONDS)
    ):
        raise PaymosError("Paymos /v1/time returned an invalid or out-of-bounds server_time.")
    return data


def _validate_invoice_response(
    result: Any,
    *,
    expected_is_test: bool,
    expected_invoice_id: str | None = None,
    require_checkout_url: bool = False,
    endpoint_label: str = "Paymos invoice endpoint",
) -> dict[str, Any]:
    """Validate invoice wire response: ``inv_*`` ID, ``is_test``, signed ``chain_id``, checkout URL, and late-payment invariant."""
    if not isinstance(result, dict):
        raise PaymosError(f"{endpoint_label} response must be a JSON object.")

    raw_id = result.get("invoice_id")
    if not isinstance(raw_id, str):
        raise PaymosError(f"{endpoint_label} response is missing invoice_id.")
    try:
        clean_id = validate_prefixed_invoice_id(raw_id)
    except ValueError as exc:
        raise PaymosError(f"{endpoint_label} returned an invalid invoice_id.") from exc

    if expected_invoice_id is not None and clean_id != expected_invoice_id:
        raise PaymosError(
            f"{endpoint_label} returned invoice_id {clean_id!r} which does not match requested {expected_invoice_id!r}."
        )

    is_test_val = result.get("is_test")
    if not isinstance(is_test_val, bool):
        raise PaymosError(f"{endpoint_label} response is missing boolean is_test.")
    if is_test_val != expected_is_test:
        raise PaymosError(
            f"{endpoint_label} returned is_test={is_test_val!r}, contradicting client is_sandbox={expected_is_test!r}."
        )

    raw_status = result.get("status")
    if raw_status is not None and not is_invoice_status(raw_status):
        raise PaymosError(f"{endpoint_label} returned an unknown invoice status.")

    raw_amount = result.get("amount")
    if raw_amount is not None and (
        isinstance(raw_amount, (float, int, bool))
        or not is_valid_non_negative_decimal_amount(raw_amount)
    ):
        raise PaymosError(f"{endpoint_label} returned invalid amount (must be decimal string).")

    if "chain_id" in result:
        _validate_optional_chain_id(result.get("chain_id"), endpoint_label=endpoint_label)
    payment = result.get("payment")
    if isinstance(payment, dict) and "chain_id" in payment:
        _validate_optional_chain_id(payment.get("chain_id"), endpoint_label=endpoint_label)

    paid_late_at = result.get("paid_late_at")
    if paid_late_at is not None:
        if (
            isinstance(paid_late_at, bool)
            or not isinstance(paid_late_at, int)
            or not (1 <= paid_late_at <= MAX_UNIX_TIMESTAMP)
        ):
            raise PaymosError(f"{endpoint_label} returned an invalid paid_late_at timestamp.")
        if raw_status not in LATE_PAYMENT_ALLOWED_STATUSES:
            raise PaymosError(
                f"{endpoint_label} returned paid_late_at with non-late status {raw_status!r} "
                "(must stay 'expired' or 'underpaid', never 'paid')."
            )
        raw_expires_at = result.get("expires_at")
        if raw_expires_at is not None:
            if (
                isinstance(raw_expires_at, bool)
                or not isinstance(raw_expires_at, int)
                or not (1 <= raw_expires_at <= MAX_UNIX_TIMESTAMP)
            ):
                raise PaymosError(f"{endpoint_label} returned an invalid expires_at timestamp.")
            if paid_late_at < raw_expires_at:
                raise PaymosError(
                    f"{endpoint_label} returned paid_late_at earlier than expires_at."
                )

    found_checkout_url = False
    for url_key in ("hosted_checkout_url", "payment_url"):
        raw_url = result.get(url_key)
        if raw_url is not None:
            found_checkout_url = True
            if not isinstance(raw_url, str):
                raise PaymosError(f"{endpoint_label} returned a non-string {url_key}.")
            try:
                validate_hosted_checkout_url(raw_url, expected_invoice_id=clean_id)
            except ValueError as exc:
                raise PaymosError(
                    f"{endpoint_label} returned {url_key} outside the Hosted Checkout allowlist "
                    "or not bound to the returned invoice_id."
                ) from exc

    if require_checkout_url and not found_checkout_url:
        raise PaymosError(
            f"{endpoint_label} response is missing hosted_checkout_url / payment_url."
        )

    return result


def _validate_payment_channel_numeric_fields(
    obj: Any,
    *,
    endpoint_label: str,
) -> None:
    """Reject raw IEEE-754 floats everywhere EXCEPT finite 0..100 fee percentage fields."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in _PAYMENT_CHANNEL_ALLOWED_FLOAT_KEYS:
                if v is not None:
                    if (
                        isinstance(v, bool)
                        or not isinstance(v, (int, float))
                        or not math.isfinite(float(v))
                        or not (0.0 <= float(v) <= 100.0)
                    ):
                        raise PaymosError(
                            f"{endpoint_label} returned invalid {k} "
                            "(must be a finite percentage in 0..100 or null)."
                        )
            elif isinstance(v, float):
                raise PaymosError(
                    f"{endpoint_label} returned disallowed binary float for field {k!r}."
                )
            elif isinstance(v, (dict, list)):
                _validate_payment_channel_numeric_fields(v, endpoint_label=endpoint_label)
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, float):
                raise PaymosError(f"{endpoint_label} returned disallowed binary float in array.")
            if isinstance(item, (dict, list)):
                _validate_payment_channel_numeric_fields(item, endpoint_label=endpoint_label)


def _validate_payment_channel_response(
    result: Any,
    *,
    expected_is_test: bool,
    expected_channel_id: str | None = None,
    endpoint_label: str = "Paymos payment channel endpoint",
) -> dict[str, Any]:
    """Validate Payment Channel wire object (``is_test``, fee %, signed ``chain_id``, 11 networks, provisioning)."""
    if not isinstance(result, dict):
        raise PaymosError(f"{endpoint_label} response must be a JSON object.")

    _validate_payment_channel_numeric_fields(result, endpoint_label=endpoint_label)

    raw_id = result.get("id")
    if not isinstance(raw_id, str):
        raise PaymosError(f"{endpoint_label} response is missing string payment channel id.")
    try:
        clean_id = validate_payment_channel_id(raw_id)
    except ValueError as exc:
        raise PaymosError(f"{endpoint_label} returned an invalid payment channel id.") from exc
    if expected_channel_id is not None and clean_id != expected_channel_id:
        raise PaymosError(
            f"{endpoint_label} returned id {clean_id!r}, contradicting requested {expected_channel_id!r}."
        )

    is_test_val = result.get("is_test")
    if not isinstance(is_test_val, bool):
        raise PaymosError(f"{endpoint_label} response is missing boolean is_test.")
    if is_test_val != expected_is_test:
        raise PaymosError(
            f"{endpoint_label} returned is_test={is_test_val!r}, contradicting client is_sandbox={expected_is_test!r}."
        )

    networks = result.get("networks")
    if networks is not None:
        if not isinstance(networks, list):
            raise PaymosError(f"{endpoint_label} returned non-list networks field.")
        for entry in networks:
            if not isinstance(entry, dict):
                raise PaymosError(f"{endpoint_label} returned malformed network entry.")
            net = entry.get("network")
            if not isinstance(net, str) or not is_payment_channel_network(net.upper()):
                raise PaymosError(
                    f"{endpoint_label} returned unsupported Payment Channel network {net!r} "
                    "(NEAR and SUI are deposit-only)."
                )
            if "chain_id" in entry:
                _validate_optional_chain_id(entry.get("chain_id"), endpoint_label=endpoint_label)
            tokens = entry.get("tokens")
            if tokens is not None:
                if not isinstance(tokens, list):
                    raise PaymosError(f"{endpoint_label} returned non-list network tokens field.")
                for tok in tokens:
                    if not isinstance(tok, dict):
                        raise PaymosError(f"{endpoint_label} returned malformed asset entry.")
                    sym = tok.get("symbol")
                    if not isinstance(sym, str) or not is_crypto_currency(sym.upper()):
                        raise PaymosError(
                            f"{endpoint_label} returned unsupported Payment Channel asset symbol {sym!r}."
                        )
                    min_dep = tok.get("minimum_deposit")
                    if min_dep is not None and (
                        isinstance(min_dep, (float, int, bool))
                        or not is_valid_non_negative_decimal_amount(min_dep)
                    ):
                        raise PaymosError(
                            f"{endpoint_label} returned invalid minimum_deposit (must be a decimal string or null)."
                        )
    return result


def _validate_payment_channel_deposit_response(
    result: Any,
    *,
    expected_is_test: bool,
    expected_deposit_id: str | None = None,
    endpoint_label: str = "Paymos payment channel deposit endpoint",
) -> dict[str, Any]:
    """Validate Payment Channel Deposit wire object (``is_test``, fee %, amounts, signed ``chain_id``, 11 networks)."""
    if not isinstance(result, dict):
        raise PaymosError(f"{endpoint_label} response must be a JSON object.")

    _validate_payment_channel_numeric_fields(result, endpoint_label=endpoint_label)
    if "chain_id" in result:
        _validate_optional_chain_id(result.get("chain_id"), endpoint_label=endpoint_label)

    for amt_field in _DEPOSIT_DECIMAL_AMOUNT_FIELDS:
        if amt_field in result and result[amt_field] is not None:
            raw_amt = result[amt_field]
            if isinstance(raw_amt, (float, int, bool)) or not is_valid_non_negative_decimal_amount(
                raw_amt
            ):
                raise PaymosError(
                    f"{endpoint_label} returned invalid {amt_field} "
                    "(must be a non-negative decimal string or null)."
                )

    raw_id = result.get("id")
    if not isinstance(raw_id, str):
        raise PaymosError(f"{endpoint_label} response is missing string payment channel deposit id.")
    try:
        clean_id = validate_payment_channel_deposit_id(raw_id)
    except ValueError as exc:
        raise PaymosError(
            f"{endpoint_label} returned an invalid payment channel deposit id."
        ) from exc
    if expected_deposit_id is not None and clean_id != expected_deposit_id:
        raise PaymosError(
            f"{endpoint_label} returned id {clean_id!r}, contradicting requested {expected_deposit_id!r}."
        )

    is_test_val = result.get("is_test")
    if not isinstance(is_test_val, bool):
        raise PaymosError(f"{endpoint_label} response is missing boolean is_test.")
    if is_test_val != expected_is_test:
        raise PaymosError(
            f"{endpoint_label} returned is_test={is_test_val!r}, contradicting client is_sandbox={expected_is_test!r}."
        )

    net = result.get("network")
    if net is not None:
        if not isinstance(net, str) or not is_payment_channel_network(net.upper()):
            raise PaymosError(
                f"{endpoint_label} returned unsupported Payment Channel network {net!r} "
                "(NEAR and SUI are deposit-only)."
            )

    cur = result.get("currency")
    if cur is not None:
        if not isinstance(cur, str) or not is_crypto_currency(cur.upper()):
            raise PaymosError(f"{endpoint_label} returned unsupported crypto currency {cur!r}.")

    return result


def _validate_refund_response(
    result: Any,
    *,
    expected_is_test: bool,
    expected_refund_id: str | None = None,
    endpoint_label: str = "Paymos refund endpoint",
) -> dict[str, Any]:
    """Validate Refund wire object (``is_test``, IDs, 18dp amounts, external_order_id 1..200 with no wgt_ ban, 11 networks)."""
    if not isinstance(result, dict):
        raise PaymosError(f"{endpoint_label} response must be a JSON object.")

    raw_wdr_id = result.get("withdrawal_id")
    if not isinstance(raw_wdr_id, str):
        raise PaymosError(f"{endpoint_label} response is missing string withdrawal_id.")
    try:
        clean_wdr = validate_withdrawal_id(raw_wdr_id)
    except ValueError as exc:
        raise PaymosError(f"{endpoint_label} returned an invalid withdrawal_id.") from exc
    if expected_refund_id is not None and clean_wdr != expected_refund_id:
        raise PaymosError(
            f"{endpoint_label} returned withdrawal_id {clean_wdr!r}, contradicting requested {expected_refund_id!r}."
        )

    raw_inv_id = result.get("invoice_id")
    if raw_inv_id is not None:
        if not isinstance(raw_inv_id, str):
            raise PaymosError(f"{endpoint_label} returned non-string invoice_id.")
        try:
            validate_prefixed_invoice_id(raw_inv_id)
        except ValueError as exc:
            raise PaymosError(f"{endpoint_label} returned an invalid invoice_id.") from exc

    is_test_val = result.get("is_test")
    if not isinstance(is_test_val, bool):
        raise PaymosError(f"{endpoint_label} response is missing boolean is_test.")
    if is_test_val != expected_is_test:
        raise PaymosError(
            f"{endpoint_label} returned is_test={is_test_val!r}, contradicting client is_sandbox={expected_is_test!r}."
        )

    for amt_field in _REFUND_DECIMAL_AMOUNT_FIELDS:
        if amt_field in result and result[amt_field] is not None:
            raw_amt = result[amt_field]
            if isinstance(raw_amt, (float, int, bool)) or not is_valid_non_negative_decimal_amount(
                raw_amt
            ):
                raise PaymosError(
                    f"{endpoint_label} returned invalid {amt_field} (must be a non-negative decimal string up to 18dp)."
                )

    ext_order_id = result.get("external_order_id")
    if ext_order_id is not None:
        if (
            not isinstance(ext_order_id, str)
            or not ext_order_id.strip()
            or utf16_len(ext_order_id.strip()) > _MAX_REFUND_EXTERNAL_ORDER_ID_UTF16
        ):
            raise PaymosError(
                f"{endpoint_label} returned invalid external_order_id (must be 1..{_MAX_REFUND_EXTERNAL_ORDER_ID_UTF16} UTF-16 code units)."
            )

    net = result.get("network")
    if net is not None:
        if not isinstance(net, str) or not is_withdrawal_network(net.upper()):
            raise PaymosError(
                f"{endpoint_label} returned unsupported refund network {net!r} "
                "(NEAR and SUI are deposit-only)."
            )

    return result


def _validate_withdrawal_response(
    result: Any,
    *,
    expected_is_test: bool,
    expected_withdrawal_id: str | None = None,
    endpoint_label: str = "Paymos withdrawal endpoint",
) -> dict[str, Any]:
    """Validate Withdrawal wire object (``is_test``, ``wdr_*``, decimal amounts, and 11 withdrawal networks)."""
    if not isinstance(result, dict):
        raise PaymosError(f"{endpoint_label} response must be a JSON object.")

    raw_id = result.get("withdrawal_id")
    if not isinstance(raw_id, str):
        raise PaymosError(f"{endpoint_label} response is missing string withdrawal_id.")
    try:
        clean_id = validate_withdrawal_id(raw_id)
    except ValueError as exc:
        raise PaymosError(f"{endpoint_label} returned an invalid withdrawal_id.") from exc
    if expected_withdrawal_id is not None and clean_id != expected_withdrawal_id:
        raise PaymosError(
            f"{endpoint_label} returned withdrawal_id {clean_id!r}, contradicting requested {expected_withdrawal_id!r}."
        )

    is_test_val = result.get("is_test")
    if not isinstance(is_test_val, bool):
        raise PaymosError(f"{endpoint_label} response is missing boolean is_test.")
    if is_test_val != expected_is_test:
        raise PaymosError(
            f"{endpoint_label} returned is_test={is_test_val!r}, contradicting client is_sandbox={expected_is_test!r}."
        )

    for amt_field in _REFUND_DECIMAL_AMOUNT_FIELDS:
        if amt_field in result and result[amt_field] is not None:
            raw_amt = result[amt_field]
            if isinstance(raw_amt, (float, int, bool)) or not is_valid_non_negative_decimal_amount(
                raw_amt
            ):
                raise PaymosError(
                    f"{endpoint_label} returned invalid {amt_field} (must be a non-negative decimal string)."
                )

    net = result.get("network")
    if net is not None:
        if not isinstance(net, str) or not is_withdrawal_network(net.upper()):
            raise PaymosError(
                f"{endpoint_label} returned unsupported withdrawal network {net!r} "
                "(NEAR and SUI are deposit-only)."
            )

    return result


def _parse_rfc3339_timestamp(value: str, field_name: str) -> datetime:
    m = _RFC3339_RE.fullmatch(value)
    if m is None:
        raise PaymosValidationError(
            f"{field_name} must be a valid RFC 3339 timestamp with timezone (e.g. '2026-01-01T00:00:00Z')."
        )
    year = int(m.group(1))
    month = int(m.group(2))
    day = int(m.group(3))
    hour = int(m.group(4))
    minute = int(m.group(5))
    second = int(m.group(6))
    frac = m.group(7)
    microsecond = int(frac.ljust(6, "0")[:6]) if frac else 0
    if m.group(8) is not None:
        tz = timezone.utc
    else:
        sign = 1 if m.group(9) == "+" else -1
        tz_h = int(m.group(10))
        tz_m = int(m.group(11))
        if tz_h > 23 or tz_m > 59:
            raise PaymosValidationError(f"{field_name} contains an out-of-range RFC 3339 timezone offset.")
        tz = timezone(timedelta(hours=sign * tz_h, minutes=sign * tz_m))
    try:
        return datetime(year, month, day, hour, minute, second, microsecond, tzinfo=tz)
    except ValueError as exc:
        raise PaymosValidationError(f"{field_name} is not a valid calendar RFC 3339 timestamp.") from exc


def _is_idempotent_method(method: str) -> bool:
    return method in {"GET", "HEAD", "OPTIONS"}


def _is_retryable_429_method(method: str) -> bool:
    return method in {"GET", "HEAD", "OPTIONS", "POST"}


def _validate_max_pages(max_pages: int) -> int:
    if (
        isinstance(max_pages, bool)
        or not isinstance(max_pages, int)
        or not (1 <= max_pages <= MAX_ALLOWED_PAGES)
    ):
        raise PaymosValidationError(
            f"max_pages must be an integer between 1 and {MAX_ALLOWED_PAGES}."
        )
    return max_pages


def _validate_status_filter(
    status: str | Sequence[str],
    allowed: frozenset[str],
    label: str,
) -> str | list[str]:
    """Validate a single status string or deduplicated non-empty status sequence."""
    if isinstance(status, str):
        cs = _require_non_empty_str(status, "status")
        if cs not in allowed:
            raise PaymosValidationError(f"Invalid {label} status filter: {cs!r}.")
        return cs
    if isinstance(status, Sequence) and not isinstance(status, (bytes, bytearray)):
        if not status:
            raise PaymosValidationError("status sequence cannot be empty.")
        cleaned: list[str] = []
        seen: set[str] = set()
        for item in status:
            cs = _require_non_empty_str(item, "status")
            if cs not in allowed:
                raise PaymosValidationError(f"Invalid {label} status filter: {cs!r}.")
            if cs in seen:
                raise PaymosValidationError(f"Duplicate {label} status filter: {cs!r}.")
            seen.add(cs)
            cleaned.append(cs)
        return cleaned
    raise PaymosValidationError("status must be a string or sequence of strings.")


def _build_invoice_list_filters(
    *,
    project_id: str | None = None,
    limit: int | None = None,
    cursor: str | None = None,
    status: str | Sequence[str] | None = None,
    external_order_id: str | None = None,
    created_from: int | None = None,
    created_to: int | None = None,
) -> dict[str, Any]:
    filters: dict[str, Any] = {}
    if project_id is not None:
        try:
            filters["project_id"] = validate_project_id(project_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
            raise PaymosValidationError("limit must be an integer between 1 and 100.")
        filters["limit"] = limit
    clean_cursor = _optional_str_filter(cursor, "cursor")
    if clean_cursor is not None:
        filters["cursor"] = clean_cursor
    if status is not None:
        filters["status"] = _validate_status_filter(status, _INVOICE_STATUS_SET, "invoice")
    clean_order = _optional_str_filter(external_order_id, "external_order_id")
    if clean_order is not None:
        filters["external_order_id"] = clean_order
    if created_from is not None:
        if (
            isinstance(created_from, bool)
            or not isinstance(created_from, int)
            or not (0 <= created_from <= MAX_LIST_UNIX_TIMESTAMP)
        ):
            raise PaymosValidationError(
                f"created_from must be an integer Unix timestamp between 0 and {MAX_LIST_UNIX_TIMESTAMP}."
            )
        filters["created_from"] = created_from
    if created_to is not None:
        if (
            isinstance(created_to, bool)
            or not isinstance(created_to, int)
            or not (0 <= created_to <= MAX_LIST_UNIX_TIMESTAMP)
        ):
            raise PaymosValidationError(
                f"created_to must be an integer Unix timestamp between 0 and {MAX_LIST_UNIX_TIMESTAMP}."
            )
        filters["created_to"] = created_to
    if created_from is not None and created_to is not None and created_from >= created_to:
        raise PaymosValidationError("created_from must be strictly less than created_to.")
    return filters


def _build_payment_channel_list_filters(
    *,
    project_id: str | None = None,
    status: str | Sequence[str] | None = None,
    external_id: str | None = None,
    cursor: str | None = None,
    limit: int | None = None,
) -> dict[str, Any]:
    filters: dict[str, Any] = {}
    if project_id is not None:
        try:
            filters["project_id"] = validate_project_id(project_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
    if status is not None:
        filters["status"] = _validate_status_filter(
            status, _PAYMENT_CHANNEL_STATUS_SET, "payment channel"
        )
    clean_ext = _optional_str_filter(external_id, "external_id")
    if clean_ext is not None:
        filters["external_id"] = clean_ext
    clean_cursor = _optional_str_filter(cursor, "cursor")
    if clean_cursor is not None:
        filters["cursor"] = clean_cursor
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
            raise PaymosValidationError("limit must be an integer between 1 and 100.")
        filters["limit"] = limit
    return filters


def _build_payment_channel_deposit_list_filters(
    *,
    project_id: str | None = None,
    payment_channel_id: str | None = None,
    confirmed_from: int | None = None,
    cursor: str | None = None,
    limit: int | None = None,
) -> dict[str, Any]:
    filters: dict[str, Any] = {}
    if project_id is not None:
        try:
            filters["project_id"] = validate_project_id(project_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
    if payment_channel_id is not None:
        try:
            filters["payment_channel_id"] = validate_payment_channel_id(payment_channel_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
    if confirmed_from is not None:
        if (
            isinstance(confirmed_from, bool)
            or not isinstance(confirmed_from, int)
            or not (0 <= confirmed_from <= MAX_LIST_UNIX_TIMESTAMP)
        ):
            raise PaymosValidationError(
                f"confirmed_from must be an integer Unix timestamp between 0 and {MAX_LIST_UNIX_TIMESTAMP}."
            )
        filters["confirmed_from"] = confirmed_from
    clean_cursor = _optional_str_filter(cursor, "cursor")
    if clean_cursor is not None:
        filters["cursor"] = clean_cursor
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
            raise PaymosValidationError("limit must be an integer between 1 and 100.")
        filters["limit"] = limit
    return filters


def _build_refund_list_filters(
    *,
    invoice_id: str | None = None,
    status: str | Sequence[str] | None = None,
    created_from: str | None = None,
    created_to: str | None = None,
    cursor: str | None = None,
    limit: int | None = None,
) -> dict[str, Any]:
    filters: dict[str, Any] = {}
    if invoice_id is not None:
        try:
            filters["invoice_id"] = validate_prefixed_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
    if status is not None:
        filters["status"] = _validate_status_filter(status, _WITHDRAWAL_STATUS_SET, "refund")
    clean_from = _optional_str_filter(created_from, "created_from")
    from_dt: datetime | None = None
    if clean_from is not None:
        from_dt = _parse_rfc3339_timestamp(clean_from, "created_from")
        filters["created_from"] = clean_from
    clean_to = _optional_str_filter(created_to, "created_to")
    to_dt: datetime | None = None
    if clean_to is not None:
        to_dt = _parse_rfc3339_timestamp(clean_to, "created_to")
        filters["created_to"] = clean_to
    if from_dt is not None and to_dt is not None and from_dt >= to_dt:
        raise PaymosValidationError("created_from must be strictly earlier than created_to.")
    clean_cursor = _optional_str_filter(cursor, "cursor")
    if clean_cursor is not None:
        filters["cursor"] = clean_cursor
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
            raise PaymosValidationError("limit must be an integer between 1 and 100.")
        filters["limit"] = limit
    return filters


def _build_withdrawal_list_filters(
    *,
    limit: int | None = None,
    cursor: str | None = None,
    status: str | Sequence[str] | None = None,
    external_order_id: str | None = None,
    created_from: int | None = None,
    created_to: int | None = None,
) -> dict[str, Any]:
    filters: dict[str, Any] = {}
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
            raise PaymosValidationError("limit must be an integer between 1 and 100.")
        filters["limit"] = limit
    clean_cursor = _optional_str_filter(cursor, "cursor")
    if clean_cursor is not None:
        filters["cursor"] = clean_cursor
    if status is not None:
        filters["status"] = _validate_status_filter(status, _WITHDRAWAL_STATUS_SET, "withdrawal")
    clean_order = _optional_str_filter(external_order_id, "external_order_id")
    if clean_order is not None:
        filters["external_order_id"] = clean_order
    if created_from is not None:
        if (
            isinstance(created_from, bool)
            or not isinstance(created_from, int)
            or not (0 <= created_from <= MAX_LIST_UNIX_TIMESTAMP)
        ):
            raise PaymosValidationError(
                f"created_from must be an integer Unix timestamp between 0 and {MAX_LIST_UNIX_TIMESTAMP}."
            )
        filters["created_from"] = created_from
    if created_to is not None:
        if (
            isinstance(created_to, bool)
            or not isinstance(created_to, int)
            or not (0 <= created_to <= MAX_LIST_UNIX_TIMESTAMP)
        ):
            raise PaymosValidationError(
                f"created_to must be an integer Unix timestamp between 0 and {MAX_LIST_UNIX_TIMESTAMP}."
            )
        filters["created_to"] = created_to
    if created_from is not None and created_to is not None and created_from >= created_to:
        raise PaymosValidationError("created_from must be strictly less than created_to.")
    return filters


class PaymosClient:
    """Zero-dependency hardened stdlib HTTPS read/watermark client for Paymos Merchant API v1."""

    def __init__(
        self,
        api_key: str,
        api_secret: str,
        *,
        project_id: str | None = None,
        base_url: str = API_BASE_URL,
        allow_loopback_http: bool = False,
        ssl_context: ssl.SSLContext | None = None,
        auto_decompress: bool = True,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_delay_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
        clock: Callable[[], float] | None = None,
        monotonic: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        try:
            self.key_metadata = validate_credential_pair(api_key, api_secret)
            self.base_url = validate_api_base_url(
                base_url,
                allow_loopback_http=allow_loopback_http,
            )
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc), secrets=(api_secret,)) from exc

        if not isinstance(auto_decompress, bool):
            raise PaymosConfigurationError("auto_decompress must be a bool.")

        if project_id is None:
            self.project_id: str | None = None
        else:
            try:
                self.project_id = validate_project_id(project_id)
            except ValueError as exc:
                raise PaymosValidationError(str(exc)) from exc

        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise PaymosConfigurationError("timeout_seconds must be a positive finite number.")
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or not (64 <= max_response_bytes <= DEFAULT_MAX_RESPONSE_BYTES)
        ):
            raise PaymosConfigurationError(
                f"max_response_bytes must be an integer between 64 and {DEFAULT_MAX_RESPONSE_BYTES}."
            )
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0:
            raise PaymosConfigurationError("max_retries must be a non-negative integer.")
        if (
            isinstance(base_delay_seconds, bool)
            or not isinstance(base_delay_seconds, (int, float))
            or not math.isfinite(base_delay_seconds)
            or base_delay_seconds < 0
        ):
            raise PaymosConfigurationError("base_delay_seconds must be a non-negative finite number.")

        if ssl_context is not None:
            if not isinstance(ssl_context, ssl.SSLContext):
                raise PaymosConfigurationError("ssl_context must be an ssl.SSLContext instance or None.")
            if self.base_url.startswith("https://"):
                if ssl_context.verify_mode != ssl.CERT_REQUIRED or not ssl_context.check_hostname:
                    raise PaymosConfigurationError(
                        "ssl_context must enable TLS certificate and hostname verification."
                    )
                if hasattr(ssl, "TLSVersion") and ssl_context.minimum_version < ssl.TLSVersion.TLSv1_2:
                    raise PaymosConfigurationError("ssl_context must require TLS 1.2 or higher.")
            self._ssl_context = ssl_context
        else:
            self._ssl_context = _DEFAULT_SSL_CONTEXT

        parsed = urlsplit(self.base_url)
        self._scheme = parsed.scheme
        self._host = parsed.hostname or ""
        self._port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
        self._base_origin = parsed

        self._api_key = api_key
        self._api_secret = api_secret
        self.allow_loopback_http = allow_loopback_http
        self.auto_decompress = auto_decompress
        self.timeout_seconds = float(timeout_seconds)
        self.max_response_bytes = max_response_bytes
        self.max_retries = max_retries
        self.base_delay_seconds = float(base_delay_seconds)
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._monotonic: Callable[[], float] = monotonic if monotonic is not None else time.monotonic
        self._sleep: Callable[[float], None] = sleep if sleep is not None else time.sleep
        self._closed = False

    def __enter__(self) -> PaymosClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Mark the stateless client closed."""
        self._closed = True

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(base_url={self.base_url!r}, "
            f"key={self.key_metadata.masked_key!r}, "
            f"role={self.key_metadata.role.value!r}, "
            f"env={self.key_metadata.environment.value!r})"
        )

    def __str__(self) -> str:
        return repr(self)

    @property
    def api_key(self) -> str:
        return self._api_key

    @property
    def is_sandbox(self) -> bool:
        return self.key_metadata.environment == KeyEnvironment.SANDBOX

    @property
    def is_live(self) -> bool:
        return self.key_metadata.environment == KeyEnvironment.LIVE

    @property
    def key_role(self) -> KeyRole:
        return self.key_metadata.role

    @property
    def _secrets(self) -> tuple[str, str]:
        return (self._api_key, self._api_secret)

    def _require_payment_key(self, operation: str) -> None:
        if self.key_metadata.role != KeyRole.PAYMENT:
            raise PaymosAuthError(
                f"{operation} requires a Payment API key (pk_live_* or pk_test_*), "
                f"not {self.key_metadata.masked_key}."
            )

    def _require_payout_key(self, operation: str) -> None:
        if self.key_metadata.role != KeyRole.PAYOUT:
            raise PaymosAuthError(
                f"{operation} requires a Payout API key (rk_live_* or rk_test_*), "
                f"not {self.key_metadata.masked_key}."
            )

    def _prepare_request(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, Any] | str | None,
        payload: Mapping[str, Any] | None,
        max_retries: int | None,
    ) -> tuple[str, str, str, str, bytes | None, bool, int]:
        if self._closed:
            raise PaymosError("PaymosClient is closed.")
        if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
            raise PaymosValidationError("HTTP method must be a non-empty ASCII alphabetic token.")
        upper_method = method.upper()

        try:
            clean_path = validate_api_path(path)
            query_str = canonicalize_query(query)
        except (TypeError, ValueError) as exc:
            raise PaymosValidationError(str(exc), secrets=self._secrets) from exc

        unsigned = False
        try:
            if is_unsigned_route(clean_path):
                if upper_method != "GET":
                    raise PaymosValidationError("GET /v1/time only supports HTTP GET.")
                unsigned = True
            else:
                validate_key_for_route(self.key_metadata, clean_path)
        except ValueError as exc:
            msg = str(exc)
            if (
                "require a" in msg
                or "requires a" in msg
                or "Payout key" in msg
                or "Payment key" in msg
                or "Sandbox routes" in msg
            ):
                raise PaymosAuthError(msg, secrets=self._secrets) from exc
            raise PaymosValidationError(msg, secrets=self._secrets) from exc

        if payload is None:
            body_bytes: bytes | None = None
        else:
            if not isinstance(payload, Mapping):
                raise PaymosValidationError("Request payload must be a JSON object mapping or None.")
            try:
                body_text = json.dumps(
                    payload,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                )
                body_bytes = body_text.encode("utf-8")
            except (TypeError, ValueError, UnicodeEncodeError) as exc:
                raise PaymosValidationError(
                    "Request payload could not be serialized to strict JSON.",
                    secrets=self._secrets,
                ) from exc

        target_path_query = f"{clean_path}{query_str}"
        parsed_target = urlsplit(f"{self.base_url}{target_path_query}")
        if (
            parsed_target.scheme != self._base_origin.scheme
            or parsed_target.netloc != self._base_origin.netloc
        ):
            raise PaymosConfigurationError(
                "Constructed request URL does not match configured origin."
            )

        retries = self.max_retries if max_retries is None else max_retries
        if isinstance(retries, bool) or not isinstance(retries, int) or retries < 0:
            raise PaymosValidationError("max_retries must be a non-negative integer.")

        return upper_method, clean_path, query_str, target_path_query, body_bytes, unsigned, retries

    def _build_attempt_headers(
        self,
        upper_method: str,
        clean_path: str,
        query_str: str,
        body_bytes: bytes | None,
        *,
        unsigned: bool,
    ) -> dict[str, str]:
        headers: dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        if body_bytes is not None:
            headers["Content-Type"] = "application/json"
        if not unsigned:
            ts = int(self._clock())
            signed = sign_request(
                self._api_key,
                self._api_secret,
                ts,
                upper_method,
                clean_path,
                query_str,
                body_bytes,
                base_url=self.base_url,
                allow_loopback_http=self.allow_loopback_http,
            )
            headers.update(signed.headers)
        return headers

    def _decode_success_body(self, response: _WireResponse, *, reject_floats: bool = False) -> Any:
        if not response.body or not response.body.strip():
            return {}
        try:
            return strict_json_loads(
                response.body,
                max_body_bytes=self.max_response_bytes,
                reject_floats=reject_floats,
            )
        except WebhookError as exc:
            if reject_floats:
                raise PaymosError(
                    "Paymos API returned invalid strict RFC 8259 JSON or disallowed raw floats."
                ) from exc
            raise PaymosError("Paymos API returned invalid strict RFC 8259 JSON.") from exc

    def request(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, Any] | str | None = None,
        payload: Mapping[str, Any] | None = None,
        max_retries: int | None = None,
        timeout_seconds: float | None = None,
        _reject_floats: bool = False,
    ) -> Any:
        """Execute a Paymos Merchant API v1 request with pinned-IP TLS 1.2+, deadline, and retry backoff."""
        upper_method, clean_path, query_str, target_path_query, body_bytes, unsigned, retries = (
            self._prepare_request(
                method,
                path,
                query=query,
                payload=payload,
                max_retries=max_retries,
            )
        )
        if timeout_seconds is None:
            effective_timeout = self.timeout_seconds
        else:
            if (
                isinstance(timeout_seconds, bool)
                or not isinstance(timeout_seconds, (int, float))
                or not math.isfinite(timeout_seconds)
                or timeout_seconds <= 0.0
            ):
                raise PaymosValidationError("timeout_seconds must be a positive finite number.")
            effective_timeout = float(timeout_seconds)

        overall_deadline = self._monotonic() + effective_timeout

        for attempt in range(retries + 1):
            remaining = overall_deadline - self._monotonic()
            if remaining <= 0.0:
                raise PaymosTimeoutError("Paymos API request exceeded monotonic wall-clock deadline.")

            try:
                attempt_headers = self._build_attempt_headers(
                    upper_method,
                    clean_path,
                    query_str,
                    body_bytes,
                    unsigned=unsigned,
                )
            except ValueError as exc:
                raise PaymosValidationError(str(exc), secrets=self._secrets) from exc

            try:
                response = _execute_stdlib_request(
                    scheme=self._scheme,
                    host=self._host,
                    port=self._port,
                    method=upper_method,
                    target_path_query=target_path_query,
                    headers=attempt_headers,
                    body=body_bytes,
                    ssl_context=self._ssl_context,
                    overall_deadline=overall_deadline,
                    max_response_bytes=self.max_response_bytes,
                    auto_decompress=self.auto_decompress,
                    monotonic=self._monotonic,
                    secrets=self._secrets,
                )
            except (PaymosRedirectError, PaymosResponseTooLargeError, PaymosConfigurationError):
                raise
            except (PaymosTimeoutError, http.client.HTTPException, OSError) as exc:
                if attempt < retries and _is_idempotent_method(upper_method):
                    rem_after = overall_deadline - self._monotonic()
                    delay = min(self.base_delay_seconds * (2**attempt), MAX_RETRY_DELAY_SECONDS)
                    if rem_after > 0.0 and delay < rem_after:
                        if delay > 0.0:
                            self._sleep(delay)
                        continue
                if isinstance(exc, PaymosTimeoutError):
                    raise
                raise PaymosError(
                    f"Paymos API transport failure: {type(exc).__name__}",
                    secrets=self._secrets,
                ) from exc

            if 300 <= response.status <= 399:
                raise PaymosRedirectError(
                    response.status,
                    headers=response.headers,
                    secrets=self._secrets,
                )

            should_retry = (
                response.status == 429 and _is_retryable_429_method(upper_method)
            ) or (500 <= response.status <= 599 and _is_idempotent_method(upper_method))

            if attempt < retries and should_retry:
                rem_after = overall_deadline - self._monotonic()
                retry_after = parse_retry_after_seconds(response.headers, now=self._clock())
                backoff = self.base_delay_seconds * (2**attempt)
                delay = min(max(backoff, retry_after or 0.0), MAX_RETRY_DELAY_SECONDS)
                if rem_after > 0.0 and delay < rem_after:
                    if delay > 0.0:
                        self._sleep(delay)
                    continue

            if not (200 <= response.status < 300):
                raise PaymosHttpError(
                    response.status,
                    response.body,
                    response.headers,
                    secrets=self._secrets,
                )

            return self._decode_success_body(response, reject_floats=_reject_floats)

        raise AssertionError("unreachable")  # pragma: no cover

    # -----------------------------------------------------------------------
    # System time (unsigned GET /v1/time)
    # -----------------------------------------------------------------------

    def get_server_time(self) -> dict[str, Any]:
        """Fetch Paymos server Unix time via unsigned ``GET /v1/time``."""
        result = self.request("GET", "/v1/time", _reject_floats=True)
        return _validate_server_time_payload(result)

    get_time = get_server_time

    # -----------------------------------------------------------------------
    # Invoices (Payment key pk_* ONLY)
    # -----------------------------------------------------------------------

    def get_invoice(self, invoice_id: str) -> dict[str, Any]:
        """Fetch an invoice via ``GET /v1/invoices/{id}`` (Payment key ``pk_*`` ONLY)."""
        self._require_payment_key("get_invoice")
        try:
            clean_id = validate_prefixed_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
        result = self.request(
            "GET",
            f"/v1/invoices/{encode_path_segment(clean_id)}",
            _reject_floats=True,
        )
        return _validate_invoice_response(
            result,
            expected_is_test=self.is_sandbox,
            expected_invoice_id=clean_id,
            require_checkout_url=False,
            endpoint_label="GET /v1/invoices/{id}",
        )

    def list_invoices(
        self,
        *,
        project_id: str | None = None,
        status: str | Sequence[str] | None = None,
        external_order_id: str | None = None,
        created_from: int | None = None,
        created_to: int | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        """List invoices via ``GET /v1/invoices`` (Unix seconds for ``created_from``/``created_to``)."""
        self._require_payment_key("list_invoices")
        filters = _build_invoice_list_filters(
            project_id=project_id,
            limit=limit,
            cursor=cursor,
            status=status,
            external_order_id=external_order_id,
            created_from=created_from,
            created_to=created_to,
        )
        result = self.request("GET", "/v1/invoices", query=filters, _reject_floats=True)
        if not isinstance(result, dict):
            raise PaymosError("GET /v1/invoices response must be a JSON object.")
        items = result.get("items")
        if items is not None:
            if not isinstance(items, list):
                raise PaymosError("GET /v1/invoices response 'items' must be a list.")
            for item in items:
                _validate_invoice_response(
                    item,
                    expected_is_test=self.is_sandbox,
                    require_checkout_url=False,
                    endpoint_label="GET /v1/invoices",
                )
        return result

    def iter_invoices(
        self,
        *,
        project_id: str | None = None,
        status: str | Sequence[str] | None = None,
        external_order_id: str | None = None,
        created_from: int | None = None,
        created_to: int | None = None,
        limit: int | None = 100,
        cursor: str | None = None,
        max_pages: int = DEFAULT_MAX_PAGES,
    ) -> Iterator[dict[str, Any]]:
        """Iterate across bounded cursor pages of ``GET /v1/invoices`` rejecting repeated cursors."""
        self._require_payment_key("iter_invoices")
        limit_pages = _validate_max_pages(max_pages)
        next_cur = cursor
        seen_cursors: set[str] = set()
        if isinstance(next_cur, str) and next_cur:
            seen_cursors.add(next_cur)

        for _ in range(limit_pages):
            page = self.list_invoices(
                project_id=project_id,
                status=status,
                external_order_id=external_order_id,
                created_from=created_from,
                created_to=created_to,
                limit=limit,
                cursor=next_cur,
            )
            items = page.get("items")
            if not isinstance(items, list):
                raise PaymosError("Paginated GET /v1/invoices response must contain an 'items' list.")
            for item in items:
                if not isinstance(item, dict):
                    raise PaymosError("Each item in GET /v1/invoices must be a JSON object.")
                yield item
            raw_next = page.get("next_cursor")
            if raw_next is None or raw_next == "":
                return
            if not isinstance(raw_next, str):
                raise PaymosError("Paginated GET /v1/invoices 'next_cursor' must be a string or null.")
            if raw_next in seen_cursors:
                raise PaymosError("Paymos API returned the same pagination cursor twice.")
            seen_cursors.add(raw_next)
            next_cur = raw_next

    # -----------------------------------------------------------------------
    # Payment Channels (Payment key pk_* ONLY; 11 networks, never NEAR/SUI)
    # -----------------------------------------------------------------------

    def get_payment_channel(self, channel_id: str) -> dict[str, Any]:
        """Fetch a Payment Channel via ``GET /v1/payment-channels/{id}`` (``pc_*``)."""
        self._require_payment_key("get_payment_channel")
        try:
            clean_id = validate_payment_channel_id(channel_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
        result = self.request("GET", f"/v1/payment-channels/{encode_path_segment(clean_id)}")
        return _validate_payment_channel_response(
            result,
            expected_is_test=self.is_sandbox,
            expected_channel_id=clean_id,
            endpoint_label="GET /v1/payment-channels/{id}",
        )

    def list_payment_channels(
        self,
        *,
        project_id: str | None = None,
        status: str | Sequence[str] | None = None,
        external_id: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """List Payment Channels via ``GET /v1/payment-channels``."""
        self._require_payment_key("list_payment_channels")
        filters = _build_payment_channel_list_filters(
            project_id=project_id,
            status=status,
            external_id=external_id,
            cursor=cursor,
            limit=limit,
        )
        result = self.request("GET", "/v1/payment-channels", query=filters)
        if not isinstance(result, dict):
            raise PaymosError("GET /v1/payment-channels response must be a JSON object.")
        _validate_payment_channel_numeric_fields(result, endpoint_label="GET /v1/payment-channels")
        items = result.get("items")
        if items is not None:
            if not isinstance(items, list):
                raise PaymosError("GET /v1/payment-channels response 'items' must be a list.")
            for item in items:
                _validate_payment_channel_response(
                    item,
                    expected_is_test=self.is_sandbox,
                    endpoint_label="GET /v1/payment-channels",
                )
        return result

    def iter_payment_channels(
        self,
        *,
        project_id: str | None = None,
        status: str | Sequence[str] | None = None,
        external_id: str | None = None,
        cursor: str | None = None,
        limit: int | None = 100,
        max_pages: int = DEFAULT_MAX_PAGES,
    ) -> Iterator[dict[str, Any]]:
        """Iterate across bounded cursor pages of ``GET /v1/payment-channels``."""
        self._require_payment_key("iter_payment_channels")
        limit_pages = _validate_max_pages(max_pages)
        next_cur = cursor
        seen_cursors: set[str] = set()
        if isinstance(next_cur, str) and next_cur:
            seen_cursors.add(next_cur)

        for _ in range(limit_pages):
            page = self.list_payment_channels(
                project_id=project_id,
                status=status,
                external_id=external_id,
                cursor=next_cur,
                limit=limit,
            )
            items = page.get("items")
            if not isinstance(items, list):
                raise PaymosError(
                    "Paginated GET /v1/payment-channels response must contain an 'items' list."
                )
            for item in items:
                if not isinstance(item, dict):
                    raise PaymosError("Each item in GET /v1/payment-channels must be a JSON object.")
                yield item
            raw_next = page.get("next_cursor")
            if raw_next is None or raw_next == "":
                return
            if not isinstance(raw_next, str):
                raise PaymosError(
                    "Paginated GET /v1/payment-channels 'next_cursor' must be a string or null."
                )
            if raw_next in seen_cursors:
                raise PaymosError("Paymos API returned the same pagination cursor twice.")
            seen_cursors.add(raw_next)
            next_cur = raw_next

    # -----------------------------------------------------------------------
    # Payment Channel Deposits Watermark Feed (Payment key pk_* ONLY)
    # -----------------------------------------------------------------------

    def get_payment_channel_deposit(self, deposit_id: str) -> dict[str, Any]:
        """Fetch a Payment Channel deposit via ``GET /v1/payment-channel-deposits/{id}`` (``pcd_*``)."""
        self._require_payment_key("get_payment_channel_deposit")
        try:
            clean_id = validate_payment_channel_deposit_id(deposit_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
        result = self.request(
            "GET",
            f"/v1/payment-channel-deposits/{encode_path_segment(clean_id)}",
        )
        return _validate_payment_channel_deposit_response(
            result,
            expected_is_test=self.is_sandbox,
            expected_deposit_id=clean_id,
            endpoint_label="GET /v1/payment-channel-deposits/{id}",
        )

    def list_payment_channel_deposits(
        self,
        *,
        project_id: str | None = None,
        payment_channel_id: str | None = None,
        confirmed_from: int | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """Poll confirmed Payment Channel deposits via ``GET /v1/payment-channel-deposits``."""
        self._require_payment_key("list_payment_channel_deposits")
        filters = _build_payment_channel_deposit_list_filters(
            project_id=project_id,
            payment_channel_id=payment_channel_id,
            confirmed_from=confirmed_from,
            cursor=cursor,
            limit=limit,
        )
        result = self.request("GET", "/v1/payment-channel-deposits", query=filters)
        if not isinstance(result, dict):
            raise PaymosError("GET /v1/payment-channel-deposits response must be a JSON object.")
        _validate_payment_channel_numeric_fields(
            result, endpoint_label="GET /v1/payment-channel-deposits"
        )
        items = result.get("items")
        if items is not None:
            if not isinstance(items, list):
                raise PaymosError(
                    "GET /v1/payment-channel-deposits response 'items' must be a list."
                )
            for item in items:
                _validate_payment_channel_deposit_response(
                    item,
                    expected_is_test=self.is_sandbox,
                    endpoint_label="GET /v1/payment-channel-deposits",
                )
        return result

    def fetch_deposit_feed_batch(
        self,
        *,
        project_id: str | None = None,
        payment_channel_id: str | None = None,
        confirmed_from: int | None = None,
        cursor: str | None = None,
        limit: int | None = 100,
        max_pages: int = DEFAULT_MAX_PAGES,
        stop_cursor: str | None = None,
        stop_deposit_id: str | None = None,
        max_rows: int | None = None,
    ) -> DepositFeedBatch:
        """Fetch a bounded watermark batch from ``GET /v1/payment-channel-deposits`` returning final cursor & blockage.

        Paymos's confirmed deposit feed ALWAYS returns a non-null watermark ``next_cursor``
        (even on empty or blocked pages), and ``confirmed_from`` is cryptographically bound
        into the cursor's filter fingerprint so it is forwarded on EVERY page. Pagination
        terminates cleanly when:
        - ``len(items) == 0``, OR
        - ``blocked is not None`` (preserving the held watermark below the blocked position), OR
        - ``len(items) < effective_limit`` (short tail page), OR
        - ``stop_deposit_id`` is collected (deterministic replay boundary independent of randomized cursor ciphertexts), OR
        - ``next_cursor`` is null/empty or equals ``stop_cursor``, OR
        - ``max_pages`` or ``max_rows`` is reached.
        """
        self._require_payment_key("fetch_deposit_feed_batch")
        limit_pages = _validate_max_pages(max_pages)
        if max_rows is not None and (
            isinstance(max_rows, bool) or not isinstance(max_rows, int) or max_rows <= 0
        ):
            raise PaymosValidationError("max_rows must be a positive integer or None.")
        clean_stop_id: str | None = None
        if stop_deposit_id is not None and stop_deposit_id != "":
            if not isinstance(stop_deposit_id, str):
                raise PaymosValidationError("stop_deposit_id must be a payment channel deposit id string.")
            try:
                clean_stop_id = validate_payment_channel_deposit_id(stop_deposit_id)
            except ValueError as exc:
                raise PaymosValidationError(str(exc)) from exc

        collected: list[dict[str, Any]] = []
        next_cur = cursor if (isinstance(cursor, str) and cursor) else None
        last_watermark: str | None = next_cur
        last_blocked: dict[str, Any] | None = None
        pages_fetched = 0
        seen_cursors: set[str] = set()
        if next_cur is not None:
            seen_cursors.add(next_cur)

        effective_base_limit = 100 if limit is None else limit

        for _ in range(limit_pages):
            if max_rows is not None:
                rem_rows = max_rows - len(collected)
                if rem_rows <= 0:
                    break
                page_limit = min(effective_base_limit, rem_rows)
            else:
                page_limit = effective_base_limit

            # Always forward confirmed_from on every page because Paymos binds it into the cursor fingerprint.
            page = self.list_payment_channel_deposits(
                project_id=project_id,
                payment_channel_id=payment_channel_id,
                confirmed_from=confirmed_from,
                cursor=next_cur,
                limit=page_limit,
            )
            pages_fetched += 1
            items = page.get("items")
            if not isinstance(items, list):
                raise PaymosError(
                    "Paginated GET /v1/payment-channel-deposits response must contain an 'items' list."
                )
            reached_stop_id = False
            for item in items:
                if not isinstance(item, dict):
                    raise PaymosError(
                        "Each item in GET /v1/payment-channel-deposits must be a JSON object."
                    )
                collected.append(item)
                if clean_stop_id is not None and item.get("id") == clean_stop_id:
                    reached_stop_id = True
                    break

            raw_blocked = page.get("blocked")
            if raw_blocked is not None:
                if not isinstance(raw_blocked, dict):
                    raise PaymosError(
                        "GET /v1/payment-channel-deposits 'blocked' field must be an object or null."
                    )
                last_blocked = dict(raw_blocked)

            raw_next = page.get("next_cursor")
            if raw_next is not None and raw_next != "":
                if not isinstance(raw_next, str):
                    raise PaymosError(
                        "Paginated GET /v1/payment-channel-deposits 'next_cursor' must be a string or null."
                    )
                last_watermark = raw_next

            # Clean watermark termination conditions:
            if reached_stop_id:
                break
            if max_rows is not None and len(collected) >= max_rows:
                break
            if len(items) == 0 or last_blocked is not None:
                break
            if len(items) < page_limit:
                break
            if raw_next is None or raw_next == "":
                break
            if stop_cursor is not None and raw_next == stop_cursor:
                break
            if raw_next in seen_cursors:
                raise PaymosError("Paymos API returned the same pagination cursor twice.")
            seen_cursors.add(raw_next)
            next_cur = raw_next

        return DepositFeedBatch(
            items=tuple(collected),
            next_cursor=last_watermark,
            blocked=last_blocked,
            pages_fetched=pages_fetched,
        )

    def iter_payment_channel_deposits(
        self,
        *,
        project_id: str | None = None,
        payment_channel_id: str | None = None,
        confirmed_from: int | None = None,
        cursor: str | None = None,
        limit: int | None = 100,
        max_pages: int = DEFAULT_MAX_PAGES,
        watermark_out: dict[str, Any] | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Iterate across Paymos's watermark deposit feed and optionally populate ``watermark_out``."""
        batch = self.fetch_deposit_feed_batch(
            project_id=project_id,
            payment_channel_id=payment_channel_id,
            confirmed_from=confirmed_from,
            cursor=cursor,
            limit=limit,
            max_pages=max_pages,
        )
        if watermark_out is not None:
            watermark_out["next_cursor"] = batch.next_cursor
            watermark_out["blocked"] = batch.blocked
            watermark_out["pages_fetched"] = batch.pages_fetched
        yield from batch.items

    # -----------------------------------------------------------------------
    # Refunds (Payment key pk_* ONLY)
    # -----------------------------------------------------------------------

    def get_refund(self, refund_id: str) -> dict[str, Any]:
        """Fetch a refund by ``wdr_*`` identifier via ``GET /v1/refunds/{id}`` (``pk_*`` ONLY)."""
        self._require_payment_key("get_refund")
        try:
            clean_id = validate_withdrawal_id(refund_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
        result = self.request(
            "GET",
            f"/v1/refunds/{encode_path_segment(clean_id)}",
            _reject_floats=True,
        )
        return _validate_refund_response(
            result,
            expected_is_test=self.is_sandbox,
            expected_refund_id=clean_id,
            endpoint_label="GET /v1/refunds/{id}",
        )

    def list_refunds(
        self,
        *,
        invoice_id: str | None = None,
        status: str | Sequence[str] | None = None,
        created_from: str | None = None,
        created_to: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """List refunds via ``GET /v1/refunds`` (RFC 3339 ``created_from``/``created_to``)."""
        self._require_payment_key("list_refunds")
        filters = _build_refund_list_filters(
            invoice_id=invoice_id,
            status=status,
            created_from=created_from,
            created_to=created_to,
            cursor=cursor,
            limit=limit,
        )
        result = self.request("GET", "/v1/refunds", query=filters, _reject_floats=True)
        if not isinstance(result, dict):
            raise PaymosError("GET /v1/refunds response must be a JSON object.")
        items = result.get("items")
        if items is not None:
            if not isinstance(items, list):
                raise PaymosError("GET /v1/refunds response 'items' must be a list.")
            for item in items:
                _validate_refund_response(
                    item,
                    expected_is_test=self.is_sandbox,
                    endpoint_label="GET /v1/refunds",
                )
        return result

    def iter_refunds(
        self,
        *,
        invoice_id: str | None = None,
        status: str | Sequence[str] | None = None,
        created_from: str | None = None,
        created_to: str | None = None,
        cursor: str | None = None,
        limit: int | None = 100,
        max_pages: int = DEFAULT_MAX_PAGES,
    ) -> Iterator[dict[str, Any]]:
        """Iterate across bounded cursor pages of ``GET /v1/refunds``."""
        self._require_payment_key("iter_refunds")
        limit_pages = _validate_max_pages(max_pages)
        next_cur = cursor
        seen_cursors: set[str] = set()
        if isinstance(next_cur, str) and next_cur:
            seen_cursors.add(next_cur)

        for _ in range(limit_pages):
            page = self.list_refunds(
                invoice_id=invoice_id,
                status=status,
                created_from=created_from,
                created_to=created_to,
                cursor=next_cur,
                limit=limit,
            )
            items = page.get("items")
            if not isinstance(items, list):
                raise PaymosError("Paginated GET /v1/refunds response must contain an 'items' list.")
            for item in items:
                if not isinstance(item, dict):
                    raise PaymosError("Each item in GET /v1/refunds must be a JSON object.")
                yield item
            raw_next = page.get("next_cursor")
            if raw_next is None or raw_next == "":
                return
            if not isinstance(raw_next, str):
                raise PaymosError("Paginated GET /v1/refunds 'next_cursor' must be a string or null.")
            if raw_next in seen_cursors:
                raise PaymosError("Paymos API returned the same pagination cursor twice.")
            seen_cursors.add(raw_next)
            next_cur = raw_next

    # -----------------------------------------------------------------------
    # Balances & Withdrawals (Payout key rk_* ONLY)
    # -----------------------------------------------------------------------

    def get_balances(self) -> list[dict[str, str]]:
        """Fetch unified merchant balances via ``GET /v1/balances`` (Payout key ``rk_*`` ONLY)."""
        self._require_payout_key("get_balances")
        result = self.request("GET", "/v1/balances", _reject_floats=True)
        return validate_balances_response(result)

    def get_withdrawal(self, withdrawal_id: str) -> dict[str, Any]:
        """Fetch a withdrawal via ``GET /v1/withdrawals/{id}`` (Payout key ``rk_*`` ONLY)."""
        self._require_payout_key("get_withdrawal")
        try:
            clean_id = validate_withdrawal_id(withdrawal_id)
        except ValueError as exc:
            raise PaymosValidationError(str(exc)) from exc
        result = self.request(
            "GET",
            f"/v1/withdrawals/{encode_path_segment(clean_id)}",
            _reject_floats=True,
        )
        return _validate_withdrawal_response(
            result,
            expected_is_test=self.is_sandbox,
            expected_withdrawal_id=clean_id,
            endpoint_label="GET /v1/withdrawals/{id}",
        )

    def list_withdrawals(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        status: str | Sequence[str] | None = None,
        external_order_id: str | None = None,
        created_from: int | None = None,
        created_to: int | None = None,
    ) -> dict[str, Any]:
        """List withdrawals via ``GET /v1/withdrawals`` (Payout key ``rk_*`` ONLY)."""
        self._require_payout_key("list_withdrawals")
        filters = _build_withdrawal_list_filters(
            limit=limit,
            cursor=cursor,
            status=status,
            external_order_id=external_order_id,
            created_from=created_from,
            created_to=created_to,
        )
        result = self.request("GET", "/v1/withdrawals", query=filters, _reject_floats=True)
        if not isinstance(result, dict):
            raise PaymosError("GET /v1/withdrawals response must be a JSON object.")
        items = result.get("items")
        if items is not None:
            if not isinstance(items, list):
                raise PaymosError("GET /v1/withdrawals response 'items' must be a list.")
            for item in items:
                _validate_withdrawal_response(
                    item,
                    expected_is_test=self.is_sandbox,
                    endpoint_label="GET /v1/withdrawals",
                )
        return result

    def iter_withdrawals(
        self,
        *,
        limit: int | None = 100,
        cursor: str | None = None,
        status: str | Sequence[str] | None = None,
        external_order_id: str | None = None,
        created_from: int | None = None,
        created_to: int | None = None,
        max_pages: int = DEFAULT_MAX_PAGES,
    ) -> Iterator[dict[str, Any]]:
        """Iterate across bounded cursor pages of ``GET /v1/withdrawals``."""
        self._require_payout_key("iter_withdrawals")
        limit_pages = _validate_max_pages(max_pages)
        next_cur = cursor
        seen_cursors: set[str] = set()
        if isinstance(next_cur, str) and next_cur:
            seen_cursors.add(next_cur)

        for _ in range(limit_pages):
            page = self.list_withdrawals(
                limit=limit,
                cursor=next_cur,
                status=status,
                external_order_id=external_order_id,
                created_from=created_from,
                created_to=created_to,
            )
            items = page.get("items")
            if not isinstance(items, list):
                raise PaymosError(
                    "Paginated GET /v1/withdrawals response must contain an 'items' list."
                )
            for item in items:
                if not isinstance(item, dict):
                    raise PaymosError("Each item in GET /v1/withdrawals must be a JSON object.")
                yield item
            raw_next = page.get("next_cursor")
            if raw_next is None or raw_next == "":
                return
            if not isinstance(raw_next, str):
                raise PaymosError(
                    "Paginated GET /v1/withdrawals 'next_cursor' must be a string or null."
                )
            if raw_next in seen_cursors:
                raise PaymosError("Paymos API returned the same pagination cursor twice.")
            seen_cursors.add(raw_next)
            next_cur = raw_next
