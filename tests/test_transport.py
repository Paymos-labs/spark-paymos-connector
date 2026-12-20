"""Zero-dependency stdlib HTTPS transport, pinned-IP, decompression bomb, retry, and watermark feed tests."""

from __future__ import annotations

from base64 import b64encode
import gzip
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit
import zlib

import pytest

from spark_paymos.transport import (
    PaymosAuthError,
    PaymosClient,
    PaymosConfigurationError,
    PaymosError,
    PaymosHttpError,
    PaymosRedirectError,
    PaymosResponseTooLargeError,
    PaymosTimeoutError,
    PaymosValidationError,
    _execute_stdlib_request,
    _validate_resolved_ip,
)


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


def _start_mock_server(handler_fn: Any) -> tuple[ThreadingHTTPServer, str]:
    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _dispatch(self, method: str) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else b""
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            status, resp_headers, resp_body = handler_fn(method, self.path, hdrs, body)
            self.send_response(status)
            has_cl = any(k.lower() == "content-length" for k in resp_headers)
            has_te = any(k.lower() == "transfer-encoding" for k in resp_headers)
            if not has_cl and not has_te:
                self.send_header("Content-Length", str(len(resp_body)))
            for k, v in resp_headers.items():
                if isinstance(v, list):
                    for item in v:
                        self.send_header(k, item)
                else:
                    self.send_header(k, v)
            self.end_headers()
            if resp_body:
                self.wfile.write(resp_body)

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


def test_pinned_ip_validation_rejects_private_and_loopback_on_https() -> None:
    _validate_resolved_ip("104.21.1.1", require_loopback=False)
    _validate_resolved_ip("2606:4700:3030::6815:101", require_loopback=False)
    for blocked in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "192.168.1.1", "203.0.113.10", "::1", "::ffff:127.0.0.1"):
        with pytest.raises(PaymosConfigurationError):
            _validate_resolved_ip(blocked, require_loopback=False)

    _validate_resolved_ip("127.0.0.1", require_loopback=True)
    _validate_resolved_ip("::1", require_loopback=True)
    with pytest.raises(PaymosConfigurationError):
        _validate_resolved_ip("104.21.1.1", require_loopback=True)


def test_full_read_and_watermark_operations_over_loopback() -> None:
    pay_key = "pk_test_spark_pay"
    payout_key = "rk_test_spark_payout"
    secret = "sk_test_spark_secret_demo"
    seen_cookies: list[str] = []

    def handler(method: str, target: str, hdrs: dict[str, str], body: bytes):
        if "cookie" in hdrs:
            seen_cookies.append(hdrs["cookie"])

        if method == "GET" and target == "/v1/time":
            assert "authorization" not in hdrs
            assert "x-request-timestamp" not in hdrs
            return (
                200,
                {"Content-Type": "application/json", "Set-Cookie": "sid=drop_me"},
                json.dumps({"server_time": 1_700_000_123}).encode(),
            )

        if target.startswith("/v1/balances") or target.startswith("/v1/withdrawals"):
            assert _verify_wire_hmac(
                method=method, target=target, headers=hdrs, body=body, api_key=payout_key, api_secret=secret
            )
            if target == "/v1/balances":
                return (
                    200,
                    {"Content-Type": "application/json"},
                    json.dumps(
                        [
                            {"currency": "USDT", "available": "125.50"},
                            {"currency": "XAUT", "available": "0.050000"},
                        ]
                    ).encode(),
                )
            if "cursor=w2" in target:
                return (
                    200,
                    {"Content-Type": "application/json"},
                    json.dumps(
                        {
                            "items": [
                                {
                                    "withdrawal_id": "wdr_2",
                                    "external_order_id": "po-2",
                                    "status": "completed",
                                    "is_final": True,
                                    "is_test": True,
                                    "amount": "10.00",
                                    "fee": "0.50",
                                    "currency": "USDT",
                                    "network": "TON",
                                    "destination_address": "UQDemo2",
                                    "created_at": 1_700_000_200,
                                }
                            ],
                            "next_cursor": None,
                        }
                    ).encode(),
                )
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "items": [
                            {
                                "withdrawal_id": "wdr_1",
                                "external_order_id": "po-1",
                                "status": "created",
                                "is_final": False,
                                "is_test": True,
                                "amount": "5.00",
                                "currency": "USDC",
                                "network": "SOL",
                                "destination_address": "SoDemo1",
                                "created_at": 1_700_000_100,
                            }
                        ],
                        "next_cursor": "w2",
                    }
                ).encode(),
            )

        assert _verify_wire_hmac(
            method=method, target=target, headers=hdrs, body=body, api_key=pay_key, api_secret=secret
        )

        if target.startswith("/v1/invoices"):
            if "cursor=p2" in target:
                return (
                    200,
                    {"Content-Type": "application/json"},
                    json.dumps(
                        {
                            "items": [
                                {
                                    "invoice_id": "inv_2",
                                    "project_id": "prj_1",
                                    "external_order_id": "ord-2",
                                    "status": "expired",
                                    "is_final": True,
                                    "is_test": True,
                                    "amount": "0.050000",
                                    "currency": "XAUT",
                                    "network": "ERC20",
                                    "created_at": 1_700_000_150,
                                    "paid_late_at": 1_700_000_900,
                                }
                            ],
                            "next_cursor": None,
                        }
                    ).encode(),
                )
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "items": [
                            {
                                "invoice_id": "inv_1",
                                "project_id": "prj_1",
                                "external_order_id": "ord-1",
                                "status": "paid",
                                "is_final": True,
                                "is_test": True,
                                "amount": "25.00",
                                "currency": "USDT",
                                "network": "TON",
                                "payment": {"chain_id": -239},
                                "created_at": 1_700_000_100,
                            }
                        ],
                        "next_cursor": "p2",
                    }
                ).encode(),
            )

        if target.startswith("/v1/payment-channels"):
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "items": [
                            {
                                "id": "pc_prov1",
                                "project_id": "prj_1",
                                "external_id": "cust-prov",
                                "status": "provisioning",
                                "is_accepting_payments": False,
                                "is_fully_provisioned": False,
                                "is_test": True,
                                "applied_fee_percent": 0.75,
                                "customer_fee_percent": 0,
                                "networks": [
                                    {"network": "TON", "chain_id": -239, "status": "provisioning", "tokens": [{"symbol": "USDT"}]}
                                ],
                                "created_at": 1_700_000_100,
                                "updated_at": 1_700_000_100,
                            }
                        ],
                        "next_cursor": None,
                    }
                ).encode(),
            )

        if target.startswith("/v1/payment-channel-deposits"):
            if "cursor=wm_blocked" in target:
                return (
                    200,
                    {"Content-Type": "application/json"},
                    json.dumps(
                        {
                            "items": [],
                            "next_cursor": "wm_blocked",
                            "blocked": {"deposit_id": "pcd_stuck", "reason": "booked_auth_missing"},
                        }
                    ).encode(),
                )
            if "cursor=wm_2" in target:
                return (
                    200,
                    {"Content-Type": "application/json"},
                    json.dumps({"items": [], "next_cursor": "wm_3"}).encode(),
                )
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "items": [
                            {
                                "id": "pcd_1",
                                "payment_channel_id": "pc_prov1",
                                "project_id": "prj_1",
                                "status": "confirmed",
                                "is_final": True,
                                "is_test": True,
                                "currency": "USDT",
                                "network": "TON",
                                "chain_id": -239,
                                "gross": "10.123456",
                                "fee": "0.101235",
                                "net": "10.022221",
                                "applied_fee_percent": 1.0,
                                "customer_fee_percent": 0,
                                "block_height": 9001,
                                "confirmed_at": 1_700_000_500,
                            }
                        ],
                        "next_cursor": "wm_2",
                    }
                ).encode(),
            )

        if target.startswith("/v1/refunds"):
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "items": [
                            {
                                "withdrawal_id": "wdr_ref1",
                                "invoice_id": "inv_1",
                                "project_id": "prj_1",
                                "mode": "full",
                                "type": "refund",
                                "external_order_id": "wgt_refund_allowed_1",
                                "status": "completed",
                                "is_final": True,
                                "is_test": True,
                                "amount": "1.123456789012345678",
                                "currency": "USDT",
                                "network": "ERC20",
                                "first_sender": "0xsender",
                                "created_at": 1_700_000_600,
                            }
                        ],
                        "next_cursor": None,
                    }
                ).encode(),
            )

        return 404, {"Content-Type": "application/json"}, b'{"status":404,"detail":"not found"}'

    server, base_url = _start_mock_server(handler)
    try:
        with PaymosClient(pay_key, secret, base_url=base_url, allow_loopback_http=True) as pay:
            assert secret not in repr(pay)
            assert pay.get_server_time()["server_time"] == 1_700_000_123

            invoices = list(pay.iter_invoices(created_from=1_700_000_000, created_to=1_700_001_000))
            assert [i["invoice_id"] for i in invoices] == ["inv_1", "inv_2"]
            assert invoices[1]["paid_late_at"] == 1_700_000_900

            channels = list(pay.iter_payment_channels())
            assert len(channels) == 1
            assert channels[0]["status"] == "provisioning"

            wm_out: dict[str, Any] = {}
            deposits = list(pay.iter_payment_channel_deposits(limit=10, watermark_out=wm_out))
            assert len(deposits) == 1
            assert deposits[0]["chain_id"] == -239
            assert wm_out["next_cursor"] == "wm_2"
            assert wm_out["blocked"] is None

            # Empty watermark feed advances cursor cleanly without infinite loop
            empty_batch = pay.fetch_deposit_feed_batch(cursor="wm_2", limit=10)
            assert empty_batch.items == ()
            assert empty_batch.next_cursor == "wm_3"
            assert empty_batch.pages_fetched == 1

            # Blocked watermark feed stops cleanly and exposes blocked metadata
            blocked_batch = pay.fetch_deposit_feed_batch(cursor="wm_blocked", limit=10)
            assert blocked_batch.items == ()
            assert blocked_batch.next_cursor == "wm_blocked"
            assert blocked_batch.blocked == {"deposit_id": "pcd_stuck", "reason": "booked_auth_missing"}

            refunds = list(
                pay.iter_refunds(
                    created_from="2026-01-01T00:00:00Z",
                    created_to="2026-01-02T00:00:00Z",
                )
            )
            assert len(refunds) == 1
            assert refunds[0]["external_order_id"] == "wgt_refund_allowed_1"
            assert refunds[0]["amount"] == "1.123456789012345678"

            # Payment key blocked on payout endpoints before network
            with pytest.raises(PaymosAuthError):
                pay.get_balances()
            with pytest.raises(PaymosAuthError):
                pay.list_withdrawals()

        with PaymosClient(payout_key, secret, base_url=base_url, allow_loopback_http=True) as payout:
            bals = payout.get_balances()
            assert bals == [
                {"currency": "USDT", "available": "125.50"},
                {"currency": "XAUT", "available": "0.050000"},
            ]
            wdrs = list(payout.iter_withdrawals())
            assert [w["withdrawal_id"] for w in wdrs] == ["wdr_1", "wdr_2"]

            with pytest.raises(PaymosAuthError):
                payout.list_invoices()

        assert seen_cookies == []
    finally:
        server.shutdown()
        server.server_close()


def test_redirects_size_cap_decompression_bomb_retries_and_validation() -> None:
    pay_key = "pk_test_sec"
    secret = "sk_test_sec_demo"
    attempts: list[str] = []
    fake_now = [1_700_000_000.0]

    def handler(method: str, target: str, hdrs: dict[str, str], body: bytes):
        if target == "/v1/invoices/inv_redirect":
            return 302, {"Location": "https://evil.example.com/steal"}, b"redirect body"
        if target == "/v1/invoices/inv_big":
            return 200, {"Content-Type": "application/json"}, b'{"data":"' + (b"a" * 5000) + b'"}'
        if target == "/v1/invoices/inv_bomb":
            bomb = gzip.compress(b'{"data":"' + (b"A" * 50_000) + b'"}')
            return 200, {"Content-Type": "application/json", "Content-Encoding": "gzip"}, bomb
        if target == "/v1/invoices/inv_raw_deflate":
            payload = json.dumps({"invoice_id": "inv_raw_deflate", "is_test": True, "status": "paid"}).encode()
            comp = zlib.compressobj(level=6, wbits=-zlib.MAX_WBITS)
            raw_def = comp.compress(payload) + comp.flush()
            return 200, {"Content-Type": "application/json", "Content-Encoding": "deflate"}, raw_def
        if target == "/v1/invoices/inv_retry":
            ts = hdrs.get("x-request-timestamp", "")
            attempts.append(ts)
            if len(attempts) == 1:
                return 429, {"Retry-After": "1", "Content-Type": "application/problem+json"}, b'{"status":429,"code":"rate_limit","detail":"slow down"}'
            if len(attempts) == 2:
                return 503, {"Content-Type": "application/problem+json"}, b'{"status":503,"code":"unavailable","detail":"try again"}'
            return 200, {"Content-Type": "application/json"}, json.dumps({"invoice_id": "inv_retry", "is_test": True, "status": "paid"}).encode()
        if target == "/v1/invoices/inv_slow":
            time.sleep(0.25)
            return 200, {"Content-Type": "application/json"}, b'{"invoice_id":"inv_slow","is_test":true}'
        if target == "/v1/invoices/inv_err":
            return 400, {"Content-Type": "application/problem+json"}, json.dumps(
                {"status": 400, "code": "validation_failed", "detail": f"bad {secret}"}
            ).encode()
        return 404, {}, b""

    server, base_url = _start_mock_server(handler)
    try:
        sleeps: list[float] = []

        def fake_clock() -> float:
            fake_now[0] += 1.0
            return fake_now[0]

        with PaymosClient(
            pay_key,
            secret,
            base_url=base_url,
            allow_loopback_http=True,
            max_response_bytes=1024,
            max_retries=2,
            base_delay_seconds=0.05,
            clock=fake_clock,
            sleep=sleeps.append,
        ) as client:
            with pytest.raises(PaymosRedirectError):
                client.get_invoice("inv_redirect")

            with pytest.raises(PaymosResponseTooLargeError):
                client.get_invoice("inv_big")

            with pytest.raises(PaymosResponseTooLargeError):
                client.get_invoice("inv_bomb")

            # Raw deflate fallback succeeds cleanly within cap
            inv_def = client.get_invoice("inv_raw_deflate")
            assert inv_def["invoice_id"] == "inv_raw_deflate"

            # 429 Retry-After + 503 retry each get fresh X-Request-Timestamp
            inv_ok = client.get_invoice("inv_retry")
            assert inv_ok["invoice_id"] == "inv_retry"
            assert len(attempts) == 3
            assert len(set(attempts)) == 3
            assert sleeps[0] == pytest.approx(1.0)

            # Error detail scrubs active secret
            with pytest.raises(PaymosHttpError) as err_info:
                client.get_invoice("inv_err")
            assert secret not in str(err_info.value)
            assert err_info.value.code == "validation_failed"

            # Strict filter validation
            with pytest.raises(PaymosValidationError):
                client.list_invoices(created_from=200, created_to=100)
            with pytest.raises(PaymosValidationError):
                client.list_invoices(created_to=253_402_300_800)
            with pytest.raises(PaymosValidationError):
                client.list_invoices(status=["paid", "paid"])

        # Wall-clock deadline timeout
        with PaymosClient(
            pay_key,
            secret,
            base_url=base_url,
            allow_loopback_http=True,
            timeout_seconds=0.05,
            max_retries=0,
        ) as fast_client:
            with pytest.raises((PaymosTimeoutError, PaymosError)):
                fast_client.get_invoice("inv_slow")
    finally:
        server.shutdown()
        server.server_close()


def test_round1_h6_explicit_cidr_denylist_and_embedded_ipv4_rejection() -> None:
    denied_https = (
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.0.0.1",
        "192.0.2.1",
        "192.88.99.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "::",
        "::1",
        "::ffff:104.21.1.1",
        "::ffff:192.88.99.1",
        "::ffff:0:104.21.1.1",
        "64:ff9b::6815:101",
        "64:ff9b:1::1",
        "100::1",
        "2001::1",
        "2001:2::1",
        "2001:db8::1",
        "2002:c058:6301::1",
        "2002:6815:0101::1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
    )
    for bad_ip in denied_https:
        with pytest.raises(PaymosConfigurationError, match="non-global"):
            _validate_resolved_ip(bad_ip, require_loopback=False)


def test_round1_h1_slowloris_header_and_body_trickle_abort_at_deadline() -> None:
    import socket

    def _start_raw_tcp_trickle(mode: str) -> tuple[socket.socket, int, threading.Event]:
        stop_ev = threading.Event()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        srv.settimeout(0.2)
        port = srv.getsockname()[1]

        def _serve() -> None:
            while not stop_ev.is_set():
                try:
                    conn, _ = srv.accept()
                except OSError:
                    continue
                try:
                    conn.settimeout(0.5)
                    try:
                        conn.recv(4096)
                    except OSError:
                        pass
                    if mode == "header":
                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n")
                        for i in range(40):
                            if stop_ev.is_set():
                                break
                            conn.sendall(f"X-Slow-{i}: ".encode() + b"a\r\n")
                            time.sleep(0.08)
                        conn.sendall(b"\r\n{}")
                    else:
                        payload = b'{"server_time":1700000123}' + (b" " * 40)
                        conn.sendall(
                            f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(payload)}\r\n\r\n".encode()
                        )
                        for b in payload:
                            if stop_ev.is_set():
                                break
                            conn.sendall(bytes([b]))
                            time.sleep(0.08)
                except OSError:
                    pass
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass

        threading.Thread(target=_serve, daemon=True).start()
        return srv, port, stop_ev

    for mode in ("header", "body"):
        srv, port, stop_ev = _start_raw_tcp_trickle(mode)
        try:
            with PaymosClient(
                "pk_test_slow",
                "sk_test_slow_sec",
                base_url=f"http://127.0.0.1:{port}",
                allow_loopback_http=True,
                timeout_seconds=0.4,
                max_retries=0,
            ) as client:
                t0 = time.monotonic()
                with pytest.raises(PaymosTimeoutError):
                    client.get_server_time()
                elapsed = time.monotonic() - t0
                assert elapsed < 1.2, f"Slowloris {mode}-trickle exceeded deadline: {elapsed:.2f}s"
        finally:
            stop_ev.set()
            srv.close()


def test_round1_c1_c2_confirmed_from_forwarded_every_page_and_stop_deposit_id() -> None:
    pay_key = "pk_test_cf_pages"
    secret = "sk_test_cf_pages_sec"
    seen_confirmed_from: list[str | None] = []
    nonce = [0]

    def handler(method: str, target: str, hdrs: dict[str, str], body: bytes):
        parsed = urlsplit(target)
        qs = parse_qs(parsed.query)
        cf_vals = qs.get("confirmed_from")
        seen_confirmed_from.append(cf_vals[0] if cf_vals else None)
        if cf_vals != ["1700000000"]:
            return (
                400,
                {"Content-Type": "application/problem+json"},
                b'{"status":400,"code":"invalid_cursor","detail":"confirmed_from fingerprint mismatch"}',
            )
        nonce[0] += 1
        cur = qs.get("cursor", [""])[0]
        if cur == "":
            item_id = "pcd_page1"
            next_c = f"enc_p1_{nonce[0]}"
        elif cur.startswith("enc_p1_"):
            item_id = "pcd_page2"
            next_c = f"enc_p2_{nonce[0]}"
        else:
            item_id = "pcd_page3"
            next_c = f"enc_p3_{nonce[0]}"
        return (
            200,
            {"Content-Type": "application/json"},
            json.dumps(
                {
                    "items": [
                        {
                            "id": item_id,
                            "payment_channel_id": "pc_cf1",
                            "status": "confirmed",
                            "is_test": True,
                            "currency": "USDT",
                            "network": "TON",
                            "chain_id": -239,
                            "gross": "10.00",
                            "fee": "0.10",
                            "net": "9.90",
                        }
                    ],
                    "next_cursor": next_c,
                }
            ).encode(),
        )

    server, base_url = _start_mock_server(handler)
    try:
        with PaymosClient(pay_key, secret, base_url=base_url, allow_loopback_http=True) as client:
            batch = client.fetch_deposit_feed_batch(
                confirmed_from=1_700_000_000,
                limit=1,
                max_pages=5,
                stop_deposit_id="pcd_page2",
            )
            assert [it["id"] for it in batch.items] == ["pcd_page1", "pcd_page2"]
            assert batch.pages_fetched == 2
            assert seen_confirmed_from == ["1700000000", "1700000000"]
    finally:
        server.shutdown()
        server.server_close()


def test_round1_h3_h4_mandatory_ids_and_paid_late_after_expires_at() -> None:
    pay_key = "pk_test_h34"
    payout_key = "rk_test_h34"
    secret = "sk_test_h34_sec"

    def handler(method: str, target: str, hdrs: dict[str, str], body: bytes):
        if target.startswith("/v1/payment-channels"):
            return 200, {"Content-Type": "application/json"}, b'{"items":[{"is_test":true,"status":"active"}]}'
        if target.startswith("/v1/payment-channel-deposits"):
            return 200, {"Content-Type": "application/json"}, b'{"items":[{"is_test":true,"status":"confirmed"}],"next_cursor":"wm_1"}'
        if target.startswith("/v1/refunds"):
            return 200, {"Content-Type": "application/json"}, b'{"items":[{"is_test":true,"status":"completed"}]}'
        if target.startswith("/v1/withdrawals"):
            return 200, {"Content-Type": "application/json"}, b'{"items":[{"is_test":true,"status":"completed"}]}'
        if target == "/v1/invoices/inv_bad_late":
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "invoice_id": "inv_bad_late",
                        "is_test": True,
                        "status": "expired",
                        "expires_at": 1_700_000_500,
                        "paid_late_at": 1_700_000_400,
                    }
                ).encode(),
            )
        return 404, {}, b""

    server, base_url = _start_mock_server(handler)
    try:
        with PaymosClient(pay_key, secret, base_url=base_url, allow_loopback_http=True) as pay:
            with pytest.raises(PaymosError, match="payment channel id"):
                pay.list_payment_channels()
            with pytest.raises(PaymosError, match="payment channel deposit id"):
                pay.list_payment_channel_deposits()
            with pytest.raises(PaymosError, match="withdrawal_id"):
                pay.list_refunds()
            with pytest.raises(PaymosError, match="expires_at"):
                pay.get_invoice("inv_bad_late")
        with PaymosClient(payout_key, secret, base_url=base_url, allow_loopback_http=True) as payout:
            with pytest.raises(PaymosError, match="withdrawal_id"):
                payout.list_withdrawals()
    finally:
        server.shutdown()
        server.server_close()


def test_round2_critical1_http11_connection_close_split_packet_24kb() -> None:
    """HTTP/1.1 Connection: close with headers flushed separately from a 24 KiB split body must never raise EBADF."""
    import socket

    payload_obj = {
        "items": [
            {
                "invoice_id": f"inv_cc_{i}",
                "project_id": "prj_cc1",
                "status": "paid",
                "is_test": True,
                "amount": "10.00",
                "currency": "USDT",
                "network": "TON",
                "chain_id": -239,
                "external_order_id": f"order-{i}-" + ("x" * 120),
            }
            for i in range(95)
        ],
        "next_cursor": None,
    }
    body_bytes = json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")
    assert len(body_bytes) > 24_000

    stop_ev = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    srv.settimeout(0.2)
    port = srv.getsockname()[1]

    def _serve() -> None:
        while not stop_ev.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            try:
                conn.settimeout(2.0)
                conn.recv(4096)
                hdr = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Connection: close\r\n"
                    + f"Content-Length: {len(body_bytes)}\r\n\r\n".encode("ascii")
                )
                conn.sendall(hdr)
                time.sleep(0.02)
                step = len(body_bytes) // 4
                for idx in range(0, len(body_bytes), step):
                    conn.sendall(body_bytes[idx : idx + step])
                    time.sleep(0.01)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    try:
        with PaymosClient(
            "pk_test_cc1",
            "sk_test_cc1_sec",
            base_url=f"http://127.0.0.1:{port}",
            allow_loopback_http=True,
            timeout_seconds=5.0,
            max_retries=0,
        ) as client:
            res = client.list_invoices()
            assert len(res["items"]) == 95
            assert res["items"][0]["invoice_id"] == "inv_cc_0"
            assert res["items"][-1]["invoice_id"] == "inv_cc_94"
    finally:
        stop_ev.set()
        srv.close()
        t.join(timeout=2.0)


def test_round2_critical1_tls_sslsocket_connection_close_24kb(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real loopback TLS (ssl.SSLSocket) + Connection: close + 24 KiB split body must stream cleanly."""
    import shutil
    import socket
    import ssl
    import subprocess

    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        pytest.skip("openssl CLI not available on PATH")

    cert_file = tmp_path / "cert.pem"
    key_file = tmp_path / "key.pem"
    subprocess.run(
        [
            openssl_bin,
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(key_file),
            "-out",
            str(cert_file),
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )

    body_bytes = json.dumps({"server_time": 1_700_000_123, "pad": "Z" * 24_576}).encode("utf-8")
    assert len(body_bytes) > 24_576

    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))

    cli_ctx = ssl.create_default_context(cafile=str(cert_file))
    cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    stop_ev = threading.Event()
    raw_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    raw_srv.bind(("127.0.0.1", 0))
    raw_srv.listen(4)
    raw_srv.settimeout(0.2)
    port = raw_srv.getsockname()[1]

    def _serve_tls() -> None:
        while not stop_ev.is_set():
            try:
                raw_conn, _ = raw_srv.accept()
            except OSError:
                continue
            tls_conn = None
            try:
                raw_conn.settimeout(2.0)
                tls_conn = srv_ctx.wrap_socket(raw_conn, server_side=True)
                tls_conn.recv(4096)
                hdr = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Connection: close\r\n"
                    + f"Content-Length: {len(body_bytes)}\r\n\r\n".encode("ascii")
                )
                tls_conn.sendall(hdr)
                time.sleep(0.02)
                step = len(body_bytes) // 4
                for idx in range(0, len(body_bytes), step):
                    tls_conn.sendall(body_bytes[idx : idx + step])
                    time.sleep(0.01)
            except OSError:
                pass
            finally:
                if tls_conn is not None:
                    try:
                        tls_conn.close()
                    except OSError:
                        pass
                try:
                    raw_conn.close()
                except OSError:
                    pass

    t = threading.Thread(target=_serve_tls, daemon=True)
    t.start()
    try:
        # Allow loopback IP solely for this local TLS test harness
        monkeypatch.setattr("spark_paymos.transport._validate_resolved_ip", lambda _ip, **_kw: None)
        wire = _execute_stdlib_request(
            scheme="https",
            host="127.0.0.1",
            port=port,
            method="GET",
            target_path_query="/v1/time",
            headers={"Accept": "application/json"},
            body=None,
            ssl_context=cli_ctx,
            overall_deadline=time.monotonic() + 5.0,
            max_response_bytes=1_048_576,
            auto_decompress=True,
            monotonic=time.monotonic,
        )
        assert wire.status == 200
        parsed = json.loads(wire.body)
        assert parsed["server_time"] == 1_700_000_123
        assert len(parsed["pad"]) == 24_576
    finally:
        stop_ev.set()
        raw_srv.close()
        t.join(timeout=2.0)
