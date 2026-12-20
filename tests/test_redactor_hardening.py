"""Hardened O(N) redactor tests and linear-time benchmarks (Waves 53 & 54)."""

from __future__ import annotations

import time
import tracemalloc

import pytest

from spark_paymos import redactor
from spark_paymos.redactor import (
    REDACTED,
    contains_anchored_secret_prefix,
    mask_key,
    redact_and_truncate,
    redact_secrets,
    sanitize_for_display,
    scrub_control_chars,
    validate_api_secret,
    validate_credential_pair,
)


def test_wave53_json_v1_fast_path_and_quoted_whitespace() -> None:
    raw_json = '{"v1":"8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"}'
    red_json = redact_secrets(raw_json)
    assert "8f62822925c2d12a" not in red_json
    assert red_json == f'{{"v1":"{REDACTED}"}}'
    assert sanitize_for_display(raw_json) == red_json

    ws_v1 = 'v1= "   0123456789abcdef"'
    red_ws = redact_secrets(ws_v1)
    assert "0123456789abcdef" not in red_ws
    assert REDACTED in red_ws
    assert sanitize_for_display(ws_v1) == red_ws


@pytest.mark.parametrize(
    ("label", "payload", "forbidden"),
    [
        ("csi_skK", "\x1b[s\x1b[k\x1b[K_test_SECRET99", "SECRET99"),
        ("csi_skm", "\x1b[s\x1b[k\x1b[m_test_SECRET99", "SECRET99"),
        ("csi_skJ", "\x1b[s\x1b[k\x1b[J_test_SECRET99", "SECRET99"),
        ("c1_skK", "\x9bs\x9bk\x9bK_test_SECRET99", "SECRET99"),
        ("csi_1skm", "\x1b[1sk\x1b[m_test_SECRET99", "SECRET99"),
        ("esc2_skM", "\x1bs\x1bk\x1bM_test_SECRET99", "SECRET99"),
        ("hmac_AB", "HMAC-SH\x1b[A\x1b[B256 mykey:SIG123456", "SIG123456"),
        ("v1_csi_hex", "v1=012345678\x1b[0123456789a\x1b[Kbcdef", "0123456789a"),
        ("v1_dcs", "v\x1bP1\x1b\\ =0123456789abcdef0123456789abcdef", "0123456789abcdef"),
    ],
)
def test_wave53_multi_csi_erase_cursor_and_esc2_bypasses(
    label: str,
    payload: str,
    forbidden: str,
) -> None:
    red = redact_secrets(payload)
    disp = sanitize_for_display(payload)
    assert forbidden not in red and REDACTED in red, f"{label} redact leak: {red!r}"
    assert redact_secrets(red) == red
    assert forbidden not in disp and REDACTED in disp, f"{label} sanitize leak: {disp!r}"
    assert sanitize_for_display(disp) == disp


def test_wave53_zero_false_positives_on_benign_sgr_and_mask_key() -> None:
    sgr_secret = "\x1b[31msk_test_SECRET99\x1b[0m done"
    assert redact_secrets(sgr_secret) == f"\x1b[31m{REDACTED}\x1b[0m done"
    assert sanitize_for_display(sgr_secret) == f"{REDACTED} done"

    sgr_hello = "\x1b[31mHello World\x1b[0m"
    assert redact_secrets(sgr_hello) == sgr_hello
    assert sanitize_for_display(sgr_hello) == "Hello World"

    short_v1_sgr = "v1=0123456789abcde\x1b[0m"
    assert redact_secrets(short_v1_sgr) == short_v1_sgr
    assert sanitize_for_display(short_v1_sgr) == "v1=0123456789abcde"

    challenge = 'WWW-Authenticate: Basic realm="Paymos"'
    assert redact_secrets(challenge) == challenge

    assert mask_key("supersecret1234") == "****"
    assert mask_key("pk_test_demo123") == "pk_test_****"
    assert mask_key("rk_test_demo123") == "rk_test_****"
    assert mask_key("") == "(not configured)"
    assert mask_key("pk_test_\n") == "(invalid)"


def test_api_secret_canon_sk_only_never_rs_or_wgt() -> None:
    validate_api_secret("sk_test_demo")
    validate_api_secret("sk_live_demo")
    meta_pay = validate_credential_pair("pk_test_demo", "sk_test_demo")
    meta_payout = validate_credential_pair("rk_test_demo", "sk_test_demo")
    assert meta_pay.role.value == "payment"
    assert meta_payout.role.value == "payout"

    for invalid_secret in ("rs_live_demo", "rs_test_demo", "wgt_demo", "whsec_demo", "pk_test_demo"):
        with pytest.raises(ValueError):
            validate_api_secret(invalid_secret)

    with pytest.raises(ValueError):
        validate_credential_pair("pk_live_demo", "sk_test_demo")
    with pytest.raises(ValueError):
        validate_credential_pair("rk_test_demo", "sk_live_demo")


def test_utf8_safe_scrubbing_and_anchored_prefixes() -> None:
    sample = "Übung Straße 😀 Привет 支付 order=42"
    assert scrub_control_chars(sample) == sample
    assert sanitize_for_display(sample) == sample

    for bad in ("pk_", "rk_", "sk_", "rs_", "whsec_", "wgt_", "inv-pk_", "foo/sk_", "PK_"):
        assert contains_anchored_secret_prefix(bad) is True
    for good in ("inv_orders_live_1", "orders_live_1", "task_live_1", "inv_desk_live_1", "pk"):
        assert contains_anchored_secret_prefix(good) is False

    truncated = redact_and_truncate("key=pk_test_SECRET123456 tail", 16)
    assert len(truncated) <= 16
    assert "SECRET" not in truncated
    assert "[REDAC" not in truncated


def test_depth_bombs_post_strip_splices_and_view_cap_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for bomb in (
        "%252525%2525251b[0m25252561",
        "%252525252525\x1b[0m25252525252561",
        "%2525252525252561",
    ):
        assert redact_secrets(bomb) == REDACTED
        assert sanitize_for_display(bomb) == REDACTED

    tail = "_".join(("k", "test", "REALSECRET999"))
    spliced = f"s\x1b[31m%1\x1b[31mb[31m{tail}"
    assert "REALSECRET999" not in redact_secrets(spliced)
    assert "REALSECRET999" not in sanitize_for_display(spliced)

    monkeypatch.setattr(redactor, "MAX_TOTAL_VIEWS", 3)
    cap_payload = "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1 sk_test_CAP99"
    assert redact_secrets(cap_payload) == REDACTED


@pytest.mark.parametrize(
    ("label", "payload"),
    [
        ("r3_bws_both_spaces", 'Authorization: Basic realm = "SECRETTOKEN99"'),
        ("r3_bws_before_eq", 'Authorization: Basic realm ="SECRETTOKEN99"'),
        ("r3_bws_after_eq", 'Authorization: Basic realm= "SECRETTOKEN99"'),
        ("r3_bws_tabs", 'Authorization: Basic\trealm\t=\t"SECRETTOKEN99"'),
        ("r3_bws_unquoted", "Authorization: Basic realm = SECRETTOKEN99"),
        ("r3_bws_short_id", 'Authorization: Basic id = "SECRETTOKEN99"'),
        ("r3_bws_bearer", "Authorization: " + 'Bearer realm = "SECRETTOKEN99"'),
        ("r3_bws_proxy_auth", 'Proxy-Authorization: Basic realm = "SECRETTOKEN99"'),
        ("r3_bws_json_auth", '{"Authorization":"Basic realm = \\"SECRETTOKEN99\\""}'),
        ("r3_bws_ansi_after_auth", 'Authorization:\x1b[31m Basic realm = "SECRETTOKEN99"'),
        ("r3_bws_ansi_inside_auth", 'Authoriz\x1b[31mation: Basic realm = "SECRETTOKEN99"'),
        ("r5_auth_csi0_basic_realm", 'Authorization: \x1b[0Basic realm="SECRETTOKEN99"'),
        ("r5_csi0_auth_basic_realm", '\x1b[0Authorization: Basic realm="SECRETTOKEN99"'),
        ("r5_csi0_proxy_auth", '\x1b[0Proxy-Authorization: Basic realm="SECRETTOKEN99"'),
    ],
)
def test_rfc9110_bws_and_csi_auth_header_bypasses(label: str, payload: str) -> None:
    red = redact_secrets(payload)
    disp = sanitize_for_display(payload)
    assert "SECRETTOKEN99" not in red and REDACTED in red, f"{label} redact leak: {red!r}"
    assert redact_secrets(red) == red
    assert "SECRETTOKEN99" not in disp and REDACTED in disp, f"{label} sanitize leak: {disp!r}"
    assert sanitize_for_display(disp) == disp


@pytest.mark.parametrize(
    ("label", "payload"),
    [
        ("vt_esc_nul_csi", "s\x1b\x00[31mk_test_SECRET99"),
        ("vt_esc_del_csi", "s\x1b\x7f[31mk_test_SECRET99"),
        ("vt_csi_nul_param", "s\x1b[31\x00mk_test_SECRET99"),
        ("vt_csi_del_param", "s\x1b[31\x7fmk_test_SECRET99"),
        ("vt_esc_bel_csi", "s\x1b\x07[31mk_test_SECRET99"),
        ("vt_c1_csi_nul", "s\x9b31\x00mk_test_SECRET99"),
        ("nested_csi_after_esc", "s\x1b\x1b[0m[31mk_test_SECRET99"),
        ("nested_csi_inside_csi", "s\x1b[\x1b[0m31mk_test_SECRET99"),
        ("nested_csi_mid_params", "s\x1b[31\x1b[0mmk_test_SECRET99"),
        ("nested_c1_inside_csi", "s\x1b[\x9b0m31mk_test_SECRET99"),
        ("nested_osc_after_esc", "s\x1b\x1b]0;x\x07[31mk_test_SECRET99"),
        ("vt_esc_nul_osc", "s\x1b\x00]0;title\x07k_test_SECRET99"),
        ("vt_double_nested_csi", "s\x1b[\x1b[\x1b[0m0m31mk_test_SECRET99"),
    ],
)
def test_vt500_c0_del_and_nested_csi_refusion_bypasses(label: str, payload: str) -> None:
    red = redact_secrets(payload)
    disp = sanitize_for_display(payload)
    assert "SECRET99" not in red and REDACTED in red, f"{label} redact leak: {red!r}"
    assert redact_secrets(red) == red
    assert "SECRET99" not in disp and REDACTED in disp, f"{label} sanitize leak: {disp!r}"
    assert sanitize_for_display(disp) == disp


@pytest.mark.parametrize(
    ("label", "payload", "must_preserve"),
    [
        ("auth_escaped_dq", 'Authorization: Basic realm="foo\\"SECRET99"', None),
        ("auth_escaped_sq", "Authorization: Basic realm='foo\\'SECRET99'", None),
        ("auth_basic_comma_params", 'Authorization: Basic realm="ok", token="SECRET99"', None),
        ("auth_bearer_comma_params", "Authorization: " + 'Bearer error="x", token="SECRET99"', None),
        ("json_auth_comma_params", '{"Authorization":"Basic realm=\\"ok\\", token=\\"SECRET99\\""}', None),
        (
            "json_auth_comma_keeps_sibling",
            '{"Authorization":"Basic realm=\\"ok\\", token=\\"SECRET99\\"", "keep":"yes"}',
            '"keep":"yes"',
        ),
        ("auth_obs_fold_cr_after_eq", "Authorization: " + 'Bearer realm=\r"SECRET99"', None),
        ("auth_obs_fold_lf_after_eq", 'Authorization: Basic realm=\n"SECRET99"', None),
        ("auth_obs_fold_cr_before_eq", 'Authorization: Basic realm\r="SECRET99"', None),
        ("auth_obs_fold_crlf_sp", "Authorization: " + 'Bearer realm=\r\n "SECRET99"', None),
        ("auth_empty_first_param", 'Authorization: Basic realm="", token="SECRET99"', None),
        ("auth_unquoted_first_param", 'Authorization: Basic realm=ok, token="SECRET99"', None),
        (
            "proxy_auth_comma_params",
            "Proxy-Authorization: " + 'Bearer error="x", token="SECRET99"',
            None,
        ),
        (
            "auth_comma_preserves_next_header",
            'Authorization: Basic realm="a", token="foo\\"SECRET99"\r\nX-Next: keep',
            "X-Next: keep",
        ),
    ],
)
def test_authorization_header_escaped_quotes_comma_params_and_obs_fold(
    label: str,
    payload: str,
    must_preserve: str | None,
) -> None:
    red = redact_secrets(payload)
    disp = sanitize_for_display(payload)
    assert "SECRET99" not in red and REDACTED in red, f"{label} redact leak: {red!r}"
    assert redact_secrets(red) == red
    assert "SECRET99" not in disp and REDACTED in disp, f"{label} sanitize leak: {disp!r}"
    assert sanitize_for_display(disp) == disp
    if must_preserve is not None:
        assert must_preserve in red, f"{label} over-redacted {must_preserve!r}: {red!r}"

    for challenge in (
        'WWW-Authenticate: Basic realm="ok", charset="UTF-8"',
        'WWW-Authenticate: Basic realm = "Paymos"',
        'Proxy-Authenticate: Basic realm="corp"',
        "pk_test_\x1b[K****",
    ):
        assert redact_secrets(challenge) == challenge


def test_linear_time_1mb_redactor_benchmarks() -> None:
    unit_csi_vt = "\x1b[31m\x1b]0;t\x07\x1bPfoo\x1b\\\x1bXbar\x1b\\\x1b_baz\x1b\\\x0b"
    active = ("sk_test_active_secret_99",)
    assert redact_secrets(unit_csi_vt + "ok", active) == unit_csi_vt + "ok"

    for name, payload in (
        ("vt_flood_1mb", "\x1b\x00[31m" * 170_000),
        ("nested_flood_1mb", "\x1b\x1b[0m[31m" * 100_000),
        ("plain_1mb_clean", "invoice_id=inv_123 amount=10.50 currency=USDT\n" * 22_000),
    ):
        redact_secrets(payload)
        best_ms = float("inf")
        for _ in range(3):
            t0 = time.perf_counter()
            redact_secrets(payload)
            elapsed = (time.perf_counter() - t0) * 1000.0
            if elapsed < best_ms:
                best_ms = elapsed
        assert best_ms < 100.0, f"{name} min-of-3 took {best_ms:.2f}ms (budget 100ms)"

    flood_1mb = "%252525252561" + ((unit_csi_vt + "Bearer Basic v1 pk_ ") * 18_500)
    tracemalloc.start()
    t0 = time.perf_counter()
    res = redact_secrets(flood_1mb, active)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert res == REDACTED
    assert elapsed_ms < 250.0, f"1MB flood took {elapsed_ms:.1f}ms"
    assert peak_bytes < 25 * 1024 * 1024, f"1MB flood peak {peak_bytes / 1e6:.2f}MB"


@pytest.mark.parametrize(
    ("label", "payload", "must_preserve"),
    [
        ("c3_q_hdr_basic", 'Authorization: "Basic" id="SECRET99"', None),
        ("c3_q_hdr_basic_realm", 'Authorization: "Basic" realm="SECRET99"', None),
        ("c3_q_bare_basic", '"Basic" id="SECRET99"', None),
        ("c3_q_bare_basic_realm", '"Basic" realm="SECRET99"', None),
        ("c3_q_esc_basic", r'\"Basic" SECRET99', None),
        ("c3_q_json_basic", '{"Authorization":"\\"Basic\\" id=\\"SECRET99\\""}', None),
        ("c3_q_single_basic", "Authorization: 'Basic' id=\"SECRET99\"", None),
        ("c3_q_hdr_bearer", "Authorization: " + '"Bearer" SECRET99', None),
        ("c3_q_bare_bearer", '"Bearer" SECRET99', None),
        ("c3_meq_2", 'Authorization: Basic token=="SECRET99"', None),
        ("c3_meq_3", 'Authorization: Basic token==="SECRET99"', None),
        ("c3_meq_sp", 'Authorization: Basic realm= ="SECRET99"', None),
        ("c3_meq_realm_2", 'Authorization: Basic realm=="ok", token="SECRET99"', None),
        ("c3_meq_tok_2", 'Authorization: Basic realm="ok", token=="SECRET99"', None),
        ("c3_meq_tok_sp", 'Authorization: Basic realm="ok", token= ="SECRET99"', None),
        (
            "c3_of_crlf_sp",
            'Authorization: Basic realm="ok",\r\n token="SECRET99"\r\nX-Public: KEEP_PUBLIC_VAL',
            "KEEP_PUBLIC_VAL",
        ),
        (
            "c3_of_crlf_tab",
            'Authorization: Basic realm="ok",\r\n\ttoken="SECRET99"\r\nX-Public: KEEP_PUBLIC_VAL',
            "KEEP_PUBLIC_VAL",
        ),
        (
            "c3_of_lf_sp",
            'Authorization: Basic realm="ok",\n token="SECRET99"\nX-Public: KEEP_PUBLIC_VAL',
            "KEEP_PUBLIC_VAL",
        ),
        (
            "c3_of_crlf_before_comma",
            'Authorization: Basic realm="ok"\r\n , token="SECRET99"\r\nX-Public: KEEP_PUBLIC_VAL',
            "KEEP_PUBLIC_VAL",
        ),
        (
            "c3_of_after_colon",
            'Authorization:\r\n Basic token="SECRET99"\r\nX-Public: KEEP_PUBLIC_VAL',
            "KEEP_PUBLIC_VAL",
        ),
        (
            "c3_of_leading_comma",
            'Authorization: Basic ,\r\n token="SECRET99"\r\nX-Public: KEEP_PUBLIC_VAL',
            "KEEP_PUBLIC_VAL",
        ),
    ],
)
def test_round1_c3_quoted_scheme_multi_eq_and_obs_fold_bypasses(
    label: str,
    payload: str,
    must_preserve: str | None,
) -> None:
    red = redact_secrets(payload)
    disp = sanitize_for_display(payload)
    assert "SECRET99" not in red and REDACTED in red, f"{label} redact leak: {red!r}"
    assert "SECRET99" not in disp and REDACTED in disp, f"{label} display leak: {disp!r}"
    if must_preserve is not None:
        assert must_preserve in red, f"{label} over-redacted {must_preserve!r}: {red!r}"

    # Zero-FP preservation on JSON scheme fields, JSON siblings, and WWW-Authenticate
    assert "KEEP_ID" in redact_secrets('{"scheme": "Basic", "id": "KEEP_ID"}')
    assert "KEEP_ME" in redact_secrets('{"Authorization": "Basic SECRET99", "public_field": "KEEP_ME"}')
    www = 'WWW-Authenticate: Basic realm="MyRealm", charset="UTF-8"'
    assert redact_secrets(www) == www


def test_round1_c4_deep_nesting_unicode_controls_nested_esc_and_dcs_blinding() -> None:
    # Deep nested CSI must fail closed to [REDACTED]
    for depth in (5, 9, 20, 50):
        nested = "s" + ("\x1b[" * depth) + "0" + ("m" * depth) + "k_test_SECRET99"
        red = redact_secrets(nested)
        disp = sanitize_for_display(nested)
        assert "SECRET99" not in red and REDACTED in red, f"depth={depth} redact: {red!r}"
        assert "SECRET99" not in disp and REDACTED in disp, f"depth={depth} display: {disp!r}"

    # C1 (\x85), Unicode line separators (\u2028/\u2029), replacement char (\ufffd),
    # lone surrogate (\ud800), nF/ESC2 nested inside CSI/nF/ESC2, and CSI inside OSC introducer
    c4_cases = {
        "c1_nel_in_csi": "s\x1b[31\x85mk_test_SECRET99",
        "u2028_in_csi": "s\x1b[31\u2028mk_test_SECRET99",
        "u2029_in_csi": "s\x1b[31\u2029mk_test_SECRET99",
        "ufffd_in_csi": "s\x1b[31\ufffdmk_test_SECRET99",
        "surr_in_csi": "s\x1b[31\ud800mk_test_SECRET99",
        "nf_in_csi": "s\x1b[31\x1b(Bmk_test_SECRET99",
        "esc2_in_csi": "s\x1b[31\x1b7mk_test_SECRET99",
        "csi_in_nf": "s\x1b(\x1b[0mBk_test_SECRET99",
        "csi_in_esc2": "s\x1b\x1b[0m7k_test_SECRET99",
        "csi_in_osc": "s\x1b\x1b[0m]0;x\x07k_test_SECRET99",
        "nel_in_osc": "s\x1b]0;a\x85b\x07k_test_SECRET99",
        "u2028_in_osc": "s\x1b]0;a\u2028b\x07k_test_SECRET99",
        "ufffd_in_dcs": "s\x1bPa\ufffdb\x1b\\k_test_SECRET99",
    }
    for name, payload in c4_cases.items():
        red = redact_secrets(payload)
        disp = sanitize_for_display(payload)
        assert "SECRET99" not in red and REDACTED in red, f"{name} redact: {red!r}"
        assert "SECRET99" not in disp and REDACTED in disp, f"{name} display: {disp!r}"

    # Bare-ESC DCS/APC/PM/SOS blinding must emit [REDACTED], never empty string
    for intro in ("P", "_", "^", "X"):
        payload = f"\x1b\x1b[0m{intro} sk_test_SECRET99 \x1b\\"
        disp = sanitize_for_display(payload)
        red = redact_secrets(payload)
        assert "SECRET99" not in disp and REDACTED in disp, f"blind {intro} display: {disp!r}"
        assert "SECRET99" not in red and REDACTED in red, f"blind {intro} redact: {red!r}"


def test_round1_c3_1mb_auth_obs_fold_and_multi_eq_flood_benchmarks() -> None:
    floods = (
        (
            "auth_obs_fold_flood",
            'Authorization: Basic realm="ok"' + (',\r\n a="b"' * 110_000) + ',\r\n token="SECRET99"\r\nX-Public: KEEP',
        ),
        (
            "auth_obs_fold_commas",
            'Authorization: Basic realm="ok"' + (',\r\n ' * 250_000) + 'token="SECRET99"\r\nX-Public: KEEP',
        ),
        (
            "auth_multi_eq_flood",
            'Authorization: Basic realm' + ('=' * 1_000_000) + '"SECRET99"\r\nX-Public: KEEP',
        ),
        (
            "auth_multi_eq_list_flood",
            'Authorization: Basic realm="ok", token' + ('=' * 1_000_000) + '"SECRET99"\r\nX-Public: KEEP',
        ),
    )
    for name, payload in floods:
        out = redact_secrets(payload)
        assert "SECRET99" not in out and REDACTED in out, f"{name} leaked secret"
        assert "KEEP" in out, f"{name} over-redacted X-Public header"
        best_ms = float("inf")
        for _ in range(3):
            t0 = time.perf_counter()
            redact_secrets(payload)
            elapsed = (time.perf_counter() - t0) * 1000.0
            if elapsed < best_ms:
                best_ms = elapsed
        assert best_ms < 100.0, f"{name} min-of-3 took {best_ms:.2f}ms (budget 100ms)"


def test_round2_critical2_st_preservation_all_5_families_and_split_st() -> None:
    secret = "SECRET99"
    for fam, intro in (("OSC", "]"), ("DCS", "P"), ("SOS", "X"), ("PM", "^"), ("APC", "_")):
        for nlen in (10, 260, 500):
            payload = f"sk_te\x1b\x1b[0m{intro}{'a' * nlen}\x1b\\st_{secret}"
            red = redact_secrets(payload)
            disp = sanitize_for_display(payload)
            scrubbed = scrub_control_chars(payload)
            assert secret not in red and REDACTED in red, f"{fam} len={nlen} redact: {red[:80]!r}"
            assert secret not in disp and REDACTED in disp, f"{fam} len={nlen} display: {disp[:80]!r}"
            assert scrubbed == f"sk_test_{secret}", f"{fam} len={nlen} scrub: {scrubbed[:80]!r}"

        # VT500 C0/DEL and SGR inside 7-bit ST terminator
        for st_name, st_seq in (("nul_st", "\x1b\x00\\"), ("del_st", "\x1b\x7f\\"), ("sgr_st", "\x1b\x1b[0m\\")):
            payload_st = f"sk_te\x1b{intro}foo{st_seq}st_{secret}"
            assert secret not in redact_secrets(payload_st) and REDACTED in redact_secrets(payload_st), f"{fam}:{st_name}"
            assert secret not in sanitize_for_display(payload_st) and REDACTED in sanitize_for_display(payload_st)
            assert scrub_control_chars(payload_st) == f"sk_test_{secret}"

        # Both introducer and ST split across passes
        both_split = f"sk_te\x1b\x1b[0m{intro}{'a' * 300}\x1b\x00\\st_{secret}"
        assert secret not in redact_secrets(both_split) and REDACTED in redact_secrets(both_split)
        assert scrub_control_chars(both_split) == f"sk_test_{secret}"

    # Bare-ESC DCS/APC/PM/SOS blinding must still emit [REDACTED]
    for intro in ("P", "_", "^", "X"):
        blinding = f"\x1b\x1b[0m{intro} sk_test_{secret} \x1b\\"
        disp = sanitize_for_display(blinding)
        assert secret not in disp and REDACTED in disp


def test_round2_critical3_auth_separators_bare_tokens_non_header_params_and_zero_fp() -> None:
    cases = (
        ("r2_semicolon", 'Authorization: Basic realm="ok"; id="SECRET99"', None),
        ("r2_bws_bare_basic", 'Basic realm="ok" id="SECRET99"', None),
        ("r2_bws_auth_basic", 'Authorization: Basic realm="ok" id="SECRET99"', None),
        ("r2_unquoted_bws_bare", "Basic realm=ok id=SECRET99", None),
        ("r2_unquoted_bws_auth", "Authorization: Basic realm=ok id=SECRET99", None),
        ("r2_empty_bws_bare", 'Basic realm="" id="SECRET99"', None),
        ("r2_empty_bws_auth", 'Authorization: Basic realm="" id="SECRET99"', None),
        (
            "r2_obs_fold_no_comma",
            'Authorization: Basic realm="ok"\r\n id="SECRET99"\r\nX-Public: KEEP_PUBLIC_VAL',
            "KEEP_PUBLIC_VAL",
        ),
        (
            "r2_obs_fold_tab_no_comma",
            'Authorization: Basic realm="ok"\r\n\tid="SECRET99"\r\nX-Public: KEEP_PUBLIC_VAL',
            "KEEP_PUBLIC_VAL",
        ),
        ("r2_proxy_auth_bws", 'Proxy-Authorization: Basic realm="ok" id="SECRET99"', None),
        ("r2_hmac_bws_params", "HMAC-SHA256 Credential=k1 Signature=SECRET99", None),
        ("r2_token_bws_params", 'Token key="k1" secret="SECRET99"', None),
        ("r2_bearer_comma_bare", "Bearer tok1, SECRET99", None),
        ("r2_auth_bearer_comma_bare", "Authorization: " + "Bearer tok1, SECRET99", None),
        ("r2_ansi_in_auth_bws", 'Auth\x1b[Korization: Basic realm="ok" id="SECRET99"', None),
        ("r2_quoted_scheme_bws", 'Authorization: "Basic" realm="ok" id="SECRET99"', None),
        ("r2_bare_basic_comma", 'Basic realm="ok", id="SECRET99"', None),
        ("r2_bare_basic_empty_comma", 'Basic realm="", id="SECRET99"', None),
        ("r2_auth_quoted_bare_tok", 'Authorization: Basic realm="ok", "SECRET99"', None),
        ("r2_chal_mid_nonchal", 'Basic realm="ok", charset="UTF-8", id="SECRET99"', "charset"),
    )
    for label, payload, must_preserve in cases:
        red = redact_secrets(payload)
        disp = sanitize_for_display(payload)
        assert "SECRET99" not in red and REDACTED in red, f"{label} redact: {red!r}"
        assert "SECRET99" not in disp and REDACTED in disp, f"{label} display: {disp!r}"
        if must_preserve is not None:
            assert must_preserve in red, f"{label} over-redacted {must_preserve!r}: {red!r}"

    # Unindented newlines must halt strictly before next HTTP header
    for hdr_case in (
        'Authorization: Basic realm="ok"\r\nX-Public: KEEP_PUBLIC_VAL',
        'Authorization: Basic realm="ok"   \r\nX-Public: KEEP_PUBLIC_VAL',
        'Authorization: Basic realm="ok",\r\nX-Public: KEEP_PUBLIC_VAL',
    ):
        assert "KEEP_PUBLIC_VAL" in redact_secrets(hdr_case)

    # Zero-FP on WWW-Authenticate / Proxy-Authenticate / JSON siblings
    for challenge in (
        'WWW-Authenticate: Basic realm = "Paymos", charset="UTF-8"',
        'WWW-Authenticate: Bearer realm="Paymos", error="invalid_token"',
        'WWW-Authenticate: Bearer realm="Paymos", error="invalid_token", error_description="Expired"',
        'Proxy-Authenticate: Basic realm="corp"',
    ):
        assert redact_secrets(challenge) == challenge
    assert "KEEP_ME" in redact_secrets(
        '{"Authorization": "Basic realm=\\"ok\\" id=\\"SECRET99\\"", "public": "KEEP_ME"}'
    )
    assert "KEEP_ID" in redact_secrets('{"scheme": "Basic", "id": "KEEP_ID"}')

    # 1 MiB O(N) benchmarks for semicolon, BWS, comma-less obs-fold, and non-param word floods
    for name, payload in (
        ("r2_semi_1mb", 'Authorization: Basic realm="ok"' + ('; a="b"' * 140_000) + '; token="SECRET99"\r\nX-Public: KEEP'),
        ("r2_bws_1mb", 'Authorization: Basic realm="ok"' + (' a="b"' * 160_000) + ' token="SECRET99"\r\nX-Public: KEEP'),
        ("r2_obs_nocomma_1mb", 'Authorization: Basic realm="ok"' + ('\r\n a="b"' * 120_000) + '\r\n token="SECRET99"\r\nX-Public: KEEP'),
        ("r2_nonparam_words_1mb", 'Authorization: Basic realm="ok"' + (" word" * 200_000) + "\r\nX-Public: KEEP"),
    ):
        out = redact_secrets(payload)
        assert "KEEP" in out, f"{name} over-redacted KEEP"
        if "SECRET99" in payload:
            assert "SECRET99" not in out and REDACTED in out, f"{name} leaked secret"
        best_ms = float("inf")
        for _ in range(3):
            t0 = time.perf_counter()
            redact_secrets(payload)
            elapsed = (time.perf_counter() - t0) * 1000.0
            if elapsed < best_ms:
                best_ms = elapsed
        assert best_ms < 100.0, f"{name} min-of-3 took {best_ms:.2f}ms (budget 100ms)"


def test_round3_critical_quoted_first_tokens_json_siblings_and_unclosed_quote_flood() -> None:
    cases = (
        ("r3_q_empty_dq_bws", 'Authorization: Basic "" id="SECRET99"', None),
        ("r3_q_empty_sq_bws", "Authorization: Basic '' id=\"SECRET99\"", None),
        ("r3_q_empty_dq_comma", 'Authorization: Basic "", id="SECRET99"', None),
        ("r3_q_empty_dq_semi", 'Authorization: Basic ""; id="SECRET99"', None),
        (
            "r3_q_empty_dq_obs",
            'Authorization: Basic ""\r\n id="SECRET99"\r\nX-Public: KEEP_PUBLIC_VAL',
            "KEEP_PUBLIC_VAL",
        ),
        ("r3_q_empty_proxy", 'Proxy-Authorization: Basic "" token="SECRET99"', None),
        ("r3_q_nonempty_bws", 'Authorization: Basic "ok" id="SECRET99"', None),
        ("r3_q_nonempty_comma_param", 'Authorization: Basic "ok", id="SECRET99"', None),
        ("r3_q_nonempty_comma_bare", 'Authorization: Basic "ok", "SECRET99"', None),
        ("r3_q_nonempty_semi", 'Authorization: Basic "ok"; id="SECRET99"', None),
        (
            "r3_q_nonempty_obs",
            'Authorization: Basic "ok"\r\n id="SECRET99"\r\nX-Public: KEEP_PUBLIC_VAL',
            "KEEP_PUBLIC_VAL",
        ),
        ("r3_q_nonempty_space_inside", 'Authorization: Basic "a b" id="SECRET99"', None),
        ("r3_q_space_only", 'Authorization: Basic " " id="SECRET99"', None),
        ("r3_q_esc_inside", 'Authorization: Basic "foo\\"bar" id="SECRET99"', None),
        ("r3_q_quoted_scheme_quoted_first", 'Authorization: "Basic" "ok" id="SECRET99"', None),
        ("r3_q_quoted_scheme_empty_first", 'Authorization: "Basic" "" id="SECRET99"', None),
        ("r3_q_bearer_quoted_comma", "Authorization: " + 'Bearer "tok1", SECRET99', None),
        ("r3_q_ansi_hdr_empty", 'Auth\x1b[Korization: Basic "" id="SECRET99"', None),
        ("r3_q_ansi_hdr_nonempty", 'Auth\x1b[Korization: Basic "ok" id="SECRET99"', None),
        (
            "r3_q_json_nonempty_sibling",
            '{"authorization": "Basic \\"ok\\", id=\\"SECRET99\\"", "public_note": "KEEP_PUBLIC_VAL"}',
            "KEEP_PUBLIC_VAL",
        ),
        (
            "r3_q_json_empty_sibling",
            '{"authorization": "Basic \\"\\", id=\\"SECRET99\\"", "public_note": "KEEP_PUBLIC_VAL"}',
            "KEEP_PUBLIC_VAL",
        ),
        (
            "r4_q_json_space_only_sibling",
            '{"authorization": "Basic \\" \\", id=\\"SECRET99\\"", "public_note": "KEEP_PUBLIC_VAL"}',
            "KEEP_PUBLIC_VAL",
        ),
        (
            "r4_q_json_space_inside_sibling",
            '{"authorization": "Basic \\"a b\\", id=\\"SECRET99\\"", "public_note": "KEEP_PUBLIC_VAL"}',
            "KEEP_PUBLIC_VAL",
        ),
        (
            "r4_q_json_nested_esc_sibling",
            '{"authorization": "Basic \\"foo\\\\\\"bar\\", id=\\"SECRET99\\"", "public_note": "KEEP_PUBLIC_VAL"}',
            "KEEP_PUBLIC_VAL",
        ),
    )
    for label, payload, must_preserve in cases:
        red = redact_secrets(payload)
        disp = sanitize_for_display(payload)
        assert "SECRET99" not in red and REDACTED in red, f"{label} redact: {red!r}"
        assert "SECRET99" not in disp and REDACTED in disp, f"{label} display: {disp!r}"
        if must_preserve is not None:
            assert must_preserve in red, f"{label} over-redacted {must_preserve!r}: {red!r}"
            assert must_preserve in disp, f"{label} display over-redacted {must_preserve!r}: {disp!r}"

    # Zero-FP on standalone & unclosed-inner JSON quoted Basic tokens preserving sibling field
    for safe_json in (
        '{"authorization": "Basic \\"ok\\"", "public_note": "KEEP_PUBLIC_VAL"}',
        '{"authorization": "Basic \\"a b", "public_note": "KEEP_PUBLIC_VAL"}',
    ):
        assert "KEEP_PUBLIC_VAL" in redact_secrets(safe_json)
        assert "KEEP_PUBLIC_VAL" in sanitize_for_display(safe_json)

    # O(N) unclosed-quote 1 MiB floods (raw < 100 ms; decoded JSON < 250 ms with 2,000-prefix multi-scheme)
    for name, payload, budget_ms in (
        ("r3_unclosed_q_1mb_a", 'Authorization: Basic "' + ("a" * 1_000_000) + "\r\nX-Public: KEEP", 100.0),
        ("r3_unclosed_q_1mb_sp", 'Authorization: Basic "' + ("a " * 500_000) + "\r\nX-Public: KEEP", 100.0),
        (
            "r3_unclosed_q_multi_scheme",
            ('Authorization: Basic "x ' * 5_000) + (" " * 800_000) + "\r\nX-Public: KEEP",
            100.0,
        ),
        (
            "r4_unclosed_escaped_json_1mb",
            '{"authorization": "Basic \\"a b' + (" x" * 480_000) + '", "public_note": "KEEP"}',
            250.0,
        ),
        (
            "r4_unclosed_escaped_json_multi_1mb",
            '{"authorization": "'
            + ('Authorization: Basic \\"a b ' * 2_000)
            + (" x" * 400_000)
            + '", "public_note": "KEEP"}',
            250.0,
        ),
    ):
        out = redact_secrets(payload)
        assert "KEEP" in out, f"{name} over-redacted KEEP"
        best_ms = float("inf")
        for _ in range(3):
            t0 = time.perf_counter()
            redact_secrets(payload)
            elapsed = (time.perf_counter() - t0) * 1000.0
            if elapsed < best_ms:
                best_ms = elapsed
        assert best_ms < budget_ms, f"{name} min-of-3 took {best_ms:.2f}ms (budget {budget_ms}ms)"
