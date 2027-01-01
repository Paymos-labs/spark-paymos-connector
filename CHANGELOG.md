# Changelog

All notable changes to `spark-paymos-connector` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added
- **Zero-dependency pure-Python core** (`spark_paymos.catalog`, `signer`, `webhook`, `problem`, `redactor`, `transport`, `schemas`) runnable on Python 3.10–3.13 without JVM or third-party packages.
- **Apache Spark 4.0 Python DataSource API (`PaymosDataSource`, short name `"paymos"`):**
  - Batch `PaymosDataSourceReader` covering `invoices`, `payment_channels`, `payment_channel_deposits`, `refunds`, `withdrawals`, and `balances`, with non-overlapping time-range `PaymosTimeSlicePartition` splitting for parallel Spark executor ingestion.
  - Structured Streaming `PaymosDepositStreamReader` (`initialOffset`, `latestOffset`, `partitions`, `read`, `commit`) built directly on Paymos's monotonic `GET /v1/payment-channel-deposits` watermark feed with `blocked` pause handling.
  - Explicit exact-precision Spark `StructType` schemas using `DecimalType(38, 18)` for monetary amounts (never binary floats), `LongType` for signed non-EVM `chain_id` (`-239`, `-3`, `-2`, `-15`, `-21`) and Unix timestamps, and `BooleanType` for `is_test`.
- **Spark DataFrame Webhook Verification & Settlement Helpers (`spark_paymos.udfs`):**
  - `verify_paymos_webhook_batch`, `create_verify_webhook_udf`, and `verify_webhooks_dataframe` with branchless constant-time dual-secret HMAC-SHA256 verification and scrubbed RFC 9457 dead-letter columns.
  - `reconcile_invoice_states` enforcing Paymos's 9-state monotonic invoice lifecycle (preserving terminal `expired`/`underpaid` with `paid_late_at` on `invoice.paid_late`).
  - `aggregate_settlements` computing exact `Decimal` totals while keeping the 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) strictly separate from gold-backed `XAUT`.
- **Hardened stdlib HTTPS transport (`spark_paymos.transport`):**
  - Pinned-IP socket connection with TLS 1.2+ certificate and hostname verification, zero redirects, zero environment proxy leakage, streaming `<= 1 MiB` raw and decompressed byte caps, monotonic wall-clock deadline enforcement, and `429 Retry-After` / `5xx` exponential backoff with fresh HMAC timestamps.
- **Hardened O(N) secret redactor (`spark_paymos.redactor`):**
  - Strict linear-time secret and ECMA-48/VT500 ANSI scrubber hardened against multi-CSI, C0/DEL nested-CSI re-fusion, RFC 9110 BWS, escaped quotes, comma-parameter `Authorization` lists, and obs-fold bypasses.
