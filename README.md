# spark-paymos-connector

Apache Spark 4.0 Python DataSource API connector, Structured Streaming watermark reader, and DataFrame webhook verifier for the [Paymos](https://paymos.io) Merchant API v1.

Built with a **zero-dependency pure-Python core** (Python 3.10–3.13) and optional PySpark 4.0+ integration (`pip install "spark-paymos-connector[spark]"`).

## Key Features

- **Authentic Apache Spark 4.0 Python DataSource API (`format("paymos")`):**
  - Registers via `spark.dataSource.register(PaymosDataSource)` under short format name `"paymos"`.
  - **Batch ingestion (`PaymosDataSourceReader`):** ingests `invoices`, `payment_channels`, `payment_channel_deposits`, `refunds`, `withdrawals`, and `balances`.
  - **Parallel time-range partitioning (`PaymosTimeSlicePartition`):** splits `[created_from, created_to)` for `invoices` and `withdrawals` across up to 64 non-overlapping Spark executor partitions.
  - **Structured Streaming (`PaymosDepositStreamReader`):** streams confirmed deposits directly from Paymos's monotonic `GET /v1/payment-channel-deposits` watermark feed (`initialOffset`, `latestOffset`, `partitions`, `read`, `commit`) with checkpointed `next_cursor` progression and `blocked` pause handling.
- **Exact-Precision Schemas (Zero Binary Floats for Money):**
  - Monetary columns (`amount`, `fee`, `gross`, `net`, `available`) use `DecimalType(38, 18)`.
  - Fee percentages (`applied_fee_percent`, `customer_fee_percent`) use `DecimalType(10, 4)`.
  - Signed 64-bit `LongType` for `chain_id` (supporting non-EVM negative IDs `TON = -239`, `TON_TESTNET = -3`, `SOL = -2`, `NEAR = -15`, `SUI = -21` alongside positive EVM and Tron chain IDs) and Unix timestamps.
  - `BooleanType` for `is_test`, separating Sandbox (`*_test_*`) and Production (`*_live_*`) records cleanly on the single shared API host `https://api.paymos.io`.
- **Spark DataFrame Webhook Verification & Settlement Helpers:**
  - `verify_paymos_webhook_batch`, `create_verify_webhook_udf`, and `verify_webhooks_dataframe` perform branchless constant-time dual-secret `X-Webhook-Signature` verification (`t={unix},v1={64-lower-hex}`), emitting structured event columns plus scrubbed RFC 9457 dead-letter columns without dropping bad rows or leaking secrets into Spark UI logs.
  - `reconcile_invoice_states` enforces Paymos's 9-state monotonic invoice lifecycle, preserving terminal `expired`/`underpaid` status with `paid_late_at` on `invoice.paid_late`.
  - `aggregate_settlements` computes exact `Decimal` totals while keeping the 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 invoice decimals) strictly separate from gold-backed `XAUT` (6 invoice decimals) and the 45 ISO 4217 fiat invoicing currencies.
- **Hardened Zero-Dependency Transport & O(N) Redactor:**
  - Pure stdlib HTTPS client (`http.client` + `ssl` TLS 1.2+ with certificate/hostname checks and pinned-IP connection per attempt), zero redirects, zero environment proxy leakage, streaming `<= 1 MiB` raw and decompressed byte caps, monotonic wall-clock deadlines, and `429 Retry-After` / `5xx` retries with fresh HMAC-SHA256 timestamps.
  - Strictly linear-time O(N) secret redactor and ECMA-48/VT500 control scrubber protecting driver/executor logs and error summaries.

## Installation

Install directly from GitHub:

```bash
# Standalone zero-dependency core (signers, webhook verifier, catalog, stdlib HTTPS client, batch reconciliation)
pip install "git+https://github.com/Paymos-labs/spark-paymos-connector.git"

# With Apache Spark 4.0+ PySpark DataSource & DataFrame support
pip install "spark-paymos-connector[spark] @ git+https://github.com/Paymos-labs/spark-paymos-connector.git"
```

Once published to PyPI, you can also install via:

```bash
pip install spark-paymos-connector
pip install "spark-paymos-connector[spark]"
```

## Quick Start

### 1. Register and Read Invoices in Parallel (Apache Spark 4.0)

Prefer passing environment variable names (`api_key_env`, `api_secret_env`) so credentials are resolved on executors without storing raw secrets inside Spark options or query plans.

```python
from pyspark.sql import SparkSession
from spark_paymos import PaymosDataSource, aggregate_settlements

spark = SparkSession.builder.appName("paymos-analytics").getOrCreate()
spark.dataSource.register(PaymosDataSource)

# Payment API key (pk_live_* or pk_test_*) for invoices, payment channels, deposits, and refunds.
invoices_df = (
    spark.read.format("paymos")
    .option("resource", "invoices")
    .option("api_key_env", "PAYMOS_PAYMENT_KEY")
    .option("api_secret_env", "PAYMOS_PAYMENT_SECRET")
    .option("created_from", "1700000000")
    .option("created_to", "1700086400")
    .option("num_partitions", "4")
    .load()
)

# Exact Decimal settlement summary separating stablecoins (USDT/USDC/USD1/DAI) from gold-backed XAUT
totals_df = aggregate_settlements(invoices_df, resource="invoices")
totals_df.show(truncate=False)
```

### 2. Read Unified Balances & Withdrawals (Payout Key `rk_*`)

```python
balances_df = (
    spark.read.format("paymos")
    .option("resource", "balances")
    .option("api_key_env", "PAYMOS_PAYOUT_KEY")
    .option("api_secret_env", "PAYMOS_PAYOUT_SECRET")
    .load()
)
```

### 3. Stream Confirmed Payment Channel Deposits (Structured Streaming)

```python
deposits_stream = (
    spark.readStream.format("paymos")
    .option("resource", "payment_channel_deposits")
    .option("api_key_env", "PAYMOS_PAYMENT_KEY")
    .option("api_secret_env", "PAYMOS_PAYMENT_SECRET")
    .option("confirmed_from", "1700000000")
    .load()
)

query = (
    deposits_stream.writeStream
    .format("parquet")
    .option("path", "/warehouse/paymos_deposits")
    .option("checkpointLocation", "/checkpoints/paymos_deposits")
    .start()
)
```

### 4. Verify Raw Webhook Landing Tables in Spark

```python
from spark_paymos import verify_webhooks_dataframe, reconcile_invoice_states

verified_df = verify_webhooks_dataframe(
    raw_webhooks_df,
    webhook_secret_env="PAYMOS_WEBHOOK_SECRET",
    secondary_webhook_secret_env="PAYMOS_WEBHOOK_SECRET_PREVIOUS",
    expected_environment="live",
)

valid_events = verified_df.filter("valid = true")
dead_letters = verified_df.filter("valid = false").select(
    "problem_status", "problem_code", "problem_detail"
)

reconciled_invoices = reconcile_invoice_states(
    valid_events.filter("event_type LIKE 'invoice.%'")
)
```

## Paymos Domain & Security Alignment

- **Single API Origin:** Both Production (`pk_live_*`/`rk_live_*`) and Sandbox (`pk_test_*`/`rk_test_*`) connect exclusively to `https://api.paymos.io` (loopback HTTP requires explicit strict boolean `allow_loopback_http=true` for local tests).
- **Key Roles:** Payment keys (`pk_*`) access invoices, payment channels, deposits, and refunds; Payout keys (`rk_*`) access balances and withdrawals; `GET /v1/time` is always called unsigned. Both key roles use `sk_live_*` / `sk_test_*` signing secrets.
- **Networks:** 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and 11 withdrawal / Payment Channel networks (`NEAR` and `SUI` are deposit-only).
- **Pricing & Custody:** Custodial processing with standard 1.0% incoming fee (down to 0.3% on request for high-volume merchants) and zero Paymos withdrawal commission (disclosed subsidised network fee only).

## Documentation & Links

- [Paymos Overview](https://paymos.io/docs/overview)
- [Paymos Server SDKs](https://paymos.io/docs/server-sdks)
- [Paymos Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Source Repository](https://github.com/Paymos-labs/spark-paymos-connector)

## Security

Report security issues privately to **security@paymos.io**. See [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).
