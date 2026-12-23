<p align="center">
  <img src="assets/banner.svg" alt="cloudtrail-rs — filter AWS CloudTrail logs in flight before they reach your SIEM" width="100%">
</p>

<p align="center">
  <a href="https://github.com/boogy/cloudtrail-rs/actions/workflows/ci.yml"><img src="https://github.com/boogy/cloudtrail-rs/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/boogy/cloudtrail-rs/actions/workflows/release.yml"><img src="https://github.com/boogy/cloudtrail-rs/actions/workflows/release.yml/badge.svg" alt="Release"></a>
  <a href="https://hub.docker.com/r/boogy/cloudtrail-rs"><img src="https://img.shields.io/docker/pulls/boogy/cloudtrail-rs" alt="Docker Pulls"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License"></a>
</p>

**Filter AWS CloudTrail logs in flight — before they reach your SIEM.**

`cloudtrail-rs` reads a `.json.gz` CloudTrail object, drops the noisy `Records` entries that match a configured exclusion rule, and writes the survivors to a destination bucket with the same `gzip({"Records":[...]})` envelope. Filtering CloudTrail at the source cuts SIEM ingest cost and noise without touching the source of truth. It ships as **four independent Lambda binaries** (one per trigger topology) plus a **local/offline CLI**, built on a hexagonal core with `#![forbid(unsafe_code)]` in every crate.

```mermaid
flowchart LR
    S3[(CloudTrail<br/>S3 bucket)] --> T{{"trigger:<br/>S3 / SNS / SQS / EventBridge"}}
    T --> L["cloudtrail-rs Lambda<br/>(one binary per trigger)"]
    L -->|drop rules match → excluded| X((noise))
    L -->|survivors, same gzip envelope| DEST[(Destination<br/>bucket)]
```

## Features

|                               |                                                                                                                                                                                                                         |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 🧩 **Hexagonal core**         | All filtering logic lives in `cloudtrail-rs-core` with **zero AWS dependencies**; AWS is reached only through object-safe ports. Adding an event source is one decoder behind one Cargo feature — zero changes to core. |
| 🎯 **One decoder per binary** | Each trigger topology is a separate binary compiling in exactly one `EventDecoder` via a feature. No runtime source sniffing, no dead decoder code in the artifact.                                                     |
| ⚡ **Fast warm path**         | The per-record path is pure computation, no trait dispatch — dispatch happens once per object or once per invocation, not once per record.                                                                              |
| 🌊 **Streaming or buffered**  | Constant-memory streaming with S3 multipart for large objects, in-memory buffering for small ones, `auto` by size.                                                                                                      |
| 🔎 **Indexed rules**          | Rules are indexed by `eventSource` and `eventName` literals, so a record only checks the rules that could apply to it — per-record cost stays low even with a large ruleset.                                            |
| 📊 **Alarmable metrics**      | Every invocation emits a snapshot, success or failure, with two reconciliation identities (`RecordsIn == RecordsKept + RecordsDropped`, `sum(RuleDrops) == RecordsDropped`) so a silent drop cannot stay silent.        |
| 🔒 **Minimal, signed images** | Distroless static images (<10 MB), cosign-signed. Release archives carry build-provenance attestations.                                                                                                                                  |

## How it works

A CloudTrail record is **dropped** when it matches any exclusion rule; a rule matches when **all** of its conditions match (AND within a rule, OR across rules). Survivors are re-packed into the same gzip envelope and written to the destination bucket. Configuration comes from an optional settings file overlaid by `CT_*` environment variables (env wins); rules come from a separate YAML document loaded from `file://`, `s3://`, or `ssm://`.

```yaml
# rules.yaml — drop the matching (noisy) records, keep the rest
version: 2.0.0
rules:
  - name: EKS KMS operations
    matches: # AND — all conditions must match
      - field: eventSource
        equals: kms.amazonaws.com
      - field: eventName
        any_of: [Decrypt, Encrypt, GenerateDataKey]
      - field: sourceIPAddress
        equals: eks.amazonaws.com
      - field: userIdentity.type # keep root activity
        equals: Root
        negate: true
      - field: errorCode # keep failed calls
        absent: true
```

See [Rules](docs/rules.md) for the schema and the `always`-bucket optimization, and [Configuration](docs/configuration.md) for the full `CT_*` reference.

## Performance

Filtering a record costs **~1.5 µs**, or about **680k records/s** on one core — roughly **790 MB/s** of decompressed CloudTrail JSON.

| Path                                      | per record | records/s | throughput   |
| ----------------------------------------- | ---------- | --------- | ------------ |
| Full `serde_json::Value` parse + evaluate | 3.2 µs     | 314k      | 366 MB/s     |
| **Projected parse + indexed evaluate**    | **1.5 µs** | **679k**  | **792 MB/s** |

Two things get it there, and they compound:

**Only the fields a rule reads are parsed.** The ruleset's field paths are compiled into a trie that drives the JSON deserializer, so untouched subtrees are skipped rather than materialized — **2.16×** faster than parsing each record into a `serde_json::Value` first (2.1–2.3× across runs). The win scales with how much of a record your rules ignore, which for CloudTrail is most of it. One caveat: a single `[*]` wildcard anywhere in the ruleset disables projection for **every** record, because a wildcard can reach any element; see [Rules](docs/rules.md).

**Only rules that could match are evaluated.** The two-dimensional index on `eventSource`/`eventName` is **2.13×** faster than testing every rule linearly (330 µs vs 155 µs per 500 records). What the index removes is the per-rule _condition_ work — regex execution, path resolution, set lookups. What remains is a two-bit test per rule per record, so the residual cost still tracks the total rule count, not the matching count; it is just several orders of magnitude cheaper per rule. Rules that constrain neither field land in an `always` bucket whose conditions are evaluated against every record — `cloudtrail-rs validate` reports them, and `--max-unindexed <PERCENT>` will fail CI when too many accumulate.

<details>
<summary>Methodology</summary>

`cargo bench --features testing --bench filter` ([source](crates/core/benches/filter.rs)), Criterion, three runs, medians reported. Apple M4 Max, rustc 1.97.1.

Benchmarks were built at the shipped artifacts' optimization level, not the default one: `cargo bench` inherits `profile.release`, which is deliberately lean (`opt-level = 1`) for fast CI smoke builds, while released binaries use `profile.dist` (`opt-level = 3`, thin LTO). Reproduce with:

```sh
CARGO_PROFILE_BENCH_OPT_LEVEL=3 CARGO_PROFILE_BENCH_LTO=thin \
CARGO_PROFILE_BENCH_CODEGEN_UNITS=16 \
cargo bench --features testing --bench filter
```

A plain `cargo bench` reports roughly 20% slower across the board and is not representative of a deployed Lambda.

The workload is 500 records from `testing::corpus` (570 KiB, mean 1168 B/record) — realistic CloudTrail events, deliberately including values serde would re-render differently — against [`examples/rules.example.yaml`](examples/rules.example.yaml). Run-to-run spread reached ~9% on the projected-parse path; treat the ratios as approximate and the absolute numbers as specific to this machine.

**This measures the filter core only.** It excludes gzip decompression, S3 I/O, and Lambda cold start, which dominate wall-clock time in a real deployment. It is a guard against per-record regressions, not a prediction of end-to-end throughput. For the per-object picture, including what gzip costs relative to filtering, see [what an object costs](docs/architecture.md#what-an-object-costs).

</details>

## Quickstart (local, no AWS)

The binary for macOS is available as a brew formula.

```sh
brew install boogy/tap/cloudtrail-rs
```

Or build from source:

```sh
cargo build --locked --profile dist -p cloudtrail-rs
mkdir -p in out && cp your-cloudtrail-*.json.gz in/
./target/dist/cloudtrail-rs filter in/ out/ --rules examples/rules.example.yaml
```

Validate a ruleset (and see which rules aren't index-optimized), or dry-run a rule against a real sample:

```sh
./target/dist/cloudtrail-rs validate examples/rules.example.yaml
./target/dist/cloudtrail-rs test examples/rules.example.yaml sample.json.gz
```

See the [CLI reference](docs/cli.md) for `validate` / `validate-settings` / `test` / `filter`. `validate-settings` runs a settings document through the same checks the Lambdas run at cold start, so a value that would panic mid-invocation is caught before it ships.

## Trigger topologies

Pick the binary that matches how CloudTrail notifies your pipeline:

| Topology                          | Binary               | Feature              |
| --------------------------------- | -------------------- | -------------------- |
| S3 → Lambda (direct notification) | `lambda-s3`          | `decode-s3`          |
| S3 → SNS → Lambda                 | `lambda-sns`         | `decode-sns`         |
| S3 → SQS → Lambda                 | `lambda-sqs`         | `decode-sqs`         |
| S3 → EventBridge → Lambda         | `lambda-eventbridge` | `decode-eventbridge` |

Details, IAM policies, and rollout guidance live in [Deployment](docs/deployment.md).

## Container images

Minimal distroless images are published to **GHCR** and **Docker Hub** for each module (`lambda-s3`, `lambda-sns`, `lambda-sqs`, `lambda-eventbridge`), as multi-arch manifests (`arm64` + `amd64`), tagged `<module>-<version>` (immutable) and `<module>-latest`:

```sh
docker pull ghcr.io/boogy/cloudtrail-rs:lambda-s3-latest
```

## Documentation

Full docs live in [`docs/`](docs/README.md).

| Doc                                    | What's in it                                                                          |
| -------------------------------------- | ------------------------------------------------------------------------------------- |
| [Architecture](docs/architecture.md)   | Hexagonal core, crate graph, ports, hot path, buffer-vs-stream, cold-start/init-once. |
| [Configuration](docs/configuration.md) | `SETTINGS_URI`, precedence, full `CT_*` env reference, the YAML quoting trap.         |
| [Rules](docs/rules.md)                 | Rules schema, AND/OR evaluation, the rule index and the `always` bucket.              |
| [Deployment](docs/deployment.md)       | Four topologies, zips + container images, IAM, the SQS data-loss warning, rollout.    |
| [Metrics](docs/metrics.md)             | Every emitted metric, the reconciliation invariants, and a prioritised alarm table.   |
| [CLI](docs/cli.md)                     | `validate` / `validate-settings` / `test` / `filter` reference with examples.         |
| [Development](docs/development.md)     | Commands, Makefile targets, MiniStack tests, CI, the release pipeline.                |

> ⚠️ **SQS users:** `ReportBatchItemFailures` must be enabled on the event source mapping, or a partial batch failure becomes **silent, unrecoverable data loss**. See [Deployment → SQS](docs/deployment.md#sqs-reportbatchitemfailures-is-not-optional).

## License

Apache-2.0 — see [LICENSE](LICENSE).
