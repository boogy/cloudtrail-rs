# Architecture

`cloudtrail-rs` is a **hexagonal (ports-and-adapters)** system. All filtering logic lives in a pure core crate with no AWS dependency; the AWS world reaches it only through a small set of object-safe traits (ports). Each deployable is a thin composition root that wires concrete adapters into the core.

- [The crate graph](#the-crate-graph)
- [Ports](#ports)
- [The per-record hot path](#the-per-record-hot-path)
- [Processing modes: buffer vs stream](#processing-modes-buffer-vs-stream)
- [Cold start and init-once](#cold-start-and-init-once)

## The crate graph

```mermaid
flowchart LR
    subgraph Triggers
        S3T[S3 event]
        SNST[SNS notification]
        SQST[SQS message]
        EBT[EventBridge event]
    end

    subgraph Binaries["Four Lambda binaries (one decoder feature each)"]
        LS3["lambda-s3<br/>feature: decode-s3"]
        LSNS["lambda-sns<br/>feature: decode-sns"]
        LSQS["lambda-sqs<br/>feature: decode-sqs"]
        LEB["lambda-eventbridge<br/>feature: decode-eventbridge"]
    end

    S3T --> LS3
    SNST --> LSNS
    SQST --> LSQS
    EBT --> LEB

    LS3 & LSNS & LSQS & LEB -->|"EventDecoder port<br/>Vec&lt;SourceItem&gt;"| PIPE[Pipeline]

    subgraph Core["cloudtrail-rs-core (no AWS deps)"]
        PIPE --> ENGINE["Engine<br/>pure filtering"]
    end

    PIPE <-->|ObjectStore port| STORE[(S3ObjectStore)]
    PIPE <-->|ConfigSource port| CFG[(Ssm/S3/FileConfigSource)]
    PIPE -->|MetricsSink port| METRICS[(EmfMetricsSink)]

    CLI["cloudtrail-rs CLI<br/>(crates/cli)"] -.->|"validate / test / filter,<br/>same Engine + buffer_run"| ENGINE
```

Adding a new event source is one new `EventDecoder` behind one new Cargo feature and one new bin — **zero changes to `core`**.

| Crate                                                            | Role                                                                                                                                                  |
| ---------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `crates/core` (`cloudtrail-rs-core`)                             | Filtering engine, ports, model, config schema. No `aws-sdk-*` dependency.                                                                             |
| `crates/aws` (`cloudtrail-rs-aws`)                               | `S3ObjectStore`, `S3ConfigSource`, `SsmConfigSource` — the AWS-backed port implementations.                                                           |
| `crates/lambda-s3` (`cloudtrail-rs-lambda-s3`)                   | Composition root, S3 → Lambda direct trigger, feature `decode-s3`.                                                                                    |
| `crates/lambda-sns` (`cloudtrail-rs-lambda-sns`)                 | Composition root, S3 → SNS → Lambda trigger, feature `decode-sns`.                                                                                    |
| `crates/lambda-sqs` (`cloudtrail-rs-lambda-sqs`)                 | Composition root, S3 → SQS → Lambda trigger, feature `decode-sqs`.                                                                                    |
| `crates/lambda-eventbridge` (`cloudtrail-rs-lambda-eventbridge`) | Composition root, S3 → EventBridge → Lambda trigger, feature `decode-eventbridge`.                                                                    |
| `crates/cli` (`cloudtrail-rs`)                                   | Offline CLI: `validate`, `validate-settings`, `test`, `filter`. Depends on `core` **and** `aws` (so a rules/config `uri` can be `ssm://` or `s3://`). |

Every crate is `#![forbid(unsafe_code)]`; `core` has zero `aws-sdk-*` dependencies by design — the hexagonal boundary is enforced by the crate graph, not just convention.

## Ports

The core defines four ports as object-safe traits. The Pipeline holds `Arc<dyn Port>` instances and never knows which concrete adapter is behind them.

```mermaid
flowchart TB
    subgraph core["cloudtrail-rs-core"]
        PIPE["Pipeline / Engine"]
        direction TB
        P1{{"EventDecoder"}}
        P2{{"ObjectStore"}}
        P3{{"ConfigSource"}}
        P4{{"MetricsSink"}}
        PIPE --- P1 & P2 & P3 & P4
    end

    subgraph aws["cloudtrail-rs-aws / core adapters"]
        A2["S3ObjectStore"]
        A3a["S3ConfigSource"]
        A3b["SsmConfigSource"]
        A3c["FileConfigSource<br/>(in core)"]
        A4a["EmfMetricsSink"]
        A4b["NoopMetricsSink"]
    end

    D1["decode-s3 / -sns / -sqs / -eventbridge<br/>(one compiled in per binary)"]

    P1 -.implements.-> D1
    P2 -.implements.-> A2
    P3 -.implements.-> A3a & A3b & A3c
    P4 -.implements.-> A4a & A4b
```

| Port           | Responsibility                                                    | Adapters                                                 |
| -------------- | ----------------------------------------------------------------- | -------------------------------------------------------- |
| `EventDecoder` | Turn a trigger event into `Vec<SourceItem>` (bucket + key pairs). | One per topology, feature-gated.                         |
| `ObjectStore`  | `GetObject` / `PutObject` (+ multipart for stream mode).          | `S3ObjectStore`.                                         |
| `ConfigSource` | Fetch the rules document + a cheap version/ETag re-check.         | `S3ConfigSource`, `SsmConfigSource`, `FileConfigSource`. |
| `MetricsSink`  | Emit counters (EMF or drop).                                      | `EmfMetricsSink`, `NoopMetricsSink`.                     |

## The per-record hot path

The per-record hot path is **pure computation with no trait dispatch**. Dispatch happens once per object (`ObjectStore`) or once per invocation (`ConfigSource`, `MetricsSink`), never per record.

```mermaid
sequenceDiagram
    autonumber
    participant EV as Trigger event
    participant DEC as EventDecoder
    participant PIPE as Pipeline
    participant OS as ObjectStore
    participant ENG as Engine (pure)
    participant MS as MetricsSink

    EV->>DEC: decode()
    DEC-->>PIPE: Vec<SourceItem> (bucket, key)
    loop per object
        PIPE->>OS: GetObject(source)
        OS-->>PIPE: gzip bytes
        PIPE->>ENG: filter records (no dispatch)
        ENG-->>PIPE: survivors
        alt any survivor
            PIPE->>OS: PutObject(dest, gzip)
        else all dropped
            PIPE-->>PIPE: skip write (zero empty writes)
        end
    end
    PIPE->>MS: flush counters (once)
```

### Three evaluators, one production path

`Engine` exposes three evaluators. Callers outside tests use only the last one; the other two exist so the fast one can be checked.

| Evaluator                 | Input          | Rule index | Projected parse | Used by                                       |
| ------------------------- | -------------- | ---------- | --------------- | --------------------------------------------- |
| `evaluate_linear(&Value)` | parsed `Value` | no         | no              | tests and benchmarks only                     |
| `evaluate(&Value)`        | parsed `Value` | yes        | no              | `evaluate_raw` fallback, tests, benchmarks    |
| `evaluate_raw(&str)`      | raw JSON text  | yes        | yes             | **production** — `process::buffer` / `stream`, `cloudtrail-rs test` |

Each rung adds exactly **one** optimization, which is the point: when they disagree, the disagreement localizes the defect. `evaluate_linear` vs `evaluate` isolates the rule index; `evaluate` vs `evaluate_raw` isolates the projection. A single fast path that returned a wrong answer would say nothing about which optimization broke.

`evaluate_linear` is the **oracle**. Having neither an index nor a projection, it cannot fail in the ways the optimized paths can — index over-exclusion or projection mis-capture. That matters more here than in most systems: an over-excluding index silently drops records that should have been kept, which for an audit-log filter means destroyed evidence that nothing downstream would notice. `crates/core/tests/oracle.rs` enforces three-way agreement over the corpus, generated records, and a proptest.

They are also the **benchmark controls**. `benches/filter.rs` measures all three, so a change can be attributed to the optimization it targeted rather than to the machine: when path interning cut `evaluate_raw` by ~39%, `evaluate` and `evaluate_linear` stayed flat, which is what made the result credible.

`evaluate_raw` returns `Result` because it parses; it must return `Err` exactly when `serde_json::from_str::<Value>` would, since an unparseable record is **kept**. It never builds a tree, so memory does not grow with a record's structure. A `[*]` path has no single value for the projection to capture; it is read by a second streaming walk when a candidate rule needs it — see [rules.md](rules.md#tuning-a-ruleset-for-speed).

## Processing modes: buffer vs stream

`CT_PROCESSING_MODE` selects how each object is processed. `auto` (default) switches to streaming above `CT_STREAM_THRESHOLD_BYTES` (8 MiB default).

```mermaid
flowchart TD
    START["Object arrives"] --> MODE{"processing.mode"}
    MODE -->|buffer| BUF
    MODE -->|stream| STR
    MODE -->|auto| SIZE{"size ><br/>stream_threshold_bytes?"}
    SIZE -->|no| BUF["buffer_run:<br/>decompress whole object<br/>in memory, filter, recompress"]
    SIZE -->|yes| STR["stream_run:<br/>constant-memory streaming,<br/>S3 multipart output"]
    BUF --> OUT["gzip Records envelope → dest"]
    STR --> OUT
```

- **buffer** — reads the whole object into memory and decompresses it. Guarded by `CT_MAX_OBJECT_BYTES` (128 MiB default) on both sides: the fetch stops one byte past the cap, and the decompressed body is capped again. Used by the CLI's `filter`/`test` as well.
- **stream** — constant memory; writes the destination with S3 multipart uploads of `CT_MULTIPART_PART_BYTES` (8 MiB default) each, or one `PutObject` if the output is shorter than one part.

### What an object costs

One 4.5 MB / 4,000-record object, `rust_backend` (miniz_oxide) at level 6, `--release`:

| Stage                      | Time         |
| -------------------------- | ------------ |
| gzip compress (whole body) | 13.42 ms     |
| `evaluate_raw` (filtering) | 5.97 ms      |
| gzip decompress            | 2.46 ms      |
| e2e `buffer_run`           | **17.36 ms** |

**Compression, not filtering, is the dominant stage** — it costs more than twice what evaluating all 4,000 records against the ruleset does. Any optimisation that does not touch compression is bounded by what is left.

The rows were measured independently and deliberately carry no percentage column: they do not sum to the e2e figure, because the compress row compresses the whole body while the pipeline compresses only the survivors. Read them as relative stage costs, not as a decomposition of the 17.36 ms.

Peak memory in buffer mode is the compressed object, the decompressed body and the compressed output: survivors are compressed as they are found. In `mode: auto` that is about 1.2 times the decompressed body, so about 150 MiB for one at the `max_object_bytes` default. `gzip_chunks` above 1 needs the whole filtered body before it can split it, which makes it about twice the body.

These figures come from a 4,000-record object with realistic entropy that is **not checked into the repo**, so unlike the [README's per-record benchmarks](../README.md#performance) they are not reproducible with a repo command. Treat them as one machine's stage profile, not as a specification.

### Parity is an invariant, not a coincidence

The mode an object takes is decided by its **size**, which has nothing to do with its contents. So the two modes must agree on everything that is not memory usage — the same bytes in must produce the same survivors, the same compressed output (at `gzip_level: 1` or with `gzip_chunks` above 1, the same decompressed output), the same failure classification, and the same counters — or an object silently changes meaning at `stream_threshold_bytes`.

`crates/core/tests/mode_parity.rs` runs every case through both modes and asserts exactly that, including both reconciliation identities from [Metrics](metrics.md). Three consequences worth knowing when changing either module:

- **Nothing is published until the object's fate is decided.** Buffer mode gets this for free — it classifies the whole object before touching a counter. Stream mode has to defer: record counters are tallied locally and committed as one unit only once the object has succeeded, because a failed object is re-driven and re-evaluated whole.
- **Integrity is verified before the output commits.** `Deserializer::end()` runs before the stream is reported finished, so a truncated gzip trailer or a second concatenated envelope fails the object instead of committing a short one. Decompression is always `MultiGzDecoder`, never `GzDecoder`.
- **A stream-mode failure aborts the upload by failing the reader.** The error is sent into the output channel, so `put_stream`'s body reader errors, and the adapter never completes the write: it sends nothing if the first part was not yet full, otherwise `AbortMultipartUpload`. Dropping the channel instead would look like a clean EOF and commit a truncated object — which is why no error path may simply return.

## Cold start and init-once

Rust has no `init()` phase like Go, but Lambda gives the same window: everything in `main()` before `lambda_runtime::run(...)` runs **once per container**, on a full-vCPU burst, and is skipped on every warm invocation after that (and under provisioned concurrency, essentially never runs again for the container's lifetime).

```mermaid
sequenceDiagram
    autonumber
    participant M as main() — init-once window
    participant H as service_fn closure — per invocation

    Note over M: full-vCPU burst, runs once per container
    M->>M: Settings::load() — SETTINGS_URI + CT_* env
    M->>M: init_tracing() — JSON subscriber at log_level, exactly once
    M->>M: load_aws_config() — ring HTTP client + credential chain
    M->>M: S3ObjectStore::from_settings() — client + TLS pool (rustls/ring)
    M->>M: build the one compiled-in EventDecoder
    M->>M: build ConfigSource for rules.uri scheme
    M->>M: Metrics::default() + MetricsSink
    M->>M: ConfigStore::new(...).prime() — compile ~80 regex + rule index
    M->>M: Pipeline::new(...) → Arc<Pipeline>
    Note over H: warm path — only per-record compute + one GetObject/PutObject
    loop each invocation
        H->>H: pipeline.clone() (Arc) → handle(event)
    end
```

What `main` does in that window, in order:

1. `Settings::load()` — parses `SETTINGS_URI` (if any) plus every `CT_*` env var, once.
2. `init_tracing()` — sets up the `tracing_subscriber` JSON registry at `observability.log_level` (must happen exactly once; re-initializing per-invocation panics or double-logs). A settings error is returned only after this, so the version line is always logged first.
3. `load_aws_config(...)` — sets up the credential chain once, with the ring HTTP client attached. Plain `aws_config::load_defaults` panics in this workspace (see `crates/aws/src/http_client.rs`).
4. `S3ObjectStore::from_settings(&sdk_conf, ...)` — builds the S3 client and its TLS connection pool (rustls/ring handshake cost paid once, not per object).
5. The one compiled-in `EventDecoder` is constructed.
6. The `ConfigSource` matching `rules.uri`'s scheme is built.
7. `Metrics::default()` — process-lived atomic counters, held across invocations by `Arc`.
8. The `MetricsSink` (`EmfMetricsSink` or `NoopMetricsSink`) is built from `observability.metrics`.
9. `ConfigStore::new(...)` then `cfg_store.prime().await` — fetches, parses, and **compiles every regex plus the rule index** exactly once, and seeds the TTL clock. `prime()` never panics or returns an error even on failure — it records `ConfigLoadErrors` and lets the first invocation's `on_config_error` policy handle it. Only a _settings_ load failure is fatal at this stage (a bad `SETTINGS_URI` is a deployment error, not a transient one).
10. `Pipeline::new(...)` wires all of the above into one `Arc<Pipeline>`.

Regex compilation across ~80 patterns is the single largest init line item; the TLS handshake and the rules fetch are next — together tens to a couple hundred milliseconds. `ColdStart: 1` is emitted (an `AtomicBool` flipped on the first `handle()` call) so a cold start is visible in p99 latency instead of being confused with a genuinely large object.

> **Hard rule:** every adapter (`ObjectStore`, `ConfigSource`, decoder, `MetricsSink`) is constructed in `main`, during init — **never** inside the handler closure. The closure passed to `service_fn` captures only `pipeline.clone()` (an `Arc` clone). A `::new(` call for any port implementation inside that closure is a bug: it would silently repeat regex compilation, credential resolution, or client construction on every single invocation instead of once per container.

Provisioned concurrency pays for itself precisely when cold-start latency (not average latency) is what you're bounding — e.g. a strict per-invocation SLA — since it keeps containers pre-initialized past the point this section describes.

---

See also: [Configuration](configuration.md) · [Rules](rules.md) · [Deployment](deployment.md)
