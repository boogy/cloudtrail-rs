# Deployment

How to build the artifacts, pick a trigger topology, grant IAM, and roll out safely.

- [The four trigger topologies](#the-four-trigger-topologies)
- [Build: Lambda zip](#build-lambda-zip)
- [Build: container images](#build-container-images)
- [Deploying a container image to Lambda](#deploying-a-container-image-to-lambda)
- [Required IAM actions](#required-iam-actions)
- [Protect the rules and the function configuration](#protect-the-rules-and-the-function-configuration)
- [Protect the source bucket](#protect-the-source-bucket)
- [Which build is running](#which-build-is-running)
- [SQS: `ReportBatchItemFailures` is not optional](#sqs-reportbatchitemfailures-is-not-optional)
- [`max_object_bytes` is a buffer-mode cap, not a size limit](#max_object_bytes-is-a-buffer-mode-cap-not-a-size-limit)
- [Rollout guidance](#rollout-guidance)

## The four trigger topologies

Each topology is a **separate binary** compiling in exactly one `EventDecoder` via a Cargo feature — no runtime source sniffing, no decoder registry, no dead decoder code in the artifact.

```mermaid
flowchart LR
    S3[(CloudTrail<br/>S3 bucket)]

    S3 -->|direct notification| L1["lambda-s3<br/>decode-s3"]
    S3 --> SNS([SNS topic]) -->|notification| L2["lambda-sns<br/>decode-sns"]
    S3 --> SQS([SQS queue]) -->|poll| L3["lambda-sqs<br/>decode-sqs"]
    S3 --> EB([EventBridge]) -->|rule| L4["lambda-eventbridge<br/>decode-eventbridge"]

    L1 & L2 & L3 & L4 --> DEST[(Destination<br/>bucket)]
```

| Topology                          | Binary               | Feature              | Notes                                                                                                                                         |
| --------------------------------- | -------------------- | -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| S3 → Lambda (direct notification) | `lambda-s3`          | `decode-s3`          | Lowest latency, no intermediate queue.                                                                                                        |
| S3 → SNS → Lambda                 | `lambda-sns`         | `decode-sns`         | Fan-out to multiple subscribers possible.                                                                                                     |
| S3 → SQS → Lambda                 | `lambda-sqs`         | `decode-sqs`         | Buffering/backpressure; returns `batchItemFailures` — see the [warning below](#sqs-reportbatchitemfailures-is-not-optional).                  |
| S3 → EventBridge → Lambda         | `lambda-eventbridge` | `decode-eventbridge` | Rule-based routing; EventBridge object keys are **not** URL-encoded (S3/SNS/SQS-embedded S3 keys are form-urlencoded — `+` decodes to space). |

Build one binary at a time; the feature is additive but only one decoder is ever wired into a given binary's `main`.

The S3/SNS/SQS decoders skip any notification record whose `eventName` is not an `ObjectCreated:*` event (e.g. `ObjectRemoved:*`, `LifecycleExpiration:*`), so a notification configuration is not required to be scoped to `s3:ObjectCreated:*` — but scoping it that way still avoids invoking the Lambda at all for events it will only decode and discard.

## Build: Lambda zip

```sh
cargo install --locked cargo-lambda
cargo lambda build --locked --profile dist --target aarch64-unknown-linux-musl -p cloudtrail-rs-lambda-s3
# repeat -p for lambda-sns / lambda-sqs / lambda-eventbridge
```

Target: `aarch64-unknown-linux-musl`. Runtime: `provided.al2023`.

> **The `aws-lc-rs` vs `ring` gotcha.** The AWS SDK connector uses rustls with the **`ring`** crypto provider (see `crates/aws/src/http_client.rs`), _not_ the default `aws-lc-rs`. `aws-lc-rs` needs a working C toolchain for the musl cross-build and is the usual cause of a build that succeeds locally and fails only in CI. Keep `ring`.

Build with the `dist` profile (`opt-level = 3`, thin LTO), the one the shipped artifacts use. The `release` profile is `opt-level = 1` without LTO: it exists for fast CI builds and filters noticeably slower.

The CLI is a normal host binary, no `cargo lambda` needed:

```sh
cargo build --locked --profile dist -p cloudtrail-rs
```

The release pipeline builds both musl arches (`aarch64` and `x86_64`) for all four lambdas and the CLI on native-arch CI runners — see [development.md](development.md#release-process).

## Build: container images

The release pipeline also publishes minimal container images (one per module) to GHCR and Docker Hub. Because Rust's `lambda_runtime` crate speaks the Lambda Runtime API directly, the images use `gcr.io/distroless/static-debian13` (~2 MB) rather than the ~40 MB `public.ecr.aws/lambda/provided:al2023` base — a static musl `bootstrap` runs on distroless/static (which ships CA certs for S3/SSM TLS; the Runtime API endpoint is localhost HTTP). Final images are typically <10 MB: base + one stripped static binary.

```sh
# multi-arch manifest; Lambda needs a single-arch copy in ECR, see below
docker pull ghcr.io/boogy/cloudtrail-rs:lambda-s3-latest
```

Images are published for `lambda-s3`, `lambda-sns`, `lambda-sqs`, and `lambda-eventbridge`. Tags: `<module>-<version>` (immutable) and `<module>-latest` (moved only by the highest non-prerelease version). The CLI ships as a `tar.gz` archive on the GitHub Release and via the Homebrew cask, not as an image.

## Deploying a container image to Lambda

```mermaid
flowchart LR
    TAG["make tag on merged main<br/>git push origin v1.2.3"] --> GR["Release workflow (CI)"]
    GR --> IMG["multi-arch image<br/>ghcr.io/boogy/cloudtrail-rs:lambda-s3-1.2.3"]
    IMG -->|"copy one arch"| ECR["your private ECR repo<br/>(function's region)"]
    ECR --> FN["Lambda function<br/>PackageType: Image<br/>arch: arm64 | x86_64"]
```

Lambda runs images only from Amazon ECR in the function's region, and [does not support multi-architecture images](https://docs.aws.amazon.com/lambda/latest/dg/images-create.html). Verify the signature, then copy the one architecture the function uses:

```sh
TAG=ghcr.io/boogy/cloudtrail-rs:lambda-s3-1.2.3
# Resolve the tag once, so the image verified is the image pulled.
SRC="${TAG%:*}@$(docker buildx imagetools inspect "$TAG" --format '{{.Manifest.Digest}}')"
ECR=ACCOUNT.dkr.ecr.REGION.amazonaws.com/cloudtrail-rs:lambda-s3-1.2.3-arm64

cosign verify "$SRC" \
  --certificate-identity https://github.com/boogy/cloudtrail-rs/.github/workflows/release.yml@refs/tags/v1.2.3 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
docker pull --platform linux/arm64 "$SRC"
docker tag "$SRC" "$ECR"
docker push --platform linux/arm64 "$ECR"   # prints the digest
```

Images up to and including 0.6.3 cannot start: `/bootstrap` lacks the executable bit.

Create the function with `--package-type Image`, the matching `--architectures`, and `--code ImageUri=` set to the ECR repository `@<digest>`. Set the `CT_*` env vars (at minimum `CT_DEST_BUCKET`, `CT_RULES_URI` and `CT_SOURCE_BUCKETS`) on the function; the allowlist refuses events naming any other bucket. In production also set the three `CT_*_EXPECTED_BUCKET_OWNER` variables: `ExpectedBucketOwner` makes S3 reject a request to a bucket another account owns (bucket-name squatting, a deleted-and-recreated bucket). Zip deploys use the `bootstrap` zip artifact from the GitHub Release instead.

Before deploying a zip, download it with `checksums.txt` and `checksums.txt.cosign.bundle` from the same release and run both checks. The first proves who made the checksums, the second that the zip matches them:

```sh
cosign verify-blob --bundle checksums.txt.cosign.bundle \
  --certificate-identity https://github.com/boogy/cloudtrail-rs/.github/workflows/release.yml@refs/tags/v1.2.3 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
shasum -a 256 --ignore-missing -c checksums.txt   # must print "OK" for your zip
```

## Required IAM actions

Every binary needs these three, regardless of topology. The source, destination and `s3://` rules buckets must be in the function's region: requests to another region fail. A dry run does not show this for the destination bucket, because it writes nothing.

**Source bucket (read):**

```json
{
  "Effect": "Allow",
  "Action": "s3:GetObject",
  "Resource": "arn:aws:s3:::SOURCE_BUCKET/*"
}
```

```json
{
  "Effect": "Allow",
  "Action": "s3:ListBucket",
  "Resource": "arn:aws:s3:::SOURCE_BUCKET"
}
```

Without `s3:ListBucket`, S3 answers a missing object with 403 instead of 404, so `behavior.on_missing_object: skip` never applies and the event is retried until the DLQ.

**Destination bucket (write, including stream-mode multipart):**

```json
{
  "Effect": "Allow",
  "Action": ["s3:PutObject", "s3:AbortMultipartUpload"],
  "Resource": "arn:aws:s3:::DEST_BUCKET/*"
}
```

Add a lifecycle rule with `AbortIncompleteMultipartUpload` (for example, 1 day) to the destination bucket. A function that times out mid-upload cannot abort it, and S3 bills the orphaned parts until something does.

**Rules/config source (read) — matches whichever scheme `CT_RULES_URI` uses:**

```json
// ssm:///path/to/param  (SsmConfigSource calls GetParameter for both fetch and version-check)
{
  "Effect": "Allow",
  "Action": "ssm:GetParameter",
  "Resource": "arn:aws:ssm:REGION:ACCOUNT:parameter/path/to/param"
}
```

```json
// s3://bucket/key.yaml  (s3:GetObject also authorizes the HeadObject version check)
{
  "Effect": "Allow",
  "Action": "s3:GetObject",
  "Resource": "arn:aws:s3:::CONFIG_BUCKET/key.yaml"
}
```

**SSE-KMS buckets and queues, and `SecureString` parameters** — with a customer managed key, the role also needs, on that key:

| Key protects                     | Actions                                                            |
| -------------------------------- | ------------------------------------------------------------------ |
| Source or rules bucket           | `kms:Decrypt`                                                      |
| Destination bucket               | `kms:GenerateDataKey`, `kms:Decrypt` (multipart uploads need both) |
| Rules parameter (`SecureString`) | `kms:Decrypt`                                                      |
| SQS queue (`lambda-sqs`)         | `kms:Decrypt`                                                      |

Without `kms:Decrypt` on the queue's key, Lambda cannot read the messages: the function is never invoked and logs nothing. Alarm on `ApproximateAgeOfOldestMessage`.

An SSE-KMS queue or SNS topic needs a customer managed key whose key policy lets the sender use `kms:GenerateDataKey` and `kms:Decrypt`: `s3.amazonaws.com` for S3 notifications, `sns.amazonaws.com` for SNS to SQS. The AWS managed keys `aws/sqs` and `aws/sns` cannot grant this.

**Limit who can trigger the function.** In the resource policy of the queue, topic or function, restrict the AWS service principal:

- `s3.amazonaws.com`: `aws:SourceArn` = the source bucket ARN and `aws:SourceAccount` = the account that owns the bucket. A bucket ARN carries no account ID, so use both.
- `sns.amazonaws.com`: `aws:SourceArn` = the topic ARN.
- `events.amazonaws.com`: `aws:SourceArn` = the rule ARN. Do not add `aws:SourceAccount` to the function's policy: it [stops EventBridge from invoking the function](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-troubleshooting.html).

`source.allowed_buckets` refuses other buckets, but cannot detect a forged message that names an allowed one.

`file://` needs no IAM grant — it is a local path, used by the CLI and tests, never by a deployed Lambda.

**SQS-triggered binary only** — the event source mapping polls the queue under the execution role, so the role also needs:

```json
{
  "Effect": "Allow",
  "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
  "Resource": "arn:aws:sqs:REGION:ACCOUNT:QUEUE_NAME"
}
```

**On-failure destination or DLQ (`lambda-s3`, `lambda-sns`, `lambda-eventbridge`)** — the role also needs, on the target:

| Target                       | Actions                                                       |
| ---------------------------- | ------------------------------------------------------------- |
| SQS standard queue           | `sqs:SendMessage`                                             |
| SNS standard topic           | `sns:Publish`                                                 |
| S3 bucket (destination only) | `s3:PutObject` on the objects, `s3:ListBucket` on the bucket |

If the target uses a customer managed key, also allow `kms:GenerateDataKey` and `kms:Decrypt` on that key. Lambda can accept the configuration without them and then fail to deliver.

Standard Lambda basic-execution logging (`logs:CreateLogGroup`, `logs:CreateLogStream`, `logs:PutLogEvents`) is also required for EMF metrics to reach CloudWatch, as with any Lambda function.

The CLI's `filter`/`validate` S3 and SSM paths need the same actions above (an `s3://` batch `source` always needs `s3:ListBucket`), scoped to whatever bucket/prefix or parameter you point it at, under whatever credentials are active in your environment.

**Network:** the Lambdas and the CLI ignore `HTTP_PROXY` and `HTTPS_PROXY`. They need a direct route to S3 and, for `ssm://` rules, to SSM: in a VPC, use VPC endpoints or a NAT gateway.

## Protect the rules and the function configuration

Whoever can change the rules can suppress audit records, within one config TTL. Whoever can change the function or its trigger can stop delivery, and a function that is never invoked logs no error and emits no metric. Treat these as security controls, restrict them to your deployment role, and alert on their use:

- **Rules source:** `ssm:PutParameter` / `ssm:DeleteParameter` / `ssm:DeleteParameters` on the rules parameter, or `s3:PutObject` / `s3:DeleteObject` on the rules object. Enable versioning on that bucket. CloudTrail does not record object writes by default: turn on S3 data events for the rules object and alert on `PutObject`, `CopyObject`, `CompleteMultipartUpload`, `DeleteObject` and `DeleteObjects`.
- **Function:** `lambda:UpdateFunctionConfiguration` and `lambda:UpdateFunctionCode`. The environment can repoint `CT_RULES_URI` or `CT_DEST_BUCKET`, or set `CT_DRY_RUN=true`, which stops all delivery. CloudTrail omits the environment from the event, so alert on every such call. Also `lambda:DeleteFunction`, `lambda:PutFunctionConcurrency` (0 stops every invocation), `lambda:RemovePermission`, `lambda:PutFunctionEventInvokeConfig`, `lambda:UpdateFunctionEventInvokeConfig` and, if you use an alias, `lambda:UpdateAlias`.
- **Trigger:**
  - Every topology: `s3:PutBucketNotification` on the source bucket. It holds the SNS, SQS, Lambda and EventBridge delivery settings, so replacing it stops any of them.
  - SQS: `lambda:UpdateEventSourceMapping` (can disable the mapping or remove `ReportBatchItemFailures`), `lambda:DeleteEventSourceMapping`, `sqs:PurgeQueue`, `sqs:DeleteQueue`, `sqs:SetQueueAttributes`.
  - SNS (also when it feeds SQS): `sns:Unsubscribe`, `sns:SetSubscriptionAttributes`, `sns:DeleteTopic`, `sns:SetTopicAttributes`.
  - EventBridge: `events:DisableRule`, `events:DeleteRule`, `events:PutRule`, `events:RemoveTargets`.
- **Execution role and keys:** changes to the role's policies, and `kms:DisableKey` / `kms:ScheduleKeyDeletion` on any key the function needs.
- **Destination bucket:** `s3:PutBucketPolicy`, `s3:PutLifecycleConfiguration` (CloudTrail records it as `PutBucketLifecycle` or `DeleteBucketLifecycle`), `s3:DeleteBucket`.

CloudTrail can record a Lambda call with a version suffix (`UpdateFunctionConfiguration20150331v2`), so match these names by prefix in alerts. Also alarm when no object has been processed for longer than your normal quiet period: it catches a stopped trigger whatever the cause. Set that alarm to treat missing data as breaching: a function that is not invoked publishes no data, and by default the alarm never fires.

The function's own role needs only the read actions above for its rules. Alert from the unfiltered trail, not from this tool's output, so that no rule can hide the change.

## Protect the source bucket

The function reads the **current** version of the key an event names, not the version in the event. CloudTrail never overwrites a log file, but anyone else who can write to the bucket could replace or delete one before it is processed (SQS backlog, retry, DLQ redrive), or overwrite it later and replace the delivered copy.

- Allow `s3:PutObject`, `s3:DeleteObject` and `s3:DeleteObjectVersion` on the log prefix only to CloudTrail and your retention process.
- Enable versioning on the source and destination buckets, so the original survives an overwrite or a delete.

## Which build is running

Every Lambda logs its version and commit SHA once at cold start, as the first structured line of each new container's log stream:

```json
{
  "level": "INFO",
  "fields": {
    "message": "cloudtrail-rs starting",
    "version": "v1.2.3",
    "git_sha": "a1b2c3d4e5f6"
  }
}
```

`version` is the release tag and `git_sha` the commit it was built from — both baked in at build time (`crates/core/build.rs`; release.yml injects the tag + `github.sha`). Filter for `"cloudtrail-rs starting"` in CloudWatch Logs Insights to see which build each function is on. The CLI reports the same via `cloudtrail-rs --version`.

## SQS: `ReportBatchItemFailures` is not optional

> ⚠️ **This is silent, unrecoverable data loss if misconfigured.**

`lambda-sqs` returns `{"batchItemFailures":[...]}` built from the pipeline's per-object failures, so the event source mapping re-drives only the messages that actually failed. **If `ReportBatchItemFailures` is not enabled on the event source mapping, this response is silently ignored** and Lambda deletes the _entire_ batch on any `Ok` return — including the messages whose objects failed to process. That is silent, unrecoverable data loss: the source object is never retried and nothing shows up as an error.

If you cannot enable `ReportBatchItemFailures` on the mapping for some reason, set `CT_PARTIAL_BATCH_FAILURES=false` (`behavior.partial_batch_failures: false`). This fails the **whole batch** on any single-item failure instead of silently discarding a partial one — worse throughput under errors, but no silent loss. `partial_batch_failures: true` (the default) is only safe when `ReportBatchItemFailures` is actually enabled on the mapping.

### Sizing the queue

A function timeout returns no response, so partial batch responses cannot help: the **whole batch** is retried, including messages already done. Reprocessing them is safe (same destination key), but their receive counts rise and they can reach the DLQ along with the slow one.

- **Batch size:** small enough that a full batch of your largest objects, plus 16 seconds for a hung rules refresh, finishes within the function timeout. `1` stops one slow object from affecting others.
- **Visibility timeout:** at least six times the function timeout, plus `MaximumBatchingWindowInSeconds` if set ([AWS guidance](https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-configure.html)).
- **DLQ:** configure one with `maxReceiveCount` of at least 5 and a longer retention than the source queue, and alarm on its depth. Without one, a message that keeps failing is lost when its retention expires.

## `max_object_bytes` is a buffer-mode cap, not a size limit

`processing.max_object_bytes` caps what **buffer mode** reads of an object: the compressed body and, separately, the decompressed one. Total memory is higher; see [Choosing an `object_concurrency`](configuration.md#choosing-an-object_concurrency). The source object is read through a cap, so the fetch itself stops one byte past the limit instead of materializing an arbitrarily large object, and the decompressed body is capped again on the way out of the decoder. Whichever side reaches the limit first fails with `ObjectTooLarge`. (Capping the compressed read rejects nothing that would otherwise have survived: gzip output is never meaningfully larger than its input, so an object whose compressed size already exceeds the cap cannot decompress to under it.)

Stream mode has no equivalent cap, and that is deliberate: it decompresses, filters and uploads in chunks, holding a few records at a time, so there is no object size at which it needs to refuse. A single record is held whole, so stream mode refuses an object with a record or key over 8 MiB (counting the whitespace around it), or with more than 64 Mi (67,108,864) `[` and `{` characters in one value outside `Records`. CloudTrail writes neither. Such an object counts as unparsable: `behavior.on_parse_error` copies it verbatim, unfiltered (`copy`, the default), or fails it (`error`). The fail-open passthrough (`on_config_error: open` with no cached ruleset) and the unrecognized-object copy stream source to destination for the same reason — neither ever holds a whole object. The consequence is that `max_object_bytes` does not put a ceiling on what the pipeline will attempt:

- **`mode: auto`** (the default) — an object that blows the cap in buffer mode is **retried through stream mode**, which succeeds. The cap is a mode-selection backstop, not a rejection: it catches the highly-compressible object whose compressed size sat below `stream_threshold_bytes` and routed it to buffer mode by mistake — or the object that arrived with no size at all, which `auto` routes to buffer mode on purpose (a missing size must never pick the unbounded path). Nothing is rejected for being large.
- **`mode: buffer`** — the same retry applies.
- **`behavior.on_object_too_large: error`** — turns the retry off. An object over the cap in buffer mode then fails with `ObjectTooLarge` on every redelivery: a poison pill, not a skip. An object that `auto` sends straight to stream mode is still not capped.
- **`mode: stream`** — the cap is not consulted at all.

So the operational limit on object size is not this setting, it is the **function timeout**: an object too large to finish within it times out, and times out again on every retry. Memory is not the binding constraint in stream mode; wall-clock is.

That residual risk concentrates in the three **asynchronously invoked** topologies: `lambda-s3`, `lambda-sns` and `lambda-eventbridge`. Lambda retries a failed asynchronous invocation twice and then **discards the event** unless the function has an on-failure destination or a dead-letter queue. A DLQ on the SNS subscription or the EventBridge rule covers failures to _deliver_ to Lambda, not failures of the function. Only SQS keeps the message until its redrive policy moves it to a DLQ.

If you run `lambda-s3`, `lambda-sns` or `lambda-eventbridge`:

1. Configure an **on-failure destination** (or DLQ) on the function's async invocation config. This is the piece that makes a repeated failure recoverable instead of silent — it matters for every hard failure, not just oversized objects. Grant the role [access to the target](#required-iam-actions), and alarm on `DestinationDeliveryFailures` (or `DeadLetterErrors` for a DLQ): when that delivery fails, the event is lost.
2. Size the **timeout** against your largest expected object, not your median one, and alarm on Lambda `Duration` approaching it. Add 16 seconds: when the rules endpoint hangs, a rules refresh can take that long before the cached rules are used. Lambda's default of 3 seconds is too short.

   When S3 stops answering, one attempt gives up after 30 seconds for a download, or 30 seconds plus 1 second per 64 KiB sent, rounded up to a power of two, for an upload (158 seconds for an 8 MiB part, 300 at most). Completing a multipart upload can take 300 seconds. Each request is tried up to three times. A function timeout shorter than one attempt means a stalled request is never retried within the invocation, and the event is redelivered instead.
3. Leave `on_object_too_large: stream`. `error` converts "large object" from a mode switch into a permanent failure.

## Rollout guidance

```mermaid
flowchart LR
    A["Deploy with<br/>CT_DRY_RUN=true"] --> B["Watch RecordsDropped<br/>vs RecordsIn +<br/>RuleDrops per rule"]
    B --> C{"Drop rate &<br/>firing rules<br/>look correct?"}
    C -->|no| D["Tune rules,<br/>re-validate"] --> B
    C -->|yes| E["Flip CT_DRY_RUN=false<br/>(start excluding)"]
```

1. Deploy with `CT_DRY_RUN=true`. Every record is still evaluated and counted, but nothing is written to the destination bucket. **Dry run still consumes its events**: SQS messages are deleted and async invocations succeed, so those objects are never delivered later. Attach the dry-run function as an _additional_ subscriber (SNS or EventBridge fan-out, or its own queue) next to whatever delivers logs today. If it was the only consumer, backfill the window with `cloudtrail-rs filter` afterwards.
2. Watch the `RecordsDropped` EMF metric (namespace `CT_METRICS_NAMESPACE`, default `cloudtrail-rs`) against `RecordsIn` for a representative window. Cross-check against per-rule `RuleDrops` (dimension `Rule`) to confirm the rules that are supposed to be firing are the ones actually firing.
3. Once the drop rate and the rules responsible for it look correct, flip `CT_DRY_RUN=false` (or remove the override) to start actually excluding records.

Other metrics worth alarming on: `ParseErrors` and `ConfigLoadErrors` (both should normally be 0 or near-0), `ColdStart` (expected non-zero rate, not a problem by itself), `ObjectsSkipped`/`UnrecognizedObjects` (sanity-check against expected traffic shape).

The full metric reference — every counter, the two reconciliation invariants, and a prioritised alarm table — is in [Metrics](metrics.md). Three alarms there matter more than the rest:

- `RecordsIn != RecordsKept + RecordsDropped` — records entered the pipeline and were neither written nor accounted for as filtered.
- `sum(RuleDrops) != RecordsDropped` — the per-rule breakdown no longer accounts for the drops, so a rule's apparent effect cannot be trusted.
- `ObjectsFailed > 0` — under the default `partial_batch_failures: true` the handler returns `Ok`, so AWS's own `Errors` metric stays at zero while messages head for the DLQ.

---

See also: [Configuration](configuration.md) · [Architecture](architecture.md) · [Development](development.md)
