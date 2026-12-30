# CLI (`cloudtrail-rs`)

Local/offline companion to the Lambda binaries — the same `Engine` and `core::process::buffer_run`, no Lambda runtime involved. Lives in `crates/cli`, package name `cloudtrail-rs`.

- [Building](#building)
- [URIs](#uris)
- [`validate <uri>`](#validate-uri)
- [`validate-settings [path]`](#validate-settings-path)
- [`test <rules> <sample.json.gz>`](#test-rules-samplejsongz)
- [`filter <source> <dest> --rules <uri>`](#filter-source-dest---rules-uri)

## Building

```sh
cargo build --locked --profile dist -p cloudtrail-rs
# binary at target/dist/cloudtrail-rs
```

Prebuilt binaries are on the GitHub Release and in the Homebrew tap. There is no CLI container image.

## URIs

A rules/config `uri` accepts `ssm://`, `s3://`, `file://`, or a **bare local path** (no `scheme://` at all — read straight off disk, the ergonomic case for `examples/rules.example.yaml`). Any S3/SSM path needs AWS credentials resolved the normal SDK way (env, profile, instance role, …).

## `validate <uri>`

Builds the `Engine` from the rules document, prints rule/pattern counts, and warns (to stderr, non-fatally) about every rule the index could not anchor by `eventSource` or `eventName` (see [the `always` bucket](rules.md#the-rule-index-and-the-always-bucket)). Exit code is non-zero on an actual config/build error (bad YAML, invalid semver, unresolvable regex, duplicate rule name, empty `matches`, etc.).

```sh
cloudtrail-rs validate examples/rules.example.yaml
# 24 rules, 117 patterns compiled
# warning: rule "AWS Config Recorder" not indexed (eventSource regex ".*\.amazonaws\.com$", eventName regex "^(Describe|List|Get).*$" could not be reduced to a fixed set of literals): checked against every record
# warning: rule "Automated Tool Describe Operations" not indexed (eventName regex "^Describe.*$" could not be reduced to a fixed set of literals): checked against every record
echo $?   # 0
```

It also warns about a value that looks mistyped: whitespace around it or an invisible character in `equals` or `any_of`, or a `regex` with an invisible character, a final newline, or whitespace before `^` or after `$`. Such a value may never match, so with `negate: true` the condition always holds and the rule drops more than intended.

A local file over 4 MiB prints a warning, because Lambda refuses to load rules that large from `s3://`.

`--max-unindexed <PERCENT>` (0–100) is an opt-in CI gate: if more than `PERCENT` percent of rules land in the `always` bucket, `validate` exits 1 instead of 0. Omit it and behaviour is unchanged — the warnings still print, the exit code is still 0. Useful in CI to catch a ruleset that has silently lost its index (e.g. a regex edit that broke the anchored-literal shape the index extracts).

```sh
cloudtrail-rs validate examples/rules.example.yaml --max-unindexed 5
# ...same warnings as above...
# error: 2 of 24 rules (9%) could not be indexed, exceeding --max-unindexed 5
echo $?   # 1
```

### `--expected-bucket-owner <ACCOUNT_ID>`

For `validate` and `test` with `s3://` rules: the 12-digit id of the account that must own the bucket. S3 rejects the read if another account owns it, and the command fails. Use the value of `rules.expected_bucket_owner`, so that CI checks the same rules the Lambda loads. With rules that are not on S3 the option is an error, because nothing would check it.

```sh
cloudtrail-rs validate s3://my-config-bucket/cloudtrail/rules.yaml --expected-bucket-owner 111122223333
```

## `validate-settings [path]`

`validate` covers the _rules_ document; this covers the _settings_ document. It runs the file through the exact same `Settings::from_parts` the four Lambda binaries run at cold start — including every [validation constraint](configuration.md#validation-constraints) — so a value that would otherwise panic mid-invocation is caught before it ships. Because the release profile sets `panic = "abort"`, such a value is not a bad object, it is a poison pill: the process dies on every invocation until the DLQ or the retention window absorbs the backlog.

`path` is optional. Omit it to check a deployment's real environment before it goes live: it loads the file `SETTINGS_URI` names, if set, plus the `CT_*` overrides, exactly as a Lambda does. A path wins over `SETTINGS_URI`; use one when the file is not at the same place on your machine.

```sh
cloudtrail-rs validate-settings examples/settings.example.yaml
# settings OK
#   processing.mode:                   Auto
#   processing.stream_threshold_bytes: 8388608
#   processing.max_object_bytes:       134217728
#   processing.multipart_part_bytes:   8388608
#   processing.gzip_level:             6
#   processing.object_concurrency:     1
#   processing.gzip_chunks:            1
#   behavior.dry_run:                  false
#   behavior.on_config_error:          Open
#   behavior.on_parse_error:           Copy
#   behavior.on_object_too_large:      Stream
#   behavior.on_missing_object:        Error
#   behavior.on_unrecognized_object:   Copy
#   behavior.partial_batch_failures:   true
#   sqs.body_format:                   Auto
#   destination.bucket:                YOUR-DESTINATION-BUCKET
#   destination.key_prefix:            ""
#   destination.include_source_bucket: false
#   rules.uri:                         s3://YOUR-CONFIG-BUCKET/cloudtrail/rules.yaml
#   rules.ttl_seconds:                 300
#   source.allowed_buckets:            YOUR-CLOUDTRAIL-BUCKET
#   source.include_key_regex:          \.json\.gz$
#   source.exclude_key_regex:          (/CloudTrail-Digest/|/CloudTrail-Insight/|/$)
#   source.expected_bucket_owner:      not checked
#   destination.expected_bucket_owner: not checked
#   rules.expected_bucket_owner:       not checked
#   observability.metrics:             Emf
#   observability.namespace:           cloudtrail-rs
#   observability.log_level:           info
echo $?   # 0
```

Exit code is non-zero on any validation failure, with the offending key named in the error — the second thing CI should gate on, alongside `validate`.

## `test <rules> <sample.json.gz>`

Evaluates every record in a decompressed CloudTrail sample against the compiled ruleset and reports KEEP/DROP (with the dropping rule's name) per record, plus a kept/dropped summary — useful for spotting a rule that never fires (a YAML-quoting bug, a typo'd `field_name`, etc.) before it ships. A record that cannot be parsed is kept, as in the Lambda, and marked `unparsable`. For `s3://` rules, [`--expected-bucket-owner`](#--expected-bucket-owner-account_id) checks who owns the bucket.

```sh
cloudtrail-rs test examples/rules.example.yaml sample-cloudtrail-log.json.gz
# KEEP  record 1
# DROP  record 2 (rule: "EKS KMS Operations")
# ...
# summary: 500 records, 420 kept (84.0%), 80 dropped (16.0%)
```

## `filter <source> <dest> --rules <uri> [--settings <path>]`

Filters CloudTrail gzip objects through the exact same `buffer_run` / `stream_run` the Lambda binaries use. `source` and `dest` are each independently auto-detected:

- a **local file** — `source` filters that one object to `dest`: a file path, or an `s3://bucket/key` with the full object key (a path or prefix ending in `/` is refused);
- a **local directory** — every in-scope object under it is filtered, mirroring each object's relative path into `dest` (a directory, created as needed). Key regexes match that relative path, so the default exclude skips `AWSLogs/…/CloudTrail-Digest/` but not a `CloudTrail-Digest/` folder directly under the directory you pass. Symlinked files are read; symlinked directories are skipped with a warning. A file whose name is not valid UTF-8 is listed as failed;
- an **`s3://bucket/prefix`** — every in-scope object under that prefix is filtered, batch-style, same as a local directory.

Any other URI scheme (`S3://`, `s3a://`, `file://`) is an error, and so is `s3:/` with one slash. For a local path that looks like one, write `./…`.

Output is always gzip-faithful `.json.gz` with the canonical `application/x-gzip` / `gzip` content-type and content-encoding. Objects where every record is dropped are **not written** ("zero empty writes") — neither locally nor to S3. Output of an earlier run at the same destination is left in place, so after changing the rules, filter into an empty destination. Any S3-side `source`/`dest` needs AWS credentials resolved the normal SDK way (env, profile, instance role, …).

`filter` **refuses to write over any source object of the run** (`filter ./logs ./logs`, or overlapping directories or S3 prefixes such as `filter ./logs ./logs/sub` when a destination name is also a source) — the CLI's equivalent of the pipeline's self-trigger guard. Filtering in place destroys the original, and there is no undo for it. `behavior.dry_run` writes nothing, so it is exempt.

The check compares bucket names, so it **cannot recognize an S3 access point alias** (`…-s3alias`) of the other side's bucket. Never use an alias on one side and its bucket, or another alias of it, on the other: where the keys overlap, the originals are overwritten.

With a destination **inside** the source (`filter ./logs ./logs/filtered`), a second run also reads the first run's output and writes it again one level deeper (`filtered/filtered/…`). Use a destination outside the source, or add its path to `source.exclude_key_regex` in `--settings`. That replaces the default exclude, so keep its patterns too: `(^filtered/|/CloudTrail-Digest/|/CloudTrail-Insight/|/$)`. For an `s3://` source the pattern sees the full key: `^logs/filtered/`. Exclude only a directory that holds nothing but `filter` output: **excluded files are not protected from being overwritten**.

A new local output file gets the permissions of its local source file, limited by the umask, as with `cp`. A file that is replaced keeps its own. Directories, and files read from S3, get the umask default, so restrict the destination directory yourself if the logs are sensitive.

It also **refuses to write two objects of one run to the same local file**, which happens on a case-insensitive disk (the macOS and Windows default) when two names differ only in case. One is kept, the others are listed as failed, and the exit code is non-zero. A dry run does not detect this. A local destination that is a pipe, socket or device (`/dev/null`) is refused too, because writing replaces it.

### `--settings`: filter the way the deployment filters

Pass the deployment's settings document and a backfill selects and processes exactly the objects production would. Without it, built-in defaults apply, and `filter` refuses to run while `SETTINGS_URI` or any `CT_*` variable is set, since none of them would take effect. Honoured:

| Setting                                            | Effect on `filter`                                                                                                                                                                                                                                                                                                                    |
| -------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `source.include_key_regex`                         | Which objects are **in scope**: batch mode enumerates by these two patterns, not by a hardcoded `.json.gz` rule. A named single file is always processed — you asked for that one object.                                                                                                                                             |
| `source.exclude_key_regex`                         | See above; a key is in scope when it matches `include` and not `exclude`.                                                                                                                                                                                                                                                             |
| `source.allowed_buckets`                           | An `s3://` `source` naming any other bucket is refused before anything is read. Local sources are unaffected.                                                                                                                                                                                                                         |
| `processing.mode`                                  | `auto` \| `buffer` \| `stream`, per object, by the same rule the pipeline uses.                                                                                                                                                                                                                                                       |
| `processing.stream_threshold_bytes`                | Compressed size above which `auto` streams, for local files and S3 objects.                                                                                                                                                                                                                                                           |
| `processing.max_object_bytes`                      | Buffer mode's cap on the compressed fetch and on the decompressed body. An object over it is **retried through stream mode** — the same retry the Lambda performs — so nothing the Lambda handles fails a backfill. `on_object_too_large: error` opts out.                                                                                    |
| `processing.gzip_level`                            | Output compression level.                                                                                                                                                                                                                                                                                                             |
| `processing.multipart_part_bytes`                  | Part size for a streamed S3 write.                                                                                                                                                                                                                                                                                                    |
| `processing.gzip_chunks`                           | **Buffer mode only.** Gzip members the output is split into, compressed in parallel; `1` is a single member.                                                                                                                                                                                                                          |
| `behavior.dry_run`                                 | Evaluate and count every record, write nothing. Selects the destination, not the mode: an object that would stream is still previewed through stream mode (into a discard destination), so the preview's verdict is the real run's verdict. Unrecognized objects are counted, not failed, even under `on_unrecognized_object: error`. The summary also counts the unparsable objects that a real run would copy verbatim (`on_parse_error: copy`). |
| `behavior.on_unrecognized_object`                  | `copy` (default) \| `skip` \| `error` for an object with no `Records` array.                                                                                                                                                                                                                                                          |
| `behavior.on_parse_error`                          | `copy` (default) \| `error` for an object whose bytes will not parse at all — bad gzip, truncated, or not JSON. `copy` forwards it verbatim so nothing is lost to a parse failure.                                                                                                                                                    |
| `behavior.on_object_too_large`                     | `stream` (default) \| `error` for an object whose body exceeds `processing.max_object_bytes`. `stream` re-runs it through stream mode, which has no size cap and filters it normally.                                                                                                                                                 |
| `{source,destination,rules}.expected_bucket_owner` | Sent as `ExpectedBucketOwner` on S3 requests for `source`, `dest` and an `s3://` `--rules`. S3 rejects the request if another account owns the bucket. `validate` and `test` take no settings; pass them [`--expected-bucket-owner`](#--expected-bucket-owner-account_id).                                                                                                                |

Ignored, because the command line already says it or there is no Lambda around it: the rest of `destination.*` (`dest` is the destination) and `rules.*` (`--rules` is), `sqs.*`, `processing.object_concurrency` ([`--concurrency`](#speed-and-memory) replaces it), `behavior.on_config_error`, `behavior.partial_batch_failures`, `behavior.on_missing_object`, `observability.*`.

The document goes through the same `Settings::from_parts` validation `validate-settings` and the Lambdas run, `CT_*` overrides included. So `source.allowed_buckets`, `destination.bucket` and `rules.uri` must be set and valid (`rules.uri` needs a scheme), even though `filter` does not use the last two.

### Speed and memory

`filter` processes several objects at once. Output, failures and the summary keep the order of the listing.

| Option                   | Default | Effect                                                                                                                                              |
| ------------------------ | ------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--concurrency <N>`      | 16      | Most objects processed at once, 1 to 64.                                                                                                            |
| `--max-memory-mib <MIB>` | 512     | Approximate memory for object data, 64 to 1048576. An object waits until its share is free; one that needs more than the whole amount runs alone. |

- **Many small S3 objects**, the usual case: time goes to waiting for S3, so raise `--concurrency`.
- **Large objects:** time goes to memory and CPU, so raise `--max-memory-mib` if the machine has it.
- **Little memory:** lower `--max-memory-mib`, or set `processing.mode: stream`, which needs about `multipart_part_bytes` + 8 MiB per object whatever its size.

The amount covers object data only. The program itself and the list of source keys come on top: about 250 MiB for 1 million keys. Split a larger backfill by prefix, such as one day or region per run.

### Failures

A batch does **not** stop at the first bad object. Every object is attempted, the summary still prints, and the failures are listed afterwards on stderr with a non-zero exit — so a large backfill tells you exactly which objects need a second pass instead of dying halfway with no report. Closing the output early (`| head`) does not stop it either.

The source is listed in full first. If any part of it cannot be listed, such as an unreadable subdirectory, `filter` exits non-zero before processing anything. If nothing under it is in scope, including a mistyped `s3://` prefix, `filter` prints `no in-scope objects found under …` and exits zero.

**Local → local (see filtering happen with plain folders, no AWS needed):**

```sh
mkdir -p in out
cp cloudtrail-sample-*.json.gz in/
cloudtrail-rs filter in/ out/ --rules examples/rules.example.yaml
#   a.json.gz -> out/a.json.gz
#   b.json.gz -> (all records dropped, nothing written)
# processed 2 object(s): 1 written, 1 fully dropped, 0 copied verbatim, 0 skipped, 0 failed
# records: 4 in, 2 kept, 2 dropped
```

**Backfill with the deployment's own settings:**

```sh
cloudtrail-rs filter s3://raw-cloudtrail/AWSLogs/ s3://ct-siem-sync/backfill/ \
  --rules ssm:///cloudtrail-rs/rules \
  --settings settings.yaml
```

**Local → S3:**

```sh
cloudtrail-rs filter in/ s3://ct-siem-sync/backfill/ --rules examples/rules.example.yaml
```

**S3 → local** (pull, filter, and inspect a prefix without writing back to AWS):

```sh
cloudtrail-rs filter s3://raw-cloudtrail-bucket/AWSLogs/ ./filtered/ \
  --rules ssm:///cloudtrail-rs/rules
```

**Single file → single file:**

```sh
cloudtrail-rs filter sample.json.gz filtered.json.gz --rules examples/rules.example.yaml
```

---

See also: [Rules](rules.md) · [Configuration](configuration.md)
