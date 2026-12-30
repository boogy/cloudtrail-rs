# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- **S3 and SSM error replies are no longer logged whole.** For an expired or mismatched session token, AWS can repeat the token in its reply, and the whole reply went to the logs, the Lambda error and the CLI output. Errors now show the code, message, HTTP status and request IDs.
- **The example rule for Kubernetes service accounts needs your account ID and source addresses.** It dropped every `AssumeRoleWithWebIdentity` for a role with a matching name, in any account and from any address, so the use of a stolen service account token left no record. **If you copied this rule, compare it with the new version** and set both values. The v2 example dropped web-identity sign-ins to every role of its sandbox account; it now names one role.
- **Five example rules drop only what their name says.** They were too broad, so stolen credentials could act without leaving a record. **If you copied one, compare it with the new version** and set your own role, bucket and account:
  - "IAM Session Renewals" dropped a session for any role, in any account. It now names the assumed role.
  - "Terraform State Operations" accepted any bucket and any `terraform-*` role. It now names one of each.
  - "S3 writes to the known noisy bucket" matched every bucket starting with `build-artifacts-`. It now names one.
  - "DataDog Integration" dropped every `Get*` call, `GetPasswordData` and `GetLogEvents` included. Of these it now drops only `GetMetricData` and `GetMetricStatistics`.
  - "ECR image pulls from non-production roles" also dropped pulls by production roles with a path, such as `role/app/prod-api`.
- **The v2 example rule for the sandbox account names the calling role.** It dropped every successful `AssumeRole` into that account, whoever made it, so stolen credentials could enter it without leaving a record. **If you copied "Events touching any sandbox-account resource", compare it with the new version** ("Sandbox-account roles assumed by one role") and set your role.
- **The v2 example rule for KMS decrypts names one role.** It dropped every successful `Decrypt` an assumed role made through an AWS service, in any account, so stolen role credentials reading KMS-encrypted S3 objects left no decrypt record. **If you copied this rule, compare it with the new version** and set your role.
- **A rule with `[*]` no longer multiplies memory use.** With one in the ruleset every record was parsed into a full tree, about 100 times its size for a record made of tiny objects: a 12 KB gzip file took 780 MB. Memory is now the same as without `[*]`, and the other rules are no longer slowed down.
- **A malformed event can no longer write its whole payload to the log.** The decode error quoted a wrongly typed string in full, up to the size of the message, on every redelivery. Errors now keep the first and last 256 bytes. An event naming a key over 1,024 bytes or a bucket over 255, which S3 cannot have sent, is refused as undecodable.
- **A stalled upload is retried sooner.** Every upload attempt waited 300 seconds for S3 to answer, even for a file of a few KB, so a function with a shorter timeout was killed before the first retry and the whole SQS batch was redelivered. The limit is now 30 seconds plus 1 second per 64 KiB sent, rounded up to a power of two so that uploads of different sizes share connections, at most 300. An upload slower than about 64 KiB/s can now time out.
- **A failed read from S3 logs its cause.** The log said only "streaming error".
- **BREAKING: settings validation rejects a `destination.key_prefix` that is blank or starts or ends with whitespace.** Every log was written under a key its readers do not look at, without an error. The Lambda startup line now shows the destination bucket and prefix.
- **`test` escapes control characters in rule names.** A name in an untrusted ruleset could send escape sequences to the terminal or forge KEEP and DROP lines.
- **`validate` warns when a local rules file is over 4 MiB.** Lambda refuses to load one that large from `s3://`, which showed only after the upload.
- **Re-running a failed Homebrew job of an older release no longer moves the cask back.** The job used the "latest" answer of the first run; it now checks again.
- **Docs:** the alerts for changes to the rules, function and destination use the event names CloudTrail records, and name the ones that were missing. Writes to an `s3://` rules object are recorded only with S3 data events on.
- **Docs:** the "function not triggered" alarm must treat missing data as breaching. With the CloudWatch default it never fires.
- **Docs:** how to verify the signature and checksum of a Lambda zip before deploying it.
- **`cli filter` refuses a source or destination with an unsupported URI scheme** (`S3://`, `s3a://`, `file://`). It took the destination as a local path, wrote the output to a folder named `S3:`, and reported success.
- **`cli filter` refuses a source or destination that starts with `s3:/` and one slash.** It wrote the output to a local folder named `s3:` and reported success.
- **The Rust compiler is pinned** in `rust-toolchain.toml`, which CI and the release now use. They took the newest stable on the day, so a tag could not be rebuilt with the same compiler and a new release broke unrelated pull requests. Dependabot proposes updates.
- **Documented source builds and `make lambda-build` use `--locked`.** With a stale `Cargo.lock` they built dependency versions nobody had checked.
- **`make lambda-build` and the documented build command produce static musl binaries**, like the released ones. `--arm64` builds for glibc, which the distroless image does not have.
- **`make ci` runs the dependency policy check that CI enforces** (bans, licenses, sources).
- **`make version-check` fails when the version cannot be read.** It printed `ok` with an empty version. `make core-no-aws` no longer fails in a checkout whose path contains `aws-`.
- **Dependabot updates both CodeQL actions in one pull request.** Separate ones failed the scan.
- **CodeQL runs on `main` are no longer cancelled by the next push.**
- **One crafted record can no longer make a whole log file unparsable.** `serde_json` 1.0.157's `RawValue` rejects any record holding an object whose first key is `$serde_json::private::RawValue`. The file was then copied unfiltered, or not delivered under `on_parse_error: error`. Records are now captured without `RawValue`, which also saves buffer mode a second scan of each one. No release was affected.
- **BREAKING: settings validation rejects a `source.exclude_key_regex` that matches every CloudTrail log key the include allows** (`\.json\.gz$`, `AWSLogs/`, `/CloudTrail`). Every log was skipped while its event was acknowledged. To process only other keys, narrow `include_key_regex`.
- **BREAKING: settings validation rejects a `source.include_key_regex` or `exclude_key_regex` that starts or ends with whitespace.** A trailing newline (a YAML `|` block) made the include match nothing, so every log was skipped.
- **`validate-settings` without a path loads the file `SETTINGS_URI` names**, as the Lambdas do. It ignored the variable and could approve settings the Lambda would not use. `filter` without `--settings` now refuses `SETTINGS_URI`, as it does `CT_*`.
- **Docs:** `s3:PutBucketNotification` on the source bucket can stop delivery in every topology, not only the S3 one.
- **Docs:** the KMS permissions for an encrypted SQS queue or SNS topic are listed. Without them events are never delivered, and the function logs nothing.
- **BREAKING: a `CT_*` or `SETTINGS_URI` value that is not valid UTF-8 is an error.** It was treated as unset, so a restriction could be missing without a message.
- **An active `dry_run` is logged as a warning at cold start.** At `log_level: warn` nothing in the log said that no object is written.
- **`validate-settings` prints the key filters, key prefix, missing and unrecognized object policies, partial batch failures and SQS body format.** The Lambda startup line shows the key filters.
- **Container images are published only after the GitHub Release succeeds.** A failed release could still push images and move `latest`.
- **The release builds the macOS CLI on `macos-26`.** GitHub retired `macos-14`, so the next release could not have completed.
- **The PR labelling workflow runs on `pull_request`** instead of the privileged `pull_request_target`, which GitHub now blocks by default. Label fork PRs by hand.
- **`cli filter` no longer replaces a source log reached through an unusual path.** With a destination such as `new/../logs` where `new` did not exist, or another mount path of the same directory, the check that protects the source did not recognize it. The source was replaced by its filtered copy and the run exited zero.
- **`cli filter` fails a file whose name is not valid UTF-8.** On Linux it could read a similarly named file instead, count that one twice and exit zero.
- **`cli filter` refuses a destination that is a pipe, socket or device.** It replaced it with a regular file.
- **`cli filter` refuses to write two objects of a run to one local file.** On a case-insensitive disk, two S3 keys that differ only in case overwrote each other, and the run still reported both as written.
- **BREAKING: settings validation rejects a `source.exclude_key_regex` that matches every key** (empty, `.*`, `foo|`). It skipped every object while its events were acknowledged, so no log was delivered and `validate-settings` reported OK. An empty `CT_SOURCE_EXCLUDE_KEY_REGEX` is now an error too. To exclude nothing, use `^$`.
- **The example rules and docs snippets no longer drop events on values the caller chooses.** Several matched on `userAgent`, `roleSessionName` or `type: AssumedRole` alone, so stolen role credentials could hide by copying a string. They now also need a role ARN or a resource. **If you copied rules from `examples/` or `docs/rules.md`, compare them again**, and replace the placeholder account and role names.
- **Four example rules that could never match now do.** They looked for a session or service name in `sessionIssuer.principalId`, which holds only the role's ID.
- **The example rules use the names CloudTrail records.** CloudWatch metric and alarm calls have the source `monitoring.amazonaws.com`, not `cloudwatch.amazonaws.com`, so the DataDog rule kept them. `InvokeFunction` is not an event name and is removed.
- **Buffer mode no longer allocates per record.** An object made of millions of tiny records took many times its decompressed size in memory. Memory now follows the decompressed size.
- **`validate` warns about more match-anything regexes** (`\w+`, `^[A-Za-z0-9]+$`, `.{9,}`).
- **A rule with `[*]` no longer changes how the other rules read a record.** With one in the ruleset, a record containing the object key `$serde_json::private::RawValue` had that key's text parsed as JSON, so a rule could drop a record that lacks the field, or keep one it should drop.
- **Stream mode makes no multipart calls when it does not need them.** Output shorter than one part is a single `PutObject`; an object whose records are all dropped sends nothing. Both used to create an upload first.
- **Docs:** never set `destination.bucket` to an access point alias of a source bucket: the self-trigger guard cannot recognize it.
- **Docs:** `cli filter` does not recognize an access point alias of the source bucket either, keeps the output of an earlier run when every record is now dropped, reads that output again when the destination is inside the source, and exits zero when nothing is in scope.
- **Docs:** the list of permissions to restrict and alert on now covers what stops delivery without an error: triggers, concurrency, queues, topics, keys and the destination bucket.
- **An ignored advisory that no longer applies fails `cargo deny`**, and the stale `h2` exception is removed.
- **The example rules and the v2 snippets in the docs and README no longer drop security evidence.** Copied as they were, they dropped failed and root console sign-ins, denied `AssumeRole` calls, `PutConfigRule`, root activity, and in two snippets every KMS call. **If you copied rules from `examples/`, `docs/rules.md` or `README.md`, compare them with the new versions.** A failed `ConsoleLogin` has no `errorCode`, so `errorCode` + `absent: true` does not keep it.
- **Stream mode limits the memory one value can take.** A multi-gigabyte record, key or nesting in a small compressed object could exhaust the Lambda's memory. An object with a record or key over 8 MiB, or over 64 Mi brackets in one value outside `Records`, now counts as unparsable, so `behavior.on_parse_error` applies.
- **A self-trigger on SQS fails only its own message** when `partial_batch_failures` is on. One event for an object under `destination.key_prefix` in the source bucket failed the whole batch and could push healthy messages to the DLQ. Alarm on `ObjectsFailed`: Lambda `Errors` no longer moves for it on SQS.
- **`cli filter` escapes control characters in object names it prints.** An S3 key could send escape sequences to the terminal or forge output lines.
- **`cli filter` refuses an `s3://` destination ending in `/` for a single local file.** It wrote an object whose key was the prefix itself.
- **A release is published only after CI passes on the tagged commit.** CI runs on `main` are no longer cancelled by the next push.
- **Workflows do not leave the GitHub token in the checkout**, except where the Homebrew job pushes.
- **Docs:** `CT_SOURCE_BUCKETS` is listed among the mandatory settings.
- **`cli filter` refuses to overwrite any source object of the run**, not only the one being filtered. With overlapping source and destination (`filter logs logs/sub`), a source could be replaced before it was read, losing its records with exit code 0.
- **A rule field path deeper than 128 segments is rejected at load.** No parsed record nests deeper, and an extreme path overflowed the stack when the ruleset was replaced. Run `cloudtrail-rs validate` before upgrading: one such path fails the whole ruleset.
- **Docs:** restrict writes to the source bucket and version it (the current object is read, not the event's version); size the SQS batch, visibility timeout and DLQ, because a timeout retries the whole batch.
- **A deleted and recreated SSM rules parameter is picked up by warm Lambdas.** Its version restarts at 1, so a container holding version 1 of the old parameter kept the old rules. The modification date is now part of the change check.
- **BREAKING: settings validation rejects an `observability.namespace` CloudWatch refuses** (blank, over 255 characters, leading `:`, not printable ASCII) when `metrics` is `emf`. Every metric was dropped silently. Run `cloudtrail-rs validate-settings` before upgrading.
- **`RuleDrops` is published for rules whose name is not printable ASCII.** CloudWatch refused the dimension value (an em dash was enough). Such characters are now escaped in the `Rule` dimension.
- **`cli validate --max-unindexed` rejects values above 100**, which made the gate impossible to fail.
- **BREAKING: an empty rule `regex` is rejected at load.** It matched every value, so a template variable that expanded to nothing could make a rule drop every record. Run `cloudtrail-rs validate` before upgrading: one such rule fails the whole ruleset. Write `.*` for a deliberate presence test.
- **`validate` warns about a rule whose only positive conditions are match-anything regexes** (`.*`, `^`, `Foo|`), as it already did for negated/absent-only rules.
- **Docs:** dry run consumes its events, so it must not be the only live consumer; a negated condition is true when its field is missing; who can write the rules or function configuration must be restricted.
- **Settings validation rejects `processing.multipart_part_bytes` above 5 GiB** (S3's part maximum). A larger value passed validation and failed or aborted the Lambda on the first streamed object.
- **Settings validation rejects a destination bucket that is also an allowed source bucket with an empty `destination.key_prefix`.** Every object from it would be refused as a self-trigger.
- **A rule regex using `\<` or `\>` (word boundaries) is no longer indexed as a literal.** `^\<Foo$` was indexed under `<Foo`, so a record with `Foo` skipped the rule and was kept instead of dropped.
- **`cli filter` refuses a source key that would collide on a local destination** (`a//b`, `a/./b`). It mapped onto the same file as `a/b` and silently overwrote it.
- **`cli filter` keeps `a\b.json.gz` and `a/b.json.gz` apart on Linux and macOS.** Both became the key `a/b.json.gz`, so with an `s3://` destination one overwrote the other and the run reported success.
- **`cli filter` refuses an empty source or destination.** An unset shell variable as `dest` wrote a directory run into the current directory.
- **`cli filter` writes local buffer-mode output atomically**, like streamed output: a failed write leaves nothing behind, and a symlink at the destination is replaced, not written through. The new file keeps the permissions of the one it replaces, or takes those of its local source: a log only its owner could read was copied to a file every user could read.
- **`cli test` reads a sample the way `filter` and the Lambdas do.** One record with a lone surrogate escape failed the whole sample, though the Lambda keeps it; it is now reported as kept and unparsable. A sample that is an array (`[[…]]`) was accepted, though the Lambda does not filter it.
- **`cli filter` warns when records could not be parsed.** They are kept without applying any rule, and the summary counted them as ordinary kept records.
- **`cli filter` skips non-regular files in a local source tree.** A FIFO hung the run.
- The Lambda container image runs as a non-root user (65532) outside Lambda.
- **Stream mode stops reading the source when the upload fails.** It used to download and decompress the rest of the object first, which on a large object could run the Lambda into its timeout (failing a whole SQS batch instead of one item).
- **Buffer mode no longer builds a JSON tree for a non-envelope object.** Up to `max_object_bytes` (128 MiB) of valid JSON without a `Records` array was parsed into a `serde_json::Value` just to be discarded, multiplying its memory. It is now checked the way stream mode checks it, so deep nesting, a lone surrogate or invalid UTF-8 outside `Records` is `Unrecognized` in both modes.
- **BREAKING: `rules.uri` has no default and is required** (settings file or `CT_RULES_URI`). The old default, `s3://sec-config/cloudtrail/rules.yaml`, named a bucket anyone could register; a deployment that forgot the setting would load exclusion rules from it.
- **`ExpectedBucketOwner` on every S3 call**, opt-in per side: `source.expected_bucket_owner`, `destination.expected_bucket_owner`, `rules.expected_bucket_owner` (`CT_SOURCE_EXPECTED_BUCKET_OWNER`, `CT_DEST_EXPECTED_BUCKET_OWNER`, `CT_RULES_EXPECTED_BUCKET_OWNER`). S3 rejects a request to a bucket another account owns. Values must be 12-digit account ids.
- **BREAKING: source bucket allowlist, required**: `source.allowed_buckets` / `CT_SOURCE_BUCKETS`. An event naming any other bucket fails that object without reading it. Settings without one fail validation, so a Lambda cannot start reading any bucket it is sent. `cli filter` without `--settings` still accepts any bucket.
- **The EventBridge decoder requires `source: "aws.s3"`.** `PutEvents` cannot forge an `aws.*` source, so a custom event shaped like an S3 notification is now a decode error instead of a read of the bucket it names.
- **`cli filter --settings` honours the three `expected_bucket_owner` settings** for `source`, `dest` and an `s3://` `--rules`.
- **Nothing is published until every image passes its scan.** Trivy ran after the images were pushed, tagged `-latest` and signed, and never gated the zips or the Homebrew cask. A `scan` job now gates the GitHub Release, all images and the cask, on both architectures.
- **A release fails on a RustSec advisory.** Trivy cannot see crates inside a static binary, and CI's advisory check does not block.
- **A release tag must point at a commit on `main`.**
- **`cli filter --settings` honours `source.allowed_buckets`** for an `s3://` source.
- The MiniStack test image is pinned by digest.
- Dependabot also updates the MiniStack test image.
- **A blank or space-padded `source.allowed_buckets` entry in the settings file is an error**, as it already was for `CT_SOURCE_BUCKETS`.
- **Image verification pins the exact release workflow and tag.** The documented `cosign verify` accepted a signature from any workflow in the repository.
- **Archives are attested before the GitHub Release is created**, so a failed attestation blocks publishing.
- **A `rules.uri` with an empty part is an error** (`s3:///rules.yaml`, `s3://bucket/`, `ssm://`, `file://`). It passed validation, never loaded, and under `on_config_error: open` every object was copied unfiltered.
- **A `CT_*` variable that no setting reads is reported**, in the Lambda log, by `cli validate-settings` and by `cli filter --settings`. A misspelled control was silently off. The Lambda also logs its effective controls at cold start.
- **A `rules.uri` that can never load is an error**: a name, path, bucket or key padded with whitespace, or an SSM path without its leading `/` (`ssm://ct/rules` instead of `ssm:///ct/rules`).
- **A blank or space-padded `destination.bucket` is an error**, instead of failing every write.
- **Image tags are created only after signing.** A failed signature used to leave unsigned images under the version and `-latest` tags.
- **Only the highest version moves `-latest`, the GitHub "latest" release and the Homebrew cask.** Releasing or re-running an older version downgraded all three.
- **The documented image copy verifies and pulls the same digest.** It resolved the tag twice.
- **Release binaries are built without a restored CI cache.**
- CI and the Makefile build with `--locked`; a stale `Cargo.lock` used to pass CI and fail at release time.
- `make sample` works: the log file it reads was never in the repository.
- The example settings use placeholder bucket names that nobody can register.
- **`s3://` rules are capped at 4 MiB.** A larger object, declared or streamed, fails the load instead of being read into memory whole. Run `cloudtrail-rs validate` before upgrading: it warns about a local rules file this large.
- **`cli filter` skips symlinked directories** under a local source; a link back to a parent made it walk the tree until the OS refused.
- **`rules.expected_bucket_owner` is reported only where it applies.** The startup log and `cli validate-settings` showed it as an active control for `ssm://` and `file://` rules, which never send it.
- **`cli filter` without `--settings` refuses to run while `CT_*` variables are set.** They apply only through `--settings`, so an exported `CT_SOURCE_BUCKETS`, `CT_DRY_RUN` or owner check was silently off.
- **Dry run never writes.** With `on_config_error: open` and a failed rules load, `behavior.dry_run` still copied the object to the destination.
- **A `!tag` in a rules file is refused.** `!disabled` on a rule or `!not` on a value was ignored without a message, so the rule stayed active or matched the opposite of what it said. **Run `validate` before you upgrade:** a deployed file with such a tag no longer loads, and the default `on_config_error: open` then delivers every log unfiltered. Quote text that starts with `!`.
- **A v2 field path with outer whitespace or an invisible character is refused.** No record has such a field, so `absent: true` or `negate: true` on it was always true and dropped more records than intended. The upgrade note above applies here too.
- **`validate` warns about a value that looks mistyped**: whitespace around it or an invisible character in `equals` or `any_of`, or a `regex` with an invisible character, a final newline (as with `regex: |`), or whitespace before `^` or after `$`. Such a value may never match, so with `negate: true` the rule dropped the records it was meant to keep.

### Added

- **`cli filter` processes several objects at once**, 16 by default. In a test with 30 ms per S3 request, 400 small objects took 2 seconds instead of 30. `--concurrency` changes the number and `--max-memory-mib` limits the memory for object data, 512 MiB by default. Output keeps the order of the listing.
- **`cli validate` and `cli test` accept `--expected-bucket-owner <ACCOUNT_ID>`** for `s3://` rules. S3 rejects the read if another account owns the bucket. `filter` and the Lambdas already had this check through the settings.
- **`destination.include_source_bucket` / `CT_DEST_INCLUDE_SOURCE_BUCKET`** writes to `{key_prefix}{source bucket}/{source key}`. With several `source.allowed_buckets`, the same key in two of them was one destination object, and the later write replaced the earlier without an error. It is off by default, so existing keys do not change; the function warns at startup when several source buckets are set without it.

### Changed

- **Buffer mode needs about 40% less memory.** Survivors are compressed as they are found, not collected into a second copy of the body first. A 90 MiB body now peaks at about 108 MiB instead of 185, for 1–2% more CPU time. `gzip_chunks` above 1 is unchanged. At `gzip_level: 1` the compressed bytes can differ from the previous version; the decompressed content is the same.
- **Stream mode is faster for most workloads**, by 0 to 17% depending on rules and records. Parsed records reach the filter in groups of about 32 KiB, not one at a time.
- **Large rulesets are faster when many rules list the same busy event in `any_of`**: about 26 to 30% less time with 300 such rules, 0 to 5% with smaller rulesets. A rule with thousands of similar `any_of` values can be about 3% slower.
- **Stream mode is about 4.6x faster** (117 MB, 100,000 records: 2.26 s to 0.49 s). The JSON parser read the decompressed body one byte at a time.
- **SDK timeouts.** S3 data clients: 5 s connect, 30 s read (300 s for uploads, whose read timeout also covers sending the body). Config clients (S3/SSM rules): 3 s per attempt, 8 s across retries. A stalled connection now fails the attempt instead of consuming the Lambda deadline. The 8 s cap covers the whole S3 rules download, body included.
- **A failed rules refresh backs off.** While a ruleset is cached, `ConfigStore` retries an expired-but-failing source after `min(ttl, 10 s)` instead of on every call, and logs each failure. With nothing cached, every invocation retries.
- **Buffer mode runs on the blocking pool** (`spawn_blocking`), so decompression and evaluation no longer stall the async workers when `object_concurrency > 1`. Objects can now be filtered at the same time, so their buffers overlap in memory more often; the worst case in the docs is unchanged.
- **`cli validate` warns about rules with only negated/`absent` conditions**; such a rule can drop nearly every record.
- **BREAKING: an unknown `observability.log_level` / `CT_LOG_LEVEL` is an error.** Accepted: `trace`, `debug`, `info`, `warn`, `error`, in any case.
- **BREAKING: a `rules.uri` without a supported scheme fails settings validation**, instead of every cold start. This includes `cli filter --settings`.
- **`cli validate-settings` prints the security controls**: `allowed_buckets`, the three `expected_bucket_owner` values, `dry_run` and `on_config_error`.
- A failed multipart abort is logged, by the CLI too (on stderr, with the upload ID).
- Dependencies refreshed (`cargo update`); GitHub Action pins and the distroless base digest moved to their latest releases.

### Fixed

- **`cli filter s3://…` streams large objects directly**, as the Lambda does. The size from the bucket listing was ignored, so every object was first read into memory, and one over `max_object_bytes` was downloaded twice.
- **Container images start.** `/bootstrap` was published without the executable bit, because workflow artifacts drop file modes. The release now also starts every image, on both architectures, before publishing.
- **Buffer mode no longer accepts a top-level JSON array as an envelope.** `[[…]]` was filtered in buffer mode and unrecognized in stream mode; both now treat it as unrecognized.
- **A v2 field path with a `]` but no `[` is refused when the rules load**, like other malformed subscripts. `resources0].ARN` was read as a key that no record has, so a rule with `absent: true` or `negate: true` on it dropped records it should keep. Run `cloudtrail-rs validate` before upgrading: one such path fails the whole ruleset.
- **`BytesIn` counts the whole object when a malformed one is copied in stream mode**, not only the part read before the parse error. It also counts the bytes read of a compressed object over `max_object_bytes` with `on_object_too_large: error`, and those read before a download fails in buffer mode; both were zero.
- **`ObjectsCopiedUnparsed` counts only completed copies.** A failed write was counted, then counted again on redelivery.
- **A rule is indexed by any condition on `eventSource` or `eventName` that has literals.** Only the first was tried, so `absent: false` or an open-ended regex before an `any_of` on the same field left the rule in the `always` bucket and could fail `validate --max-unindexed`. The records dropped are the same.
- **A dry run reports an unreadable or missing source when the rules cannot load.** With `on_config_error: open` it counted the object as processed without opening it.
- `cli filter --settings` honours `processing.multipart_part_bytes`.
- `cli validate-settings` also prints `rules.ttl_seconds` and the `observability` settings.
- **The CLI loads `s3://` and `ssm://` rules when credentials take more than 3 seconds**, as with a `credential_process` helper that asks for an MFA code. The command failed after 8 seconds and started the helper three times. The limit is now 60 seconds.
- **`mode: buffer` and `mode: stream` accept a `max_object_bytes` below `stream_threshold_bytes`.** Only `auto` uses the threshold, but every mode was refused at startup.
- **`cli filter s3://…` fails when a bucket listing is cut short.** A truncated page without a continuation token, which some S3-compatible stores can return, was taken as the last one, so the remaining logs were skipped and the run reported success.
- `cli filter` of a single file to a local path ending in `/` says that the destination must be a file. It failed with a confusing write error and could leave an empty directory. A dry run, or a run that drops every record, is now refused too.
- **`observability.log_level` / `CT_LOG_LEVEL` takes effect.** It was parsed and ignored. `debug` and `trace` apply to this project's code only.
- **The CLI accepts AWS profiles that use IAM Identity Center (SSO), `credential_process` or `aws login`.** Every `s3://` or `ssm://` command failed with an error about a missing cargo feature.
- **A source archive built inside another git repository reports its own version**, not that repository's tag and commit.
- **A local build reports `-dirty` after an edit in any crate, the root `Cargo.toml` or `Cargo.lock`.** The build script ran again only for a commit or tag, so a rebuilt binary could name a clean version it did not match. Release builds were never affected: CI sets the version.
- The `cli filter` dry-run summary counts the unparsable objects that a real run would copy verbatim. They were counted only as evaluated.
- **Rules and settings files that start with a byte order mark load**, as some Windows editors write them. Most were refused with an unrelated error about several documents. **A deployed rules file that failed for this reason starts filtering after the upgrade**: check it with `validate` and `test`.

### Documentation

- **Rules match numbers in a normalized form**, not as written in the log: `1e2` is matched as `100.0`. `docs/rules.md` said the JSON text, so a rule with `negate: true` could drop more than intended.
- **Memory per `object_concurrency` slot is stated correctly.** The settings table gave half of what a slot could take, and `max_object_bytes` was described as the memory limit; it caps each buffer, not the total.
- `cli filter --settings` also needs `source.allowed_buckets`; the CLI guide left it out.
- `destination.key_prefix` must not be the start of the source keys when both use one bucket; the self-trigger guard fails those objects.
- Removed the example rule "Security Hub Findings Collection". It never dropped anything: the role it names has no permission for those calls.
- IAM policies: removed actions that do not exist, added `s3:ListBucket` (without it `on_missing_object: skip` never applies) and the KMS grants.
- Container deployment: Lambda needs a single-architecture image in ECR, not the multi-arch GHCR one.
- `lambda-sns` and `lambda-eventbridge` need an on-failure destination too; only SQS keeps a failed event.
- The permissions an on-failure destination or DLQ needs, and the alarms that show when Lambda could not save a failed event (`DestinationDeliveryFailures`, `DeadLetterErrors`).
- How to restrict who can trigger the function with `aws:SourceArn` and `aws:SourceAccount`, and where `aws:SourceAccount` breaks EventBridge.
- `HTTP_PROXY` and `HTTPS_PROXY` are ignored; the functions and the CLI need a direct route to S3 and SSM.
- Lambda's application log level must stay at `INFO`, `DEBUG` or `TRACE`; above that, Lambda can discard the metric lines. Also advised against metric namespaces that start with `AWS/`.
- Recommended an `AbortIncompleteMultipartUpload` lifecycle rule on the destination bucket.
- Images are signed but not attested; only release archives are. The README said otherwise.
- `SETTINGS_URI` supports only `file://`; `s3://` and `ssm://` never worked.
- Source builds use the `dist` profile; `--release` is an unoptimized CI profile.
- **The example rule for internal Lambda calls matches `GetFunction20150331v2`**, the name CloudTrail records for `GetFunction`. It kept those events.
- The settings example said a dry run forwards everything; it writes nothing. Removed the CLI container image, which is not published.

## [0.6.3] - 2026-09-05

### Changed

- **Every dependency refreshed to its latest published version.** 60 crates moved, including `aws-config` 1.11 -> 1.12, `aws-sdk-s3` 1.144 -> 1.145, `aws-smithy-runtime-api` 1.15 -> 1.16, `aws-types` 1.5 -> 1.6, `lambda_runtime` 1.3 -> 1.4, `hyper` 1.11.0 -> 1.11.1, `rustls-webpki` 0.103.13 -> 0.103.15 and `futures` 0.3.33 -> 0.3.34. No manifest constraint needed widening — every direct dependency's requirement already admitted its latest release, and none has published a newer incompatible major. The TLS backend is unchanged: `ring` 0.17.14, with `aws-lc-rs`/`aws-lc-sys` still absent from the lockfile and still banned by `deny.toml`.
- **`taiki-e/install-action` re-pinned** from v2.87.2 to v2.87.6 (`7b8d4719`). A pinned SHA that has fallen behind is still an unpatched dependency; the remaining thirteen action pins were each verified to be their upstream's current release.

### Fixed

- **A 0-byte object no longer fails the whole invocation.** `S3ObjectStore::put_stream` errored when the body read EOF on its first read, because a multipart upload cannot express a zero-byte object: `CompleteMultipartUpload` rejects a zero-part upload. Every stream-mode path that copies a source object verbatim reaches it — `behavior.on_config_error: open` and `behavior.on_parse_error: copy` — so an empty `.json.gz` in the source bucket became a poison pill that was re-driven to the DLQ instead of being copied. The upload is now aborted and the object written with a plain `PutObject`, matching what buffer mode and the CLI's local store already did for the same input.
- **An SQS or SNS payload without a `Records` array is a decode error, not an empty batch.** Both decoders declared `#[serde(default)]` on the field, so any JSON object at all decoded to zero messages: the invocation succeeded, wrote nothing, emitted no error, no log and no metric, and — on SQS — acked the whole batch. The S3 decoder already rejected such a payload for exactly this reason. The invocation now fails and the batch is retried.
- **`VersionTag::Mtime` carries nanoseconds, not whole seconds.** `ConfigStore` refetches only when the tag changes, so two rewrites of a `file://` ruleset inside the same second produced the same tag and the first ruleset stayed cached for the life of the process — no race required, just a redeploy that rewrote the file quickly.
- **`FileConfigSource::fetch` stats before it reads.** Reading first and stamping the mtime afterwards let a write that landed between the two label stale bytes with the new file's version, so every later revalidation matched and the stale ruleset was pinned until the process restarted. The bytes now carry the older mtime, and the next revalidation refetches.
- **Stream mode's header-write failure path aborts the upload.** It was the one early return that dropped the output channel without first sending an error into it; a clean EOF at zero bytes is what `put_stream` commits, so it would have landed an empty object at the destination key rather than failing the object. `write_all` into a `Vec` does not fail today, so this restores the invariant rather than fixing an observed failure, and no test can force it without an injectable writer.
- **`cli validate` describes a rule narrowed only by a negated `eventSource`/`eventName`.** `index_key_description` skipped negated conditions, so such a rule was reported as having no indexable condition at all — true of the index, false of the rule. It now names the negated condition that could not be reduced to literals, and still prefers the plain condition when a rule has both.

### Testing

- **A real 0-byte object through a real S3 API, in both modes.** `an_empty_source_object_fails_open_to_a_zero_byte_destination_object` drives an empty source object through `Pipeline::handle` against MiniStack under `buffer` and `stream`, so the one input multipart cannot express is covered by the buffer/stream parity claim. MiniStack, unlike real S3, accepts a zero-part `CompleteMultipartUpload`, so the destination object existing proves nothing on its own; the test asserts the destination ETag carries no `-<part count>` suffix, which is what distinguishes the fix's `PutObject` from the multipart path. Reverting the fix fails it.
- Every fix above except the stream-mode header-write path — which is unreachable today, as that entry says — is pinned by a test proven to fail with the fix reverted: the MiniStack ETag assertion above, an invocation-level SQS test that a payload without `Records` errors rather than acking the batch, and two `FileConfigSource` tests that pin the mtime with `File::set_modified` so neither the machine's speed nor the filesystem's timestamp granularity decides the result.
- **Six tests drive the four Lambda binaries with notifications MiniStack actually produced**, rather than payloads the tests hand-wrote: an S3 event notification (`bootstrap-s3`), the same notification delivered through a real SQS queue and through a real SNS topic in `CT_SQS_BODY_FORMAT=sns` (`bootstrap-sqs`), an SNS-published notification (`bootstrap-sns`), and an `Object Created` event routed by a real EventBridge rule (`bootstrap-eventbridge`). Each asserts the filtered object landed in the destination bucket byte-for-byte; the SQS ones additionally assert `{"batchItemFailures": []}`, so a real `s3:TestEvent` is proven to ack rather than poison the queue. Re-applying a notification configuration is what re-emits `s3:TestEvent`, so the TestEvent arrives on every run and not only the first. Proven falsifiable: neutralising the `s3:TestEvent` guard in the S3 decoder fails four of the six, and renaming `detail-type` and the `s3` detail field fails the other two.
- **Two tests cover the SSM config source against a real parameter store**: a `SecureString` ruleset is decrypted before it is parsed (an undecrypted read returns `ENCRYPTED:<base64>`, which does not parse), and a parameter version bump reloads the ruleset rather than serving the cached one. Proven falsifiable by flipping `with_decryption` to `false` and by forcing `ConfigStore`'s version-equal branch.
- **MiniStack fidelity gaps that shaped the above, verified on the live container:** it emits S3 notification object keys verbatim where real S3 form-urlencodes them, so keys in these tests stay encoding-neutral and no encoding claim is built on it; it does not apply SSE-KMS bucket default encryption, so such a test would be vacuous; and it can neither subscribe a Lambda to an SNS topic nor invoke a Lambda, so each notification is read off an SQS subscription and re-wrapped in the envelope Lambda would deliver — the `Sns.Message` and SQS `body`, the only parts the decoders read, are what the services actually published. Its SQS receive is destructive, so each test owns its bucket and queue and purges before triggering.

## [0.6.2] - 2026-09-04

### Fixed

- **`on_parse_error: copy` no longer fails open when the source object's body fails to read.** In stream mode a `GetObject` body that died part-way through reached `serde_json` as an io error, which was classified as `CoreError::Gzip` because a corrupt gzip member surfaces the same way. `Gzip` is a class the policy fails open on, so a transient S3 reset was treated as a permanently unparsable object and the **unfiltered** source was copied to the destination — publishing every record the exclusion rules dropped, counted as an `ObjectsCopiedUnparsed` success rather than retried. Buffer mode already raised `CoreError::Store` for the same failure, so the two modes disagreed on failure classification. The read failure is now carried out of band and classified as `CoreError::Store`, so the object is re-driven. Objects that genuinely will not parse are unaffected.
- **The CLI no longer writes a zero-byte destination object when the fetch itself fails.** `copy_unparsable` was handed a manufactured empty payload; it now re-reads the source as a stream.
- **The CLI names the policy that actually forwarded an object.** Copies made by `behavior.on_parse_error` were printed as `(unrecognized shape, copied verbatim)`, attributing them to `behavior.on_unrecognized_object` while the metrics recorded them correctly.

## [0.6.1] - 2026-09-04

### Fixed

- **`on_parse_error: copy` no longer fails open on failures that are not the source object's fault.** It keyed off `CoreError::Gzip`/`Json`, but the output-side gzip encoder and the worker-task panics were tagged with those too. An object that had already been decompressed, parsed and filtered could therefore be copied to the destination verbatim — forwarding every record the exclusion rules dropped, counted as an `ObjectsCopiedUnparsed` success rather than surfacing as a failure. Such failures are now `CoreError::Internal` and fail the object so it is re-driven. Objects that genuinely will not parse are unaffected.
- **A batch failure now reports the lowest-indexed item's error.** An undecodable message is classified before any object I/O runs, so its error outranked an earlier item's object failure and `partial_batch_failures: false` batches attributed the failure to the wrong message.

## [0.6.0] - 2026-09-03

### Added

- **`behavior.on_parse_error` (`CT_ON_PARSE_ERROR`), default `copy`.** An object whose bytes will not parse at all — bad gzip, truncated, or not JSON — is now forwarded to the destination byte-for-byte instead of failing the object, so a downstream SIEM never loses a log to a parse failure. Set it to `error` for the previous behavior (fail the object, DLQ it, alert). Copies are counted by the new `ObjectsCopiedUnparsed` metric; the object arrives unfiltered, so a non-zero count means exclusion rules did not apply to it. The policy deliberately does not cover `ObjectTooLarge` (that is `on_object_too_large`'s job, and copying such an object would forward it unfiltered) or destination-store failures (those must retry). Individual malformed _records_ were already kept in both modes and are unaffected.
- **`behavior.on_object_too_large` (`CT_ON_OBJECT_TOO_LARGE`), default `stream`.** An object whose body exceeds `processing.max_object_bytes` is now retried through stream mode in **every** `processing.mode`, not only `auto`. The cap bounds buffer-mode memory, so exceeding it says the path was wrong, not the object; stream mode has no size cap and filters it to byte-identical output. Previously an explicit `mode: buffer` turned such an object into a deterministic poison pill: it failed, was re-driven, failed again, and its records reached the SIEM only if someone worked the DLQ. Set it to `error` to keep that hard ceiling.

- **`processing.object_concurrency` (`CT_OBJECT_CONCURRENCY`), default `1`.** Bounds how many of a batch's objects are fetched, filtered and written at once. The default is fully sequential, so behavior and output bytes are unchanged unless an operator opts in. Results are adjudicated in submission order regardless of completion order, so the failed-ack-id set, its order and the error chosen under `partial_batch_failures: false` are identical at every concurrency. Each in-flight object holds its own decompressed body, so the setting multiplies peak memory by up to `processing.max_object_bytes` per slot and is capped at `64`.
- **`processing.gzip_chunks` (`CT_GZIP_CHUNKS`), default `1`.** Buffer mode only: splits the output into that many independently-deflated gzip members, compressed on that many threads. A gzip stream decompresses to the concatenation of its members, so the decompressed payload is byte-identical at every chunk count and only the framing and the compressed size change. `gzip`/`zcat`, Python's `gzip` module, Node's `zlib.gunzipSync` and Go's `compress/gzip` all read it in full, but a strict single-member decoder (Python `zlib.decompress(data, 31)`, Rust `flate2::read::GzDecoder`) silently returns only the first member — check the downstream reader before enabling. Measured **1.94x** compression speed at `2` for **+1.73%** object size, **3.54x** at `4` for **+5.28%**. The chunk count is capped so the split is sized around a 64 KiB floor, so a small object stays a single member, and the setting is capped at `16`. It only pays above ~1769 MB of Lambda memory, where the function has more than one vCPU; the default emits exactly the bytes the unchunked encoder did.
- **Operator guidance for both new settings** in `docs/configuration.md`: "Choosing an `object_concurrency`" (which triggers can carry more than one object, a measured scaling table, and the memory arithmetic) and "Choosing a `gzip_chunks`" (the time/size frontier and a verified reader-compatibility matrix).
- **`h2 >=0.4.0, <0.4.16` banned** in `deny.toml`, so the shipped HTTP/2 stack can never slide back below the RUSTSEC-2026-0258 fix.
- **Two MiniStack integration tests** covering the new settings against a real S3: `chunked_gzip_survives_a_real_s3_round_trip` and `concurrent_objects_all_land_correctly_in_real_s3`.
- **`deny.toml` pins the compressor backend.** `libz-sys`, `libz-ng-sys`, `zlib-ng-sys`, `cloudflare-zlib-sys` and `zlib-rs` join the ban list. The first four would put a C toolchain in the graph and break the static-musl / ARM64 Lambda cross-build; `zlib-rs` is pure Rust and reaches the shipped graph through flate2's own feature, but changes every output object's bytes. The parity oracle cannot catch a backend swap, because it compares buffer against stream and never against golden bytes.
- **flate2 pinned to `rust_backend` in the four Lambda crates.** They declared a bare `flate2 = "1"`, leaning on the default feature happening to mean `rust_backend`; the other four crates already pinned it. These are dev-dependencies and never reached a shipped binary — the pins are hygiene, and `deny.toml` is what actually enforces the backend.
- **A per-object cost profile in `docs/architecture.md`.** Stage timings for one 4.5 MB / 4,000-record object: compression at 13.42 ms dominates filtering at 5.97 ms, so any optimization that does not touch compression is bounded by what is left.
- **A measured `gzip_level` time/size frontier in `docs/configuration.md`**, scoped to filter-core CPU and excluding S3 network I/O, so the time column reads as an upper bound on what lowering the level saves end-to-end.

### Changed

- **Zero-copy scalar capture in the projected parse.** Captured JSON scalars are held as `Cow<'de, str>`: an escape-free scalar borrows a slice of the record instead of allocating a `String` per captured field per record. `evaluate_raw` improved **14.44%** (p<0.05) on `crates/core/benches/filter.rs` (500 scaled records). A separate 4,000-record fixture with realistic entropy measured 5.97 ms -> 4.88 ms (-19.7%); that fixture is not in the repo.
- **Buffer-mode decompression buffer pre-sized from gzip's ISIZE trailer.** The hint is attacker-controlled, so it is clamped by both `processing.max_object_bytes` and DEFLATE's 1032:1 maximum expansion ratio; a wrong hint costs a realloc, never correctness, and a lying trailer is still rejected by the decoder's own checksum. Decompression measured 2.5145 ms -> 2.1976 ms (**-12.6%**) on a 4,000-record fixture with realistic entropy; output bytes are unchanged.
- **The self-trigger guard now runs before the first `get`.** It was already a hard error; it is now raised while building the work list, so a misconfigured destination writes nothing at all instead of writing the objects that preceded the offending one.
- **Buffer-mode output body assembled in one allocation.** The previous `join` + `format!` held two full copies of the body; one `Vec` pre-sized from the survivors' lengths holds one. Throughput is unchanged — compression dominates the per-object cost — so this is a peak-memory fix, not a speedup.
- **Comments trimmed to the project standard across all eight crates.** 2,408 comment lines removed, 1,094 added, 31 non-comment lines touched.
- `docs/configuration.md` no longer claims compression is "roughly 77% of per-object CPU". That figure divided a whole-body compress by an end-to-end run, and the stage shares it implied summed to 126%.

### Fixed

- **A failing object no longer cancels its in-flight siblings.** Under `partial_batch_failures: false` the batch's first failure is now held, the batch's remaining objects are processed, and only then is it returned. Dropping the in-flight futures cancelled them before they reached `put_stream`'s own multipart abort, leaving billable orphan parts, and made `ObjectsProcessed` depend on `object_concurrency`. The batch now does its full work before failing, on the first attempt and on every retry; the writes are idempotent, so that is wasted work rather than corruption.
- **An undecodable message no longer withholds its siblings' data.** With `partial_batch_failures: false`, one poison message used to abort the batch before any object was fetched, so the other messages' objects went unwritten on every redrive until the poison message was finally DLQ'd. The batch still fails; the siblings' objects are written first.

### Security

- **`h2` bumped 0.4.15 -> 0.4.19** (RUSTSEC-2026-0258, unbounded empty DATA frames). The remaining `h2 0.3.27` in the graph is reached only through `aws-smithy-http-client`'s `hyper-014` / `legacy-test-util` features, which `deny.toml`'s `all-features = true` forces on; `cargo tree -e normal --target aarch64-unknown-linux-musl` finds zero of it in any of the four Lambdas or the CLI. The advisory is ignored for that test-only edge and the ban above keeps the shipped line patched.

### Testing

- Two tests pin the `GzEncoder` byte-identity rules: `flush()` inserts a DEFLATE sync-flush marker and changes the output bytes, while write granularity does not. The no-flush invariant was documented but unenforced — a `BufWriter` whose `flush()` forwarded to the encoder would silently break buffer/stream byte parity.

## [0.5.0] - 2026-08-06

Two changes to the filtering core, developed together because the second depends on the first: a **v2 rules schema** that can express matches v1 could not, and a **projected JSON parse** that makes per-record cost scale with the fields a ruleset actually reads rather than with the size of the record.

Filtering a record now costs **~1.5 µs** — about **679k records/s** on one core, roughly **792 MB/s** of decompressed CloudTrail JSON, against 3.2 µs / 314k / 366 MB/s for the full-parse path this replaces. Scope: filter core only. It excludes gzip decompression, S3 I/O and cold start, which dominate real wall-clock time.

**v1 rulesets (`version: 1.x`, `field_name`/`regex`) keep working unchanged. Migrating is optional.**

### Added

- **Rules schema v2.** A condition is now `field` plus exactly one of `regex`, `equals`, `any_of` or `absent`, with an optional `negate`, and field paths take array subscripts (`resources[0].ARN`, `resources[*].ARN`). Zero operators, or two, is a load-time error rather than something resolved by precedence. `absent` is the only way to express "this field was never set", which v1 could not say at all — the idiom it replaces (a regex that matches everything, negated) could not distinguish a missing key from an empty one.
- **`cloudtrail-rs validate --max-unindexed <PERCENT>`.** An opt-in CI gate that fails when too large a fraction of a ruleset lands in the catch-all `always` bucket, where conditions run against every record instead of being skipped by a bit test. The percentage rounds **up**: 1 unindexed rule out of 3 reports 34% and fails `--max-unindexed 33`.
- **`examples/rules.v2.example.yaml`**, a complete worked reference — 17 annotated rules over realistic CloudTrail noise covering every v2 option: each operator, both `absent` polarities, `negate` paired with all four, fixed and wildcard subscripts, deep nested paths, single-dimension rules, and scalar coercion (`readOnly: true` matched as `equals: "true"`). The shipped `examples/rules.example.yaml` could not absorb these: it is byte-pinned to a core test fixture and doubles as the benchmark corpus. Two tests stop the new file rotting — it is compiled and checked three ways against the corpus, and a second test asserts it still contains every operator, both subscript forms and a deep path, so an option cannot be dropped without failing CI.
- **A tuning section in `docs/rules.md`** for the configuration choices that decide throughput, written from the semantics they follow from: a matching rule DROPS, so a dropped record short-circuits at the first rule that fires while a _kept_ record is the expensive case — "no rule matched" can only be established by running every candidate rule to completion. The records costing the most are therefore the ones being kept, and no rule-writing makes them cheaper; only keeping them away from rules does, which is the index.
- **A "three evaluators" section in `docs/architecture.md`.** `Engine` exposes three and nothing in prose said why: only `evaluate_raw` filters in production; `evaluate` and `evaluate_linear` exist so it can be checked.
- A Performance section in `README.md` with the measured per-record cost, each optimization's individual contribution, and a methodology block stating what the benchmark excludes.

### Changed

- **Projected JSON parse (~2.16x).** A projection trie built from the ruleset's field paths drives a `serde` deserializer that walks and discards untouched subtrees instead of materialising a full `Value`. Discarded subtrees are still _validated_ — the skip type is a hand-written `Skip` rather than `serde::de::IgnoredAny`, so escapes and surrogates in a subtree no rule reads still fail the parse exactly as a full parse would. That is load-bearing, not incidental: `project()` must return `Err` in exactly the cases `serde_json::from_str::<Value>` does, because an `Err` makes the record **kept**.
- **The rule index is now two-dimensional (~2.13x)** — `eventSource` _and_ `eventName` — and takes literals from `equals` and `any_of`, not just from anchored regex alternations. Selection is bitset-based: one hash lookup per dimension per record, two bit tests per rule, no per-record allocation.
- **`Engine::new` interns duplicate field paths into one projection slot.** Every match condition previously got its own slot even when several named the same path — the shipped example ruleset has 81 match paths but only 16 distinct ones, `eventName` alone appearing 25 times. The trie already merged them structurally, but the duplicate terminals made the capture step clone the captured `String` once per occurrence, per record. Interning by path equality is worth **-38.9%** on the projected path, measured back-to-back with the two unaffected evaluators as controls.
- `examples/rules.example.yaml` migrated to the v2 schema.
- 17 transitive dependencies updated, including `rustls` 0.23.42 -> 0.23.43. `aws-lc-rs`/`aws-lc-sys` remain absent from the lockfile and `ring` stays at 0.17.14, so the rustls bump did not drag the banned backend in.

### Fixed

- **v1 field paths are lowered literally, so v1 rulesets evaluate unchanged.** Development had `Engine::new` compiling _every_ field path through the new subscript-aware parser, v1 included — but v1 resolution splits on `.` and does literal object-key lookup only, with no subscript syntax. An unchanged v1 rule therefore changed meaning: `field_name: "requestParameters.tag[0]"` stopped matching the literal key `tag[0]` and started matching the first element of an array named `tag`, silently dropping records a deployed ruleset used to keep. v1 paths now go through an infallible literal lowering. Never released, but the shape is worth recording: it was caught by review, not by the suite.
- An inverted describe rule in the shipped example ruleset.

### Testing

- **Three evaluators must agree on every record, permanently.** `evaluate_linear` (no index, full `Value`) is the oracle, `evaluate` adds the index, `evaluate_raw` adds the projection. Each rung adds exactly one optimization, so a disagreement localizes the defect. Over-inclusion by the index is safe; **over-exclusion is silent data loss**, which for a CloudTrail filter means destroyed audit evidence. Enforced in `crates/core/tests/oracle.rs`, including a proptest generator.
- Two blind spots were found by _neutralisation_ — removing a behaviour and confirming a test fails — rather than by a green suite. The parity suites are differential, comparing buffer against stream, so they go quiet when both modes are wrong together: nothing had asserted that an unparseable record inside a **successfully written** object survives verbatim with `parse_errors: 1`. Separately, the oracle passed 10/10 with a genuine index over-exclusion bug injected, because no fixture constructed a record that reached it. Both now have permanent fixtures.
- `cargo bench` inherits `profile.release`, which is deliberately lean (`opt-level = 1`) for CI smoke builds, while shipped binaries use `profile.dist` (`opt-level = 3`, thin LTO). A plain `cargo bench` reports ~20% slower than what actually deploys; the README documents the env-var override that reproduces the published numbers.

## [0.4.0] - 2026-07-31

Round five: a full-codebase review rather than a diff review, run across parallel reviewers and then re-verified finding by finding against the source. Ten candidate findings went in; four were refuted outright (an SNS sibling-loss claim that turns out to be a _visible_ failure and arguably correct as written, a retryable/permanent error split with no consumer, a missing-timeout claim where the SDK defaults do in fact apply, and a test-coverage gap whose fix would have restructured a composition root for no behavioral gain), one was downgraded, and the rest are below. Every fix here carries a test that was proven to fail without it.

### Changed

- **The S3/SNS/SQS decoders now skip notification records that are not `ObjectCreated:*`.** `S3RecordEnvelope` carried no `eventName`, and `S3Object.size` is optional, so an `ObjectRemoved:*` notification deserialized cleanly and became a `GetObject` for a key that had just been deleted — a `NotFound`, which `behavior.on_missing_object` turns into a hard failure by default. A bulk delete or a lifecycle expiry on the source bucket therefore became a storm of invocation failures. The `EventBridge` decoder already gated on `detail-type`; the other three now match it. The gate is deliberately conservative: a record whose `eventName` is **absent** is still kept, because treating a missing field as "drop" would reintroduce exactly the silent-loss shape that `S3Notification::records` was made non-defaulting to prevent. Both the bare (`ObjectCreated:Put`) and `s3:`-prefixed spellings are recognised. Scoping the bucket notification to `s3:ObjectCreated:*` is no longer required for correctness, but still avoids the wasted invocation.
- **CI's `security` job is no longer advisory in its entirety.** A job-level `continue-on-error: true` made every check in it non-blocking — including cargo-deny's `bans` check, which is the third of the three enforcement layers the `ring`-not-`aws-lc-rs` decision claims to stand on. A layer that cannot fail a build is not a layer. The job is now split by what each check depends on: `cargo deny check bans licenses sources` is **blocking**, because it is fully determined by `Cargo.lock` and so can never break an unrelated PR; `cargo deny check advisories`, `cargo audit` and the Trivy scan stay advisory per-step, because they are backed by external databases that update without any change to this repository — blocking on those would let an overnight CVE disclosure fail every open PR, which is the pressure that produced the blanket flag in the first place. `make deny` still runs the full set locally.
- **Releases are tagged on merged `main`, via `make tag`.** The GitHub Release already asked for auto-generated notes (`generate_release_notes: true` plus the categories in `.github/release.yml`), but v0.2.0 shipped with an empty "What's Changed": it was tagged on the PR branch before the squash-merge, and GitHub builds that section from the pull requests merged inside the tag's commit range — a branch head has none. `make tag` now refuses to tag off `main`, on a dirty tree, or when local `main` has drifted from `origin/main`. The version bump goes through a PR like any other change.
- `.github/workflows/pr-label.yml` labels each PR from its conventional-commit title prefix (`fix:`, `feat:`, `docs:`, `ci:`, `build:`), so it files under the right release-notes heading instead of "Other Changes".

### Added

- `make core-no-aws`, wired into CI's lint job: proves `cloudtrail-rs-core` has zero AWS dependencies. The hexagonal boundary is the first cross-cutting invariant in `CLAUDE.md`, and it was the one with no enforcement behind it — `deny.toml` can ban crate _names_, but it cannot express "not reachable from this crate". Like `make tree-features` it only resolves the dependency graph and builds nothing.

### Fixed

- **A failed `CompleteMultipartUpload` left every uploaded part orphaned in S3.** `put_stream` states directly above the call that any failure past that point must abort the upload so no billable orphan parts remain, and the error arm honoured it — but the success arm reached `CompleteMultipartUpload` through `?`, so a transient 5xx or throttle there returned early with no abort. The parts stay billed indefinitely and are invisible to `ListObjects`, so nothing surfaces them. Both failure sources now flow through a single abort call site; the abort stays best-effort and the caller still sees the original error.
- **`max_object_bytes` set to `u64::MAX` disabled processing instead of disabling the cap.** Both the buffered and streaming read paths computed `max_object_bytes + 1` to make an over-cap object detectable without holding more than one byte past it. `overflow-checks` is set in neither the `release` nor the `dist` profile, so at `u64::MAX` that addition wrapped silently to `0` and `take(0)` made every object read zero bytes — failing as a gzip or JSON error rather than `ObjectTooLarge`, which in turn meant `mode: auto` never fell back to streaming, because that fallback triggers on `ObjectTooLarge` alone. Both sites now use `saturating_add(1)`, which leaves the cap unsatisfiable at `u64::MAX` — that is, disabled, which is what setting it there was meant to express.

### Security

- **The CLI's `filter` batch mode could write outside the destination directory.** With an S3 source and a local destination, the relative key was derived by a plain `strip_prefix` on the object key and then handed to `Path::join`, and `LocalObjectStore::put` creates parent directories before writing. Neither `..` components nor absolute paths were rejected, and the default `include_key_regex` (`\.json\.gz$`) does not exclude them, so an object key controlled by anyone with `s3:PutObject` on the source bucket could place a file anywhere the operator running the backfill could write. The absolute-path variant needs no `..` at all: a **doubled slash** in the key survives the prefix strip as an absolute path, and `Path::join` discards its receiver entirely when given one. The fix whitelists `std::path::Component::Normal` rather than blacklisting `..`, so both variants — and `.`, and Windows prefixes — are rejected by one check. An unsafe key fails that object like any other failure: the batch continues, the summary still prints, and the exit code is non-zero. The S3-destination path is untouched, since `..` in an S3 key is a literal key character and not traversal. Lambda deployments were never affected — they write through `S3ObjectStore` and never touch a filesystem.

## [0.3.0] - 2026-07-28

Rounds two and three of the data-loss audit: the remaining findings from the same review — including two more silent-loss paths and the CLI's divergence from production — followed by a critical re-verification pass focused on observability, on the principle that a silent failure is only silent because no metric names it. Round four then swept the result for contradictions, data loss and metric correctness: most of what it found was in the CLI — the parts of it that had drifted from the `Pipeline` they are supposed to mirror — plus four places where the documentation and the code disagreed about what the code does.

### Changed

- **A payload that is valid JSON but carries no `Records` array is now a decode failure.** `S3Notification::records` was `#[serde(default)]`, so any JSON object whatsoever deserialized to zero objects: an SNS topic carrying something that is not an S3 notification, or a notification shape AWS changes under us, produced no `SourceItem` at all on the S3/SNS paths and a clean ack on SQS — 100% loss with no error, no log and no metric. Such payloads now fail (SQS → DLQ, S3/SNS → invocation error). The two legitimate zero-object payloads are unaffected: `s3:TestEvent` short-circuits earlier, and an explicit `{"Records":[]}` still decodes to an empty list. One operational consequence to plan for: an SNS **`SubscriptionConfirmation`** delivered to an SQS queue now DLQs rather than being acked silently — only `Type: "Notification"` is unwrapped as an SNS envelope.
- **`sqs.body_format: s3` now fails a message whose body is an SNS `Notification` envelope** instead of acking it. This is a behavior change operators must know about: on a queue actually fed through an SNS topic, that misconfiguration used to ack every message with zero objects fetched — 100% silent loss, no error, no metric. Such messages are now redelivered and land in the DLQ, with an error naming the setting to change (to `sns` or `auto`). A correctly configured queue is unaffected.
- **`dry_run` selects the destination, not the mode.** Both the pipeline and the CLI short-circuited to a buffer-mode evaluation before consulting `select_mode`, so an object large enough to stream in a real run was previewed through buffer mode instead, and an object over `max_object_bytes` failed the preview outright — the `mode: auto` retry through stream mode never ran, because the retry lives on the path the short-circuit skipped. A preview that fails an object the real run would have processed is worse than no preview: it argues against a ruleset that works. Dry run now picks the same mode the real run would pick and executes the real `stream_run` against a new `DiscardStore` — a destination that drains the reader to EOF and propagates its errors — so the preview's verdict, counters and failure classification are the real run's.

### Fixed

- **Stream mode never verified the gzip trailer.** A truncated final gzip member or trailing garbage produced a short object that was written and acked as complete. The JSON deserializer is now ended before the stream is reported finished, so those objects fail instead.
- **A failed object took its siblings down with it.** When one object in an SQS message failed, the remaining objects in the same message were skipped; on redelivery the poison pill failed first again, so they were never processed. Every object in an item is now attempted.
- **Only the first S3 notification record in an SQS body was processed.** A message body naming several objects had all but the first dropped, and the message acked. All objects are now returned.
- **Duplicate `Records` keys are classified identically in both modes.** Buffer mode rejected the object as unrecognized while stream mode streamed both arrays. Both now report unrecognized, so `on_unrecognized_object` (default `copy`) decides, and the two modes cannot disagree on the same bytes.
- **`BytesOut` counted bytes that never reached the destination.** Three of the four counting sites incremented before the write, so a failed `put` / `put_stream` still billed its bytes. All four now count after the write succeeds.
- **The CLI diverged from production.** `filter` ignored the settings document entirely, reimplemented the source-key filter with a hardcoded pattern, and buffered every object with one bad object aborting the batch. It now loads settings through the production `Settings::from_parts`, shares the single `KeyFilter` definition with `Settings::validate` and `Pipeline`, selects buffer vs. stream per object exactly as the Lambda does, and accumulates per-object failures instead of stopping at the first.
- **Two stream-mode error paths could commit a truncated object.** Returning early on a gzip write failure, or on the record producer vanishing, dropped the output channel without the abort sentinel — a clean EOF, which `put_stream` commits. Both paths now send the sentinel so the multipart upload aborts and nothing lands at the destination key.
- **A whole-payload decode failure moved no counter.** Only per-item (SQS message body) decode failures incremented `DecodeErrors`, even though a whole-payload failure loses every object the invocation carried. Both now count.
- **`RecordsIn` diverged between the two modes on failure.** Stream mode counted records read before a parse failure; buffer mode counted none. That made `RecordsIn == RecordsKept + RecordsDropped` not an invariant, so it could not be alarmed on. `RecordsIn` is now counted only alongside `RecordsKept`/`RecordsDropped`, and the parity harness asserts both the cross-mode equality and the balance itself.
- **`RuleDrops` and `ParseErrors` were published for work that was thrown away.** Stream mode counted them as records streamed past, so an object that failed _after_ some of its records had been evaluated left drops attributed to a rule, and parse errors attributed to records, that were never dropped, never kept and never written — and re-counted them on every redelivery of an object that kept failing, while `RecordsDropped` for the same snapshot stayed at zero. Buffer mode reported nothing for the same bytes. Both counters are now tallied locally and committed alongside `RecordsIn`/`RecordsKept`/`RecordsDropped`, only once the object has succeeded. This makes `sum(RuleDrops) == RecordsDropped` a second reconciliation identity, asserted for both modes on every parity case.
- **Record counters were published before the object's write was confirmed.** `RuleDrops`/`ParseErrors` had already been deferred to the end of the object, but the commit itself still ran before the destination write was checked: stream mode committed before `put_stream`'s result was inspected, and buffer mode committed inside `buffer_run`, before `Pipeline` had even attempted the `put`. A failed write therefore left `RecordsIn`/`RecordsKept`/ `RecordsDropped`/`ParseErrors`/`RuleDrops` already counted for records that never reached the destination — and counted them again on every redelivery, since a failed object is re-driven and re-evaluated whole. Both modes now accumulate into a shared `RecordTally` and commit it as one unit only past every `?`, alongside `BytesOut`: stream mode after `put_stream` returns, buffer mode after the `put`. Sharing one tally type is what keeps the two modes' arithmetic identical rather than merely similar. Dry-run commits immediately (nothing is written, so the fate is decided at once), and stream mode's unrecognized path discards the tally, since buffer mode never sees those records. Guarded in both modes by a test that fails if the commit moves back ahead of the write.
- **`BytesIn` was billed twice for an unrecognized object in stream mode.** `on_unrecognized_object: copy` re-reads the object (once to discover it has no `Records`, once to copy it) and counted both reads, so the same bytes reported double the `BytesIn` above `stream_threshold_bytes` and single below it. The copy no longer re-bills what the filtering read already counted — the same rule the `ObjectTooLarge` auto-retry already followed.
- **A self-trigger moved no counter.** Refusing to reprocess our own output is a hard, whole-batch failure by design, but it returned without touching a single metric, so its only trace was the AWS `Errors` metric — which cannot distinguish it from a timeout, an OOM, or a permissions failure. It now counts as `ObjectsFailed` and logs the source and destination it refused.
- **`dry_run` never reported `UnrecognizedObjects`.** It discarded `buffer_run`'s `Outcome`, so the mode meant for previewing a ruleset before enabling it was blind to the one outcome `on_unrecognized_object` acts on.
- **Three paths fetched a whole object into memory with no size cap.** The `on_config_error: open` passthrough, stream mode's unrecognized-object branch, and buffer mode's own fetch all read the entire object before any limit applied — `max_object_bytes` was enforced only on the decompressed side, reached after the compressed object was already resident. With `panic = "abort"`, an OOM kills the container, and on the S3-direct topology an async invocation is retried twice and then discarded with no DLQ unless an on-failure destination is configured. The passthrough and the unrecognized-object copy now stream source to destination (peak memory: one multipart part, whatever the object weighs); stream mode's unrecognized branch consults `on_unrecognized_object` **before** fetching, so `skip` and `error` — which never look at the bytes — do no I/O at all; and buffer mode's fetch stops one byte past `max_object_bytes`, raising the same `ObjectTooLarge` that `mode: auto` already recovers by retrying through stream mode. Capping the compressed read rejects nothing that would have survived: gzip output is never meaningfully larger than its input.
- **The CLI had the same two uncapped/eager-fetch bugs, in its own copy of those paths.** Its buffer fetch was uncapped although its own comment and [`docs/cli.md`](docs/cli.md) both claimed `max_object_bytes` bounded the compressed read, so a backfill pointed at an unexpectedly large object could exhaust memory on a workstation; and its stream-mode unrecognized branch re-fetched the whole object before asking `on_unrecognized_object` what to do with it, so `skip` and `error` paid for a full read they never look at. The fetch now stops one byte past the cap and raises the same `ObjectTooLarge` that `mode: auto` recovers through stream mode, the policy is consulted before any I/O, and `copy` streams source to destination.
- **The CLI would filter an object over its own source.** With source and destination resolving to the same S3 key or the same local path, `filter` wrote the filtered object onto its own original — an unrecoverable destructive write, and the one thing the pipeline's self-trigger guard exists to prevent. Both sides are now compared (S3 by bucket and key, local by canonicalized path) and the run is refused before anything is written; `dry_run` writes nothing, so it is exempt.
- **The CLI's dry-run summary never reported unrecognized objects either.** It discarded the `Outcome` exactly as `Pipeline::process_dry_run` did. The summary now names them, from the metrics snapshot rather than a second, re-derived count.
- **`BytesIn` was billed twice for an over-cap object in a dry run.** Once the preview gained the `auto` retry, an `ObjectTooLarge` from the buffer attempt was billed by `process_dry_run` and again by the stream preview that reads the object itself. Dry run now applies the same one-object-one-`BytesIn` rule `process_buffer` does.
- **`docs/metrics.md` named the metrics-mode environment variable `CT_METRICS_MODE`.** It is `CT_METRICS`; the documented name silently did nothing.
- **`docs/metrics.md` and `RecordTally` documented `sum(RuleDrops) <= RecordsDropped`.** The relation is `==` — a dropped record always names the rule that dropped it — and the weaker claim would have admitted exactly the accounting bug the invariant exists to catch.
- **`pipeline.rs` described `max_object_bytes` as a _decompressed_-size cap**, in a comment left over from before the fetch itself was capped.

### Removed

- `Metrics::record_rule_drop`, which had no production callers. Every rule drop reaches the counters through `RecordTally`, which commits per-rule and aggregate drops as one unit after the object's write is confirmed; a second, uncommitted path to the same counter could only ever break the `sum(RuleDrops) == RecordsDropped` identity.

### Added

- **`ObjectsFailed`.** Under the default `partial_batch_failures: true` a failed object returns `Ok` from the handler — the failure travels via `batchItemFailures` — so AWS's own `Errors` metric stays at zero and every other counter is about objects that succeeded. "Objects are failing and heading for the DLQ" previously had no metric at all, only a log line.
- **`ObjectsExcludedByKey`.** A wrong `include_key_regex`/`exclude_key_regex` rejects every delivery, and without this counter that state is byte-for-byte identical in metrics to a function receiving no traffic at all.
- **[`docs/metrics.md`](docs/metrics.md)** — the full metric reference: every counter, both reconciliation invariants, a prioritised alarm table, the silent-failure states each counter closes, and the known limitations (no `FunctionName` dimension, no snapshot on panic, sparse `RuleDrops`).
- A buffer/stream parity harness (`crates/core/tests/mode_parity.rs`) asserting the two modes agree on survivors, counts, and failure classification for the same input. The mode is chosen by object **size**, so a disagreement means an object silently changes meaning at `stream_threshold_bytes`; the harness is now the required home for any change to either processing module.
- `docs/deployment.md` documents that `processing.max_object_bytes` is a buffer-mode cap, not an object-size limit — the operational ceiling is the function timeout — and the S3-direct topology's residual risk (an async invocation that keeps timing out is discarded without an on-failure destination).
- `docs/metrics.md` documents that the two modes bill `BytesIn` differently on a **failed** object, deliberately: buffer mode has the whole compressed object in hand before it filters anything and bills the full length, while stream mode bills only what it had read when it aborted. A successful object bills the same either way. Alarms on `BytesIn` should expect it to dip when a large object fails in stream mode.

## [0.2.0] - 2026-07-28

A workspace-wide test-coverage audit, prioritising anything that could lose a CloudTrail record silently. Ten findings, plus two the verification itself surfaced; the suite goes 166 → 200 tests.

### Fixed

- **SQS deleted messages it could not decode.** A message whose body failed to decode never became a `SourceItem`, so its `messageId` never reached `failed_ack_ids`, so `batchItemFailures` omitted it, so SQS deleted it — the referenced S3 object was never processed and never retried. Undecodable records now surface as `SourceItem::undecodable`, land in the batch-failure list, and are redelivered.
- **A wrong `sqs.body_format` discarded 100% of traffic in silence.** Valid JSON of the wrong shape decoded to zero objects, acked clean, and emitted neither an error nor a metric. Now counted as `ItemsWithoutObjects`, with a documented alarm.
- **Stream mode never reported `BytesIn`/`BytesOut`.** Every object above `processing.stream_threshold_bytes` contributed zero to both counters — under-reporting on exactly the large objects operators reconcile input-vs-output volume on. `BytesOut` is committed only when the multipart upload commits, so an aborted upload bills nothing.
- **The self-trigger guard missed same-bucket destinations with a prefix.** Only exact source/destination key equality was caught, so a destination in the source bucket under a `key_prefix` re-triggered the Lambda on its own output — unbounded recursion. The guard is now prefix-aware.
- `processing.multipart_part_bytes` was dead in production: every Lambda composition root built the store with the default part size, so the configured value was parsed and then ignored. Now wired through `S3ObjectStore::from_settings`.
- The stream reader reported EOF on a zero-capacity read, which would silently truncate an object; both the sync and async readers now answer a no-capacity read without consuming from the channel.
- Key regexes compiled in `Pipeline::new` skipped the `REGEX_SIZE_LIMIT` applied to rule patterns.
- `make tree-features`, which proves the one-decoder-per-binary invariant, failed the build precisely when the invariant _held_ (`grep -c` exits 1 on zero matches) and ran in neither `make ci` nor CI — so the invariant was enforced nowhere. Rewritten, and now enforced in both.

### Added

- `cloudtrail-rs validate-settings [path]` — runs a settings document through the exact `Settings::from_parts` the Lambda binaries run at cold start, `CT_*` overrides included, so bad config is caught pre-deploy instead of on the first invocation. Omit `path` to validate the built-in defaults plus the current environment.
- One workspace version, inherited by all eight crates via `version.workspace = true`, with `make bump VERSION=x.y.z` and `make version-check`. `release.yml`'s `setup` job gates every other job on it, so a tag that disagrees with the workspace version fails the release before a single binary is built.

### Changed

- **Settings that previously loaded may now be rejected.** The release profile sets `panic = "abort"`, so a bad config value is not a bad object but a poison pill — the process dies on every invocation until the DLQ or the retention window absorbs the backlog. These are now validated once, at load: `processing.gzip_level` must be `0`–`9` (flate2 panics above 9); `source.include_key_regex` / `source.exclude_key_regex` must compile; `processing.max_object_bytes` must be `>= processing.stream_threshold_bytes`; `processing.multipart_part_bytes` must be at least S3's 5 MiB minimum. Run `validate-settings` against your deployment before upgrading.
- In `auto` mode, an object that exceeds `max_object_bytes` in buffer mode is now retried through stream mode instead of failing permanently.

## [0.1.1] - 2026-07-24

### Fixed

- Release signing failed under cosign v4, which defaults to `--new-bundle-format` and ignores `--output-signature`/`--output-certificate`. `sign-blob` now emits a single `checksums.txt.cosign.bundle` (signature + certificate).

### Changed

- Bump `actions/upload-artifact` v4.6.2 → v7.0.1 and `actions/download-artifact` v4.3.0 → v8.0.1, moving both off the deprecated Node 20 runtime.

## [0.1.0] - 2026-07-24

### Added

- Initial release. Filters AWS CloudTrail logs in flight: reads a `.json.gz` CloudTrail object, drops `Records` matching configured exclusion rules, and re-packs the survivors into the same `gzip({"Records":[...]})` envelope in a destination bucket.
- Hexagonal core (`cloudtrail-rs-core`) with zero AWS dependencies; every crate is `#![forbid(unsafe_code)]`.
- Four independent Lambda binaries — S3, SNS, SQS, EventBridge — each compiling in exactly one event decoder behind a Cargo feature.
- Local/offline CLI (`cloudtrail-rs`) with `validate`, `test`, and `filter` (single file, folder, and `s3://` batch mode).
- Rule engine with `eventSource`-anchored literal indexing; buffered and constant-memory streaming processing modes (`auto` by object size).
- AWS adapters: `S3ObjectStore`, `S3ConfigSource`, and `SsmConfigSource`; a Settings schema with `CT_*` environment overrides.
- Metrics with EMF and Noop sinks.
- Release pipeline: multi-arch musl + native darwin builds, `checksums.txt`, cosign keyless signing, build-provenance attestation, multi-arch container images to GHCR + Docker Hub, Trivy image scans, and a published Homebrew cask.
- MiniStack integration tests for the S3/SSM adapters.

[Unreleased]: https://github.com/boogy/cloudtrail-rs/compare/v0.6.3...HEAD
[0.6.3]: https://github.com/boogy/cloudtrail-rs/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/boogy/cloudtrail-rs/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/boogy/cloudtrail-rs/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/boogy/cloudtrail-rs/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/boogy/cloudtrail-rs/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/boogy/cloudtrail-rs/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/boogy/cloudtrail-rs/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/boogy/cloudtrail-rs/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/boogy/cloudtrail-rs/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/boogy/cloudtrail-rs/releases/tag/v0.1.0
