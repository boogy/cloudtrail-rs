//! `cloudtrail-rs` — local/offline CLI companion to the Lambda binaries.
//!
//! Depends on `cloudtrail-rs-core` **and** `cloudtrail-rs-aws` so a rules `uri`
//! may be `ssm://`, `s3://`, `file://`, or a bare local path. Four subcommands,
//! all reusing `core`'s engine/process/config logic — nothing here reimplements
//! filtering or validation: `validate`, `test`, `filter`, `validate-settings`.
//! See `docs/cli.md`.
#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

use std::borrow::Cow;
use std::collections::HashSet;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::Context;
use async_trait::async_trait;
use aws_config::BehaviorVersion;
use bytes::Bytes;
use clap::{Parser, Subcommand};
use cloudtrail_rs_aws::{
    MAX_RULES_BYTES, S3ConfigSource, S3ObjectStore, SsmConfigSource, load_aws_config,
    with_resolved_credentials,
};
use cloudtrail_rs_core::config::{
    Behavior, ConfigUri, KeyFilter, OnObjectTooLarge, OnParseError, OnUnrecognizedObject,
    Processing, ProcessingMode, RuleSet, Settings, Source, is_account_id,
};
use cloudtrail_rs_core::error::{CoreError, StoreError, error_chain};
use cloudtrail_rs_core::filter::{Decision, Engine};
use cloudtrail_rs_core::metrics::Metrics;
use cloudtrail_rs_core::model::PutMeta;
use cloudtrail_rs_core::ports::{ConfigSource, ObjectStore};
use cloudtrail_rs_core::process::{
    DiscardStore, Outcome, RecordTally, buffer_run, for_each_record, stream_run,
};
use flate2::read::MultiGzDecoder;

/// `println!`/`eprintln!` that ignore write errors: a closed pipe must not abort a batch.
macro_rules! progress {
    ($stream:ident, $($arg:tt)*) => {{
        let _ = writeln!(std::io::$stream(), $($arg)*);
    }};
}

/// `println!` that ignores a closed pipe and returns any other write error.
macro_rules! report {
    ($($arg:tt)*) => {
        match writeln!(std::io::stdout(), $($arg)*) {
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
            written => written.context("failed to write to stdout")?,
        }
    };
}

/// Object metadata for every gzip object this CLI writes to S3, matching the
/// canonical `PutMeta` the Lambda pipeline uses.
const GZIP_META: PutMeta = PutMeta {
    content_type: "application/x-gzip",
    content_encoding: "gzip",
};

#[derive(Parser)]
#[command(
    name = "cloudtrail-rs",
    about = "Local tooling for cloudtrail-rs exclusion rules",
    version = cloudtrail_rs_core::build_info::LONG
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Build the Engine from a rules document; report rule/pattern counts
    /// and warn about every rule that could not be indexed by eventSource or
    /// eventName.
    Validate {
        /// `ssm://`, `s3://`, `file://`, or a bare local path.
        uri: String,
        /// Fail (exit 1) if more than this percentage of rules could not be
        /// indexed. Omit for no gate. Intended for CI: an un-indexed ruleset
        /// still works, but checks every rule against every record.
        #[arg(long, value_name = "PERCENT", value_parser = clap::value_parser!(u8).range(0..=100))]
        max_unindexed: Option<u8>,
        /// 12-digit id of the account that must own the bucket of `s3://` rules.
        /// S3 rejects the read if another account owns it.
        #[arg(long, value_name = "ACCOUNT_ID", value_parser = parse_account_id)]
        expected_bucket_owner: Option<String>,
    },
    /// Evaluate every record in a decompressed CloudTrail sample against a
    /// ruleset, reporting KEEP/DROP (with rule name) per record plus a
    /// summary.
    Test {
        /// `ssm://`, `s3://`, `file://`, or a bare local path.
        rules: String,
        /// Local `.json.gz` sample (a gzip'd `{"Records": [...]}` envelope).
        sample: PathBuf,
        /// 12-digit id of the account that must own the bucket of `s3://` rules.
        /// S3 rejects the read if another account owns it.
        #[arg(long, value_name = "ACCOUNT_ID", value_parser = parse_account_id)]
        expected_bucket_owner: Option<String>,
    },
    /// Filter CloudTrail gzip objects through the same two processors the
    /// Lambda runs.
    ///
    /// `source` and `dest` are each a local path or an `s3://bucket/prefix`.
    /// A local directory or any `s3://` prefix filters every in-scope object
    /// under it, mirroring the relative path into `dest`. Objects with all
    /// records dropped are not written.
    ///
    /// A failing object does not stop the run: the batch continues, the summary
    /// still prints, and the failures are listed with a non-zero exit.
    Filter {
        /// Local file/directory, or `s3://bucket/prefix`.
        source: String,
        /// Local file/directory, or `s3://bucket/prefix`.
        dest: String,
        /// `ssm://`, `s3://`, `file://`, or a bare local path.
        #[arg(long)]
        rules: String,
        /// The deployment's settings YAML, so a backfill uses the same
        /// `processing.*`, `source.*` and `behavior.*` values production does.
        /// Omit for built-in defaults.
        #[arg(long)]
        settings: Option<PathBuf>,
    },
    /// Load a settings document and run the exact validation the Lambda binaries
    /// run at cold start, so a bad value that would otherwise panic mid-invocation
    /// is caught pre-deploy. Prints the effective settings; exits non-zero with
    /// the error on failure.
    ValidateSettings {
        /// Local settings YAML file. Omit to validate what a Lambda with this
        /// environment would load: `SETTINGS_URI`, if set, plus `CT_*`.
        path: Option<PathBuf>,
    },
}

fn parse_account_id(s: &str) -> Result<String, String> {
    if is_account_id(s) {
        Ok(s.to_string())
    } else {
        Err("not a 12-digit AWS account id".to_string())
    }
}

/// A filesystem path or an `s3://bucket/prefix` URI. `filter`'s source and
/// destination are each one of these, so a single command moves objects
/// local→local, local→s3, s3→local, or s3→s3.
enum Location {
    Local(PathBuf),
    S3 { bucket: String, prefix: String },
}

impl Location {
    fn parse(s: &str) -> anyhow::Result<Self> {
        if s.is_empty() {
            anyhow::bail!("empty location: use `.` for the current directory");
        }
        if let Some(rest) = s.strip_prefix("s3://") {
            let (bucket, prefix) = rest.split_once('/').unwrap_or((rest, ""));
            if bucket.is_empty() {
                anyhow::bail!("invalid s3 uri {s:?}: missing bucket");
            }
            Ok(Location::S3 {
                bucket: bucket.to_string(),
                prefix: prefix.to_string(),
            })
        } else if s.starts_with("s3:/")
            || s.split_once("://")
                .is_some_and(|(scheme, _)| is_uri_scheme(scheme))
        {
            anyhow::bail!(
                "unsupported location {s:?}: use a local path or a lowercase s3:// URI (write a \
                 local path that looks like a URI as ./…)"
            );
        } else {
            Ok(Location::Local(PathBuf::from(s)))
        }
    }

    fn is_s3(&self) -> bool {
        matches!(self, Location::S3 { .. })
    }

    /// The bucket to address this side's `ObjectStore` with. Empty for a
    /// local side: [`LocalObjectStore`] ignores it and treats the key as a
    /// filesystem path.
    fn bucket(&self) -> &str {
        match self {
            Location::Local(_) => "",
            Location::S3 { bucket, .. } => bucket,
        }
    }

    /// How a `bucket`/`key` on this side is shown in progress lines.
    fn display(&self, key: &str) -> String {
        match self {
            Location::Local(_) => key.to_string(),
            Location::S3 { bucket, .. } => format!("s3://{bucket}/{key}"),
        }
    }
}

fn is_uri_scheme(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphabetic())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
}

/// One source object queued for filtering: `fetch` is the store key that reads
/// its bytes, `rel` mirrors it into the destination, and `size` is its
/// compressed size when cheaply known, which picks buffer vs. stream in `auto`.
struct SrcObject {
    fetch: String,
    /// False when `fetch` is a lossy copy of the real name, so it must not be opened.
    name_is_utf8: bool,
    rel: String,
    size: Option<u64>,
}

/// The parts of a settings document `filter` honours, resolved once per run:
/// `processing.*`, `source.*` (via [`KeyFilter`]), `behavior.dry_run` and
/// `behavior.on_unrecognized_object` / `behavior.on_parse_error` /
/// `behavior.on_object_too_large` — the settings that change what a backfill
/// selects and writes — plus the three `expected_bucket_owner` checks.
///
/// The rest is ignored; `docs/cli.md` lists it.
struct FilterConfig {
    processing: Processing,
    keys: KeyFilter,
    source: Source,
    dry_run: bool,
    on_unrecognized: OnUnrecognizedObject,
    on_parse_error: OnParseError,
    on_object_too_large: OnObjectTooLarge,
    dest_owner: Option<String>,
    rules_owner: Option<String>,
}

impl FilterConfig {
    /// `Some(path)` runs the document through the production
    /// `Settings::from_parts` validation; `None` is built-in defaults, refused
    /// while `SETTINGS_URI` or any `CT_*` variable is set, since none would apply.
    fn resolve(path: Option<&Path>) -> anyhow::Result<Self> {
        if path.is_none() {
            let mut set: Vec<String> = std::env::vars_os()
                .filter_map(|(k, _)| k.into_string().ok())
                .filter(|k| k.starts_with("CT_") || k == "SETTINGS_URI")
                .collect();
            if !set.is_empty() {
                set.sort();
                anyhow::bail!(
                    "{} set, but filter reads settings only from --settings, with CT_* \
                     overrides; pass --settings or unset them",
                    set.join(", ")
                );
            }
        }
        let (source, processing, behavior, dest_owner, rules_owner) = match path {
            Some(p) => {
                let s = load_and_validate_settings(p)?;
                (
                    s.source,
                    s.processing,
                    s.behavior,
                    s.destination.expected_bucket_owner,
                    s.rules.expected_bucket_owner,
                )
            }
            None => (
                Source::default(),
                Processing::default(),
                Behavior::default(),
                None,
                None,
            ),
        };
        Ok(Self {
            keys: KeyFilter::compile(&source)?,
            processing,
            dry_run: behavior.dry_run,
            on_unrecognized: behavior.on_unrecognized_object,
            on_parse_error: behavior.on_parse_error,
            on_object_too_large: behavior.on_object_too_large,
            dest_owner,
            rules_owner,
            source,
        })
    }

    /// Buffer vs. stream for an object of (compressed) `size` — the same
    /// decision `Pipeline::select_mode` makes, including the missing-size
    /// fallback to buffer.
    fn select_mode(&self, size: Option<u64>) -> Mode {
        match self.processing.mode {
            ProcessingMode::Buffer => Mode::Buffer,
            ProcessingMode::Stream => Mode::Stream,
            ProcessingMode::Auto => match size {
                Some(sz) if sz > self.processing.stream_threshold_bytes => Mode::Stream,
                _ => Mode::Buffer,
            },
        }
    }
}

/// The resolved per-object mode: `auto` is a decision, not a mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Buffer,
    Stream,
}

/// `core`'s `ObjectStore` port over the local filesystem, so both sides of a
/// `filter` run are addressed alike and `stream_run` — which writes through the
/// port — works against a local destination. `bucket` is ignored; `key` is the
/// path.
#[derive(Default)]
struct LocalObjectStore {
    /// The local file whose permissions a newly created file gets.
    source: Option<PathBuf>,
}

impl LocalObjectStore {
    fn create_parent(key: &str) -> Result<(), StoreError> {
        if let Some(parent) = Path::new(key).parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                StoreError::Backend(format!("failed to create directory {parent:?}: {e}"))
            })?;
        }
        Ok(())
    }

    /// The permissions of a regular file at `key`, which its replacement keeps.
    fn file_permissions(key: &str) -> Option<std::fs::Permissions> {
        let meta = std::fs::symlink_metadata(key).ok()?;
        meta.is_file().then(|| meta.permissions())
    }

    fn create_partial(
        path: &str,
        like: Option<&std::fs::Permissions>,
    ) -> std::io::Result<tokio::fs::File> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        if let Some(permissions) = like {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            options.mode(permissions.mode() & 0o777);
        }
        options.open(path).map(tokio::fs::File::from_std)
    }

    fn io_error(key: &str, what: &str, e: std::io::Error) -> StoreError {
        if e.kind() == std::io::ErrorKind::NotFound {
            StoreError::NotFound {
                bucket: String::new(),
                key: key.to_string(),
            }
        } else {
            StoreError::Backend(format!("failed to {what} {key:?}: {e}"))
        }
    }
}

#[async_trait]
impl ObjectStore for LocalObjectStore {
    async fn get(&self, _bucket: &str, key: &str) -> Result<Bytes, StoreError> {
        tokio::fs::read(key)
            .await
            .map(Bytes::from)
            .map_err(|e| Self::io_error(key, "read", e))
    }

    async fn get_stream(
        &self,
        _bucket: &str,
        key: &str,
    ) -> Result<Box<dyn tokio::io::AsyncRead + Send + Unpin>, StoreError> {
        let file = tokio::fs::File::open(key)
            .await
            .map_err(|e| Self::io_error(key, "open", e))?;
        Ok(Box::new(file))
    }

    async fn put(
        &self,
        bucket: &str,
        key: &str,
        body: Bytes,
        meta: PutMeta,
    ) -> Result<(), StoreError> {
        self.put_stream(bucket, key, Box::new(std::io::Cursor::new(body)), meta)
            .await
    }

    /// Writes through a temporary sibling and renames on success, so an aborted
    /// stream leaves nothing at `key`. `stream_run` abandons an upload by failing
    /// the reader mid-flight, and writing `key` directly would leave a truncated
    /// or zero-record object behind.
    async fn put_stream(
        &self,
        _bucket: &str,
        key: &str,
        mut body: Box<dyn tokio::io::AsyncRead + Send + Unpin>,
        _meta: PutMeta,
    ) -> Result<(), StoreError> {
        Self::create_parent(key)?;
        let partial = format!("{key}.{}.partial", std::process::id());

        // `create_new` never follows a symlink planted at this guessable name.
        let _ = tokio::fs::remove_file(&partial).await;
        let replaced = Self::file_permissions(key);
        let source = self
            .source
            .as_ref()
            .and_then(|path| std::fs::metadata(path).ok())
            .map(|meta| meta.permissions());
        let mut file = Self::create_partial(&partial, replaced.as_ref().or(source.as_ref()))
            .map_err(|e| Self::io_error(&partial, "create", e))?;

        let copied = async {
            if let Some(permissions) = replaced {
                file.set_permissions(permissions).await?;
            }
            tokio::io::copy(&mut body, &mut file).await
        }
        .await;
        // Close before renaming: the rename must not race the last write.
        drop(file);

        match copied {
            Ok(_) => match tokio::fs::rename(&partial, key).await {
                Ok(()) => Ok(()),
                Err(e) => {
                    let _ = tokio::fs::remove_file(&partial).await;
                    Err(Self::io_error(key, "rename into", e))
                }
            },
            Err(e) => {
                let _ = tokio::fs::remove_file(&partial).await;
                Err(StoreError::Backend(format!(
                    "streaming write to {key:?} aborted: {}",
                    error_chain(&e)
                )))
            }
        }
    }
}

/// Resolves a rules `uri` to raw bytes. A bare path with no `scheme://` is read
/// off disk; otherwise the URI is dispatched to the matching `ConfigSource`,
/// with AWS credentials resolved lazily so a local invocation never pays for it.
async fn load_rules_bytes(uri: &str, expected_owner: Option<String>) -> anyhow::Result<Vec<u8>> {
    if !uri.contains("://") {
        return std::fs::read(uri).with_context(|| format!("failed to read {uri:?}"));
    }
    match ConfigUri::parse(uri)? {
        ConfigUri::File { path } => {
            std::fs::read(&path).with_context(|| format!("failed to read {path:?}"))
        }
        ConfigUri::S3 { bucket, key } => {
            let conf = load_aws_config(BehaviorVersion::latest()).await;
            let conf = with_resolved_credentials(conf).await?;
            let source =
                S3ConfigSource::new(&conf, bucket, key).with_expected_owner(expected_owner);
            let (bytes, _version) = source.fetch().await?;
            Ok(bytes)
        }
        ConfigUri::Ssm { path } => {
            let conf = load_aws_config(BehaviorVersion::latest()).await;
            let conf = with_resolved_credentials(conf).await?;
            let source = SsmConfigSource::new(&conf, path);
            let (bytes, _version) = source.fetch().await?;
            Ok(bytes)
        }
    }
}

/// Refuses `--expected-bucket-owner` for rules that are not on S3, where nothing would check it.
fn check_owner_applies(uri: &str, expected_owner: Option<&str>) -> anyhow::Result<()> {
    if expected_owner.is_some() && !matches!(ConfigUri::parse(uri), Ok(ConfigUri::S3 { .. })) {
        anyhow::bail!("--expected-bucket-owner applies only to s3:// rules, not {uri:?}");
    }
    Ok(())
}

/// Builds an `Engine` from a rules `uri`, along with the `RuleSet` it consumed —
/// `validate` needs the original rule data to explain each `always_rules()` entry.
async fn load_engine(
    uri: &str,
    expected_owner: Option<String>,
) -> anyhow::Result<(Engine, RuleSet)> {
    build_engine(&load_rules_bytes(uri, expected_owner).await?)
}

fn build_engine(bytes: &[u8]) -> anyhow::Result<(Engine, RuleSet)> {
    let rule_set = RuleSet::parse(bytes)?;
    let engine = Engine::new(rule_set.clone())?;
    Ok((engine, rule_set))
}

/// Names the rule at `rule_idx` and explains why the index could not narrow it
/// on `eventSource` or `eventName`.
fn explain_always_rule(rule_set: &RuleSet, rule_idx: usize) -> String {
    let name = &rule_set.rules[rule_idx].name;
    match rule_set.index_key_description(rule_idx) {
        Some(described) => format!(
            "warning: rule {name:?} not indexed ({described} could not be reduced to a fixed \
             set of literals): checked against every record"
        ),
        None => format!(
            "warning: rule {name:?} not indexed (no eventSource or eventName condition): \
             checked against every record"
        ),
    }
}

async fn cmd_validate(
    uri: &str,
    max_unindexed: Option<u8>,
    expected_owner: Option<String>,
) -> anyhow::Result<()> {
    check_owner_applies(uri, expected_owner.as_deref())?;
    let bytes = load_rules_bytes(uri, expected_owner).await?;
    let (engine, rule_set) = build_engine(&bytes)?;
    if bytes.len() > MAX_RULES_BYTES {
        progress!(
            stderr,
            "warning: the rules are {} bytes: a Lambda refuses to load over {MAX_RULES_BYTES} from s3://",
            bytes.len()
        );
    }

    let rule_count = rule_set.rules.len();
    let pattern_count: usize = rule_set.rules.iter().map(|r| r.matches.len()).sum();
    report!("{rule_count} rules, {pattern_count} patterns compiled");

    for &rule_idx in engine.always_rules() {
        progress!(stderr, "{}", explain_always_rule(&rule_set, rule_idx));
    }
    for (rule_idx, rule) in rule_set.rules.iter().enumerate() {
        if rule_set.is_unanchored(rule_idx) {
            progress!(
                stderr,
                "warning: rule {:?} has only negated, absent or match-anything conditions: it may drop most records",
                rule.name
            );
        }
        for (field, value) in rule_set.suspicious_values(rule_idx) {
            progress!(
                stderr,
                "warning: rule {:?}: value {value:?} for {field:?} has stray whitespace, a final newline or an invisible character: it may never match, and with negate always match",
                rule.name
            );
        }
    }

    let unindexed = engine.always_rules().len();
    if let Some(ceiling) = max_unindexed {
        // Integer percentage, rounded up, so "1 of 3 unindexed" is 34% and
        // trips a 33% ceiling rather than silently passing it.
        let percent = if rule_count == 0 {
            0
        } else {
            unindexed.saturating_mul(100).div_ceil(rule_count)
        };
        if percent > usize::from(ceiling) {
            anyhow::bail!(
                "{unindexed} of {rule_count} rules ({percent}%) could not be indexed, \
                 exceeding --max-unindexed {ceiling}"
            );
        }
    }

    Ok(())
}

async fn cmd_test(
    rules_uri: &str,
    sample_path: &Path,
    expected_owner: Option<String>,
) -> anyhow::Result<()> {
    check_owner_applies(rules_uri, expected_owner.as_deref())?;
    let (engine, _rule_set) = load_engine(rules_uri, expected_owner).await?;

    let gz_bytes =
        std::fs::read(sample_path).with_context(|| format!("failed to read {sample_path:?}"))?;
    let mut decompressed = Vec::new();
    MultiGzDecoder::new(gz_bytes.as_slice())
        .read_to_end(&mut decompressed)
        .with_context(|| format!("failed to decompress {sample_path:?}"))?;
    let mut decisions = Vec::new();
    for_each_record(&decompressed, |raw| {
        decisions.push(engine.evaluate_raw(raw));
    })
    .with_context(|| format!("{sample_path:?} is not a valid {{\"Records\": [...]}} envelope"))?;

    let mut kept = 0usize;
    let mut dropped = 0usize;
    for (i, decision) in decisions.into_iter().enumerate() {
        match decision {
            Ok(Decision::Keep) => {
                kept += 1;
                report!("KEEP  record {}", i + 1);
            }
            Err(e) => {
                kept += 1;
                report!("KEEP  record {} (unparsable, no rule applied: {e})", i + 1);
            }
            Ok(Decision::Drop { rule_idx }) => {
                dropped += 1;
                report!(
                    "DROP  record {} (rule: \"{}\")",
                    i + 1,
                    printable(engine.rule_name(rule_idx))
                );
            }
        }
    }

    let total = kept + dropped;
    let pct = |n: usize| -> f64 {
        if total == 0 {
            0.0
        } else {
            n as f64 * 100.0 / total as f64
        }
    };
    report!(
        "summary: {total} records, {kept} kept ({:.1}%), {dropped} dropped ({:.1}%)",
        pct(kept),
        pct(dropped)
    );

    Ok(())
}

/// The "directory" portion of an S3 prefix — everything up to and including its
/// last `/` — so both `logs/` and `logs/x.json.gz` relativize sensibly.
fn dir_prefix(prefix: &str) -> String {
    match prefix.rfind('/') {
        Some(i) => prefix[..=i].to_string(),
        None => String::new(),
    }
}

/// Joins a destination prefix and a relative key into a full S3 key.
fn join_key(prefix: &str, rel: &str) -> String {
    if prefix.is_empty() {
        rel.to_string()
    } else {
        format!("{}/{}", prefix.trim_end_matches('/'), rel)
    }
}

/// Recursively collects in-scope objects under `dir`, recording each one's path
/// relative to `root` (with `/` separators) as its `rel`, the local analogue of
/// an S3 key. Symlinked files are read; symlinked directories and non-regular
/// files are skipped.
fn collect_local(
    root: &Path,
    dir: &Path,
    keys: &KeyFilter,
    out: &mut Vec<SrcObject>,
) -> anyhow::Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("failed to read dir {dir:?}"))? {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect_local(root, &path, keys, out)?;
        } else if kind.is_symlink() && path.is_dir() {
            progress!(stderr, "skipping symlinked directory {path:?}");
        } else if std::fs::metadata(&path).is_ok_and(|m| !m.is_file()) {
            progress!(stderr, "skipping non-regular file {path:?}");
        } else {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/");
            if keys.allows(&rel) {
                out.push(SrcObject {
                    fetch: path.to_string_lossy().into_owned(),
                    name_is_utf8: path.to_str().is_some(),
                    rel,
                    size: std::fs::metadata(&path).ok().map(|m| m.len()),
                });
            }
        }
    }
    Ok(())
}

/// Enumerates every in-scope source object under a batch source, sorted by
/// relative key. In scope means what it means in production: the deployment's
/// key regexes, compiled into the same [`KeyFilter`] the pipeline applies.
async fn enumerate(
    src: &Location,
    keys: &KeyFilter,
    s3: &Option<S3ObjectStore>,
) -> anyhow::Result<Vec<SrcObject>> {
    let mut objs = match src {
        Location::Local(root) => {
            let mut objs = Vec::new();
            collect_local(root, root, keys, &mut objs)?;
            objs
        }
        Location::S3 { bucket, prefix } => {
            let store = s3.as_ref().expect("s3 store built when a side is s3");
            let dir = dir_prefix(prefix);
            store
                .list_objects(bucket, prefix)
                .await?
                .into_iter()
                .filter(|(k, _)| keys.allows(k))
                .map(|(k, size)| {
                    let rel = k
                        .strip_prefix(dir.as_str())
                        .unwrap_or(k.as_str())
                        .to_string();
                    SrcObject {
                        fetch: k,
                        name_is_utf8: true,
                        rel,
                        size,
                    }
                })
                .collect()
        }
    };
    objs.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(objs)
}

/// Builds one S3 client (credential chain resolved once) if either side is
/// S3; a purely local run never touches AWS.
async fn build_s3_if_needed(
    src: &Location,
    dst: &Location,
    cfg: &FilterConfig,
) -> Option<S3ObjectStore> {
    if src.is_s3() || dst.is_s3() {
        let conf = load_aws_config(BehaviorVersion::latest()).await;
        Some(
            S3ObjectStore::from_settings(&conf, &cfg.processing).with_expected_owners(
                cfg.source.expected_bucket_owner.clone(),
                cfg.dest_owner.clone(),
            ),
        )
    } else {
        None
    }
}

/// Escapes control characters: an S3 key can hold terminal escape sequences and
/// newlines.
fn printable(s: &str) -> Cow<'_, str> {
    if !s.contains(char::is_control) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// What became of one object. Every variant carries enough to print the
/// object's progress line without re-deriving where it went.
enum ObjectOutcome {
    Written(String),
    NothingKept,
    Copied(String, CopyReason),
    Skipped,
    DryRun,
}

/// Which of the two independent fail-open policies forwarded an object
/// verbatim: `behavior.on_parse_error` or `behavior.on_unrecognized_object`.
#[derive(Clone, Copy)]
enum CopyReason {
    Unparsed,
    Unrecognized,
}

impl CopyReason {
    fn label(self) -> &'static str {
        match self {
            Self::Unparsed => "did not parse",
            Self::Unrecognized => "unrecognized shape",
        }
    }
}

/// Rejects a relative key that would escape the destination root once joined to
/// it, and returns the safe root-relative `PathBuf` otherwise.
///
/// `rel` may come from an attacker-controlled S3 key. Two escapes matter: `..`
/// components, and a `rel` that is itself absolute — an S3 key
/// `logs//etc/cron.d/x.json.gz` strips down to `/etc/cron.d/x.json.gz`, and
/// `Path::join` with an absolute path *discards* the base entirely. Requiring
/// every component to be `Component::Normal` rejects both in one pass.
///
/// A key that `components()` would normalize (`a//b`, `a/./b`) is refused too:
/// it would land on the same file as `a/b` and silently overwrite it.
fn contain_rel(rel: &str) -> anyhow::Result<PathBuf> {
    let mut safe = PathBuf::new();
    let mut parts = Vec::new();
    for component in Path::new(rel).components() {
        match component {
            Component::Normal(part) => {
                safe.push(part);
                parts.push(part.to_string_lossy());
            }
            _ => anyhow::bail!("unsafe relative key {rel:?}: escapes the destination root"),
        }
    }
    if parts.join("/") != rel {
        anyhow::bail!("relative key {rel:?} is not in normal form: it would collide with another");
    }
    Ok(safe)
}

/// The batch destination key for a source object's relative key. Only the local
/// destination needs [`contain_rel`]: `..` in an S3 key is a literal key-name
/// character, never traversal.
fn batch_dest_key(dst: &Location, rel: &str) -> anyhow::Result<String> {
    match dst {
        Location::Local(root) => {
            let safe_rel = contain_rel(rel)?;
            Ok(root.join(safe_rel).to_string_lossy().into_owned())
        }
        Location::S3 { prefix, .. } => Ok(join_key(prefix, rel)),
    }
}

/// The destination key when the source was a single named file. Local: the
/// exact path given. S3: the prefix is the full object key.
fn single_dest_key(dst: &Location) -> anyhow::Result<String> {
    match dst {
        Location::Local(path) => {
            let key = path.to_string_lossy().into_owned();
            if key.ends_with(std::path::is_separator) {
                anyhow::bail!(
                    "local destination for a single file must be a file path, \
                     not a directory"
                );
            }
            Ok(key)
        }
        Location::S3 { prefix, .. } => {
            if prefix.is_empty() || prefix.ends_with('/') {
                anyhow::bail!(
                    "s3 destination for a single file must be the full object key, \
                     not a bucket or a prefix ending in '/'"
                );
            }
            Ok(prefix.clone())
        }
    }
}

/// Identifies `key` for comparing source and destination objects: the canonical
/// path or the S3 key. `None` when the two sides can never be the same object.
fn same_store_id(src: &Location, dst: &Location, key: &str) -> Option<OsString> {
    match (src, dst) {
        (Location::S3 { bucket: sb, .. }, Location::S3 { bucket: db, .. }) => {
            (sb == db).then(|| key.into())
        }
        (Location::Local(_), Location::Local(_)) => {
            Some(resolve_local(Path::new(key)).into_os_string())
        }
        _ => None,
    }
}

/// The path a write to `path` reaches once its missing directories are created.
fn resolve_local(path: &Path) -> PathBuf {
    if let Ok(real) = std::fs::canonicalize(path) {
        return real;
    }
    let mut resolved = std::fs::canonicalize(".").unwrap_or_default();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            other => {
                resolved.push(other);
                if let Ok(real) = std::fs::canonicalize(&resolved) {
                    resolved = real;
                }
            }
        }
    }
    resolved
}

#[cfg(unix)]
type FileId = (u64, u64);
#[cfg(not(unix))]
type FileId = PathBuf;

/// Identifies the directory entry at `path`, without following a symlink there.
#[cfg(unix)]
fn file_id(path: &Path) -> Option<FileId> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn file_id(path: &Path) -> Option<FileId> {
    if path.is_symlink() {
        return None;
    }
    std::fs::canonicalize(path).ok()
}

/// Identifies an existing file and its directory, whatever path leads there. A hard
/// link in another directory differs: replacing it leaves the source intact.
fn local_entry_id(key: &str) -> Option<(FileId, FileId)> {
    let path = resolve_local(Path::new(key));
    Some((file_id(&path)?, file_id(path.parent()?)?))
}

/// Whether `path` is a pipe, socket or device.
fn is_special_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| !m.is_file() && !m.is_dir())
}

/// Everything a `filter` run needs to process one object, so the single-file and
/// batch paths share one implementation that mirrors `Pipeline`'s per-object
/// policy rather than approximating it.
struct Filterer {
    engine: Engine,
    cfg: FilterConfig,
    metrics: Metrics,
    src: Location,
    dst: Location,
    sources: HashSet<OsString>,
    source_entries: HashSet<(FileId, FileId)>,
    local: LocalObjectStore,
    s3: Option<S3ObjectStore>,
}

impl Filterer {
    fn store(&self, loc: &Location) -> &dyn ObjectStore {
        match loc {
            Location::Local(_) => &self.local,
            Location::S3 { .. } => self.s3.as_ref().expect("s3 store built when a side is s3"),
        }
    }

    /// Whether `dst_key` is a source object of this run, its own or one not read yet.
    fn overwrites_source(&self, dst_key: &str) -> bool {
        same_store_id(&self.src, &self.dst, dst_key).is_some_and(|id| self.sources.contains(&id))
            || !self.dst.is_s3()
                && local_entry_id(dst_key).is_some_and(|id| self.source_entries.contains(&id))
    }

    /// Reads the source object with `processing.max_object_bytes` applied to the
    /// **fetch**, not merely to the decompressed body — `ObjectStore::get` is
    /// uncapped, so a multi-gigabyte object OOM-kills the process before
    /// `buffer_run` can reject it. The read `Pipeline::fetch_with_missing_policy`
    /// performs.
    async fn fetch_capped(&self, src_key: &str) -> Result<Bytes, CoreError> {
        use tokio::io::AsyncReadExt;

        let limit = self.cfg.processing.max_object_bytes;
        let bucket = self.src.bucket();
        let reader = self.store(&self.src).get_stream(bucket, src_key).await?;
        // One byte past the cap, so exceeding it is detectable. Saturating:
        // at `limit == u64::MAX` a wrapping `+ 1` would `take(0)`.
        let mut buf = Vec::new();
        reader
            .take(limit.saturating_add(1))
            .read_to_end(&mut buf)
            .await
            .map_err(|e| {
                CoreError::Store(StoreError::Backend(format!(
                    "reading {src_key}: {}",
                    error_chain(&e)
                )))
            })?;
        if buf.len() as u64 > limit {
            return Err(CoreError::ObjectTooLarge { limit });
        }
        Ok(Bytes::from(buf))
    }

    /// The buffer-mode evaluation, up to but not including the write. Split out
    /// so the `ObjectTooLarge` → stream retry can match one `CoreError`
    /// covering both the capped fetch and `buffer_run`.
    /// The bytes come back even when the evaluation failed: `on_parse_error`
    /// copies them verbatim rather than re-reading the object.
    #[allow(clippy::type_complexity)]
    async fn buffer_eval(
        &self,
        src_key: &str,
    ) -> Result<(Bytes, Result<(Outcome, RecordTally), CoreError>), CoreError> {
        let bytes = self.fetch_capped(src_key).await?;
        let evaluated = buffer_run(&bytes, &self.engine, &self.cfg.processing);
        Ok((bytes, evaluated))
    }

    async fn process(
        &self,
        src_key: &str,
        dst_key: &str,
        size: Option<u64>,
    ) -> anyhow::Result<ObjectOutcome> {
        if !self.cfg.dry_run && self.overwrites_source(dst_key) {
            anyhow::bail!(
                "refusing to write {} over a source object: pick a destination that does not \
                 overlap the source",
                self.dst.display(dst_key)
            );
        }
        if !self.cfg.dry_run && !self.dst.is_s3() && is_special_file(Path::new(dst_key)) {
            anyhow::bail!(
                "refusing to replace {}: it is not a regular file",
                self.dst.display(dst_key)
            );
        }

        // `dry_run` selects the destination, not the mode: both it and the real
        // run take the same `select_mode` and the same retry, so the preview
        // cannot reach a different verdict.
        let dry_run = self.cfg.dry_run;

        match self.cfg.select_mode(size) {
            Mode::Stream => {
                if dry_run {
                    self.process_dry_run_stream(src_key).await
                } else {
                    self.process_stream(src_key, dst_key).await
                }
            }
            Mode::Buffer => {
                // `None` when the fetch itself failed: `copy_unparsable` then
                // re-reads the source rather than writing a payload this arm
                // invented, which would truncate the destination to zero bytes.
                let (bytes, result) = match self.buffer_eval(src_key).await {
                    Ok((bytes, evaluated)) => (Some(bytes), evaluated),
                    Err(e) => (None, Err(e)),
                };
                match result {
                    // The same retry `Pipeline::process_object` performs:
                    // `max_object_bytes` caps buffer-mode memory, and stream
                    // mode has no such cap.
                    Err(CoreError::ObjectTooLarge { limit })
                        if self.cfg.on_object_too_large == OnObjectTooLarge::Stream =>
                    {
                        progress!(
                            stderr,
                            "  note: {} exceeds max_object_bytes ({limit}); \
                             retrying via stream mode",
                            printable(src_key)
                        );
                        if dry_run {
                            self.process_dry_run_stream(src_key).await
                        } else {
                            self.process_stream(src_key, dst_key).await
                        }
                    }
                    Err(e) if self.copies_unparsable(&e) => {
                        self.copy_unparsable(src_key, dst_key, bytes, &e, dry_run)
                            .await
                    }
                    Err(e) => Err(e.into()),
                    Ok((outcome, tally)) => {
                        let object_outcome = if dry_run {
                            // Nothing is written, but the outcome is still
                            // classified so a preview reports the unrecognized
                            // objects the real run would copy or skip.
                            if matches!(outcome, Outcome::Unrecognized) {
                                self.metrics.add_unrecognized_objects(1);
                            }
                            ObjectOutcome::DryRun
                        } else {
                            match outcome {
                                Outcome::Written(Some(out)) => {
                                    ObjectOutcome::Written(self.put(dst_key, out).await?)
                                }
                                Outcome::NothingKept => ObjectOutcome::NothingKept,
                                Outcome::Unrecognized => {
                                    self.unrecognized(src_key, dst_key, bytes).await?
                                }
                                Outcome::Written(None) => {
                                    unreachable!(
                                        "buffer_run returns Written(Some(_)) when it writes"
                                    )
                                }
                            }
                        };
                        // Past the `put`, as `Pipeline::process_buffer` does it:
                        // a failed write must leave the records uncounted.
                        tally.commit(&self.metrics, &self.engine);
                        Ok(object_outcome)
                    }
                }
            }
        }
    }

    /// `behavior.dry_run` in stream mode: the real `stream_run` pointed at a
    /// [`DiscardStore`], so the preview takes the live run's path rather than a
    /// second evaluator. It publishes to a scratch `Metrics`; all but `BytesOut`
    /// is folded back.
    async fn process_dry_run_stream(&self, src_key: &str) -> anyhow::Result<ObjectOutcome> {
        let reader = self
            .store(&self.src)
            .get_stream(self.src.bucket(), src_key)
            .await?;

        let scratch = Metrics::default();
        let outcome = stream_run(
            reader,
            &self.engine,
            &self.cfg.processing,
            &scratch,
            &DiscardStore,
            "",
            "",
        )
        .await;

        // Folded back before `?`: a failed object still read its bytes. The
        // record counters cannot leak — `stream_run` commits past its upload check.
        let snapshot = scratch.snapshot_and_reset();
        self.metrics.add_bytes_in(snapshot.bytes_in);
        self.metrics.add_records_in(snapshot.records_in);
        self.metrics.add_records_kept(snapshot.records_kept);
        self.metrics.add_records_dropped(snapshot.records_dropped);
        self.metrics.add_parse_errors(snapshot.parse_errors);
        for (rule, n) in &snapshot.rule_drops {
            self.metrics.record_rule_drops(rule, *n);
        }

        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(e) if self.copies_unparsable(&e) => {
                return self.copy_unparsable(src_key, "", None, &e, true).await;
            }
            Err(e) => return Err(e.into()),
        };
        if matches!(outcome, Outcome::Unrecognized) {
            self.metrics.add_unrecognized_objects(1);
        }
        Ok(ObjectOutcome::DryRun)
    }

    async fn process_stream(&self, src_key: &str, dst_key: &str) -> anyhow::Result<ObjectOutcome> {
        let reader = self
            .store(&self.src)
            .get_stream(self.src.bucket(), src_key)
            .await?;
        let outcome = match stream_run(
            reader,
            &self.engine,
            &self.cfg.processing,
            &self.metrics,
            self.store(&self.dst),
            self.dst.bucket(),
            dst_key,
        )
        .await
        {
            Ok(outcome) => outcome,
            // The upload is already aborted, so this copy is the only writer.
            Err(e) if self.copies_unparsable(&e) => {
                return self
                    .copy_unparsable(src_key, dst_key, None, &e, false)
                    .await;
            }
            Err(e) => return Err(e.into()),
        };

        match outcome {
            Outcome::Written(None) => Ok(ObjectOutcome::Written(self.dst.display(dst_key))),
            // `stream_run` aborted the upload: nothing landed at `dst_key`.
            Outcome::NothingKept => Ok(ObjectOutcome::NothingKept),
            // The upload is already aborted. Hand the policy no bytes: it decides
            // first, as `Pipeline::process_stream` does, and only `copy` re-reads
            // the object — as a stream, on the one path reached by objects too
            // big to buffer.
            Outcome::Unrecognized => self.unrecognized(src_key, dst_key, None).await,
            Outcome::Written(Some(_)) => {
                unreachable!("stream_run never returns Written(Some(_))")
            }
        }
    }

    /// `Pipeline::copies_unparsable`'s counterpart, sharing the same
    /// [`CoreError::is_unparsable_source`] classification.
    fn copies_unparsable(&self, e: &CoreError) -> bool {
        self.cfg.on_parse_error == OnParseError::Copy && e.is_unparsable_source()
    }

    /// Fail-open copy of an object that could not be parsed. `bytes` is the
    /// already-buffered source; `None` streams it instead.
    async fn copy_unparsable(
        &self,
        src_key: &str,
        dst_key: &str,
        bytes: Option<Bytes>,
        error: &CoreError,
        dry_run: bool,
    ) -> anyhow::Result<ObjectOutcome> {
        progress!(
            stderr,
            "  note: {} did not parse ({}); copying it verbatim \
             (behavior.on_parse_error is \"copy\")",
            printable(src_key),
            printable(&error.to_string())
        );
        if dry_run {
            self.metrics.add_objects_copied_unparsed(1);
            return Ok(ObjectOutcome::DryRun);
        }
        let at = match bytes {
            Some(b) => self.put(dst_key, b).await?,
            None => self.stream_copy(src_key, dst_key).await?,
        };
        self.metrics.add_objects_copied_unparsed(1);
        Ok(ObjectOutcome::Copied(at, CopyReason::Unparsed))
    }

    /// `behavior.on_unrecognized_object` for an object that parsed as JSON but
    /// carried no `Records`. The default is `copy` — forward verbatim.
    ///
    /// `bytes` is the already-buffered source when the caller holds it; `None`
    /// makes `copy` stream source → destination instead.
    async fn unrecognized(
        &self,
        src_key: &str,
        dst_key: &str,
        bytes: Option<Bytes>,
    ) -> anyhow::Result<ObjectOutcome> {
        match self.cfg.on_unrecognized {
            OnUnrecognizedObject::Copy => {
                self.metrics.add_unrecognized_objects(1);
                let at = match bytes {
                    Some(b) => self.put(dst_key, b).await?,
                    None => self.stream_copy(src_key, dst_key).await?,
                };
                Ok(ObjectOutcome::Copied(at, CopyReason::Unrecognized))
            }
            OnUnrecognizedObject::Skip => {
                self.metrics.add_unrecognized_objects(1);
                Ok(ObjectOutcome::Skipped)
            }
            OnUnrecognizedObject::Error => anyhow::bail!(
                "{src_key}: no Records array, and behavior.on_unrecognized_object is \"error\""
            ),
        }
    }

    /// Copies the source object to the destination verbatim without ever
    /// holding it in memory — `Pipeline::stream_copy`'s counterpart.
    async fn stream_copy(&self, src_key: &str, dst_key: &str) -> anyhow::Result<String> {
        let reader = self
            .store(&self.src)
            .get_stream(self.src.bucket(), src_key)
            .await?;
        self.store(&self.dst)
            .put_stream(self.dst.bucket(), dst_key, reader, GZIP_META)
            .await?;
        Ok(self.dst.display(dst_key))
    }

    async fn put(&self, dst_key: &str, bytes: Bytes) -> anyhow::Result<String> {
        self.store(&self.dst)
            .put(self.dst.bucket(), dst_key, bytes, GZIP_META)
            .await?;
        Ok(self.dst.display(dst_key))
    }
}

async fn cmd_filter(
    source: &str,
    dest: &str,
    rules_uri: &str,
    settings_path: Option<&Path>,
) -> anyhow::Result<()> {
    let cfg = FilterConfig::resolve(settings_path)?;
    let src = Location::parse(source)?;
    if let Location::S3 { bucket, .. } = &src
        && !cfg.source.bucket_allowed(bucket)
    {
        anyhow::bail!("source bucket {bucket:?} is not in source.allowed_buckets");
    }
    let (engine, _rule_set) = load_engine(rules_uri, cfg.rules_owner.clone()).await?;

    let dst = Location::parse(dest)?;
    let s3 = build_s3_if_needed(&src, &dst, &cfg).await;

    // Single local file → filter exactly that object to `dest`. The key
    // filter deliberately does not apply: the operator named this file.
    let single = match &src {
        Location::Local(p) if p.is_file() => Some(p.clone()),
        Location::Local(p) if !p.exists() => anyhow::bail!("source path {p:?} does not exist"),
        _ => None,
    };

    let objects = match &single {
        Some(p) => vec![SrcObject {
            fetch: p.to_string_lossy().into_owned(),
            name_is_utf8: p.to_str().is_some(),
            rel: String::new(),
            size: std::fs::metadata(p).ok().map(|m| m.len()),
        }],
        None => enumerate(&src, &cfg.keys, &s3).await?,
    };
    if objects.is_empty() {
        progress!(
            stdout,
            "no in-scope objects found under {}",
            printable(source)
        );
        return Ok(());
    }

    let single_dst = match &single {
        Some(_) => Some(single_dest_key(&dst)?),
        None => None,
    };

    let sources = objects
        .iter()
        .filter_map(|o| same_store_id(&src, &dst, &o.fetch))
        .collect();
    let source_entries = if src.is_s3() || dst.is_s3() {
        HashSet::new()
    } else {
        objects
            .iter()
            .filter_map(|o| local_entry_id(&o.fetch))
            .collect()
    };

    let mut f = Filterer {
        engine,
        cfg,
        metrics: Metrics::default(),
        src,
        dst,
        sources,
        source_entries,
        local: LocalObjectStore::default(),
        s3,
    };

    let (mut written, mut fully_dropped, mut copied, mut skipped) =
        (0usize, 0usize, 0usize, 0usize);
    // A failing object must not abandon the objects after it: the run continues
    // and every failure is reported together at the end with a non-zero exit.
    let mut failures: Vec<(String, String)> = Vec::new();
    let mut taken: HashSet<FileId> = HashSet::new();

    for obj in &objects {
        let dst_key = match &single_dst {
            _ if !obj.name_is_utf8 => Err(anyhow::anyhow!(
                "the file name is not valid UTF-8: rename the file to filter it"
            )),
            Some(key) => Ok(key.clone()),
            None => batch_dest_key(&f.dst, &obj.rel),
        };
        // The single-file path has no relative key; name the object by what
        // was fetched instead.
        let label = printable(if single_dst.is_some() {
            obj.fetch.as_str()
        } else {
            obj.rel.as_str()
        });

        // An unsafe `rel` fails this object like any other error: never a silent
        // skip, never a stop, and it still drives the non-zero exit code.
        let outcome = match dst_key {
            Ok(dst_key)
                if !f.dst.is_s3()
                    && file_id(Path::new(&dst_key)).is_some_and(|id| taken.contains(&id)) =>
            {
                Err(anyhow::anyhow!(
                    "refusing to write {} over another object of this run: the destination \
                     treats both names as the same file",
                    f.dst.display(&dst_key)
                ))
            }
            Ok(dst_key) => {
                f.local.source = (!f.src.is_s3()).then(|| PathBuf::from(&obj.fetch));
                let outcome = f.process(&obj.fetch, &dst_key, obj.size).await;
                if let Ok(ObjectOutcome::Written(_) | ObjectOutcome::Copied(..)) = &outcome
                    && !f.dst.is_s3()
                {
                    taken.extend(file_id(Path::new(&dst_key)));
                }
                outcome
            }
            Err(e) => Err(e),
        };

        match outcome {
            Ok(ObjectOutcome::Written(at)) => {
                written += 1;
                progress!(stdout, "  {label} -> {}", printable(&at));
            }
            Ok(ObjectOutcome::NothingKept) => {
                fully_dropped += 1;
                progress!(
                    stdout,
                    "  {label} -> (all records dropped, nothing written)"
                );
            }
            Ok(ObjectOutcome::Copied(at, why)) => {
                copied += 1;
                progress!(
                    stdout,
                    "  {label} -> {} ({}, copied verbatim)",
                    printable(&at),
                    why.label()
                );
            }
            Ok(ObjectOutcome::Skipped) => {
                skipped += 1;
                progress!(stdout, "  {label} -> (unrecognized shape, skipped)");
            }
            Ok(ObjectOutcome::DryRun) => {
                progress!(stdout, "  {label} -> (dry run, nothing written)");
            }
            Err(e) => {
                let e = printable(&format!("{e:#}")).into_owned();
                progress!(stderr, "  {label} -> FAILED: {e}");
                failures.push((label.into_owned(), e));
            }
        }
    }

    let snap = f.metrics.snapshot_and_reset();
    if f.cfg.dry_run {
        // Unrecognized and unparsable objects are the ones a real run does not filter.
        progress!(
            stdout,
            "dry run: {} object(s) evaluated ({} unrecognized, {} unparsable, {} failed), \
             nothing written",
            objects.len(),
            snap.unrecognized_objects,
            snap.objects_copied_unparsed,
            failures.len()
        );
    } else {
        progress!(
            stdout,
            "processed {} object(s): {written} written, {fully_dropped} fully dropped, \
             {copied} copied verbatim, {skipped} skipped, {} failed",
            objects.len(),
            failures.len()
        );
    }
    progress!(
        stdout,
        "records: {} in, {} kept, {} dropped",
        snap.records_in,
        snap.records_kept,
        snap.records_dropped
    );
    if snap.parse_errors > 0 {
        progress!(
            stderr,
            "warning: {} record(s) could not be parsed and were kept without applying any rule",
            snap.parse_errors
        );
    }

    if !failures.is_empty() {
        progress!(stderr, "{} object(s) failed:", failures.len());
        for (label, err) in &failures {
            progress!(stderr, "  {label}: {err}");
        }
        anyhow::bail!("{} of {} object(s) failed", failures.len(), objects.len());
    }
    Ok(())
}

/// Runs `path` through the validation `Settings::load()` applies in production.
fn load_and_validate_settings(path: &Path) -> anyhow::Result<Settings> {
    let bytes = std::fs::read(path).with_context(|| format!("failed to read {path:?}"))?;
    warn_unknown_env();
    Ok(Settings::from_process_env(Some(&bytes))?)
}

fn warn_unknown_env() {
    let names = std::env::vars_os().filter_map(|(k, _)| k.into_string().ok());
    for name in Settings::unknown_env(names) {
        progress!(
            stderr,
            "warning: {name} is not a known setting and is ignored"
        );
    }
}

async fn cmd_validate_settings(path: Option<&Path>) -> anyhow::Result<()> {
    let settings = match path {
        Some(p) => load_and_validate_settings(p)?,
        None => {
            warn_unknown_env();
            Settings::load().await?
        }
    };
    report!("settings OK");
    report!(
        "  processing.mode:                   {:?}",
        settings.processing.mode
    );
    report!(
        "  processing.stream_threshold_bytes: {}",
        settings.processing.stream_threshold_bytes
    );
    report!(
        "  processing.max_object_bytes:       {}",
        settings.processing.max_object_bytes
    );
    report!(
        "  processing.multipart_part_bytes:   {}",
        settings.processing.multipart_part_bytes
    );
    report!(
        "  processing.gzip_level:             {}",
        settings.processing.gzip_level
    );
    report!(
        "  processing.object_concurrency:     {}",
        settings.processing.object_concurrency
    );
    report!(
        "  processing.gzip_chunks:            {}",
        settings.processing.gzip_chunks
    );
    report!(
        "  behavior.dry_run:                  {}",
        settings.behavior.dry_run
    );
    report!(
        "  behavior.on_config_error:          {:?}",
        settings.behavior.on_config_error
    );
    report!(
        "  behavior.on_parse_error:           {:?}",
        settings.behavior.on_parse_error
    );
    report!(
        "  behavior.on_object_too_large:      {:?}",
        settings.behavior.on_object_too_large
    );
    report!(
        "  behavior.on_missing_object:        {:?}",
        settings.behavior.on_missing_object
    );
    report!(
        "  behavior.on_unrecognized_object:   {:?}",
        settings.behavior.on_unrecognized_object
    );
    report!(
        "  behavior.partial_batch_failures:   {}",
        settings.behavior.partial_batch_failures
    );
    report!(
        "  sqs.body_format:                   {:?}",
        settings.sqs.body_format
    );
    report!(
        "  destination.bucket:                {}",
        settings.destination.bucket
    );
    report!(
        "  destination.key_prefix:            {:?}",
        settings.destination.key_prefix
    );
    report!(
        "  destination.include_source_bucket: {}",
        settings.destination.include_source_bucket
    );
    report!(
        "  rules.uri:                         {}",
        settings.rules.uri
    );
    report!(
        "  rules.ttl_seconds:                 {}",
        settings.rules.ttl_seconds
    );
    report!(
        "  source.allowed_buckets:            {}",
        settings.source.allowed_buckets.join(", ")
    );
    report!(
        "  source.include_key_regex:          {}",
        settings.source.include_key_regex
    );
    report!(
        "  source.exclude_key_regex:          {}",
        settings.source.exclude_key_regex
    );
    let owner = |o: &Option<String>| o.clone().unwrap_or_else(|| "not checked".to_string());
    report!(
        "  source.expected_bucket_owner:      {}",
        owner(&settings.source.expected_bucket_owner)
    );
    report!(
        "  destination.expected_bucket_owner: {}",
        owner(&settings.destination.expected_bucket_owner)
    );
    let rules_owner = match (
        settings.rules_owner(),
        &settings.rules.expected_bucket_owner,
    ) {
        (Some(o), _) => o.to_string(),
        (None, Some(_)) => {
            "not used by the Lambdas (rules.uri is not s3://); filter sends it to an s3:// --rules"
                .to_string()
        }
        (None, None) => "not checked".to_string(),
    };
    report!("  rules.expected_bucket_owner:       {rules_owner}");
    report!(
        "  observability.metrics:             {:?}",
        settings.observability.metrics
    );
    report!(
        "  observability.namespace:           {}",
        settings.observability.namespace
    );
    report!(
        "  observability.log_level:           {}",
        settings.observability.log_level
    );

    Ok(())
}

/// Shows the S3 adapter's warnings, such as an upload that could not be aborted.
fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter("cloudtrail_rs_aws=warn")
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .without_time()
        .with_target(false)
        .log_internal_errors(false)
        .init();
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    init_tracing();

    let result = match cli.command {
        Command::Validate {
            uri,
            max_unindexed,
            expected_bucket_owner,
        } => cmd_validate(&uri, max_unindexed, expected_bucket_owner).await,
        Command::Test {
            rules,
            sample,
            expected_bucket_owner,
        } => cmd_test(&rules, &sample, expected_bucket_owner).await,
        Command::Filter {
            source,
            dest,
            rules,
            settings,
        } => cmd_filter(&source, &dest, &rules, settings.as_deref()).await,
        Command::ValidateSettings { path } => cmd_validate_settings(path.as_deref()).await,
    };

    if let Err(e) = result {
        progress!(stderr, "error: {e:#}");
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printable_escapes_control_characters_only() {
        assert_eq!(
            printable("a/\u{1b}[2J\nb\u{9b}é.gz"),
            "a/\\u{1b}[2J\\nb\\u{9b}é.gz"
        );
        assert_eq!(printable("logs/ü b.json.gz"), "logs/ü b.json.gz");
    }

    #[test]
    fn single_file_to_s3_needs_a_full_object_key() {
        let dst = |prefix: &str| Location::S3 {
            bucket: "b".to_string(),
            prefix: prefix.to_string(),
        };
        assert!(single_dest_key(&dst("")).is_err());
        assert!(single_dest_key(&dst("out/")).is_err());
        assert_eq!(
            single_dest_key(&dst("out/a.json.gz")).unwrap(),
            "out/a.json.gz"
        );
    }

    #[test]
    fn single_file_to_a_local_path_ending_in_a_slash_is_refused() {
        assert!(single_dest_key(&Location::Local("missing/".into())).is_err());
        assert_eq!(
            single_dest_key(&Location::Local("missing/a.json.gz".into())).unwrap(),
            "missing/a.json.gz"
        );
    }

    #[test]
    fn location_refuses_an_unsupported_uri_scheme() {
        for uri in [
            "S3://b/k",
            "s3a://b/k",
            "file:///tmp/out",
            "https://h/k",
            "s3:/b/k",
        ] {
            assert!(Location::parse(uri).is_err(), "{uri}");
        }
        for path in [
            "out",
            "/tmp/out",
            "./S3://b/k",
            "./s3:/b/k",
            "/tmp/a://b",
            "://x",
        ] {
            assert!(!Location::parse(path).expect(path).is_s3(), "{path}");
        }
        assert!(Location::parse("s3://b/k").unwrap().is_s3());
    }

    #[test]
    fn location_refuses_an_empty_string() {
        assert!(Location::parse("").is_err());
        assert!(!Location::parse(".").unwrap().is_s3());
    }

    #[test]
    fn s3_objects_collide_only_within_one_bucket() {
        let loc = |s| Location::parse(s).unwrap();
        let (src, same, other) = (loc("s3://b/n/"), loc("s3://b/n/sub/"), loc("s3://c/n/sub/"));
        let key = "n/sub/f.json.gz";
        assert_eq!(same_store_id(&src, &same, key), Some(key.into()));
        assert_eq!(same_store_id(&src, &other, key), None);
        assert_eq!(same_store_id(&src, &loc("/tmp"), key), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_path_alias_shares_an_entry_id_and_a_hard_link_elsewhere_does_not() {
        let dir = std::env::temp_dir().join(format!("ct-entry-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("in")).unwrap();
        std::fs::create_dir_all(dir.join("copy")).unwrap();
        std::fs::write(dir.join("in/a"), b"x").unwrap();
        std::fs::write(dir.join("in/b"), b"x").unwrap();
        std::fs::hard_link(dir.join("in/a"), dir.join("copy/a")).unwrap();
        std::os::unix::fs::symlink("in", dir.join("alias")).unwrap();
        let id = |name: &str| local_entry_id(dir.join(name).to_str().unwrap());

        let source = id("in/a");
        assert!(source.is_some());
        assert_eq!(id("alias/a"), source);
        assert_eq!(id("new/../in/a"), source);
        assert_ne!(id("copy/a"), source);
        assert_ne!(id("in/b"), source);
        assert_eq!(id("in/missing"), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn filter_settings_carry_the_expected_bucket_owners_to_s3() {
        let path = std::env::temp_dir().join(format!("ct-owners-{}.yaml", std::process::id()));
        std::fs::write(
            &path,
            "source:\n  allowed_buckets: [src]\n  expected_bucket_owner: \"111122223333\"\n\
             destination:\n  bucket: b\n  expected_bucket_owner: \"444455556666\"\n\
             rules:\n  uri: file:///r.yaml\n  expected_bucket_owner: \"777788889999\"\n",
        )
        .unwrap();
        let cfg = FilterConfig::resolve(Some(&path)).unwrap();
        std::fs::remove_file(&path).unwrap();

        assert_eq!(cfg.rules_owner.as_deref(), Some("777788889999"));
        let src = Location::parse("s3://src/p").unwrap();
        let dst = Location::parse("s3://dst/p").unwrap();
        let store = build_s3_if_needed(&src, &dst, &cfg).await.unwrap();
        assert_eq!(
            store.expected_owners(),
            (Some("111122223333"), Some("444455556666"))
        );
    }

    #[test]
    fn batch_dest_key_rejects_parent_dir_escape() {
        let root = Location::Local(PathBuf::from("./out"));
        let rel = "../../../../tmp/evil.json.gz";
        let err = batch_dest_key(&root, rel).expect_err("must reject `..` escape");
        assert!(
            err.to_string().contains("escapes the destination root"),
            "unexpected error: {err}"
        );
    }

    /// Built through the exact derivation `enumerate`'s `Location::S3` branch
    /// uses, so this proves the real path: a doubled slash survives the strip as
    /// a leading `/`, and `PathBuf::join` with an absolute path discards `root`.
    #[test]
    fn batch_dest_key_rejects_absolute_escape_via_doubled_slash() {
        let prefix = "logs/";
        let key = "logs//etc/passwd.json.gz";
        let dir = dir_prefix(prefix);
        let rel = key.strip_prefix(dir.as_str()).unwrap_or(key).to_string();
        assert_eq!(
            rel, "/etc/passwd.json.gz",
            "derivation changed unexpectedly"
        );

        let root = Location::Local(PathBuf::from("./out"));
        let err = batch_dest_key(&root, &rel).expect_err("must reject absolute escape");
        assert!(
            err.to_string().contains("escapes the destination root"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn batch_dest_key_rejects_keys_that_normalize_onto_another() {
        let root = Location::Local(PathBuf::from("./out"));
        for rel in ["a//b.json.gz", "a/./b.json.gz", "a/b.json.gz/"] {
            batch_dest_key(&root, rel).expect_err(rel);
        }
    }

    #[tokio::test]
    async fn local_put_replaces_a_destination_symlink_instead_of_writing_through_it() {
        let dir = std::env::temp_dir().join(format!("ct-put-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        let link = dir.join("out.json.gz");
        std::fs::write(&target, b"keep").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        LocalObjectStore::default()
            .put(
                "",
                link.to_str().unwrap(),
                Bytes::from_static(b"new"),
                PutMeta {
                    content_type: "application/x-gzip",
                    content_encoding: "gzip",
                },
            )
            .await
            .unwrap();

        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        assert_eq!(std::fs::read(&link).unwrap(), b"new");
        assert!(
            !std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    const META: PutMeta = PutMeta {
        content_type: "application/x-gzip",
        content_encoding: "gzip",
    };

    #[tokio::test]
    async fn local_put_keeps_the_mode_of_the_file_it_replaces() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("ct-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("out.json.gz");
        for mode in [0o600, 0o640, 0o444] {
            let _ = std::fs::remove_file(&out);
            std::fs::write(&out, b"old").unwrap();
            std::fs::set_permissions(&out, PermissionsExt::from_mode(mode)).unwrap();

            LocalObjectStore::default()
                .put("", out.to_str().unwrap(), Bytes::from_static(b"new"), META)
                .await
                .unwrap();

            assert_eq!(std::fs::read(&out).unwrap(), b"new");
            let kept = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
            assert_eq!(kept, mode, "{kept:o} != {mode:o}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn local_put_does_not_write_through_a_symlink_at_its_temp_name() {
        let dir = std::env::temp_dir().join(format!("ct-partial-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        let out = dir.join("out.json.gz");
        std::fs::write(&target, b"keep").unwrap();
        std::os::unix::fs::symlink(
            &target,
            dir.join(format!("out.json.gz.{}.partial", std::process::id())),
        )
        .unwrap();

        LocalObjectStore::default()
            .put("", out.to_str().unwrap(), Bytes::from_static(b"new"), META)
            .await
            .unwrap();

        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        assert_eq!(std::fs::read(&out).unwrap(), b"new");
        assert!(!std::fs::symlink_metadata(&out).unwrap().is_symlink());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn local_put_stream_names_the_cause_of_a_failed_read() {
        #[derive(Debug)]
        struct Outer(std::io::Error);
        impl std::fmt::Display for Outer {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("streaming error")
            }
        }
        impl std::error::Error for Outer {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        struct Failing;
        impl tokio::io::AsyncRead for Failing {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                _: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                let reset = std::io::Error::other("connection reset");
                std::task::Poll::Ready(Err(std::io::Error::other(Outer(reset))))
            }
        }
        let dir = std::env::temp_dir().join(format!("ct-cause-{}", std::process::id()));
        let out = dir.join("out.json.gz");

        let err = LocalObjectStore::default()
            .put_stream("", out.to_str().unwrap(), Box::new(Failing), META)
            .await
            .unwrap_err();

        assert!(
            err.to_string()
                .ends_with("streaming error: connection reset"),
            "{err}"
        );
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn collect_local_keeps_a_backslash_in_a_unix_file_name() {
        let dir = std::env::temp_dir().join(format!("ct-backslash-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("a")).unwrap();
        std::fs::write(dir.join("a").join("b.json.gz"), b"x").unwrap();
        std::fs::write(dir.join("a\\b.json.gz"), b"y").unwrap();
        let keys = KeyFilter::compile(&Source {
            include_key_regex: r"\.json\.gz$".to_string(),
            ..Default::default()
        })
        .unwrap();

        let mut out = Vec::new();
        collect_local(&dir, &dir, &keys, &mut out).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        let mut rels: Vec<_> = out.iter().map(|o| o.rel.as_str()).collect();
        rels.sort_unstable();
        assert_eq!(rels, ["a/b.json.gz", "a\\b.json.gz"]);
    }

    #[test]
    fn collect_local_skips_a_fifo() {
        let dir = std::env::temp_dir().join(format!("ct-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.json.gz"), b"x").unwrap();
        let fifo = dir.join("b.json.gz");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let keys = KeyFilter::compile(&cloudtrail_rs_core::config::Source {
            include_key_regex: r"\.json\.gz$".to_string(),
            ..Default::default()
        })
        .unwrap();

        let mut out = Vec::new();
        collect_local(&dir, &dir, &keys, &mut out).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        let rels: Vec<_> = out.iter().map(|o| o.rel.as_str()).collect();
        assert_eq!(rels, ["a.json.gz"]);
    }

    /// A normal nested relative key is unaffected: it still maps under
    /// `root` exactly as before the containment check.
    #[test]
    fn batch_dest_key_accepts_normal_nested_key() {
        let root = Location::Local(PathBuf::from("./out"));
        let dst = batch_dest_key(&root, "normal/a/b.json.gz").expect("normal key must be accepted");
        let expected = PathBuf::from("./out")
            .join("normal/a/b.json.gz")
            .to_string_lossy()
            .into_owned();
        assert_eq!(dst, expected);
    }
}
