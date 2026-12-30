//! Parsing, defaults, and environment overrides for the settings document.
//!
//! Env wins over file, always. The override step is a pure function of an
//! injected `env` lookup — `Settings::load()` is the only place that closes
//! over `std::env::var`, so tests never touch process-global state.

use std::cell::RefCell;
use std::collections::HashSet;
use std::env::VarError;

use regex::{Regex, RegexBuilder};

use crate::config::rules::REGEX_SIZE_LIMIT;
use crate::config::uri::ConfigUri;
use crate::error::ConfigError;

/// S3's hard minimum for a non-final multipart part. A smaller
/// `processing.multipart_part_bytes` fails `CompleteMultipartUpload` with
/// `EntityTooSmall` mid-object, so it is rejected at config load.
const S3_MIN_MULTIPART_PART_BYTES: u64 = 5 * 1024 * 1024;

/// S3's hard maximum for one multipart part; each in-flight part is one buffer
/// of this size.
const S3_MAX_MULTIPART_PART_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// Highest gzip level `flate2`'s `rust_backend` accepts. A higher one panics
/// inside `buffer_run`/`stream_run` on the first object — not at init — so it
/// is rejected at config load.
const MAX_GZIP_LEVEL: u32 = 9;

/// Whether `id` has the form of an AWS account id: 12 ASCII digits.
pub fn is_account_id(id: &str) -> bool {
    id.len() == 12 && id.bytes().all(|b| b.is_ascii_digit())
}

/// Upper bound on `processing.gzip_chunks`. Past this the per-member framing
/// and ratio loss outgrow the parallelism.
const MAX_GZIP_CHUNKS: usize = 16;

/// Upper bound on `processing.object_concurrency`. Past this the memory
/// multiplier dominates any latency win.
const MAX_OBJECT_CONCURRENCY: usize = 64;

/// How an object's size determines buffer vs. stream processing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
pub enum ProcessingMode {
    #[serde(rename = "auto")]
    #[default]
    Auto,
    #[serde(rename = "buffer")]
    Buffer,
    #[serde(rename = "stream")]
    Stream,
}

impl std::str::FromStr for ProcessingMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "auto" => Ok(Self::Auto),
            "buffer" => Ok(Self::Buffer),
            "stream" => Ok(Self::Stream),
            other => Err(format!(
                "invalid processing mode {other:?}: expected auto, buffer, or stream"
            )),
        }
    }
}

/// Whether a rules-load failure forwards records unfiltered (`Open`) or
/// drops the batch (`Closed`). Governs rules-load failure only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
pub enum OnConfigError {
    #[serde(rename = "open")]
    #[default]
    Open,
    #[serde(rename = "closed")]
    Closed,
}

impl std::str::FromStr for OnConfigError {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "open" => Ok(Self::Open),
            "closed" => Ok(Self::Closed),
            other => Err(format!(
                "invalid on_config_error {other:?}: expected open or closed"
            )),
        }
    }
}

/// What to do when the source object named by an event is missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
pub enum OnMissingObject {
    #[serde(rename = "error")]
    #[default]
    Error,
    #[serde(rename = "skip")]
    Skip,
}

impl std::str::FromStr for OnMissingObject {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "error" => Ok(Self::Error),
            "skip" => Ok(Self::Skip),
            other => Err(format!(
                "invalid on_missing_object {other:?}: expected error or skip"
            )),
        }
    }
}

/// What to do with an object that parses as JSON but has no `Records` array.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
pub enum OnUnrecognizedObject {
    #[serde(rename = "copy")]
    #[default]
    Copy,
    #[serde(rename = "skip")]
    Skip,
    #[serde(rename = "error")]
    Error,
}

impl std::str::FromStr for OnUnrecognizedObject {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "copy" => Ok(Self::Copy),
            "skip" => Ok(Self::Skip),
            "error" => Ok(Self::Error),
            other => Err(format!(
                "invalid on_unrecognized_object {other:?}: expected copy, skip, or error"
            )),
        }
    }
}

/// What to do with an object whose bytes cannot be parsed at all: bad gzip,
/// truncated, or not JSON. `Copy` forwards it verbatim so a downstream SIEM
/// never loses a log to a parse failure; `Error` fails the object instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
pub enum OnParseError {
    #[serde(rename = "copy")]
    #[default]
    Copy,
    #[serde(rename = "error")]
    Error,
}

impl std::str::FromStr for OnParseError {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "copy" => Ok(Self::Copy),
            "error" => Ok(Self::Error),
            other => Err(format!(
                "invalid on_parse_error {other:?}: expected copy or error"
            )),
        }
    }
}

/// What to do with an object whose body exceeds `processing.max_object_bytes`.
/// The cap guards buffer-mode memory, so the object is not bad — the path
/// chosen for it is. `Stream` re-runs it through stream mode, which has no size
/// cap and filters it normally; `Error` fails the object instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
pub enum OnObjectTooLarge {
    #[serde(rename = "stream")]
    #[default]
    Stream,
    #[serde(rename = "error")]
    Error,
}

impl std::str::FromStr for OnObjectTooLarge {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "stream" => Ok(Self::Stream),
            "error" => Ok(Self::Error),
            other => Err(format!(
                "invalid on_object_too_large {other:?}: expected stream or error"
            )),
        }
    }
}

/// How to interpret an SQS message body: sniff it (`Auto`), or skip the
/// sniff because it is known to be a direct S3 event or an SNS envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
pub enum SqsBodyFormat {
    #[serde(rename = "auto")]
    #[default]
    Auto,
    #[serde(rename = "s3")]
    S3,
    #[serde(rename = "sns")]
    Sns,
}

impl std::str::FromStr for SqsBodyFormat {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "auto" => Ok(Self::Auto),
            "s3" => Ok(Self::S3),
            "sns" => Ok(Self::Sns),
            other => Err(format!(
                "invalid sqs body_format {other:?}: expected auto, s3, or sns"
            )),
        }
    }
}

/// Where the per-invocation `MetricSnapshot` goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
pub enum MetricsMode {
    #[serde(rename = "emf")]
    #[default]
    Emf,
    #[serde(rename = "none")]
    None,
}

impl std::str::FromStr for MetricsMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "emf" => Ok(Self::Emf),
            "none" => Ok(Self::None),
            other => Err(format!(
                "invalid metrics mode {other:?}: expected emf or none"
            )),
        }
    }
}

fn default_include_key_regex() -> String {
    r"\.json\.gz$".to_string()
}
fn default_exclude_key_regex() -> String {
    r"(/CloudTrail-Digest/|/CloudTrail-Insight/|/$)".to_string()
}
fn default_stream_threshold_bytes() -> u64 {
    8_388_608
}
fn default_max_object_bytes() -> u64 {
    134_217_728
}
fn default_multipart_part_bytes() -> u64 {
    8_388_608
}
fn default_gzip_level() -> u32 {
    6
}
fn default_object_concurrency() -> usize {
    1
}

fn default_gzip_chunks() -> usize {
    1
}
fn default_partial_batch_failures() -> bool {
    true
}
fn default_rules_ttl_seconds() -> u64 {
    300
}
fn default_namespace() -> String {
    "cloudtrail-rs".to_string()
}
fn default_log_level() -> String {
    "info".to_string()
}
fn default_version() -> i64 {
    1
}

/// Source-key filtering, applied before any `GetObject` (safety invariant 2).
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    #[serde(default = "default_include_key_regex")]
    pub include_key_regex: String,
    #[serde(default = "default_exclude_key_regex")]
    pub exclude_key_regex: String,
    /// Buckets an event may name as its source. Required by validation; empty
    /// (built-in defaults only) allows any bucket.
    #[serde(default)]
    pub allowed_buckets: Vec<String>,
    /// Account id sent as `ExpectedBucketOwner` on every source read.
    #[serde(default)]
    pub expected_bucket_owner: Option<String>,
}

impl Default for Source {
    fn default() -> Self {
        Self {
            include_key_regex: default_include_key_regex(),
            exclude_key_regex: default_exclude_key_regex(),
            allowed_buckets: Vec::new(),
            expected_bucket_owner: None,
        }
    }
}

impl Source {
    /// Whether `bucket` passes `allowed_buckets`.
    pub fn bucket_allowed(&self, bucket: &str) -> bool {
        self.allowed_buckets.is_empty() || self.allowed_buckets.iter().any(|b| b == bucket)
    }
}

/// The compiled [`Source`] pair, and the single definition of "is this key in
/// scope" in the workspace.
///
/// One type rather than three call sites compiling their own regexes:
/// `Settings::validate`, `Pipeline` and the CLI's `filter` batch enumeration
/// must agree exactly on which objects exist, or a backfill silently covers a
/// different object set than production.
#[derive(Debug, Clone)]
pub struct KeyFilter {
    include: Regex,
    exclude: Regex,
}

impl KeyFilter {
    /// Compiles both patterns under [`REGEX_SIZE_LIMIT`] — the same limit
    /// the rules document uses, so a pattern accepted here cannot be
    /// rejected there.
    pub fn compile(source: &Source) -> Result<Self, ConfigError> {
        let include = compile_key_regex(&source.include_key_regex, "source.include_key_regex")?;
        let exclude = compile_exclude_key_regex(&source.exclude_key_regex, &include)?;
        Ok(Self { include, exclude })
    }

    /// Include wins nothing on its own: a key is in scope only when it
    /// matches `include_key_regex` *and* does not match `exclude_key_regex`.
    pub fn allows(&self, key: &str) -> bool {
        self.include.is_match(key) && !self.exclude.is_match(key)
    }
}

/// Keys as CloudTrail writes them: account and organization trails, with and
/// without a prefix, sharing no account, region or date.
const TRAIL_KEYS: [&str; 4] = [
    "AWSLogs/123456789012/CloudTrail/us-east-1/2014/01/31/123456789012_CloudTrail_us-east-1_20140131T0005Z_a1B2c3D4e5F6g7H8.json.gz",
    "AWSLogs/987654321098/CloudTrail/eu-west-1/2026/07/29/987654321098_CloudTrail_eu-west-1_20260729T0915Z_Z9y8X7w6V5u4T3s2.json.gz",
    "AWSLogs/o-a1b2c3d4e5/456789012345/CloudTrail/ap-southeast-2/2035/12/08/456789012345_CloudTrail_ap-southeast-2_20351208T2350Z_QqWwEeRrTtYyUuIi.json.gz",
    "trail-prefix/AWSLogs/012345678901/CloudTrail/us-gov-west-1/2029/10/17/012345678901_CloudTrail_us-gov-west-1_20291017T1430Z_m3N4b5V6c7X8z9L0.json.gz",
];
const NETWORK_ACTIVITY_KEY: &str = "AWSLogs/123456789012/CloudTrail-NetworkActivity/us-east-1/2026/07/29/123456789012_CloudTrail-NetworkActivity_us-east-1_20260729T0915Z_a1B2c3D4e5F6g7H8.json.gz";

/// Rejects a pattern that excludes every key, or every CloudTrail log key when
/// `include` allows them all: nothing would be delivered, and every event would
/// still be acknowledged.
fn compile_exclude_key_regex(pattern: &str, include: &Regex) -> Result<Regex, ConfigError> {
    const UNLIKELY_KEYS: [&str; 2] = ["\u{1}\u{1}\u{1}\u{1}", "\u{1}/\u{1}/\u{1}\u{1}"];
    let regex = compile_key_regex(pattern, "source.exclude_key_regex")?;
    if UNLIKELY_KEYS.iter().all(|key| regex.is_match(key)) {
        return Err(ConfigError::Parse(format!(
            "source.exclude_key_regex {pattern:?} matches every key, so no object would be \
             processed; to exclude nothing, use \"^$\""
        )));
    }
    let in_scope = |key: &str| include.is_match(key) && !regex.is_match(key);
    let mut probes = TRAIL_KEYS.iter().chain([&NETWORK_ACTIVITY_KEY]);
    if TRAIL_KEYS.iter().all(|key| include.is_match(key))
        && !probes.any(|key| in_scope(key) || in_scope(&key.replace(".json.gz", ".log.gz")))
    {
        return Err(ConfigError::Parse(format!(
            "source.exclude_key_regex {pattern:?} matches every CloudTrail log key; to process \
             other keys only, narrow source.include_key_regex"
        )));
    }
    Ok(regex)
}

fn compile_key_regex(pattern: &str, field: &str) -> Result<Regex, ConfigError> {
    if pattern.trim() != pattern {
        return Err(ConfigError::Parse(format!(
            "{field} {pattern:?} starts or ends with whitespace"
        )));
    }
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| ConfigError::Parse(format!("{field} {pattern:?} is not a valid regex: {e}")))
}

/// Where survivors are written. `bucket` is the one field with no usable
/// default — required in the file, or via `CT_DEST_BUCKET`.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    #[serde(default)]
    pub bucket: String,
    #[serde(default)]
    pub key_prefix: String,
    /// Puts `{source bucket}/` between `key_prefix` and the source key.
    #[serde(default)]
    pub include_source_bucket: bool,
    /// Account id sent as `ExpectedBucketOwner` on every destination write.
    #[serde(default)]
    pub expected_bucket_owner: Option<String>,
}

/// Buffer vs. stream selection and their size knobs.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Processing {
    #[serde(default)]
    pub mode: ProcessingMode,
    #[serde(default = "default_stream_threshold_bytes")]
    pub stream_threshold_bytes: u64,
    #[serde(default = "default_max_object_bytes")]
    pub max_object_bytes: u64,
    #[serde(default = "default_multipart_part_bytes")]
    pub multipart_part_bytes: u64,
    #[serde(default = "default_gzip_level")]
    pub gzip_level: u32,
    /// How many of a batch's objects may be in flight at once. Each one holds
    /// its own decompressed body, so this multiplies peak memory.
    #[serde(default = "default_object_concurrency")]
    pub object_concurrency: usize,

    /// How many independently-deflated gzip members buffer mode splits its
    /// output into. `1` emits a single member; above that, compression runs on
    /// that many threads and the output grows slightly.
    #[serde(default = "default_gzip_chunks")]
    pub gzip_chunks: usize,
}

impl Default for Processing {
    fn default() -> Self {
        Self {
            mode: ProcessingMode::default(),
            stream_threshold_bytes: default_stream_threshold_bytes(),
            max_object_bytes: default_max_object_bytes(),
            multipart_part_bytes: default_multipart_part_bytes(),
            gzip_level: default_gzip_level(),
            object_concurrency: default_object_concurrency(),
            gzip_chunks: default_gzip_chunks(),
        }
    }
}

/// Fail-open/closed and per-object policy knobs.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Behavior {
    /// Evaluate every record and count what *would* be dropped
    /// (`RecordsDropped`/`RuleDrops`), but write nothing to the destination —
    /// a true no-op for previewing a ruleset against live traffic.
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub on_config_error: OnConfigError,
    #[serde(default)]
    pub on_missing_object: OnMissingObject,
    #[serde(default)]
    pub on_unrecognized_object: OnUnrecognizedObject,
    #[serde(default)]
    pub on_parse_error: OnParseError,
    #[serde(default)]
    pub on_object_too_large: OnObjectTooLarge,
    #[serde(default = "default_partial_batch_failures")]
    pub partial_batch_failures: bool,
}

impl Default for Behavior {
    fn default() -> Self {
        Self {
            dry_run: false,
            on_config_error: OnConfigError::default(),
            on_missing_object: OnMissingObject::default(),
            on_unrecognized_object: OnUnrecognizedObject::default(),
            on_parse_error: OnParseError::default(),
            on_object_too_large: OnObjectTooLarge::default(),
            partial_batch_failures: default_partial_batch_failures(),
        }
    }
}

/// SQS-specific settings (`decode-sqs` binary only).
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sqs {
    #[serde(default)]
    pub body_format: SqsBodyFormat,
}

/// Where the exclusion rules document lives and how long it is cached.
/// `uri` is required: a default would name a bucket someone else could own.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    #[serde(default)]
    pub uri: String,
    #[serde(default = "default_rules_ttl_seconds")]
    pub ttl_seconds: u64,
    /// Account id sent as `ExpectedBucketOwner` when `uri` is `s3://`.
    #[serde(default)]
    pub expected_bucket_owner: Option<String>,
}

impl Default for Rules {
    fn default() -> Self {
        Self {
            uri: String::new(),
            ttl_seconds: default_rules_ttl_seconds(),
            expected_bucket_owner: None,
        }
    }
}

/// Metrics sink selection and logging verbosity.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observability {
    #[serde(default)]
    pub metrics: MetricsMode,
    #[serde(default = "default_namespace")]
    pub namespace: String,
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

impl Default for Observability {
    fn default() -> Self {
        Self {
            metrics: MetricsMode::default(),
            namespace: default_namespace(),
            log_level: default_log_level(),
        }
    }
}

const LOG_LEVELS: [&str; 5] = ["trace", "debug", "info", "warn", "error"];

impl Observability {
    /// The tracing filter for `log_level`. Dependencies never log below `info`:
    /// their debug output can carry request details.
    pub fn log_filter(&self) -> String {
        let level = self.log_level.to_ascii_lowercase();
        match level.as_str() {
            "trace" | "debug" => format!("info,cloudtrail_rs={level},bootstrap={level}"),
            _ => level,
        }
    }
}

/// The fully resolved settings document: file (if any) merged with `CT_*`
/// env overrides, validated. Held for the life of the container
/// (`Pipeline::new` takes an `Arc<Settings>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub source: Source,
    pub destination: Destination,
    pub processing: Processing,
    pub behavior: Behavior,
    pub sqs: Sqs,
    pub rules: Rules,
    pub observability: Observability,
}

/// The raw parse target: identical to `Settings` plus the schema-version
/// guard, which has no place in the resolved `Settings` (it is checked once,
/// here, and dropped).
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(default = "default_version")]
    version: i64,
    #[serde(default)]
    source: Source,
    #[serde(default)]
    destination: Destination,
    #[serde(default)]
    processing: Processing,
    #[serde(default)]
    behavior: Behavior,
    #[serde(default)]
    sqs: Sqs,
    #[serde(default)]
    rules: Rules,
    #[serde(default)]
    observability: Observability,
}

impl Default for Document {
    fn default() -> Self {
        Self {
            version: default_version(),
            source: Source::default(),
            destination: Destination::default(),
            processing: Processing::default(),
            behavior: Behavior::default(),
            sqs: Sqs::default(),
            rules: Rules::default(),
            observability: Observability::default(),
        }
    }
}

/// Parse `key`'s value out of `env` and apply it via `f`, short-circuiting with
/// a `ConfigError` naming the offending key. A no-op when `key` is unset — env
/// overrides are opt-in per field.
fn apply<T>(
    env: &dyn Fn(&str) -> Option<String>,
    key: &str,
    set: impl FnOnce(T),
) -> Result<(), ConfigError>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    if let Some(raw) = env(key) {
        let value = raw
            .parse::<T>()
            .map_err(|e| ConfigError::Parse(format!("invalid {key}={raw:?}: {e}")))?;
        set(value);
    }
    Ok(())
}

impl Document {
    fn apply_env(&mut self, env: &dyn Fn(&str) -> Option<String>) -> Result<(), ConfigError> {
        apply(env, "CT_DEST_BUCKET", |v| self.destination.bucket = v)?;
        apply(env, "CT_KEY_PREFIX", |v| self.destination.key_prefix = v)?;
        apply(env, "CT_DEST_INCLUDE_SOURCE_BUCKET", |v| {
            self.destination.include_source_bucket = v
        })?;
        apply(env, "CT_DEST_EXPECTED_BUCKET_OWNER", |v| {
            self.destination.expected_bucket_owner = Some(v)
        })?;
        apply(env, "CT_SOURCE_EXPECTED_BUCKET_OWNER", |v| {
            self.source.expected_bucket_owner = Some(v)
        })?;
        apply(env, "CT_RULES_EXPECTED_BUCKET_OWNER", |v| {
            self.rules.expected_bucket_owner = Some(v)
        })?;
        if let Some(raw) = env("CT_SOURCE_BUCKETS") {
            let buckets: Vec<String> = raw
                .split(',')
                .map(str::trim)
                .filter(|b| !b.is_empty())
                .map(str::to_string)
                .collect();
            if buckets.is_empty() {
                return Err(ConfigError::Parse(format!(
                    "CT_SOURCE_BUCKETS={raw:?} names no bucket"
                )));
            }
            self.source.allowed_buckets = buckets;
        }
        apply(env, "CT_SOURCE_INCLUDE_KEY_REGEX", |v| {
            self.source.include_key_regex = v
        })?;
        apply(env, "CT_SOURCE_EXCLUDE_KEY_REGEX", |v| {
            self.source.exclude_key_regex = v
        })?;
        apply(env, "CT_PROCESSING_MODE", |v| self.processing.mode = v)?;
        apply(env, "CT_STREAM_THRESHOLD_BYTES", |v| {
            self.processing.stream_threshold_bytes = v
        })?;
        apply(env, "CT_MAX_OBJECT_BYTES", |v| {
            self.processing.max_object_bytes = v
        })?;
        apply(env, "CT_MULTIPART_PART_BYTES", |v| {
            self.processing.multipart_part_bytes = v
        })?;
        apply(env, "CT_GZIP_LEVEL", |v| self.processing.gzip_level = v)?;
        apply(env, "CT_OBJECT_CONCURRENCY", |v| {
            self.processing.object_concurrency = v
        })?;
        apply(env, "CT_GZIP_CHUNKS", |v| self.processing.gzip_chunks = v)?;
        apply(env, "CT_DRY_RUN", |v| self.behavior.dry_run = v)?;
        apply(env, "CT_ON_CONFIG_ERROR", |v| {
            self.behavior.on_config_error = v
        })?;
        apply(env, "CT_ON_MISSING_OBJECT", |v| {
            self.behavior.on_missing_object = v
        })?;
        apply(env, "CT_ON_UNRECOGNIZED_OBJECT", |v| {
            self.behavior.on_unrecognized_object = v
        })?;
        apply(env, "CT_ON_PARSE_ERROR", |v| {
            self.behavior.on_parse_error = v
        })?;
        apply(env, "CT_ON_OBJECT_TOO_LARGE", |v| {
            self.behavior.on_object_too_large = v
        })?;
        apply(env, "CT_PARTIAL_BATCH_FAILURES", |v| {
            self.behavior.partial_batch_failures = v
        })?;
        apply(env, "CT_SQS_BODY_FORMAT", |v| self.sqs.body_format = v)?;
        apply(env, "CT_RULES_URI", |v| self.rules.uri = v)?;
        apply(env, "CT_RULES_TTL_SECONDS", |v| self.rules.ttl_seconds = v)?;
        apply(env, "CT_METRICS", |v| self.observability.metrics = v)?;
        apply(env, "CT_METRICS_NAMESPACE", |v| {
            self.observability.namespace = v
        })?;
        apply(env, "CT_LOG_LEVEL", |v| self.observability.log_level = v)?;
        Ok(())
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.version != 1 {
            return Err(ConfigError::Parse(format!(
                "unsupported settings version {}: must be 1 (this is a plain integer, not semver)",
                self.version
            )));
        }
        if self.destination.bucket.is_empty() {
            return Err(ConfigError::Parse(
                "destination.bucket is required: set it in the settings file or via \
                 CT_DEST_BUCKET"
                    .to_string(),
            ));
        }
        if self.destination.bucket.trim() != self.destination.bucket {
            return Err(ConfigError::Parse(format!(
                "destination.bucket {:?} is blank or padded with spaces",
                self.destination.bucket
            )));
        }
        if self.destination.key_prefix.trim() != self.destination.key_prefix {
            return Err(ConfigError::Parse(format!(
                "destination.key_prefix {:?} is blank or padded with whitespace",
                self.destination.key_prefix
            )));
        }

        if self.rules.uri.is_empty() {
            return Err(ConfigError::Parse(
                "rules.uri is required: set it in the settings file or via CT_RULES_URI"
                    .to_string(),
            ));
        }
        ConfigUri::parse(&self.rules.uri)
            .map_err(|e| ConfigError::Parse(format!("rules.uri: {e}")))?;

        if self.source.allowed_buckets.is_empty() {
            return Err(ConfigError::Parse(
                "source.allowed_buckets is required: set it in the settings file or via \
                 CT_SOURCE_BUCKETS"
                    .to_string(),
            ));
        }
        if let Some(b) = self
            .source
            .allowed_buckets
            .iter()
            .find(|b| b.is_empty() || b.trim() != b.as_str())
        {
            return Err(ConfigError::Parse(format!(
                "source.allowed_buckets entry {b:?} is blank or padded with spaces: it matches \
                 no bucket"
            )));
        }

        if self.destination.key_prefix.is_empty()
            && self
                .source
                .allowed_buckets
                .contains(&self.destination.bucket)
        {
            return Err(ConfigError::Parse(format!(
                "destination.bucket {:?} is also in source.allowed_buckets and \
                 destination.key_prefix is empty: every object would be written onto itself. \
                 Set a key_prefix or use another destination bucket",
                self.destination.bucket
            )));
        }

        if !LOG_LEVELS
            .iter()
            .any(|l| l.eq_ignore_ascii_case(&self.observability.log_level))
        {
            return Err(ConfigError::Parse(format!(
                "observability.log_level {:?} must be one of {}",
                self.observability.log_level,
                LOG_LEVELS.join(", ")
            )));
        }

        let namespace = &self.observability.namespace;
        if self.observability.metrics == MetricsMode::Emf
            && (namespace.trim().is_empty()
                || namespace.len() > 255
                || namespace.starts_with(':')
                || !namespace.bytes().all(|b| matches!(b, b' '..=b'~')))
        {
            return Err(ConfigError::Parse(format!(
                "observability.namespace {namespace:?} must be 1-255 printable ASCII characters, \
                 not blank and not starting with ':': CloudWatch drops every metric otherwise"
            )));
        }

        for (field, owner) in [
            (
                "source.expected_bucket_owner",
                &self.source.expected_bucket_owner,
            ),
            (
                "destination.expected_bucket_owner",
                &self.destination.expected_bucket_owner,
            ),
            (
                "rules.expected_bucket_owner",
                &self.rules.expected_bucket_owner,
            ),
        ] {
            if let Some(id) = owner
                && !is_account_id(id)
            {
                return Err(ConfigError::Parse(format!(
                    "{field} {id:?} is not a 12-digit AWS account id"
                )));
            }
        }

        // Compiled at load time: left uncompiled, an invalid pattern panics
        // inside `Pipeline::new` — a cold-start crash loop unreachable from
        // pre-deploy validation. Discarded; this is validation only.
        KeyFilter::compile(&self.source)?;

        // flate2's rust_backend panics on a gzip level above 9
        // (`gzip_level` is `u32`, so a negative value is already impossible).
        if self.processing.gzip_level > MAX_GZIP_LEVEL {
            return Err(ConfigError::Parse(format!(
                "processing.gzip_level {} is out of range: must be 0..={MAX_GZIP_LEVEL} \
                 (9 = best compression) — flate2's rust_backend panics on higher values, on the \
                 first object processed, not at startup",
                self.processing.gzip_level
            )));
        }

        if self.processing.object_concurrency == 0
            || self.processing.object_concurrency > MAX_OBJECT_CONCURRENCY
        {
            return Err(ConfigError::Parse(format!(
                "processing.object_concurrency {} is out of range: must be 1..={MAX_OBJECT_CONCURRENCY}. \
                 Each in-flight object holds its own decompressed body, so this multiplies peak \
                 memory by up to processing.max_object_bytes per slot",
                self.processing.object_concurrency
            )));
        }

        if self.processing.gzip_chunks == 0 || self.processing.gzip_chunks > MAX_GZIP_CHUNKS {
            return Err(ConfigError::Parse(format!(
                "processing.gzip_chunks {} is out of range: must be 1..={MAX_GZIP_CHUNKS}. \
                 Above 1, buffer mode emits a multi-member gzip and compresses on that many \
                 threads: the payload is unchanged but the object grows and only pays on a \
                 Lambda with more than one vCPU",
                self.processing.gzip_chunks
            )));
        }

        // `stream_threshold_bytes` is a compressed-size estimate routing an
        // object to buffer vs. stream mode; `max_object_bytes` is buffer mode's
        // memory cap. If the cap is smaller, every buffer-routed object blows it.
        // Only `auto` reads the threshold.
        if self.processing.mode == ProcessingMode::Auto
            && self.processing.max_object_bytes < self.processing.stream_threshold_bytes
        {
            return Err(ConfigError::Parse(format!(
                "processing.max_object_bytes ({} bytes, buffer mode's memory cap) is \
                 smaller than processing.stream_threshold_bytes ({} bytes, the compressed-size \
                 estimate that selects buffer vs. stream mode): any object routed to buffer mode \
                 is guaranteed to exceed max_object_bytes",
                self.processing.max_object_bytes, self.processing.stream_threshold_bytes
            )));
        }

        // Below S3's minimum, `CompleteMultipartUpload` fails with
        // `EntityTooSmall` after bytes are already uploaded.
        if self.processing.multipart_part_bytes < S3_MIN_MULTIPART_PART_BYTES {
            return Err(ConfigError::Parse(format!(
                "processing.multipart_part_bytes ({} bytes) is below S3's hard minimum of {} \
                 bytes (5 MiB) for a non-final multipart part: CompleteMultipartUpload would \
                 fail with EntityTooSmall mid-object, after bytes are already uploaded",
                self.processing.multipart_part_bytes, S3_MIN_MULTIPART_PART_BYTES
            )));
        }
        if self.processing.multipart_part_bytes > S3_MAX_MULTIPART_PART_BYTES {
            return Err(ConfigError::Parse(format!(
                "processing.multipart_part_bytes ({} bytes) is above S3's maximum of {} bytes \
                 (5 GiB) for a multipart part",
                self.processing.multipart_part_bytes, S3_MAX_MULTIPART_PART_BYTES
            )));
        }

        Ok(())
    }

    fn into_settings(self) -> Settings {
        Settings {
            source: self.source,
            destination: self.destination,
            processing: self.processing,
            behavior: self.behavior,
            sqs: self.sqs,
            rules: self.rules,
            observability: self.observability,
        }
    }
}

impl Settings {
    /// Production entry point: reads `SETTINGS_URI` and every `CT_*` var from
    /// the process environment.
    ///
    /// `SETTINGS_URI` is optional; only `file://` is supported.
    pub async fn load() -> Result<Settings, ConfigError> {
        let bytes = match std::env::var("SETTINGS_URI") {
            Ok(uri) => Some(read_settings_uri(&uri)?),
            Err(VarError::NotPresent) => None,
            Err(VarError::NotUnicode(_)) => return Err(not_unicode("SETTINGS_URI")),
        };
        Self::from_process_env(bytes.as_deref())
    }

    /// [`Settings::from_parts`] over the process environment. A `CT_*` value
    /// that is not valid UTF-8 is an error, never treated as unset.
    pub fn from_process_env(bytes: Option<&[u8]>) -> Result<Settings, ConfigError> {
        for (name, value) in std::env::vars_os() {
            let name = name.to_string_lossy();
            if name.starts_with("CT_") && value.to_str().is_none() {
                return Err(not_unicode(&name));
            }
        }
        Self::from_parts(bytes, &|key| std::env::var(key).ok())
    }

    /// Parse `bytes` (or built-in defaults when `None`), apply `env` overrides,
    /// and validate. A pure function of its arguments — no process environment,
    /// no filesystem.
    ///
    /// `pub` so the CLI's `validate-settings` runs the exact same validation the
    /// Lambda binaries do.
    pub fn from_parts(
        bytes: Option<&[u8]>,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Settings, ConfigError> {
        let mut doc: Document = match bytes {
            Some(b) => serde_yaml_ng::from_slice(super::strip_bom(b))
                .map_err(|e| ConfigError::Parse(e.to_string()))?,
            None => Document::default(),
        };
        doc.apply_env(env)?;
        doc.validate()?;
        Ok(doc.into_settings())
    }

    /// The `CT_*` names in `names` that no setting reads.
    pub fn unknown_env(names: impl IntoIterator<Item = String>) -> Vec<String> {
        let known = RefCell::new(HashSet::new());
        let record = |key: &str| {
            known.borrow_mut().insert(key.to_string());
            None
        };
        // Cannot fail: every lookup returns `None`.
        let _ = Document::default().apply_env(&record);
        let known = known.into_inner();
        let mut unknown: Vec<String> = names
            .into_iter()
            .filter(|n| n.starts_with("CT_") && !known.contains(n))
            .collect();
        unknown.sort();
        unknown
    }

    /// `rules.expected_bucket_owner`, only when it is enforced: `rules.uri` is `s3://`.
    pub fn rules_owner(&self) -> Option<&str> {
        match ConfigUri::parse(&self.rules.uri) {
            Ok(ConfigUri::S3 { .. }) => self.rules.expected_bucket_owner.as_deref(),
            _ => None,
        }
    }

    /// Logs the effective security controls, and warns about every `CT_*`
    /// variable in the process environment that no setting reads.
    pub fn log_controls(&self) {
        tracing::info!(
            allowed_buckets = ?self.source.allowed_buckets,
            include_key_regex = self.source.include_key_regex,
            exclude_key_regex = self.source.exclude_key_regex,
            source_owner = ?self.source.expected_bucket_owner,
            destination_bucket = self.destination.bucket,
            destination_key_prefix = ?self.destination.key_prefix,
            destination_include_source_bucket = self.destination.include_source_bucket,
            destination_owner = ?self.destination.expected_bucket_owner,
            rules_owner = ?self.rules_owner(),
            on_config_error = ?self.behavior.on_config_error,
            dry_run = self.behavior.dry_run,
            "effective controls"
        );
        if self.behavior.dry_run {
            tracing::warn!("dry_run is on: events are consumed and nothing is written");
        }
        if self.source.allowed_buckets.len() > 1 && !self.destination.include_source_bucket {
            tracing::warn!(
                "several source buckets share one destination layout: objects with the same key \
                 overwrite each other; set destination.include_source_bucket to keep them apart"
            );
        }
        let names = std::env::vars_os().filter_map(|(k, _)| k.into_string().ok());
        for name in Self::unknown_env(names) {
            tracing::warn!(name, "unknown CT_* variable ignored");
        }
    }
}

fn not_unicode(name: &str) -> ConfigError {
    ConfigError::Parse(format!("{name} is not valid UTF-8"))
}

fn read_settings_uri(uri: &str) -> Result<Vec<u8>, ConfigError> {
    let path = uri.strip_prefix("file://").ok_or_else(|| {
        ConfigError::Source(format!(
            "unsupported SETTINGS_URI {uri:?}: only file:// is supported"
        ))
    })?;
    std::fs::read(path).map_err(|e| ConfigError::Source(format!("failed to read {uri:?}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const EXAMPLE_SETTINGS: &[u8] = include_bytes!("../../tests/fixtures/settings.example.yaml");

    fn env_map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn no_env(_key: &str) -> Option<String> {
        None
    }

    #[test]
    fn parses_example_settings_file() {
        let settings = Settings::from_parts(Some(EXAMPLE_SETTINGS), &no_env)
            .expect("example settings must parse");

        assert_eq!(settings.source.include_key_regex, r"\.json\.gz$");
        assert_eq!(
            settings.source.exclude_key_regex,
            r"(/CloudTrail-Digest/|/CloudTrail-Insight/|/$)"
        );
        assert_eq!(settings.destination.bucket, "YOUR-DESTINATION-BUCKET");
        assert_eq!(settings.destination.key_prefix, "");
        assert_eq!(settings.processing.mode, ProcessingMode::Auto);
        assert_eq!(settings.processing.stream_threshold_bytes, 8_388_608);
        assert_eq!(settings.processing.max_object_bytes, 134_217_728);
        assert_eq!(settings.processing.multipart_part_bytes, 8_388_608);
        assert_eq!(settings.processing.gzip_level, 6);
        assert_eq!(settings.processing.object_concurrency, 1);
        assert_eq!(settings.processing.gzip_chunks, 1);
        assert!(!settings.behavior.dry_run);
        assert_eq!(settings.behavior.on_config_error, OnConfigError::Open);
        assert_eq!(settings.behavior.on_missing_object, OnMissingObject::Error);
        assert_eq!(
            settings.behavior.on_unrecognized_object,
            OnUnrecognizedObject::Copy
        );
        assert_eq!(settings.behavior.on_parse_error, OnParseError::Copy);
        assert_eq!(
            settings.behavior.on_object_too_large,
            OnObjectTooLarge::Stream
        );
        assert!(settings.behavior.partial_batch_failures);
        assert_eq!(settings.sqs.body_format, SqsBodyFormat::Auto);
        assert_eq!(
            settings.rules.uri,
            "s3://YOUR-CONFIG-BUCKET/cloudtrail/rules.yaml"
        );
        assert_eq!(settings.rules.ttl_seconds, 300);
        assert_eq!(settings.observability.metrics, MetricsMode::Emf);
        assert_eq!(settings.observability.namespace, "cloudtrail-rs");
        assert_eq!(settings.observability.log_level, "info");
    }

    #[test]
    fn every_documented_default_holds_with_no_file() {
        let env = env_map(&[
            ("CT_DEST_BUCKET", "only-the-required-bucket"),
            ("CT_SOURCE_BUCKETS", "trail"),
            ("CT_RULES_URI", "file:///rules.yaml"),
        ]);
        let settings = Settings::from_parts(None, &|k| env.get(k).cloned())
            .expect("no-file load with the required variables must succeed");

        assert_eq!(settings.destination.bucket, "only-the-required-bucket");
        assert_eq!(settings.source.include_key_regex, r"\.json\.gz$");
        assert_eq!(
            settings.source.exclude_key_regex,
            r"(/CloudTrail-Digest/|/CloudTrail-Insight/|/$)"
        );
        assert_eq!(settings.destination.key_prefix, "");
        assert_eq!(settings.processing.mode, ProcessingMode::Auto);
        assert_eq!(settings.processing.stream_threshold_bytes, 8_388_608);
        assert_eq!(settings.processing.max_object_bytes, 134_217_728);
        assert_eq!(settings.processing.multipart_part_bytes, 8_388_608);
        assert_eq!(settings.processing.gzip_level, 6);
        assert!(!settings.behavior.dry_run);
        assert_eq!(settings.behavior.on_config_error, OnConfigError::Open);
        assert_eq!(settings.behavior.on_missing_object, OnMissingObject::Error);
        assert_eq!(
            settings.behavior.on_unrecognized_object,
            OnUnrecognizedObject::Copy
        );
        assert!(settings.behavior.partial_batch_failures);
        assert_eq!(settings.sqs.body_format, SqsBodyFormat::Auto);
        assert_eq!(settings.rules.uri, "file:///rules.yaml");
        assert_eq!(settings.rules.ttl_seconds, 300);
        assert_eq!(settings.observability.metrics, MetricsMode::Emf);
        assert_eq!(settings.observability.namespace, "cloudtrail-rs");
        assert_eq!(settings.observability.log_level, "info");
        assert_eq!(settings.source.allowed_buckets, ["trail"]);
        assert_eq!(settings.source.expected_bucket_owner, None);
        assert_eq!(settings.destination.expected_bucket_owner, None);
        assert_eq!(settings.rules.expected_bucket_owner, None);
    }

    #[test]
    fn missing_rules_uri_is_a_hard_error() {
        let env = env_map(&[("CT_DEST_BUCKET", "b")]);
        let err = Settings::from_parts(None, &|k| env.get(k).cloned())
            .expect_err("no rules.uri must fail: there is no safe default bucket");
        assert!(err.to_string().contains("rules.uri is required"), "{err}");
    }

    #[test]
    fn rejects_an_expected_bucket_owner_that_is_not_an_account_id() {
        for var in [
            "CT_SOURCE_EXPECTED_BUCKET_OWNER",
            "CT_DEST_EXPECTED_BUCKET_OWNER",
            "CT_RULES_EXPECTED_BUCKET_OWNER",
        ] {
            let env = env_map(&[
                ("CT_DEST_BUCKET", "b"),
                ("CT_SOURCE_BUCKETS", "t"),
                ("CT_RULES_URI", "file:///r.yaml"),
                (var, "12345"),
            ]);
            let err = Settings::from_parts(None, &|k| env.get(k).cloned())
                .expect_err("a non-12-digit owner must be rejected");
            assert!(
                err.to_string().contains("not a 12-digit AWS account id"),
                "{var}: {err}"
            );
        }
    }

    #[test]
    fn object_concurrency_is_bounded() {
        for (value, ok) in [("0", false), ("1", true), ("64", true), ("65", false)] {
            let env = env_map(&[
                ("CT_DEST_BUCKET", "b"),
                ("CT_SOURCE_BUCKETS", "t"),
                ("CT_RULES_URI", "file:///r.yaml"),
                ("CT_OBJECT_CONCURRENCY", value),
            ]);
            match Settings::from_parts(None, &|k| env.get(k).cloned()) {
                Ok(_) => assert!(ok, "{value} must be rejected"),
                Err(e) => assert!(
                    !ok && e.to_string().contains("processing.object_concurrency"),
                    "{value}: {e}"
                ),
            }
        }
    }

    #[test]
    fn missing_source_bucket_allowlist_is_a_hard_error() {
        let env = env_map(&[("CT_DEST_BUCKET", "b"), ("CT_RULES_URI", "file:///r.yaml")]);
        let err = Settings::from_parts(None, &|k| env.get(k).cloned())
            .expect_err("no allowlist must fail: an empty one allows any bucket");
        assert!(
            err.to_string()
                .contains("source.allowed_buckets is required"),
            "{err}"
        );
    }

    #[test]
    fn a_source_bucket_allowlist_naming_no_bucket_is_rejected() {
        for blank in ["", "  ", " , ,"] {
            let env = env_map(&[
                ("CT_DEST_BUCKET", "b"),
                ("CT_RULES_URI", "file:///r.yaml"),
                ("CT_SOURCE_BUCKETS", blank),
            ]);
            let err = Settings::from_parts(None, &|k| env.get(k).cloned())
                .expect_err("a blank allowlist must not mean any bucket");
            assert!(err.to_string().contains("CT_SOURCE_BUCKETS"), "{err}");
        }
    }

    #[test]
    fn blank_or_padded_allowed_buckets_in_the_file_are_rejected() {
        for entry in ["", " ", " trail-a", "trail-a "] {
            let yaml = format!(
                "version: 1\nsource:\n  allowed_buckets: [\"{entry}\"]\ndestination:\n  bucket: b\nrules:\n  uri: file:///r.yaml\n"
            );
            let err = Settings::from_parts(Some(yaml.as_bytes()), &no_env)
                .expect_err("an entry that matches no bucket must be rejected");
            assert!(err.to_string().contains("allowed_buckets"), "{err}");
        }
    }

    #[test]
    fn rules_uri_without_a_supported_scheme_is_rejected() {
        for uri in [
            "rules.yaml",
            "https://example.com/r.yaml",
            "s3://bucket-only",
        ] {
            let env = env_map(&[("CT_DEST_BUCKET", "b"), ("CT_RULES_URI", uri)]);
            let err = Settings::from_parts(None, &|k| env.get(k).cloned())
                .expect_err("an unloadable rules.uri must fail validation");
            assert!(err.to_string().contains("rules.uri"), "{err}");
        }
    }

    #[test]
    fn source_controls_parse_from_env() {
        let env = env_map(&[
            ("CT_DEST_BUCKET", "b"),
            ("CT_RULES_URI", "file:///r.yaml"),
            ("CT_SOURCE_BUCKETS", " trail-a , ,trail-b"),
            ("CT_SOURCE_EXPECTED_BUCKET_OWNER", "111122223333"),
            ("CT_DEST_EXPECTED_BUCKET_OWNER", "444455556666"),
            ("CT_RULES_EXPECTED_BUCKET_OWNER", "777788889999"),
        ]);
        let s = Settings::from_parts(None, &|k| env.get(k).cloned()).expect("must load");
        assert_eq!(s.source.allowed_buckets, ["trail-a", "trail-b"]);
        assert!(s.source.bucket_allowed("trail-b"));
        assert!(!s.source.bucket_allowed("attacker"));
        assert_eq!(
            s.source.expected_bucket_owner.as_deref(),
            Some("111122223333")
        );
        assert_eq!(
            s.destination.expected_bucket_owner.as_deref(),
            Some("444455556666")
        );
        assert_eq!(
            s.rules.expected_bucket_owner.as_deref(),
            Some("777788889999")
        );
    }

    #[test]
    fn the_rules_owner_is_enforced_only_for_s3_rules() {
        for (uri, want) in [
            ("s3://cfg/rules.yaml", Some("777788889999")),
            ("ssm:///ct/rules", None),
            ("file:///r.yaml", None),
        ] {
            let env = env_map(&[
                ("CT_DEST_BUCKET", "b"),
                ("CT_SOURCE_BUCKETS", "trail"),
                ("CT_RULES_URI", uri),
                ("CT_RULES_EXPECTED_BUCKET_OWNER", "777788889999"),
            ]);
            let s = Settings::from_parts(None, &|k| env.get(k).cloned()).expect("must load");
            assert_eq!(s.rules_owner(), want, "{uri}");
        }
    }

    #[test]
    fn loads_with_no_file_when_the_required_variables_are_set() {
        let env = env_map(&[
            ("CT_DEST_BUCKET", "env-only-bucket"),
            ("CT_SOURCE_BUCKETS", "trail"),
            ("CT_RULES_URI", "file:///rules.yaml"),
        ]);
        let settings = Settings::from_parts(None, &|k| env.get(k).cloned())
            .expect("the required variables must be enough with no file");
        assert_eq!(settings.destination.bucket, "env-only-bucket");
    }

    #[test]
    fn missing_destination_bucket_is_a_hard_error() {
        let err = Settings::from_parts(None, &no_env)
            .expect_err("no file and no CT_DEST_BUCKET must fail");
        assert!(matches!(err, crate::error::ConfigError::Parse(_)));
    }

    #[test]
    fn rejects_a_blank_or_padded_destination_bucket() {
        for bucket in [" ", "logs ", " logs", "logs\n"] {
            let env = env_map(&[
                ("CT_DEST_BUCKET", bucket),
                ("CT_RULES_URI", "file:///r.yaml"),
            ]);
            let err = Settings::from_parts(None, &|k| env.get(k).cloned())
                .expect_err(bucket)
                .to_string();
            assert!(err.contains("destination.bucket"), "{bucket:?}: {err}");
        }
    }

    #[test]
    fn rejects_a_blank_or_padded_key_prefix() {
        let parse = |prefix: &str| {
            let env = env_map(&[
                ("CT_DEST_BUCKET", "b"),
                ("CT_SOURCE_BUCKETS", "trail"),
                ("CT_RULES_URI", "file:///r.yaml"),
                ("CT_KEY_PREFIX", prefix),
            ]);
            Settings::from_parts(None, &|k| env.get(k).cloned())
        };
        for prefix in [" ", " filtered/", "filtered/ ", "filtered/\n"] {
            let err = parse(prefix).expect_err(prefix).to_string();
            assert!(err.contains("destination.key_prefix"), "{prefix:?}: {err}");
        }
        for prefix in ["", "filtered/", "my logs/"] {
            parse(prefix).expect(prefix);
        }
    }

    #[test]
    fn unknown_env_reports_only_unread_ct_names() {
        let names = [
            "PATH",
            "CT_SOURCE_ALLOWED_BUCKETS",
            "CT_SOURCE_BUCKETS",
            "CT_LOG_LEVEL",
            "CT_DEST_BUKET",
        ];
        assert_eq!(
            Settings::unknown_env(names.map(str::to_string)),
            ["CT_DEST_BUKET", "CT_SOURCE_ALLOWED_BUCKETS"]
        );
    }

    #[test]
    fn every_ct_var_overrides_its_file_value() {
        let env = env_map(&[
            ("CT_DEST_BUCKET", "overridden-bucket"),
            ("CT_KEY_PREFIX", "overridden/"),
            ("CT_DEST_INCLUDE_SOURCE_BUCKET", "true"),
            ("CT_SOURCE_INCLUDE_KEY_REGEX", "overridden-include$"),
            ("CT_SOURCE_EXCLUDE_KEY_REGEX", "overridden-exclude$"),
            ("CT_PROCESSING_MODE", "stream"),
            ("CT_STREAM_THRESHOLD_BYTES", "1"),
            ("CT_MAX_OBJECT_BYTES", "2"),
            // Must be >= S3's 5 MiB multipart-part minimum (Fix D).
            ("CT_MULTIPART_PART_BYTES", "5242880"),
            ("CT_GZIP_LEVEL", "9"),
            ("CT_OBJECT_CONCURRENCY", "8"),
            ("CT_GZIP_CHUNKS", "4"),
            ("CT_DRY_RUN", "true"),
            ("CT_ON_CONFIG_ERROR", "closed"),
            ("CT_ON_MISSING_OBJECT", "skip"),
            ("CT_ON_UNRECOGNIZED_OBJECT", "error"),
            ("CT_ON_PARSE_ERROR", "error"),
            ("CT_ON_OBJECT_TOO_LARGE", "error"),
            ("CT_PARTIAL_BATCH_FAILURES", "false"),
            ("CT_SQS_BODY_FORMAT", "sns"),
            ("CT_RULES_URI", "file:///tmp/overridden-rules.yaml"),
            ("CT_RULES_TTL_SECONDS", "42"),
            ("CT_METRICS", "none"),
            ("CT_METRICS_NAMESPACE", "overridden-namespace"),
            ("CT_LOG_LEVEL", "debug"),
        ]);

        let settings = Settings::from_parts(Some(EXAMPLE_SETTINGS), &|k| env.get(k).cloned())
            .expect("fully overridden settings must still load");

        assert_eq!(settings.destination.bucket, "overridden-bucket");
        assert_eq!(settings.destination.key_prefix, "overridden/");
        assert!(settings.destination.include_source_bucket);
        assert_eq!(settings.source.include_key_regex, "overridden-include$");
        assert_eq!(settings.source.exclude_key_regex, "overridden-exclude$");
        assert_eq!(settings.processing.mode, ProcessingMode::Stream);
        assert_eq!(settings.processing.stream_threshold_bytes, 1);
        assert_eq!(settings.processing.max_object_bytes, 2);
        assert_eq!(settings.processing.multipart_part_bytes, 5_242_880);
        assert_eq!(settings.processing.gzip_level, 9);
        assert_eq!(settings.processing.object_concurrency, 8);
        assert_eq!(settings.processing.gzip_chunks, 4);
        assert!(settings.behavior.dry_run);
        assert_eq!(settings.behavior.on_config_error, OnConfigError::Closed);
        assert_eq!(settings.behavior.on_missing_object, OnMissingObject::Skip);
        assert_eq!(
            settings.behavior.on_unrecognized_object,
            OnUnrecognizedObject::Error
        );
        assert_eq!(settings.behavior.on_parse_error, OnParseError::Error);
        assert_eq!(
            settings.behavior.on_object_too_large,
            OnObjectTooLarge::Error
        );
        assert!(!settings.behavior.partial_batch_failures);
        assert_eq!(settings.sqs.body_format, SqsBodyFormat::Sns);
        assert_eq!(settings.rules.uri, "file:///tmp/overridden-rules.yaml");
        assert_eq!(settings.rules.ttl_seconds, 42);
        assert_eq!(settings.observability.metrics, MetricsMode::None);
        assert_eq!(settings.observability.namespace, "overridden-namespace");
        assert_eq!(settings.observability.log_level, "debug");
    }

    #[test]
    fn rejects_version_other_than_one() {
        let yaml = b"version: 2\nrules:\n  uri: file:///r.yaml\nsource:\n  allowed_buckets: [t]\ndestination:\n  bucket: b\n";
        let err =
            Settings::from_parts(Some(yaml), &no_env).expect_err("version 2 must be rejected");
        assert!(matches!(err, crate::error::ConfigError::Parse(_)));
    }

    #[test]
    fn rejects_non_integer_version() {
        let yaml = b"version: \"1\"\nrules:\n  uri: file:///r.yaml\ndestination:\n  bucket: b\n";
        let err = Settings::from_parts(Some(yaml), &no_env).expect_err(
            "a string version must be rejected: version is an integer here, not semver",
        );
        assert!(matches!(err, crate::error::ConfigError::Parse(_)));
    }

    #[test]
    fn rejects_unknown_field() {
        let yaml = b"version: 1\nrules:\n  uri: file:///r.yaml\nsource:\n  allowed_buckets: [t]\ndestination:\n  bucket: b\n  bogus: true\n";
        let err =
            Settings::from_parts(Some(yaml), &no_env).expect_err("unknown field must be rejected");
        assert!(matches!(err, crate::error::ConfigError::Parse(_)));
    }

    // --- Fix A (F3): gzip_level range ---------------------------------

    #[test]
    fn rejects_gzip_level_above_nine() {
        let yaml = b"version: 1\nrules:\n  uri: file:///r.yaml\nsource:\n  allowed_buckets: [t]\ndestination:\n  bucket: b\nprocessing:\n  gzip_level: 10\n";
        let err = Settings::from_parts(Some(yaml), &no_env)
            .expect_err("gzip_level 10 must be rejected: flate2's rust_backend panics above 9");
        assert!(matches!(err, crate::error::ConfigError::Parse(_)));
        assert!(
            err.to_string().contains("gzip_level"),
            "error must name the offending key, got: {err}"
        );
    }

    #[test]
    fn accepts_gzip_level_nine_boundary() {
        let yaml = b"version: 1\nrules:\n  uri: file:///r.yaml\nsource:\n  allowed_buckets: [t]\ndestination:\n  bucket: b\nprocessing:\n  gzip_level: 9\n";
        let settings = Settings::from_parts(Some(yaml), &no_env)
            .expect("gzip_level 9 is the highest valid level and must be accepted");
        assert_eq!(settings.processing.gzip_level, 9);
    }

    // --- Fix B (F4): key regexes must compile --------------------------

    #[test]
    fn accepts_valid_key_regexes() {
        let yaml = b"version: 1\nrules:\n  uri: file:///r.yaml\ndestination:\n  bucket: b\nsource:\n  allowed_buckets: [t]\n  include_key_regex: \"\\\\.json\\\\.gz$\"\n  exclude_key_regex: \"^ok$\"\n";
        Settings::from_parts(Some(yaml), &no_env).expect("valid regexes must pass validation");
    }

    #[test]
    fn rejects_uncompilable_include_key_regex() {
        let yaml = b"version: 1\nrules:\n  uri: file:///r.yaml\ndestination:\n  bucket: b\nsource:\n  allowed_buckets: [t]\n  include_key_regex: \"[\"\n";
        let err = Settings::from_parts(Some(yaml), &no_env)
            .expect_err("an unterminated character class must be rejected");
        assert!(matches!(err, crate::error::ConfigError::Parse(_)));
        assert!(
            err.to_string().contains("include_key_regex"),
            "error must name include_key_regex, got: {err}"
        );
    }

    #[test]
    fn rejects_an_oversized_key_regex() {
        let oversized = r"\w{100}";
        assert!(
            Regex::new(oversized).is_ok(),
            "only our own limit rejects it"
        );
        let err = key_filters(oversized, &default_exclude_key_regex()).unwrap_err();
        assert!(
            err.to_string().contains("source.include_key_regex"),
            "{err}"
        );
        let err = key_filter(oversized).unwrap_err();
        assert!(
            err.to_string().contains("source.exclude_key_regex"),
            "{err}"
        );
    }

    fn key_filter(exclude: &str) -> Result<KeyFilter, ConfigError> {
        key_filters(&default_include_key_regex(), exclude)
    }

    fn key_filters(include: &str, exclude: &str) -> Result<KeyFilter, ConfigError> {
        KeyFilter::compile(&Source {
            include_key_regex: include.to_owned(),
            exclude_key_regex: exclude.to_owned(),
            ..Source::default()
        })
    }

    #[test]
    fn rejects_an_exclude_key_regex_that_matches_every_key() {
        for pattern in ["", ".*", ".+", "^", "$", "/CloudTrail-Digest/|"] {
            let err = key_filter(pattern).err();
            assert!(
                err.is_some_and(|e| e.to_string().contains("exclude_key_regex")),
                "{pattern:?} must be rejected"
            );
        }
    }

    #[test]
    fn rejects_an_exclude_key_regex_that_matches_every_trail_key_the_include_allows() {
        let default = &default_include_key_regex();
        for (include, exclude) in [
            (default.as_str(), r"\.json\.gz$"),
            (default, r"\.gz$"),
            (default, "gz"),
            (default, "/"),
            (default, "/CloudTrail"),
            (default, "AWSLogs/"),
            (default, r"\w+\.json\.gz$"),
            (default, r"/\d{12}/"),
            (default, r"/\d{4}/\d{2}/\d{2}/"),
            (r"json\.gz$", r"\.json\.gz$"),
            (r"AWSLogs/.*\.json\.gz$", r"\.json\.gz$"),
            (r"\.gz$", "/CloudTrail"),
        ] {
            let err = key_filters(include, exclude).err();
            assert!(
                err.is_some_and(|e| e.to_string().contains("exclude_key_regex")),
                "{include:?} with {exclude:?} must be rejected"
            );
        }
    }

    #[test]
    fn accepts_an_exclude_key_regex_that_leaves_some_included_keys() {
        for (include, exclude) in [
            (r"\.gz$", r"\.json\.gz$"),
            ("/us-", "us-east-1"),
            ("^normalized/", "AWSLogs/"),
            (r"^[^/]+\.json\.gz$", "/"),
        ] {
            assert!(
                key_filters(include, exclude).is_ok(),
                "{include:?} with {exclude:?} must be accepted"
            );
        }
    }

    #[test]
    fn rejects_a_key_regex_padded_with_whitespace() {
        for pattern in ["x\n", "x ", " x", "x\t"] {
            for (include, exclude, field) in [
                (pattern, "^$", "include_key_regex"),
                (r"\.json\.gz$", pattern, "exclude_key_regex"),
            ] {
                let err = key_filters(include, exclude).err();
                assert!(
                    err.is_some_and(|e| {
                        let e = e.to_string();
                        e.contains(field) && e.contains("whitespace")
                    }),
                    "{field} {pattern:?} must be rejected"
                );
            }
        }
    }

    #[test]
    fn accepts_excluding_json_gz_when_a_custom_include_allows_other_keys() {
        for include in [r"\.gz$", r"\.(json|log)\.gz$"] {
            let filter = KeyFilter::compile(&Source {
                include_key_regex: include.to_owned(),
                exclude_key_regex: r"\.json\.gz$".to_owned(),
                ..Source::default()
            })
            .unwrap();
            assert!(filter.allows("AWSLogs/x.log.gz"), "{include:?}");
        }
    }

    #[test]
    fn accepts_an_exclude_key_regex_that_leaves_some_keys_in_scope() {
        for pattern in [
            &default_exclude_key_regex(),
            "^$",
            "^[^/]+$",
            "us-east-1",
            "/us-|/eu-",
            "/2026/",
            "/123456789012/",
            "AWSLogs/o-",
            r"AWSLogs/\d{12}/",
            "/CloudTrail/",
            "/CloudTrail-",
        ] {
            assert!(key_filter(pattern).is_ok(), "{pattern:?} must be accepted");
        }
        assert!(key_filter("^$").unwrap().allows("AWSLogs/x.json.gz"));
    }

    #[test]
    fn an_empty_exclude_key_regex_fails_settings_validation() {
        let yaml = b"version: 1\nrules:\n  uri: file:///r.yaml\ndestination:\n  bucket: b\nsource:\n  allowed_buckets: [t]\n  exclude_key_regex: \"\"\n";
        let err = Settings::from_parts(Some(yaml), &no_env)
            .expect_err("an exclude pattern matching every key must be rejected");
        assert!(err.to_string().contains("exclude_key_regex"), "got: {err}");
    }

    #[test]
    fn rejects_uncompilable_exclude_key_regex() {
        let yaml = b"version: 1\nrules:\n  uri: file:///r.yaml\ndestination:\n  bucket: b\nsource:\n  allowed_buckets: [t]\n  exclude_key_regex: \"[\"\n";
        let err = Settings::from_parts(Some(yaml), &no_env)
            .expect_err("an unterminated character class must be rejected");
        assert!(matches!(err, crate::error::ConfigError::Parse(_)));
        assert!(
            err.to_string().contains("exclude_key_regex"),
            "error must name exclude_key_regex, got: {err}"
        );
    }

    // --- Fix C (F5): max_object_bytes vs. stream_threshold_bytes -------

    #[test]
    fn rejects_max_object_bytes_below_stream_threshold_bytes() {
        let yaml = b"version: 1\nrules:\n  uri: file:///r.yaml\nsource:\n  allowed_buckets: [t]\ndestination:\n  bucket: b\nprocessing:\n  stream_threshold_bytes: 100\n  max_object_bytes: 99\n";
        let err = Settings::from_parts(Some(yaml), &no_env).expect_err(
            "max_object_bytes smaller than stream_threshold_bytes must be rejected: buffer-mode \
             objects would be guaranteed to exceed the cap",
        );
        assert!(matches!(err, crate::error::ConfigError::Parse(_)));
        let msg = err.to_string();
        assert!(
            msg.contains("max_object_bytes") && msg.contains("stream_threshold_bytes"),
            "error must name both keys, got: {msg}"
        );
    }

    #[test]
    fn a_fixed_mode_accepts_max_object_bytes_below_the_unused_stream_threshold() {
        for mode in ["buffer", "stream"] {
            let yaml = format!(
                "version: 1\nrules:\n  uri: file:///r.yaml\nsource:\n  allowed_buckets: [t]\ndestination:\n  bucket: b\nprocessing:\n  mode: {mode}\n  max_object_bytes: 4194304\n"
            );
            Settings::from_parts(Some(yaml.as_bytes()), &no_env)
                .unwrap_or_else(|e| panic!("mode {mode} does not read the threshold: {e}"));
        }
    }

    #[test]
    fn accepts_max_object_bytes_equal_to_stream_threshold_bytes_boundary() {
        let yaml = b"version: 1\nrules:\n  uri: file:///r.yaml\nsource:\n  allowed_buckets: [t]\ndestination:\n  bucket: b\nprocessing:\n  stream_threshold_bytes: 100\n  max_object_bytes: 100\n";
        let settings = Settings::from_parts(Some(yaml), &no_env)
            .expect("max_object_bytes == stream_threshold_bytes must be accepted");
        assert_eq!(settings.processing.max_object_bytes, 100);
        assert_eq!(settings.processing.stream_threshold_bytes, 100);
    }

    // --- Fix D (F7): multipart_part_bytes minimum -----------------------

    #[test]
    fn rejects_multipart_part_bytes_below_s3_minimum() {
        let yaml =
            b"version: 1\nrules:\n  uri: file:///r.yaml\nsource:\n  allowed_buckets: [t]\ndestination:\n  bucket: b\nprocessing:\n  multipart_part_bytes: 5242879\n";
        let err = Settings::from_parts(Some(yaml), &no_env)
            .expect_err("multipart_part_bytes below S3's 5 MiB minimum must be rejected");
        assert!(matches!(err, crate::error::ConfigError::Parse(_)));
        assert!(
            err.to_string().contains("multipart_part_bytes"),
            "error must name the offending key, got: {err}"
        );
    }

    #[test]
    fn accepts_multipart_part_bytes_at_s3_minimum_boundary() {
        let yaml =
            b"version: 1\nrules:\n  uri: file:///r.yaml\nsource:\n  allowed_buckets: [t]\ndestination:\n  bucket: b\nprocessing:\n  multipart_part_bytes: 5242880\n";
        let settings = Settings::from_parts(Some(yaml), &no_env)
            .expect("multipart_part_bytes exactly at S3's 5 MiB minimum must be accepted");
        assert_eq!(settings.processing.multipart_part_bytes, 5_242_880);
    }

    #[test]
    fn rejects_multipart_part_bytes_above_s3_maximum() {
        let yaml =
            b"version: 1\nrules:\n  uri: file:///r.yaml\nsource:\n  allowed_buckets: [t]\ndestination:\n  bucket: b\nprocessing:\n  multipart_part_bytes: 5368709121\n";
        let err = Settings::from_parts(Some(yaml), &no_env).unwrap_err();
        assert!(err.to_string().contains("multipart_part_bytes"), "{err}");
    }

    #[test]
    fn accepts_multipart_part_bytes_at_s3_maximum_boundary() {
        let yaml =
            b"version: 1\nrules:\n  uri: file:///r.yaml\nsource:\n  allowed_buckets: [t]\ndestination:\n  bucket: b\nprocessing:\n  multipart_part_bytes: 5368709120\n";
        Settings::from_parts(Some(yaml), &no_env).unwrap();
    }

    fn with_metrics(metrics: &str, namespace: &str) -> Result<Settings, crate::error::ConfigError> {
        let env = HashMap::from([
            ("CT_METRICS", metrics.to_string()),
            ("CT_METRICS_NAMESPACE", namespace.to_string()),
        ]);
        Settings::from_parts(Some(EXAMPLE_SETTINGS), &|k| env.get(k).cloned())
    }

    #[test]
    fn rejects_a_namespace_cloudwatch_refuses() {
        for namespace in [" ", ":ct", "café", "a\tb", &"n".repeat(256)] {
            let err = with_metrics("emf", namespace).expect_err("CloudWatch refuses it");
            assert!(err.to_string().contains("observability.namespace"), "{err}");
        }
    }

    #[test]
    fn accepts_a_valid_namespace_and_ignores_it_without_emf() {
        for namespace in ["Security/Cloud Trail:x", &"n".repeat(255)] {
            with_metrics("emf", namespace).expect("CloudWatch accepts it");
        }
        with_metrics("none", ":ct").expect("unused without emf");
    }

    #[test]
    fn rejects_destination_in_allowed_buckets_without_a_key_prefix() {
        let yaml =
            b"version: 1\nrules:\n  uri: file:///r.yaml\nsource:\n  allowed_buckets: [t, b]\ndestination:\n  bucket: b\n";
        let err = Settings::from_parts(Some(yaml), &no_env).unwrap_err();
        assert!(err.to_string().contains("key_prefix"), "{err}");
    }

    #[test]
    fn accepts_destination_in_allowed_buckets_with_a_key_prefix() {
        let yaml =
            b"version: 1\nrules:\n  uri: file:///r.yaml\nsource:\n  allowed_buckets: [b]\ndestination:\n  bucket: b\n  key_prefix: filtered/\n";
        Settings::from_parts(Some(yaml), &no_env).unwrap();
    }

    fn with_log_level(level: &str) -> Result<Settings, ConfigError> {
        let env = |k: &str| {
            match k {
                "CT_DEST_BUCKET" => Some("dest"),
                "CT_SOURCE_BUCKETS" => Some("trail"),
                "CT_RULES_URI" => Some("file:///rules.yaml"),
                "CT_LOG_LEVEL" => Some(level),
                _ => None,
            }
            .map(str::to_string)
        };
        Settings::from_parts(None, &env)
    }

    #[test]
    fn unknown_log_level_is_rejected() {
        for level in ["verbose", "", "debug,aws_smithy_runtime=trace"] {
            let err = with_log_level(level).expect_err(level).to_string();
            assert!(err.contains("observability.log_level"), "{err}");
        }
    }

    #[test]
    fn debug_log_filter_keeps_dependencies_at_info() {
        let filter = |l| with_log_level(l).unwrap().observability.log_filter();
        assert_eq!(filter("DEBUG"), "info,cloudtrail_rs=debug,bootstrap=debug");
        assert_eq!(filter("trace"), "info,cloudtrail_rs=trace,bootstrap=trace");
        assert_eq!(filter("Warn"), "warn");
    }
}
