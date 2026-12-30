//! End-to-end tests for the `cloudtrail-rs` binary, driven through
//! `assert_cmd`: argument parsing, exit codes and stdout/stderr included.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use assert_cmd::Command;
use flate2::Compression;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;

static UNIQUE: AtomicU64 = AtomicU64::new(0);

/// A path under the OS temp dir, unique per call.
fn temp_path(label: &str) -> PathBuf {
    let n = UNIQUE.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "cloudtrail-rs-cli-test-{}-{label}-{n}",
        std::process::id()
    ))
}

fn example_rules_path() -> PathBuf {
    PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/rules.example.yaml"
    ))
}

fn gzip_bytes(body: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(body).unwrap();
    encoder.finish().unwrap()
}

/// Gzip with the compressor switched off (stored blocks), so the object is
/// ~23 bytes *larger* compressed than decompressed — the only shape that can
/// tell a capped fetch from an uncapped one.
fn gzip_stored(body: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::none());
    encoder.write_all(body).unwrap();
    encoder.finish().unwrap()
}

fn gunzip(input: &[u8]) -> Vec<u8> {
    let mut decoder = MultiGzDecoder::new(input);
    let mut out = Vec::new();
    std::io::Read::read_to_end(&mut decoder, &mut out).unwrap();
    out
}

#[test]
fn validate_example_ruleset_exits_zero_and_warns_about_always_rules() {
    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("validate")
        .arg(example_rules_path())
        .assert();
    let output = assert.get_output();

    assert!(
        output.status.success(),
        "validate must exit 0 on a valid ruleset, got {:?}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("AWS Config Recorder"),
        "expected a warning naming \"AWS Config Recorder\", got stderr: {stderr}"
    );
    assert!(
        stderr.contains(r".*\.amazonaws\.com$"),
        "expected the warning to name the offending eventSource pattern, got stderr: {stderr}"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("24 rules"),
        "expected the rule count (24) in stdout, got stdout: {stdout}"
    );
}

#[test]
fn validate_broken_ruleset_exits_nonzero() {
    let path = temp_path("broken-rules");
    std::fs::write(
        &path,
        br#"
version: 1.0.0
rules:
  - name: Bad Rule
    matches:
      - field_name: eventSource
        regex: "("
"#,
    )
    .unwrap();

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("validate")
        .arg(&path)
        .assert();
    let output = assert.get_output();

    assert!(
        !output.status.success(),
        "validate must exit non-zero on a broken ruleset"
    );

    std::fs::remove_file(&path).unwrap();
}

#[test]
fn filter_writes_filtered_gzip_output_via_buffer_run() {
    let rules_path = temp_path("filter-rules");
    std::fs::write(
        &rules_path,
        br#"
version: 1.0.0
rules:
  - name: Drop Decrypt
    matches:
      - field_name: eventName
        regex: "^Decrypt$"
"#,
    )
    .unwrap();

    let input_path = temp_path("filter-input.json.gz");
    let body = br#"{"Records":[{"eventName":"ConsoleLogin"},{"eventName":"Decrypt"}]}"#;
    std::fs::write(&input_path, gzip_bytes(body)).unwrap();

    let output_path = temp_path("filter-output.json.gz");

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&input_path)
        .arg(&output_path)
        .arg("--rules")
        .arg(&rules_path)
        .assert();
    let output = assert.get_output();

    assert!(
        output.status.success(),
        "filter must exit 0 on success, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let written = std::fs::read(&output_path).expect("filter must write an output file");
    let decompressed = gunzip(&written);
    let parsed: serde_json::Value = serde_json::from_slice(&decompressed).unwrap();
    let names: Vec<&str> = parsed["Records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["eventName"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["ConsoleLogin"]);

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_file(&input_path).unwrap();
    std::fs::remove_file(&output_path).unwrap();
}

#[test]
fn filter_writes_nothing_when_all_records_dropped() {
    let rules_path = temp_path("filter-all-dropped-rules");
    std::fs::write(
        &rules_path,
        br#"
version: 1.0.0
rules:
  - name: Drop Decrypt
    matches:
      - field_name: eventName
        regex: "^Decrypt$"
"#,
    )
    .unwrap();

    let input_path = temp_path("filter-all-dropped-input.json.gz");
    let body = br#"{"Records":[{"eventName":"Decrypt"}]}"#;
    std::fs::write(&input_path, gzip_bytes(body)).unwrap();

    let output_path = temp_path("filter-all-dropped-output.json.gz");

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&input_path)
        .arg(&output_path)
        .arg("--rules")
        .arg(&rules_path)
        .assert();
    let output = assert.get_output();

    assert!(
        output.status.success(),
        "filter must exit 0 even when nothing is kept, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !output_path.exists(),
        "zero empty writes: filter must not create an output file when all records are dropped"
    );

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_file(&input_path).unwrap();
}

#[test]
fn filter_directory_mirrors_relative_paths_and_skips_all_dropped() {
    let rules_path = temp_path("filter-dir-rules");
    std::fs::write(
        &rules_path,
        br#"
version: 1.0.0
rules:
  - name: Drop Decrypt
    matches:
      - field_name: eventName
        regex: "^Decrypt$"
"#,
    )
    .unwrap();

    let in_dir = temp_path("filter-dir-in");
    let out_dir = temp_path("filter-dir-out");
    std::fs::create_dir_all(in_dir.join("nested")).unwrap();

    // Top-level object: one record survives.
    std::fs::write(
        in_dir.join("a.json.gz"),
        gzip_bytes(br#"{"Records":[{"eventName":"ConsoleLogin"},{"eventName":"Decrypt"}]}"#),
    )
    .unwrap();
    // Nested object: all records dropped => no output file.
    std::fs::write(
        in_dir.join("nested/b.json.gz"),
        gzip_bytes(br#"{"Records":[{"eventName":"Decrypt"}]}"#),
    )
    .unwrap();
    // Non-candidate file: must be ignored entirely.
    std::fs::write(in_dir.join("ignore.txt"), b"not a log").unwrap();

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&in_dir)
        .arg(&out_dir)
        .arg("--rules")
        .arg(&rules_path)
        .assert();
    let output = assert.get_output();
    assert!(
        output.status.success(),
        "filter must exit 0 on a directory, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Surviving object mirrored at the same relative path.
    let written = std::fs::read(out_dir.join("a.json.gz")).expect("a.json.gz must be written");
    let parsed: serde_json::Value = serde_json::from_slice(&gunzip(&written)).unwrap();
    let names: Vec<&str> = parsed["Records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["eventName"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["ConsoleLogin"]);

    // All-dropped nested object: zero empty writes.
    assert!(
        !out_dir.join("nested/b.json.gz").exists(),
        "all-dropped object must not be written"
    );
    // Non-candidate file never mirrored.
    assert!(!out_dir.join("ignore.txt").exists());

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_dir_all(&in_dir).unwrap();
    std::fs::remove_dir_all(&out_dir).unwrap();
}

#[cfg(unix)]
#[test]
fn filter_directory_reads_symlinked_files_and_skips_symlinked_directories() {
    let in_dir = temp_path("filter-symlink-in");
    let out_dir = temp_path("filter-symlink-out");
    std::fs::create_dir_all(&in_dir).unwrap();
    std::fs::write(
        in_dir.join("a.json.gz"),
        gzip_bytes(br#"{"Records":[{"eventName":"ConsoleLogin"}]}"#),
    )
    .unwrap();
    std::os::unix::fs::symlink("a.json.gz", in_dir.join("link.json.gz")).unwrap();
    std::os::unix::fs::symlink(".", in_dir.join("loop")).unwrap();

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&in_dir)
        .arg(&out_dir)
        .arg("--rules")
        .arg(example_rules_path())
        .assert();
    let output = assert.get_output();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(out_dir.join("a.json.gz").exists());
    assert!(out_dir.join("link.json.gz").exists());
    assert!(!out_dir.join("loop").exists());
    assert!(String::from_utf8_lossy(&output.stderr).contains("skipping symlinked directory"));

    std::fs::remove_dir_all(&in_dir).unwrap();
    std::fs::remove_dir_all(&out_dir).unwrap();
}

#[test]
fn test_command_reports_per_record_keep_drop_and_summary() {
    let rules_path = temp_path("test-cmd-rules");
    std::fs::write(
        &rules_path,
        br#"
version: 1.0.0
rules:
  - name: Drop Decrypt
    matches:
      - field_name: eventName
        regex: "^Decrypt$"
"#,
    )
    .unwrap();

    let sample_path = temp_path("test-cmd-sample.json.gz");
    let body = br#"{"Records":[
        {"eventName":"ConsoleLogin"},
        {"eventName":"Decrypt"},
        {"eventName":"AssumeRole"}
    ]}"#;
    std::fs::write(&sample_path, gzip_bytes(body)).unwrap();

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("test")
        .arg(&rules_path)
        .arg(&sample_path)
        .assert();
    let output = assert.get_output();

    assert!(
        output.status.success(),
        "test must exit 0, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("KEEP") && stdout.contains("DROP"),
        "expected per-record KEEP/DROP lines, got stdout: {stdout}"
    );
    assert!(
        stdout.contains("Drop Decrypt"),
        "expected the dropping rule's name in the output, got stdout: {stdout}"
    );
    assert!(
        stdout.contains('%'),
        "expected summary percentages in the output, got stdout: {stdout}"
    );

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_file(&sample_path).unwrap();
}

#[test]
fn sample_fixture_shows_kept_and_dropped_records() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .current_dir(root)
        .args(["test", "examples/rules.example.yaml"])
        .arg("crates/core/tests/fixtures/sample.json.gz")
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);

    assert!(
        stdout.contains("DROP") && stdout.contains("KEEP"),
        "expected both outcomes, got stdout: {stdout}"
    );
}

#[test]
fn validate_settings_accepts_defaults_via_env_only() {
    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("validate-settings")
        .env("CT_DEST_BUCKET", "env-only-bucket")
        .env("CT_SOURCE_BUCKETS", "trail-bucket")
        .env("CT_RULES_URI", "file:///unused.yaml")
        .assert();
    let output = assert.get_output();

    assert!(
        output.status.success(),
        "validate-settings must accept built-in defaults + the required variables, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("env-only-bucket"),
        "expected the effective dest bucket in the summary, got stdout: {stdout}"
    );
}

#[test]
fn validate_settings_shows_the_rules_owner_unused_for_non_s3_rules() {
    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("validate-settings")
        .env("CT_DEST_BUCKET", "b")
        .env("CT_SOURCE_BUCKETS", "trail-bucket")
        .env("CT_RULES_URI", "ssm:///ct/rules")
        .env("CT_RULES_EXPECTED_BUCKET_OWNER", "777788889999")
        .assert();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);

    assert!(
        stdout.contains("rules.expected_bucket_owner:       not used by the Lambdas"),
        "stdout: {stdout}"
    );
}

#[test]
fn validate_settings_shows_the_rules_ttl_and_observability_settings() {
    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("validate-settings")
        .env("CT_DEST_BUCKET", "b")
        .env("CT_SOURCE_BUCKETS", "trail-bucket")
        .env("CT_RULES_URI", "file:///unused.yaml")
        .env("CT_RULES_TTL_SECONDS", "31536000")
        .env("CT_METRICS", "none")
        .env("CT_LOG_LEVEL", "error")
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);

    for line in [
        "  rules.ttl_seconds:                 31536000",
        "  observability.metrics:             None",
        "  observability.namespace:           cloudtrail-rs",
        "  observability.log_level:           error",
    ] {
        assert!(stdout.lines().any(|l| l == line), "{line:?} in {stdout}");
    }
}

#[test]
fn validate_settings_shows_what_decides_which_objects_are_processed() {
    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("validate-settings")
        .env("CT_DEST_BUCKET", "b")
        .env("CT_SOURCE_BUCKETS", "trail-bucket")
        .env("CT_RULES_URI", "file:///unused.yaml")
        .env("CT_SOURCE_INCLUDE_KEY_REGEX", r"\.log\.gz$")
        .env("CT_SOURCE_EXCLUDE_KEY_REGEX", "/skip/")
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);

    for line in [
        r"  source.include_key_regex:          \.log\.gz$",
        "  source.exclude_key_regex:          /skip/",
        "  destination.key_prefix:            \"\"",
        "  destination.include_source_bucket: false",
        "  behavior.on_missing_object:        Error",
        "  behavior.on_unrecognized_object:   Copy",
        "  behavior.partial_batch_failures:   true",
        "  sqs.body_format:                   Auto",
    ] {
        assert!(stdout.lines().any(|l| l == line), "{line:?} in {stdout}");
    }
}

#[test]
fn validate_settings_without_a_path_reads_settings_uri() {
    let settings = |name: &str, bucket: &str| {
        let path = temp_path(name);
        std::fs::write(
            &path,
            format!("version: 1\nsource:\n  allowed_buckets: [t]\nrules:\n  uri: file:///r.yaml\ndestination:\n  bucket: {bucket}\n"),
        )
        .unwrap();
        path
    };
    let from_uri = settings("settings-uri.yaml", "uri-bucket");
    let from_arg = settings("settings-arg.yaml", "arg-bucket");
    let run = |uri: &str, path: Option<&std::path::Path>| {
        let out = Command::cargo_bin("cloudtrail-rs")
            .unwrap()
            .arg("validate-settings")
            .args(path)
            .env("SETTINGS_URI", uri)
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    };
    let uri = format!("file://{}", from_uri.display());

    let (ok, stdout) = run(&uri, None);
    assert!(ok && stdout.contains("uri-bucket"), "{stdout}");
    let (ok, stdout) = run(&uri, Some(&from_arg));
    assert!(ok && stdout.contains("arg-bucket"), "{stdout}");
    assert!(!run("file:///nonexistent/settings.yaml", None).0);
    assert!(!run("s3://bucket/settings.yaml", None).0);

    let _ = std::fs::remove_file(&from_uri);
    let _ = std::fs::remove_file(&from_arg);
}

#[cfg(unix)]
#[test]
fn validate_settings_rejects_a_ct_value_that_is_not_utf8() {
    use std::os::unix::ffi::OsStrExt;

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("validate-settings")
        .env("CT_DEST_BUCKET", "b")
        .env("CT_SOURCE_BUCKETS", "trail-bucket")
        .env("CT_RULES_URI", "file:///unused.yaml")
        .env("CT_DRY_RUN", std::ffi::OsStr::from_bytes(b"true\xff"))
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);

    assert!(
        stderr.contains("CT_DRY_RUN is not valid UTF-8"),
        "stderr: {stderr}"
    );
}

#[test]
fn validate_settings_warns_about_an_unknown_ct_variable() {
    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("validate-settings")
        .env("CT_DEST_BUCKET", "env-only-bucket")
        .env("CT_SOURCE_BUCKETS", "trail-bucket")
        .env("CT_RULES_URI", "file:///unused.yaml")
        .env("CT_SOURCE_ALLOWED_BUCKETS", "logs")
        .assert()
        .success();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);

    assert!(
        stderr.contains("CT_SOURCE_ALLOWED_BUCKETS is not a known setting"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("CT_DEST_BUCKET"), "stderr: {stderr}");
}

#[test]
fn filter_with_settings_warns_about_an_unknown_ct_variable() {
    let path = temp_path("filter-unknown-ct.yaml");
    std::fs::write(
        &path,
        b"version: 1\nsource:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: file-bucket\n",
    )
    .unwrap();

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .args(["filter", "/nonexistent/in", "/nonexistent/out"])
        .args(["--rules", "/nonexistent/rules.yaml", "--settings"])
        .arg(&path)
        .env("CT_SOURCE_BUCKET", "logs")
        .assert();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);

    assert!(
        stderr.contains("CT_SOURCE_BUCKET is not a known setting"),
        "stderr: {stderr}"
    );

    std::fs::remove_file(&path).unwrap();
}

#[test]
fn filter_without_settings_refuses_ct_variables_it_would_ignore() {
    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .args(["filter", "/nonexistent/in", "/nonexistent/out"])
        .args(["--rules", "/nonexistent/rules.yaml"])
        .env("SETTINGS_URI", "file:///settings.yaml")
        .env("CT_SOURCE_BUCKETS", "trail-prod")
        .env("CT_DRY_RUN", "true")
        .assert();
    let output = assert.get_output();
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(!output.status.success(), "stderr: {stderr}");
    assert!(
        stderr.contains(
            "CT_DRY_RUN, CT_SOURCE_BUCKETS, SETTINGS_URI set, but filter reads settings only from --settings"
        ),
        "stderr: {stderr}"
    );
}

#[test]
fn validate_settings_accepts_a_valid_file() {
    let path = temp_path("validate-settings-good.yaml");
    std::fs::write(
        &path,
        b"version: 1\nsource:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: file-bucket\nprocessing:\n  gzip_level: 9\n",
    )
    .unwrap();

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("validate-settings")
        .arg(&path)
        .assert();
    let output = assert.get_output();

    assert!(
        output.status.success(),
        "validate-settings must exit 0 on a valid settings file, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("file-bucket"));
    assert!(
        stdout.contains("source.allowed_buckets:            trail-bucket"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("not checked"), "stdout: {stdout}");

    std::fs::remove_file(&path).unwrap();
}

#[test]
fn validate_settings_rejects_gzip_level_above_nine() {
    let path = temp_path("validate-settings-bad-gzip.yaml");
    std::fs::write(
        &path,
        b"version: 1\nsource:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: b\nprocessing:\n  gzip_level: 11\n",
    )
    .unwrap();

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("validate-settings")
        .arg(&path)
        .assert();
    let output = assert.get_output();

    assert!(
        !output.status.success(),
        "validate-settings must exit non-zero on gzip_level 11"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("gzip_level"),
        "error must name the offending key, got stderr: {stderr}"
    );

    std::fs::remove_file(&path).unwrap();
}

#[test]
fn validate_settings_rejects_max_object_bytes_below_stream_threshold() {
    let path = temp_path("validate-settings-bad-thresholds.yaml");
    std::fs::write(
        &path,
        b"version: 1\nsource:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: b\nprocessing:\n  stream_threshold_bytes: 100\n  max_object_bytes: 10\n",
    )
    .unwrap();

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("validate-settings")
        .arg(&path)
        .assert();
    let output = assert.get_output();

    assert!(
        !output.status.success(),
        "validate-settings must exit non-zero when max_object_bytes < stream_threshold_bytes"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("max_object_bytes") && stderr.contains("stream_threshold_bytes"),
        "error must name both keys, got stderr: {stderr}"
    );

    std::fs::remove_file(&path).unwrap();
}

#[test]
fn validate_settings_env_override_wins_over_file() {
    let path = temp_path("validate-settings-env-override.yaml");
    std::fs::write(
        &path,
        b"version: 1\nsource:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: file-bucket\n",
    )
    .unwrap();

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("validate-settings")
        .arg(&path)
        .env("CT_DEST_BUCKET", "env-wins-bucket")
        .assert();
    let output = assert.get_output();

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("env-wins-bucket") && !stdout.contains("file-bucket"),
        "CT_DEST_BUCKET must override the file value, got stdout: {stdout}"
    );

    std::fs::remove_file(&path).unwrap();
}

// ---------------------------------------------------------------------------
// `filter --settings`: a backfill must select and process what the deployment
// whose settings it is handed does.
// ---------------------------------------------------------------------------

/// A rules document that drops exactly `Decrypt`, reused by the tests below.
fn drop_decrypt_rules(label: &str) -> PathBuf {
    let path = temp_path(label);
    std::fs::write(
        &path,
        br#"
version: 1.0.0
rules:
  - name: Drop Decrypt
    matches:
      - field_name: eventName
        regex: "^Decrypt$"
"#,
    )
    .unwrap();
    path
}

/// A settings document. `destination.bucket` is required by `validate` even
/// though `filter` takes its destination from the `dest` argument.
fn write_settings(label: &str, body: &str) -> PathBuf {
    let path = temp_path(label);
    std::fs::write(&path, body.as_bytes()).unwrap();
    path
}

fn kept_event_names(bytes: &[u8]) -> Vec<String> {
    let parsed: serde_json::Value = serde_json::from_slice(&gunzip(bytes)).unwrap();
    parsed["Records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["eventName"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn filter_settings_key_regexes_select_the_production_object_set() {
    let rules_path = drop_decrypt_rules("filter-keys-rules");
    let settings_path = write_settings(
        "filter-keys-settings.yaml",
        "version: 1\n\
         source:\n  \
           allowed_buckets: [trail-bucket]\n  \
           include_key_regex: \"\\\\.log\\\\.gz$\"\n  \
           exclude_key_regex: \"(^|/)skipme/\"\n\
         rules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: unused-by-the-cli\n",
    );

    let in_dir = temp_path("filter-keys-in");
    let out_dir = temp_path("filter-keys-out");
    std::fs::create_dir_all(in_dir.join("skipme")).unwrap();

    let body = br#"{"Records":[{"eventName":"ConsoleLogin"},{"eventName":"Decrypt"}]}"#;
    // In scope under this deployment's include pattern.
    std::fs::write(in_dir.join("a.log.gz"), gzip_bytes(body)).unwrap();
    // The old hardcoded filter would have taken this one; the deployment does not.
    std::fs::write(in_dir.join("b.json.gz"), gzip_bytes(body)).unwrap();
    // Matches include, but the deployment excludes the whole path segment.
    std::fs::write(in_dir.join("skipme/c.log.gz"), gzip_bytes(body)).unwrap();

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&in_dir)
        .arg(&out_dir)
        .arg("--rules")
        .arg(&rules_path)
        .arg("--settings")
        .arg(&settings_path)
        .assert();
    let output = assert.get_output();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let written = std::fs::read(out_dir.join("a.log.gz")).expect("a.log.gz is in scope");
    assert_eq!(kept_event_names(&written), vec!["ConsoleLogin"]);
    assert!(
        !out_dir.join("b.json.gz").exists(),
        "b.json.gz does not match source.include_key_regex and must not be processed"
    );
    assert!(
        !out_dir.join("skipme/c.log.gz").exists(),
        "skipme/c.log.gz matches source.exclude_key_regex and must not be processed"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("processed 1 object(s)"),
        "exactly one object is in scope, got stdout: {stdout}"
    );

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_file(&settings_path).unwrap();
    std::fs::remove_dir_all(&in_dir).unwrap();
    std::fs::remove_dir_all(&out_dir).unwrap();
}

/// `max_object_bytes` is what makes this a test of the mode rather than of the
/// output: it is buffer mode's memory cap and stream mode has none, so the kept
/// object here can only be written by streaming it.
#[test]
fn filter_settings_stream_mode_round_trips_and_leaves_no_partial() {
    let rules_path = drop_decrypt_rules("filter-stream-rules");
    let settings_path = write_settings(
        "filter-stream-settings.yaml",
        "version: 1\n\
         source:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: unused-by-the-cli\n\
         processing:\n  mode: stream\n  \
           stream_threshold_bytes: 1024\n  max_object_bytes: 1024\n",
    );

    let in_dir = temp_path("filter-stream-in");
    let out_dir = temp_path("filter-stream-out");
    std::fs::create_dir_all(&in_dir).unwrap();
    let padding = "a".repeat(4096);
    std::fs::write(
        in_dir.join("kept.json.gz"),
        gzip_bytes(
            format!(
                r#"{{"Records":[{{"eventName":"ConsoleLogin","userAgent":"{padding}"}},{{"eventName":"Decrypt"}}]}}"#
            )
            .as_bytes(),
        ),
    )
    .unwrap();
    std::fs::write(
        in_dir.join("dropped.json.gz"),
        gzip_bytes(br#"{"Records":[{"eventName":"Decrypt"}]}"#),
    )
    .unwrap();

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&in_dir)
        .arg(&out_dir)
        .arg("--rules")
        .arg(&rules_path)
        .arg("--settings")
        .arg(&settings_path)
        .assert();
    let output = assert.get_output();
    assert!(
        output.status.success(),
        "stream mode must succeed, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let written = std::fs::read(out_dir.join("kept.json.gz")).expect("survivors must be written");
    assert_eq!(kept_event_names(&written), vec!["ConsoleLogin"]);
    assert!(
        !out_dir.join("dropped.json.gz").exists(),
        "zero empty writes: an all-dropped object must not be written in stream mode either"
    );
    // The aborted streaming upload must not leave its temp file behind.
    let leftovers: Vec<String> = std::fs::read_dir(&out_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".partial"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "aborted streaming write left {leftovers:?} behind"
    );

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_file(&settings_path).unwrap();
    std::fs::remove_dir_all(&in_dir).unwrap();
    std::fs::remove_dir_all(&out_dir).unwrap();
}

/// A small-but-highly-compressible object is routed to buffer mode and blows
/// `max_object_bytes`; the retry through stream mode must carry it in every
/// mode, and only `on_object_too_large: error` may fail it.
#[test]
fn filter_retries_an_oversized_object_through_stream_in_every_mode() {
    let rules_path = drop_decrypt_rules("filter-oversize-rules");
    // Compresses to well under stream_threshold_bytes (so `auto` picks
    // buffer) but decompresses to well over max_object_bytes.
    let padding = "a".repeat(4096);
    let body = format!(
        r#"{{"Records":[{{"eventName":"ConsoleLogin","userAgent":"{padding}"}},{{"eventName":"Decrypt"}}]}}"#
    );
    let input_path = temp_path("filter-oversize-input.json.gz");
    std::fs::write(&input_path, gzip_bytes(body.as_bytes())).unwrap();
    assert!(
        std::fs::metadata(&input_path).unwrap().len() < 1024,
        "the fixture must compress below stream_threshold_bytes to be routed to buffer mode"
    );

    let caps = "processing:\n  stream_threshold_bytes: 1024\n  max_object_bytes: 1024\n  mode: ";
    let auto_settings = write_settings(
        "filter-oversize-auto.yaml",
        &format!(
            "version: 1\nsource:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: unused-by-the-cli\n{caps}auto\n"
        ),
    );
    let buffer_settings = write_settings(
        "filter-oversize-buffer.yaml",
        &format!(
            "version: 1\nsource:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: unused-by-the-cli\n{caps}buffer\n"
        ),
    );
    let error_settings = write_settings(
        "filter-oversize-error.yaml",
        &format!(
            "version: 1\nsource:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: unused-by-the-cli\n{caps}buffer\n\
             behavior:\n  on_object_too_large: error\n"
        ),
    );

    let output_path = temp_path("filter-oversize-output.json.gz");
    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&input_path)
        .arg(&output_path)
        .arg("--rules")
        .arg(&rules_path)
        .arg("--settings")
        .arg(&auto_settings)
        .assert();
    let output = assert.get_output();
    assert!(
        output.status.success(),
        "auto mode must retry an over-cap object through stream mode, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let written = std::fs::read(&output_path).expect("the retry must write the object");
    assert_eq!(kept_event_names(&written), vec!["ConsoleLogin"]);

    // Explicit buffer mode: the default policy still streams it.
    let buffer_out = temp_path("filter-oversize-buffer-output.json.gz");
    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&input_path)
        .arg(&buffer_out)
        .arg("--rules")
        .arg(&rules_path)
        .arg("--settings")
        .arg(&buffer_settings)
        .assert();
    let output = assert.get_output();
    assert!(
        output.status.success(),
        "mode: buffer is a routing preference, not a reason to drop the object, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        kept_event_names(&std::fs::read(&buffer_out).expect("the retry must write the object")),
        vec!["ConsoleLogin"]
    );

    // Only `on_object_too_large: error` turns the cap back into a ceiling.
    let error_out = temp_path("filter-oversize-error-output.json.gz");
    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&input_path)
        .arg(&error_out)
        .arg("--rules")
        .arg(&rules_path)
        .arg("--settings")
        .arg(&error_settings)
        .assert();
    assert!(!assert.get_output().status.success());
    assert!(!error_out.exists());

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_file(&auto_settings).unwrap();
    std::fs::remove_file(&buffer_settings).unwrap();
    std::fs::remove_file(&error_settings).unwrap();
    std::fs::remove_file(&input_path).unwrap();
    std::fs::remove_file(&buffer_out).unwrap();
    std::fs::remove_file(&output_path).unwrap();
}

#[test]
fn filter_batch_continues_past_a_failure_and_exits_nonzero() {
    let rules_path = drop_decrypt_rules("filter-failure-rules");
    let settings_path = write_settings(
        "filter-failure-settings.yaml",
        "version: 1\n\
         source:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: unused-by-the-cli\n\
         behavior:\n  on_parse_error: error\n",
    );

    let in_dir = temp_path("filter-failure-in");
    let out_dir = temp_path("filter-failure-out");
    std::fs::create_dir_all(&in_dir).unwrap();
    let body = br#"{"Records":[{"eventName":"ConsoleLogin"},{"eventName":"Decrypt"}]}"#;
    // Enumeration is sorted: the corrupt object sits between two healthy ones,
    // so the object after it proves the run did not stop.
    std::fs::write(in_dir.join("a.json.gz"), gzip_bytes(body)).unwrap();
    std::fs::write(in_dir.join("b-corrupt.json.gz"), b"this is not gzip").unwrap();
    std::fs::write(in_dir.join("c.json.gz"), gzip_bytes(body)).unwrap();

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&in_dir)
        .arg(&out_dir)
        .arg("--rules")
        .arg(&rules_path)
        .arg("--settings")
        .arg(&settings_path)
        .assert();
    let output = assert.get_output();

    assert!(
        !output.status.success(),
        "a failed object must produce a non-zero exit"
    );
    assert_eq!(
        kept_event_names(&std::fs::read(out_dir.join("a.json.gz")).expect("a.json.gz")),
        vec!["ConsoleLogin"]
    );
    assert_eq!(
        kept_event_names(
            &std::fs::read(out_dir.join("c.json.gz"))
                .expect("the object after the failure must still be processed")
        ),
        vec!["ConsoleLogin"]
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("processed 3 object(s)") && stdout.contains("1 failed"),
        "the summary must print despite the failure, got stdout: {stdout}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("b-corrupt.json.gz"),
        "the failed object must be named, got stderr: {stderr}"
    );

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_file(&settings_path).unwrap();
    std::fs::remove_dir_all(&in_dir).unwrap();
    std::fs::remove_dir_all(&out_dir).unwrap();
}

fn closed_pipe() -> std::io::PipeWriter {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    writer
}

#[test]
fn reports_exit_zero_when_the_output_pipe_is_closed() {
    let rules_path = drop_decrypt_rules("closed-pipe-report-rules");
    let sample = temp_path("closed-pipe-report.json.gz");
    std::fs::write(
        &sample,
        gzip_bytes(br#"{"Records":[{"eventName":"Decrypt"}]}"#),
    )
    .unwrap();
    let settings_path = write_settings(
        "closed-pipe-report-settings.yaml",
        "version: 1\nsource:\n  allowed_buckets: [trail-bucket]\n\
         rules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: out\n",
    );

    let commands: [&[&std::ffi::OsStr]; 3] = [
        &["validate".as_ref(), rules_path.as_ref()],
        &["test".as_ref(), rules_path.as_ref(), sample.as_ref()],
        &["validate-settings".as_ref(), settings_path.as_ref()],
    ];
    for args in commands {
        let status = std::process::Command::new(assert_cmd::cargo::cargo_bin("cloudtrail-rs"))
            .args(args)
            .stdout(closed_pipe())
            .stderr(closed_pipe())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(0), "{args:?}");
    }

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_file(&sample).unwrap();
    std::fs::remove_file(&settings_path).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn a_report_that_cannot_be_written_is_an_error() {
    let rules_path = drop_decrypt_rules("full-disk-rules");
    let status = std::process::Command::new(assert_cmd::cargo::cargo_bin("cloudtrail-rs"))
        .arg("validate")
        .arg(&rules_path)
        .stdout(std::fs::File::create("/dev/full").unwrap())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));
    std::fs::remove_file(&rules_path).unwrap();
}

#[test]
fn filter_batch_survives_closed_output_pipes() {
    let rules_path = drop_decrypt_rules("filter-closed-pipe-rules");
    let in_dir = temp_path("filter-closed-pipe-in");
    let out_dir = temp_path("filter-closed-pipe-out");
    std::fs::create_dir_all(&in_dir).unwrap();
    let body = br#"{"Records":[{"eventName":"ConsoleLogin"},{"eventName":"Decrypt"}]}"#;
    std::fs::write(in_dir.join("a.json.gz"), gzip_bytes(body)).unwrap();
    std::fs::write(in_dir.join("b-corrupt.json.gz"), b"this is not gzip").unwrap();
    std::fs::write(in_dir.join("c.json.gz"), gzip_bytes(body)).unwrap();
    std::fs::create_dir_all(out_dir.join("d.json.gz")).unwrap();
    std::fs::write(in_dir.join("d.json.gz"), gzip_bytes(body)).unwrap();
    std::fs::write(in_dir.join("e.json.gz"), gzip_bytes(body)).unwrap();
    let linked_dir = temp_path("filter-closed-pipe-linked");
    std::fs::create_dir_all(&linked_dir).unwrap();
    std::os::unix::fs::symlink(&linked_dir, in_dir.join("linked")).unwrap();

    let status = std::process::Command::new(assert_cmd::cargo::cargo_bin("cloudtrail-rs"))
        .arg("filter")
        .arg(&in_dir)
        .arg(&out_dir)
        .arg("--rules")
        .arg(&rules_path)
        .stdout(closed_pipe())
        .stderr(closed_pipe())
        .status()
        .unwrap();

    assert_eq!(
        status.code(),
        Some(1),
        "the failed object sets the exit code"
    );
    for name in ["a.json.gz", "c.json.gz", "e.json.gz"] {
        assert_eq!(
            kept_event_names(&std::fs::read(out_dir.join(name)).expect(name)),
            vec!["ConsoleLogin"]
        );
    }

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_dir_all(&in_dir).unwrap();
    std::fs::remove_dir_all(&linked_dir).unwrap();
    std::fs::remove_dir_all(&out_dir).unwrap();
}

#[test]
fn filter_refuses_to_write_two_objects_to_one_file() {
    let rules_path = drop_decrypt_rules("filter-same-dest-rules");
    let in_dir = temp_path("filter-same-dest-in");
    let out_dir = temp_path("filter-same-dest-out");
    for (dir, event) in [("a", "FromA"), ("b", "FromB")] {
        std::fs::create_dir_all(in_dir.join(dir)).unwrap();
        let body = format!(r#"{{"Records":[{{"eventName":"{event}"}}]}}"#);
        std::fs::write(
            in_dir.join(dir).join("x.json.gz"),
            gzip_bytes(body.as_bytes()),
        )
        .unwrap();
    }
    std::fs::create_dir_all(out_dir.join("a")).unwrap();
    std::os::unix::fs::symlink("a", out_dir.join("b")).unwrap();

    // The second run finds the first run's file, which is not a collision by itself.
    for _ in 0..2 {
        let output = Command::cargo_bin("cloudtrail-rs")
            .unwrap()
            .arg("filter")
            .arg(&in_dir)
            .arg(&out_dir)
            .arg("--rules")
            .arg(&rules_path)
            .output()
            .unwrap();

        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("1 object(s) failed"), "got: {stderr}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let kept = if stdout.contains("a/x.json.gz ->") {
            "FromA"
        } else {
            "FromB"
        };
        assert_eq!(
            kept_event_names(&std::fs::read(out_dir.join("a/x.json.gz")).unwrap()),
            vec![kept]
        );
    }

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_dir_all(&in_dir).unwrap();
    std::fs::remove_dir_all(&out_dir).unwrap();
}

#[test]
fn filter_copies_an_unparsable_object_verbatim_by_default() {
    let rules_path = drop_decrypt_rules("filter-unparsable-rules");

    let in_dir = temp_path("filter-unparsable-in");
    let out_dir = temp_path("filter-unparsable-out");
    std::fs::create_dir_all(&in_dir).unwrap();
    let body = br#"{"Records":[{"eventName":"ConsoleLogin"},{"eventName":"Decrypt"}]}"#;
    let corrupt = b"this is not gzip";
    std::fs::write(in_dir.join("a.json.gz"), gzip_bytes(body)).unwrap();
    std::fs::write(in_dir.join("b-corrupt.json.gz"), corrupt).unwrap();

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&in_dir)
        .arg(&out_dir)
        .arg("--rules")
        .arg(&rules_path)
        .assert();
    let output = assert.get_output();

    assert!(
        output.status.success(),
        "the default on_parse_error is copy, so nothing fails; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read(out_dir.join("b-corrupt.json.gz")).expect("the object must be forwarded"),
        corrupt,
        "an unparsable object must reach the destination byte-for-byte"
    );
    assert_eq!(
        kept_event_names(&std::fs::read(out_dir.join("a.json.gz")).expect("a.json.gz")),
        vec!["ConsoleLogin"]
    );

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_dir_all(&in_dir).unwrap();
    std::fs::remove_dir_all(&out_dir).unwrap();
}

#[test]
fn filter_settings_dry_run_evaluates_and_writes_nothing() {
    let rules_path = drop_decrypt_rules("filter-dryrun-rules");
    let settings_path = write_settings(
        "filter-dryrun-settings.yaml",
        "version: 1\n\
         source:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: unused-by-the-cli\n\
         behavior:\n  dry_run: true\n",
    );

    let input_path = temp_path("filter-dryrun-input.json.gz");
    std::fs::write(
        &input_path,
        gzip_bytes(br#"{"Records":[{"eventName":"ConsoleLogin"},{"eventName":"Decrypt"}]}"#),
    )
    .unwrap();
    let output_path = temp_path("filter-dryrun-output.json.gz");

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&input_path)
        .arg(&output_path)
        .arg("--rules")
        .arg(&rules_path)
        .arg("--settings")
        .arg(&settings_path)
        .assert();
    let output = assert.get_output();

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output_path.exists(), "behavior.dry_run must write nothing");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("dry run"), "got stdout: {stdout}");
    // Records are still evaluated and counted — that is the point of a dry run.
    assert!(
        stdout.contains("records: 2 in, 1 kept, 1 dropped"),
        "a dry run must still report what would be filtered, got stdout: {stdout}"
    );

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_file(&settings_path).unwrap();
    std::fs::remove_file(&input_path).unwrap();
}

#[test]
fn filter_settings_on_unrecognized_object_skip_does_not_copy() {
    let rules_path = drop_decrypt_rules("filter-unrecognized-rules");
    let input_path = temp_path("filter-unrecognized-input.json.gz");
    std::fs::write(&input_path, gzip_bytes(br#"{"someOtherShape":true}"#)).unwrap();

    // Default behavior (no --settings): copy verbatim, never discard.
    let copied_path = temp_path("filter-unrecognized-copied.json.gz");
    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&input_path)
        .arg(&copied_path)
        .arg("--rules")
        .arg(&rules_path)
        .assert();
    assert!(assert.get_output().status.success());
    assert_eq!(
        gunzip(&std::fs::read(&copied_path).expect("default policy copies verbatim")),
        br#"{"someOtherShape":true}"#.to_vec()
    );

    // Same object, a deployment configured to skip.
    let settings_path = write_settings(
        "filter-unrecognized-settings.yaml",
        "version: 1\n\
         source:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: unused-by-the-cli\n\
         behavior:\n  on_unrecognized_object: skip\n",
    );
    let skipped_path = temp_path("filter-unrecognized-skipped.json.gz");
    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&input_path)
        .arg(&skipped_path)
        .arg("--rules")
        .arg(&rules_path)
        .arg("--settings")
        .arg(&settings_path)
        .assert();
    let output = assert.get_output();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !skipped_path.exists(),
        "on_unrecognized_object: skip must not copy the object"
    );

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_file(&settings_path).unwrap();
    std::fs::remove_file(&input_path).unwrap();
    std::fs::remove_file(&copied_path).unwrap();
}

/// A gzip object whose *decompressed* body fits under 1024 bytes but whose
/// *compressed* form does not.
fn over_cap_on_the_wire() -> Vec<u8> {
    let shell =
        r#"{"Records":[{"eventName":"ConsoleLogin","userAgent":""},{"eventName":"Decrypt"}]}"#;
    let pad = "a".repeat(1010 - shell.len());
    let body = format!(
        r#"{{"Records":[{{"eventName":"ConsoleLogin","userAgent":"{pad}"}},{{"eventName":"Decrypt"}}]}}"#
    );
    let gz = gzip_stored(body.as_bytes());
    assert!(
        body.len() <= 1024,
        "the decompressed body must fit under the cap ({} bytes)",
        body.len()
    );
    assert!(
        gz.len() > 1024,
        "the compressed object must exceed the cap ({} bytes)",
        gz.len()
    );
    gz
}

/// Falsifiable: this object is under the cap decompressed, so an uncapped fetch
/// lets `mode: buffer` succeed and write output. It must fail instead.
#[test]
fn filter_buffer_mode_caps_the_fetch_not_only_the_decompressed_body() {
    let rules_path = drop_decrypt_rules("filter-fetchcap-rules");
    let input_path = temp_path("filter-fetchcap-input.json.gz");
    std::fs::write(&input_path, over_cap_on_the_wire()).unwrap();

    let caps = "processing:\n  stream_threshold_bytes: 1024\n  max_object_bytes: 1024\n  mode: ";
    // Otherwise the stream retry recovers the object and masks the fetch cap.
    let buffer_settings = write_settings(
        "filter-fetchcap-buffer.yaml",
        &format!(
            "version: 1\nsource:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: unused-by-the-cli\n{caps}buffer\n\
             behavior:\n  on_object_too_large: error\n"
        ),
    );
    let output_path = temp_path("filter-fetchcap-output.json.gz");

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&input_path)
        .arg(&output_path)
        .arg("--rules")
        .arg(&rules_path)
        .arg("--settings")
        .arg(&buffer_settings)
        .assert();
    let output = assert.get_output();
    assert!(
        !output.status.success(),
        "an object over max_object_bytes on the wire must fail buffer mode, not be fetched \
         whole into memory first"
    );
    assert!(!output_path.exists());

    // Same object, same cap, `auto`: the retry through stream mode carries it.
    // The cap is a buffer-mode cap, not a ceiling on a backfill.
    let auto_settings = write_settings(
        "filter-fetchcap-auto.yaml",
        &format!(
            "version: 1\nsource:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: unused-by-the-cli\n{caps}auto\n"
        ),
    );
    let auto_out = temp_path("filter-fetchcap-auto-output.json.gz");
    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&input_path)
        .arg(&auto_out)
        .arg("--rules")
        .arg(&rules_path)
        .arg("--settings")
        .arg(&auto_settings)
        .assert();
    let output = assert.get_output();
    assert!(
        output.status.success(),
        "auto must retry the over-cap fetch through stream mode, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        kept_event_names(&std::fs::read(&auto_out).expect("the retry must write the object")),
        vec!["ConsoleLogin"]
    );

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_file(&buffer_settings).unwrap();
    std::fs::remove_file(&auto_settings).unwrap();
    std::fs::remove_file(&input_path).unwrap();
    std::fs::remove_file(&auto_out).unwrap();
}

/// Falsifiable: with a wrapping `limit + 1` this run cannot succeed — a debug
/// build panics on the overflow, a release build reads zero bytes.
#[test]
fn filter_buffer_mode_at_uncapped_max_object_bytes_reads_the_whole_object() {
    let rules_path = drop_decrypt_rules("filter-nocap-rules");
    let input_path = temp_path("filter-nocap-input.json.gz");
    let body = br#"{"Records":[{"eventName":"ConsoleLogin"},{"eventName":"Decrypt"}]}"#;
    std::fs::write(&input_path, gzip_bytes(body)).unwrap();

    let settings_path = write_settings(
        "filter-nocap-settings.yaml",
        "version: 1\nsource:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: unused-by-the-cli\n\
         processing:\n  mode: buffer\n  max_object_bytes: 18446744073709551615\n",
    );
    let output_path = temp_path("filter-nocap-output.json.gz");

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&input_path)
        .arg(&output_path)
        .arg("--rules")
        .arg(&rules_path)
        .arg("--settings")
        .arg(&settings_path)
        .assert();
    let output = assert.get_output();
    assert!(
        output.status.success(),
        "an uncapped max_object_bytes must read the object whole, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        kept_event_names(&std::fs::read(&output_path).expect("filter must write an output file")),
        vec!["ConsoleLogin"]
    );

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_file(&settings_path).unwrap();
    std::fs::remove_file(&input_path).unwrap();
    std::fs::remove_file(&output_path).unwrap();
}

/// `behavior.dry_run` selects the destination, not the mode. Falsifiable: this
/// object fails buffer mode's cap and streams fine, so a preview that
/// short-circuits into buffer evaluation exits non-zero on an object the very
/// next line proves a real run writes.
#[test]
fn filter_dry_run_previews_an_oversized_object_through_stream_mode() {
    let rules_path = drop_decrypt_rules("filter-dryrun-stream-rules");
    let input_path = temp_path("filter-dryrun-stream-input.json.gz");
    std::fs::write(&input_path, over_cap_on_the_wire()).unwrap();

    let caps =
        "processing:\n  stream_threshold_bytes: 1024\n  max_object_bytes: 1024\n  mode: auto\n";
    let settings_path = write_settings(
        "filter-dryrun-stream-settings.yaml",
        &format!(
            "version: 1\nsource:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: unused-by-the-cli\n{caps}\
             behavior:\n  dry_run: true\n"
        ),
    );
    let output_path = temp_path("filter-dryrun-stream-output.json.gz");

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&input_path)
        .arg(&output_path)
        .arg("--rules")
        .arg(&rules_path)
        .arg("--settings")
        .arg(&settings_path)
        .assert();
    let output = assert.get_output();
    assert!(
        output.status.success(),
        "a dry run must reach the same verdict as the real run, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output_path.exists(), "a dry run must write nothing");
    let stdout = String::from_utf8_lossy(&output.stdout);
    // The record counters must survive the discard destination: `stream_run`
    // publishes to a scratch `Metrics`, and all but `BytesOut` is folded back.
    assert!(
        stdout.contains("records: 2 in, 1 kept, 1 dropped"),
        "the streamed preview must still report what would be filtered, got stdout: {stdout}"
    );

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_file(&settings_path).unwrap();
    std::fs::remove_file(&input_path).unwrap();
}

#[test]
fn filter_dry_run_writes_nothing_when_an_oversized_object_is_retried() {
    let rules_path = drop_decrypt_rules("filter-dryrun-retry-rules");
    let input_path = temp_path("filter-dryrun-retry-input.json.gz");
    std::fs::write(&input_path, gzip_bytes(MIXED)).unwrap();
    let settings_path = write_settings(
        "filter-dryrun-retry-settings.yaml",
        "version: 1\nsource:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: unused-by-the-cli\nprocessing:\n  max_object_bytes: 10\n  mode: buffer\nbehavior:\n  dry_run: true\n",
    );
    let output_path = temp_path("filter-dryrun-retry-output.json.gz");

    let output = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .args([&input_path, &output_path])
        .arg("--rules")
        .arg(&rules_path)
        .arg("--settings")
        .arg(&settings_path)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains("retrying via stream"), "{stderr}");
    assert!(!output_path.exists(), "a dry run must write nothing");

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_file(&settings_path).unwrap();
    std::fs::remove_file(&input_path).unwrap();
}

/// Falsifiable: the count of objects the real run would hand to
/// `behavior.on_unrecognized_object` is not printed at all without the fix.
#[test]
fn filter_dry_run_reports_unrecognized_objects() {
    let rules_path = drop_decrypt_rules("filter-dryrun-unrec-rules");
    let settings_path = write_settings(
        "filter-dryrun-unrec-settings.yaml",
        "version: 1\n\
         source:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: unused-by-the-cli\n\
         behavior:\n  dry_run: true\n",
    );

    let in_dir = temp_path("filter-dryrun-unrec-in");
    let out_dir = temp_path("filter-dryrun-unrec-out");
    std::fs::create_dir_all(&in_dir).unwrap();
    std::fs::write(
        in_dir.join("a.json.gz"),
        gzip_bytes(br#"{"Records":[{"eventName":"ConsoleLogin"},{"eventName":"Decrypt"}]}"#),
    )
    .unwrap();
    std::fs::write(
        in_dir.join("b.json.gz"),
        gzip_bytes(br#"{"someOtherShape":true}"#),
    )
    .unwrap();

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&in_dir)
        .arg(&out_dir)
        .arg("--rules")
        .arg(&rules_path)
        .arg("--settings")
        .arg(&settings_path)
        .assert();
    let output = assert.get_output();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("2 object(s) evaluated (1 unrecognized, 0 unparsable, 0 failed)"),
        "a dry run must report the objects the real run would treat as \
         unrecognized, got stdout: {stdout}"
    );
    assert!(!out_dir.exists(), "a dry run must write nothing");

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_file(&settings_path).unwrap();
    std::fs::remove_dir_all(&in_dir).unwrap();
}

fn assert_overlap_keeps_every_source(tag: &str, src: &str, dst: &str, files: [&str; 2]) {
    let rules_path = drop_decrypt_rules(&format!("{tag}-rules"));
    let dir = temp_path(tag);
    let mut originals = Vec::new();
    for name in files {
        let path = dir.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let body = format!(r#"{{"Records":[{{"eventName":"Put","id":"{name}"}}]}}"#);
        std::fs::write(&path, gzip_bytes(body.as_bytes())).unwrap();
        originals.push((path.clone(), std::fs::read(&path).unwrap()));
    }

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(dir.join(src))
        .arg(dir.join(dst))
        .arg("--rules")
        .arg(&rules_path)
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
    assert!(stderr.contains("over a source object"), "{stderr}");
    for (path, before) in originals {
        assert_eq!(std::fs::read(&path).unwrap(), before, "{path:?} changed");
    }

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn filter_into_a_subdirectory_of_the_source_keeps_every_source() {
    assert_overlap_keeps_every_source(
        "filter-overlap-down",
        "",
        "sub",
        ["f.json.gz", "sub/f.json.gz"],
    );
}

#[test]
fn filter_into_a_parent_of_the_source_keeps_every_source() {
    assert_overlap_keeps_every_source(
        "filter-overlap-up",
        "sub",
        "",
        ["sub/z.json.gz", "sub/sub/z.json.gz"],
    );
}

#[test]
fn filter_refuses_a_destination_uri_it_would_treat_as_a_path() {
    let rules_path = drop_decrypt_rules("filter-scheme-rules");
    let dir = temp_path("filter-scheme-dir");
    std::fs::create_dir_all(&dir).unwrap();
    let body = br#"{"Records":[{"eventName":"ConsoleLogin"}]}"#;
    std::fs::write(dir.join("a.json.gz"), gzip_bytes(body)).unwrap();

    for dest in [
        "S3://bucket/out/a.json.gz",
        "file:///out/a.json.gz",
        "s3:/bucket/out/a.json.gz",
    ] {
        Command::cargo_bin("cloudtrail-rs")
            .unwrap()
            .current_dir(&dir)
            .args(["filter", "a.json.gz", dest, "--rules"])
            .arg(&rules_path)
            .assert()
            .failure();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "{dest}");
    }

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

const MIXED: &[u8] = br#"{"Records":[{"eventName":"ConsoleLogin"},{"eventName":"Decrypt"}]}"#;

fn assert_refused_as_a_source(tag: &str, spell: impl Fn(&Path) -> PathBuf) {
    let rules_path = drop_decrypt_rules(&format!("{tag}-rules"));
    let dir = temp_path(tag);
    std::fs::create_dir_all(dir.join("in")).unwrap();
    let source = dir.join("in/a.json.gz");
    std::fs::write(&source, gzip_bytes(MIXED)).unwrap();
    let before = std::fs::read(&source).unwrap();

    for (from, to) in [("in", "in"), ("in/a.json.gz", "in/a.json.gz")] {
        let output = Command::cargo_bin("cloudtrail-rs")
            .unwrap()
            .arg("filter")
            .arg(dir.join(from))
            .arg(spell(&dir).join(to))
            .arg("--rules")
            .arg(&rules_path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(std::fs::read(&source).unwrap(), before, "{to}: {stderr}");
        assert!(!output.status.success(), "{to}");
        assert!(stderr.contains("over a source object"), "{to}: {stderr}");
    }

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn filter_refuses_its_source_reached_through_a_missing_directory() {
    assert_refused_as_a_source("filter-missing-parent", |dir| dir.join("new/sub/../.."));
}

#[cfg(unix)]
#[test]
fn filter_refuses_a_second_name_of_its_source_in_the_same_directory() {
    let rules_path = drop_decrypt_rules("filter-second-name-rules");
    let dir = temp_path("filter-second-name");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.json.gz"), gzip_bytes(MIXED)).unwrap();
    std::fs::hard_link(dir.join("a.json.gz"), dir.join("b.json.gz")).unwrap();

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(dir.join("a.json.gz"))
        .arg(dir.join("b.json.gz"))
        .arg("--rules")
        .arg(&rules_path)
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
    assert!(stderr.contains("over a source object"), "{stderr}");

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn filter_refuses_its_source_reached_through_another_mount_path() {
    assert_refused_as_a_source("filter-firmlink", |dir| {
        let dir = dir.canonicalize().unwrap();
        Path::new("/System/Volumes/Data").join(dir.strip_prefix("/").unwrap())
    });
}

#[cfg(unix)]
#[test]
fn filter_replaces_a_destination_symlink_to_another_output() {
    let rules_path = drop_decrypt_rules("filter-linked-output-rules");
    let dir = temp_path("filter-linked-output");
    std::fs::create_dir_all(dir.join("in")).unwrap();
    std::fs::create_dir_all(dir.join("out")).unwrap();
    for name in ["a.json.gz", "b.json.gz"] {
        std::fs::write(dir.join("in").join(name), gzip_bytes(MIXED)).unwrap();
    }
    std::os::unix::fs::symlink("a.json.gz", dir.join("out/b.json.gz")).unwrap();

    Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(dir.join("in"))
        .arg(dir.join("out"))
        .arg("--rules")
        .arg(&rules_path)
        .assert()
        .success();
    for name in ["a.json.gz", "b.json.gz"] {
        let out = dir.join("out").join(name);
        assert!(!out.is_symlink(), "{name}");
        assert_eq!(
            kept_event_names(&std::fs::read(&out).unwrap()),
            ["ConsoleLogin"]
        );
    }

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn filter_refuses_to_replace_a_fifo() {
    use std::os::unix::fs::FileTypeExt;

    let rules_path = drop_decrypt_rules("filter-fifo-rules");
    let dir = temp_path("filter-fifo");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.json.gz"), gzip_bytes(MIXED)).unwrap();
    let fifo = dir.join("pipe");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    assert!(made.unwrap().success());

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(dir.join("a.json.gz"))
        .arg(&fifo)
        .arg("--rules")
        .arg(&rules_path)
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
    assert!(stderr.contains("not a regular file"), "{stderr}");
    let kind = std::fs::symlink_metadata(&fifo).unwrap().file_type();
    assert!(kind.is_fifo());

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn filter_fails_an_object_whose_name_is_not_utf8_and_continues() {
    use std::os::unix::ffi::OsStrExt;

    let rules_path = drop_decrypt_rules("filter-not-utf8-rules");
    let dir = temp_path("filter-not-utf8");
    std::fs::create_dir_all(dir.join("in")).unwrap();
    let dropped = gzip_bytes(br#"{"Records":[{"eventName":"Decrypt"}]}"#);
    std::fs::write(dir.join("in/x\u{fffd}.json.gz"), dropped).unwrap();
    std::fs::write(dir.join("in/z.json.gz"), gzip_bytes(MIXED)).unwrap();
    for name in [&b"x\xff.json.gz"[..], b"out-of-scope\xff"] {
        let path = dir.join("in").join(std::ffi::OsStr::from_bytes(name));
        std::fs::write(path, gzip_bytes(MIXED)).unwrap();
    }

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(dir.join("in"))
        .arg(dir.join("out"))
        .arg("--rules")
        .arg(&rules_path)
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
    assert!(stderr.contains("not valid UTF-8"), "{stderr}");
    assert!(stderr.contains("1 of 3 object(s) failed"), "{stderr}");
    assert!(dir.join("out/z.json.gz").exists());

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Falsifiable: without the guard `filter ./logs ./logs` exits zero and the
/// source objects on disk are the filtered ones.
#[test]
fn filter_refuses_to_write_over_its_own_source() {
    let rules_path = drop_decrypt_rules("filter-selfoverwrite-rules");
    let dir = temp_path("filter-selfoverwrite-dir");
    std::fs::create_dir_all(&dir).unwrap();
    let body = br#"{"Records":[{"eventName":"ConsoleLogin"},{"eventName":"Decrypt"}]}"#;
    std::fs::write(dir.join("a.json.gz"), gzip_bytes(body)).unwrap();
    let before = std::fs::read(dir.join("a.json.gz")).unwrap();

    // The same directory, spelled differently on each side: a string compare
    // would not catch it.
    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&dir)
        .arg(dir.join("."))
        .arg("--rules")
        .arg(&rules_path)
        .assert();
    let output = assert.get_output();
    assert!(
        !output.status.success(),
        "filtering a directory over itself must fail, not rewrite the originals"
    );
    assert_eq!(
        std::fs::read(dir.join("a.json.gz")).unwrap(),
        before,
        "the source object must be untouched"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("over a source object"),
        "the refusal must say why, got stderr: {stderr}"
    );

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Stream mode reaches `on_unrecognized_object` with the upload aborted and
/// nothing buffered, so the policy decides before anything is fetched and
/// `copy` streams source → destination. The object must arrive byte-identical.
#[test]
fn filter_stream_mode_copies_an_unrecognized_object_verbatim() {
    let rules_path = drop_decrypt_rules("filter-stream-unrec-rules");
    let source = br#"{"someOtherShape":true,"nested":{"a":[1,2,3]}}"#;
    let input_path = temp_path("filter-stream-unrec-input.json.gz");
    let raw = gzip_bytes(source);
    std::fs::write(&input_path, &raw).unwrap();

    let settings_path = write_settings(
        "filter-stream-unrec-settings.yaml",
        "version: 1\n\
         source:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: unused-by-the-cli\n\
         processing:\n  mode: stream\n",
    );
    let output_path = temp_path("filter-stream-unrec-output.json.gz");

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&input_path)
        .arg(&output_path)
        .arg("--rules")
        .arg(&rules_path)
        .arg("--settings")
        .arg(&settings_path)
        .assert();
    let output = assert.get_output();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read(&output_path).expect("copy must write the object"),
        raw,
        "an unrecognized object must be forwarded byte-for-byte, gzip framing included"
    );

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_file(&settings_path).unwrap();
    std::fs::remove_file(&input_path).unwrap();
    std::fs::remove_file(&output_path).unwrap();
}

#[test]
fn validate_max_unindexed_gates_an_unindexable_ruleset() {
    // The only condition is on a field the index does not key on, so 100% of
    // rules land in `always` and a 50% ceiling must fail the command.
    let path = temp_path("validate-max-unindexed.yaml");
    std::fs::write(
        &path,
        b"version: 2.0.0\nrules:\n  - name: Unindexable\n    matches:\n      - field: userAgent\n        regex: \"^aws-cli\"\n",
    )
    .unwrap();

    let ungated = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("validate")
        .arg(&path)
        .assert();
    assert!(
        ungated.get_output().status.success(),
        "without the flag, validate must still exit 0 (unchanged behaviour)"
    );

    let gated = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("validate")
        .arg(&path)
        .arg("--max-unindexed")
        .arg("50")
        .assert();
    let output = gated.get_output();
    assert!(
        !output.status.success(),
        "100% unindexed must fail a 50% ceiling; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    std::fs::remove_file(&path).unwrap();
}

#[test]
fn validate_rejects_a_max_unindexed_above_100() {
    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .args(["validate", "unused.yaml", "--max-unindexed", "101"])
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
    assert!(stderr.contains("101 is not in 0..=100"), "{stderr}");
}

#[test]
fn validate_warns_about_values_with_stray_characters() {
    let path = temp_path("validate-stray.yaml");
    std::fs::write(
        &path,
        b"version: 2.0.0\nrules:\n  - name: NotProd\n    matches:\n      - field: eventName\n        equals: Decrypt\n      - field: userIdentity.userName\n        regex: |\n          ^prod$\n        negate: true\n",
    )
    .unwrap();

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("validate")
        .arg(&path)
        .assert()
        .success();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
    assert!(
        stderr.contains(r#"rule "NotProd": value "^prod$\n" for "userIdentity.userName""#),
        "{stderr}"
    );
    assert_eq!(stderr.matches("warning").count(), 1, "{stderr}");
}

#[test]
fn validate_settings_accepts_a_leading_byte_order_mark() {
    let path = temp_path("settings-bom.yaml");
    std::fs::write(
        &path,
        b"\xEF\xBB\xBFsource:\n  allowed_buckets: [src]\ndestination:\n  bucket: dst\nrules:\n  uri: file:///rules.yaml\n",
    )
    .unwrap();

    Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("validate-settings")
        .arg(&path)
        .assert()
        .success();
}

#[test]
fn validate_warns_about_a_rule_with_only_negated_conditions() {
    let path = temp_path("validate-unanchored.yaml");
    std::fs::write(
        &path,
        b"version: 2.0.0\nrules:\n  - name: NotKms\n    matches:\n      - field: eventSource\n        equals: kms.amazonaws.com\n        negate: true\n",
    )
    .unwrap();

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("validate")
        .arg(&path)
        .assert();
    let output = assert.get_output();
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("\"NotKms\" has only negated, absent or match-anything conditions"),
        "stderr: {stderr}"
    );

    std::fs::remove_file(&path).unwrap();
}

#[test]
fn filter_settings_refuse_an_s3_source_outside_allowed_buckets() {
    let path = temp_path("filter-allowed-buckets.yaml");
    std::fs::write(
        &path,
        b"source:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: dest\n",
    )
    .unwrap();

    let assert = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .args(["filter", "s3://other-bucket/logs/", "out/"])
        .args(["--rules", "/nonexistent-rules.yaml", "--settings"])
        .arg(&path)
        .assert()
        .failure();
    std::fs::remove_file(&path).unwrap();

    let stderr = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
    assert!(
        stderr.contains("\"other-bucket\" is not in source.allowed_buckets"),
        "{stderr}"
    );
}

#[cfg(unix)]
#[test]
fn filter_gives_a_new_local_file_the_permissions_of_its_source() {
    use std::os::unix::fs::PermissionsExt;

    let rules = drop_decrypt_rules("mode-rules");
    for mode in ["buffer", "stream"] {
        let settings = write_settings(
            "mode-settings",
            &format!(
                "rules: {{ uri: file:///unused.yaml }}\nsource: {{ allowed_buckets: [source-bucket] }}\n\
                 destination: {{ bucket: unused }}\nprocessing: {{ mode: {mode} }}\n"
            ),
        );
        let src = temp_path("mode-src");
        let dst = temp_path("mode-dst");
        std::fs::create_dir_all(&src).unwrap();
        let sources = [
            ("a.json.gz", 0o600, r#"{"Records":[{"eventName":"A"}]}"#),
            ("b.json.gz", 0o644, r#"{"Records":[{"eventName":"A"}]}"#),
            ("copied.json.gz", 0o600, r#"{"other":1}"#),
        ];
        for (name, bits, body) in sources {
            let path = src.join(name);
            std::fs::write(&path, gzip_bytes(body.as_bytes())).unwrap();
            std::fs::set_permissions(&path, PermissionsExt::from_mode(bits)).unwrap();
        }
        let filter = |from: &Path, to: &Path| {
            Command::cargo_bin("cloudtrail-rs")
                .unwrap()
                .arg("filter")
                .args([from, to])
                .arg("--rules")
                .arg(&rules)
                .arg("--settings")
                .arg(&settings)
                .assert()
                .success();
        };
        let bits = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

        filter(&src, &dst);
        let single = dst.join("single.json.gz");
        filter(&src.join("a.json.gz"), &single);

        // A file created here with 0644 has the umask this test runs under.
        let reference = dst.join("reference");
        std::fs::write(&reference, b"").unwrap();
        for (name, source_bits, _) in sources {
            let expected = source_bits & (bits(&reference) | 0o600);
            assert_eq!(bits(&dst.join(name)), expected, "{mode} {name}");
        }
        assert_eq!(bits(&single), 0o600, "{mode} single file");

        std::fs::remove_dir_all(&src).unwrap();
        std::fs::remove_dir_all(&dst).unwrap();
        std::fs::remove_file(&settings).unwrap();
    }
    std::fs::remove_file(&rules).unwrap();
}

#[cfg(unix)]
#[test]
fn filter_output_escapes_control_characters_in_object_names() {
    let src = temp_path("control-src");
    let dst = temp_path("control-dst");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("ok\u{1b}[2J.json.gz"),
        gzip_bytes(br#"{"Records":[{"eventName":"A"}]}"#),
    )
    .unwrap();
    std::fs::write(src.join("bad\u{1b}[2J.json.gz"), b"not gzip").unwrap();

    let output = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&src)
        .arg(&dst)
        .arg("--rules")
        .arg(drop_decrypt_rules("control"))
        .output()
        .unwrap();
    std::fs::remove_dir_all(&src).ok();
    std::fs::remove_dir_all(&dst).ok();

    let all = [output.stdout, output.stderr].concat();
    let text = String::from_utf8_lossy(&all);
    assert!(output.status.success(), "{text}");
    assert!(!all.contains(&0x1b), "{text:?}");
    assert!(text.contains(r"ok\u{1b}[2J.json.gz"), "{text}");
    assert!(
        text.contains(r"bad\u{1b}[2J.json.gz did not parse"),
        "{text}"
    );
}

/// An S3 endpoint that lists one object and cuts its body short.
fn s3_endpoint_truncating_bodies() -> String {
    use std::io::Read;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let mut conn = conn.unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 4096];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                match conn.read(&mut chunk) {
                    Ok(n) if n > 0 => request.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            let (length, body) = if String::from_utf8_lossy(&request).contains("list-type=2") {
                let xml = "<ListBucketResult><IsTruncated>false</IsTruncated><Contents>\
                           <Key>p/a.json.gz</Key><Size>500</Size></Contents></ListBucketResult>";
                (xml.len(), xml.as_bytes().to_vec())
            } else {
                (500, gzip_stored(&[b' '; 100]))
            };
            let head =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n");
            let _ = conn.write_all(&[head.as_bytes(), &body].concat());
        }
    });
    endpoint
}

#[test]
fn filter_names_the_cause_of_a_failed_s3_read_in_every_mode() {
    let endpoint = s3_endpoint_truncating_bodies();
    for mode in ["buffer", "stream"] {
        let settings = write_settings(
            "s3-read-cause",
            &format!(
                "rules: {{ uri: file:///unused.yaml }}\nsource: {{ allowed_buckets: [source-bucket] }}\n\
                 destination: {{ bucket: unused }}\nprocessing: {{ mode: {mode} }}\n"
            ),
        );
        let out_dir = temp_path("s3-read-cause-out");
        let output = Command::cargo_bin("cloudtrail-rs")
            .unwrap()
            .env("AWS_ENDPOINT_URL", &endpoint)
            .env_remove("AWS_ENDPOINT_URL_S3")
            .env("AWS_ACCESS_KEY_ID", "x")
            .env("AWS_SECRET_ACCESS_KEY", "x")
            .env("AWS_REGION", "us-east-1")
            .env("AWS_EC2_METADATA_DISABLED", "true")
            .arg("filter")
            .arg("--rules")
            .arg(example_rules_path())
            .arg("--settings")
            .arg(&settings)
            .arg("s3://source-bucket/p/")
            .arg(&out_dir)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{mode}: {stderr}");
        assert!(stderr.contains("streaming error: "), "{mode}: {stderr}");
        let _ = std::fs::remove_file(&settings);
        let _ = std::fs::remove_dir_all(&out_dir);
    }
}

const UNREADABLE_RECORD: &[u8] =
    br#"{"Records":[{"eventName":"Decrypt"},{"eventName":"ConsoleLogin","x":"\uD800"}]}"#;

#[test]
fn test_command_keeps_a_record_it_cannot_parse_as_filter_does() {
    let rules_path = drop_decrypt_rules("test-surrogate-rules");
    let sample_path = temp_path("test-surrogate.json.gz");
    std::fs::write(&sample_path, gzip_bytes(UNREADABLE_RECORD)).unwrap();

    let output = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("test")
        .arg(&rules_path)
        .arg(&sample_path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{output:?}");
    assert!(stdout.contains("DROP  record 1"), "{stdout}");
    assert!(stdout.contains("KEEP  record 2 (unparsable"), "{stdout}");
    assert!(stdout.contains("2 records, 1 kept"), "{stdout}");

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_file(&sample_path).unwrap();
}

#[test]
fn test_command_refuses_a_sample_that_filter_does_not_recognize() {
    let rules_path = drop_decrypt_rules("test-shape-rules");
    let sample_path = temp_path("test-shape.json.gz");
    for body in [
        &br#"[[{"eventName":"Decrypt"}]]"#[..],
        br#"{"Records":[],"Records":[]}"#,
        br#"{"Records":{}}"#,
        br#"{"records":[]}"#,
        br#"{"Records":[]} x"#,
        br#"{"Records":[{"eventName":"Decrypt"},"#,
    ] {
        std::fs::write(&sample_path, gzip_bytes(body)).unwrap();
        let output = Command::cargo_bin("cloudtrail-rs")
            .unwrap()
            .arg("test")
            .arg(&rules_path)
            .arg(&sample_path)
            .output()
            .unwrap();
        let body = String::from_utf8_lossy(body);
        assert!(!output.status.success(), "{body}");
        assert!(output.stdout.is_empty(), "{body}");
    }

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_file(&sample_path).unwrap();
}

#[test]
fn filter_reports_records_it_could_not_parse() {
    let rules_path = drop_decrypt_rules("filter-surrogate-rules");
    let input_path = temp_path("filter-surrogate.json.gz");
    let output_path = temp_path("filter-surrogate-out.json.gz");
    for (body, warns) in [
        (UNREADABLE_RECORD, true),
        (br#"{"Records":[{"eventName":"ConsoleLogin"}]}"#, false),
    ] {
        std::fs::write(&input_path, gzip_bytes(body)).unwrap();
        let output = Command::cargo_bin("cloudtrail-rs")
            .unwrap()
            .arg("filter")
            .arg(&input_path)
            .arg(&output_path)
            .arg("--rules")
            .arg(&rules_path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert_eq!(
            stderr.contains("warning: 1 record(s) could not be parsed"),
            warns,
            "{stderr}"
        );
    }

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_file(&input_path).unwrap();
    std::fs::remove_file(&output_path).unwrap();
}

/// Accepts `CreateMultipartUpload` and answers 403 to every other request.
fn s3_that_denies_parts_and_aborts() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let mut conn = conn.unwrap();
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if conn.read(&mut byte).unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                let (status, body) = if head.starts_with(b"POST") {
                    (
                        "200 OK",
                        "<InitiateMultipartUploadResult><UploadId>UPID-42</UploadId></InitiateMultipartUploadResult>",
                    )
                } else {
                    (
                        "403 Forbidden",
                        "<Error><Code>AccessDenied</Code><Message>no</Message></Error>",
                    )
                };
                let _ = write!(
                    conn,
                    "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = std::io::copy(&mut conn, &mut std::io::sink());
            });
        }
    });
    endpoint
}

#[test]
fn filter_shows_a_multipart_upload_it_could_not_abort() {
    let rules_path = drop_decrypt_rules("filter-abort-rules");
    let settings_path = write_settings(
        "filter-abort.yaml",
        "version: 1\nsource:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: file:///unused.yaml\ndestination:\n  bucket: unused-by-the-cli\nprocessing:\n  mode: stream\n  multipart_part_bytes: 5242880\n",
    );
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let records: Vec<String> = (0..900)
        .map(|_| {
            let noise: String = (0..1_000)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    format!("{x:016x}")
                })
                .collect();
            format!(r#"{{"eventName":"ConsoleLogin","x":"{noise}"}}"#)
        })
        .collect();
    let input_path = temp_path("filter-abort.json.gz");
    let body = format!(r#"{{"Records":[{}]}}"#, records.join(","));
    std::fs::write(&input_path, gzip_stored(body.as_bytes())).unwrap();

    let output = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("filter")
        .arg(&input_path)
        .arg("s3://dest-bucket/out.json.gz")
        .arg("--rules")
        .arg(&rules_path)
        .arg("--settings")
        .arg(&settings_path)
        .env("AWS_ENDPOINT_URL", s3_that_denies_parts_and_aborts())
        .env_remove("AWS_ENDPOINT_URL_S3")
        .env("AWS_ACCESS_KEY_ID", "test")
        .env("AWS_SECRET_ACCESS_KEY", "test")
        .env("AWS_REGION", "us-east-1")
        .env("AWS_CONFIG_FILE", "/dev/null")
        .env("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
        .env_remove("AWS_PROFILE")
        .env_remove("AWS_SESSION_TOKEN")
        .env("RUST_LOG", "off")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("failed to abort multipart upload"),
        "{stderr}"
    );
    assert!(stderr.contains("UPID-42"), "{stderr}");

    std::fs::remove_file(&rules_path).unwrap();
    std::fs::remove_file(&settings_path).unwrap();
    std::fs::remove_file(&input_path).unwrap();
}

/// Answers every request with a one-rule document, in the shape S3 and SSM each expect.
fn rules_endpoint() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let mut conn = conn.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && conn.read(&mut byte).unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            let length = String::from_utf8_lossy(&head)
                .to_ascii_lowercase()
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .map_or(0, |n| n.parse().unwrap());
            std::io::copy(&mut (&conn).take(length), &mut std::io::sink()).unwrap();
            let rules = r#"{"version":"1.0.0","rules":[{"name":"r","matches":[{"field_name":"eventName","regex":"^Decrypt$"}]}]}"#;
            let body = if head.starts_with(b"POST") {
                serde_json::json!({"Parameter": {"Name": "/ct/rules", "Value": rules, "Version": 1}})
                    .to_string()
            } else {
                rules.to_string()
            };
            let body_sent = if head.starts_with(b"HEAD") { "" } else { &body };
            let refused = String::from_utf8_lossy(&head)
                .to_ascii_lowercase()
                .lines()
                .filter_map(|line| line.strip_prefix("x-amz-expected-bucket-owner: "))
                .any(|owner| owner != RULES_BUCKET_OWNER);
            if refused {
                let _ = write!(
                    conn,
                    "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                continue;
            }
            let _ = write!(
                conn,
                "HTTP/1.1 200 OK\r\nETag: \"1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_sent}",
                body.len()
            );
        }
    });
    endpoint
}

const RULES_BUCKET_OWNER: &str = "111122223333";

#[test]
fn validate_and_test_refuse_rules_from_another_accounts_bucket() {
    let endpoint = rules_endpoint();
    let sample_path = temp_path("owner-sample.json.gz");
    std::fs::write(&sample_path, gzip_bytes(MIXED)).unwrap();
    let sample = sample_path.to_str().unwrap();
    let run = |args: &[&str], owner: Option<&str>| {
        let mut command = Command::cargo_bin("cloudtrail-rs").unwrap();
        command.args(args);
        if let Some(owner) = owner {
            command.args(["--expected-bucket-owner", owner]);
        }
        command
            .env_clear()
            .env("HOME", "/nonexistent")
            .env("AWS_CONFIG_FILE", "/dev/null")
            .env("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
            .env("AWS_REGION", "us-east-1")
            .env("AWS_ENDPOINT_URL", &endpoint)
            .env("AWS_ACCESS_KEY_ID", "x")
            .env("AWS_SECRET_ACCESS_KEY", "x")
            .output()
            .unwrap()
    };
    let s3 = "s3://rules-bucket/rules.json";
    for args in [&["validate", s3][..], &["test", s3, sample]] {
        for owner in [None, Some(RULES_BUCKET_OWNER)] {
            let output = run(args, owner);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{args:?} {owner:?}: {stderr}");
        }
        let output = run(args, Some("999999999999"));
        assert!(!output.status.success(), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
    std::fs::remove_file(&sample_path).unwrap();
}

#[test]
fn filter_checks_the_rules_bucket_owner_in_settings() {
    let endpoint = rules_endpoint();
    let input_path = temp_path("filter-owner-input.json.gz");
    std::fs::write(&input_path, gzip_bytes(MIXED)).unwrap();
    for (owner, accepted) in [(RULES_BUCKET_OWNER, true), ("999999999999", false)] {
        let settings_path = write_settings(
            &format!("filter-owner-{owner}.yaml"),
            &format!(
                "version: 1\nsource:\n  allowed_buckets: [trail-bucket]\nrules:\n  uri: s3://rules-bucket/rules.json\n  expected_bucket_owner: \"{owner}\"\ndestination:\n  bucket: unused-by-the-cli\n"
            ),
        );
        let output_path = temp_path(&format!("filter-owner-{owner}-output.json.gz"));
        let output = Command::cargo_bin("cloudtrail-rs")
            .unwrap()
            .arg("filter")
            .args([&input_path, &output_path])
            .args(["--rules", "s3://rules-bucket/rules.json", "--settings"])
            .arg(&settings_path)
            .env_clear()
            .env("HOME", "/nonexistent")
            .env("AWS_CONFIG_FILE", "/dev/null")
            .env("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
            .env("AWS_REGION", "us-east-1")
            .env("AWS_ENDPOINT_URL", &endpoint)
            .env("AWS_ACCESS_KEY_ID", "x")
            .env("AWS_SECRET_ACCESS_KEY", "x")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), accepted, "{owner}: {stderr}");
        assert_eq!(output_path.exists(), accepted, "{owner}: {stderr}");
        let _ = std::fs::remove_file(&output_path);
        std::fs::remove_file(&settings_path).unwrap();
    }
    std::fs::remove_file(&input_path).unwrap();
}

#[test]
fn expected_bucket_owner_is_refused_where_it_cannot_be_checked() {
    for (uri, owner, reason) in [
        ("rules.yaml", RULES_BUCKET_OWNER, "only to s3:// rules"),
        (
            "file:///rules.yaml",
            RULES_BUCKET_OWNER,
            "only to s3:// rules",
        ),
        ("ssm:///ct/rules", RULES_BUCKET_OWNER, "only to s3:// rules"),
        ("s3://b/k", "1234", "not a 12-digit"),
        ("s3://b/k", "", "not a 12-digit"),
    ] {
        for args in [&["validate", uri][..], &["test", uri, "sample.json.gz"]] {
            let output = Command::cargo_bin("cloudtrail-rs")
                .unwrap()
                .args(args)
                .args(["--expected-bucket-owner", owner])
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{args:?} {owner:?}");
            assert!(stderr.contains(reason), "{args:?} {owner:?}: {stderr}");
        }
    }
}

#[test]
fn unsigned_rules_load_without_credentials() {
    let output = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .args(["validate", "s3://public-bucket/rules.json"])
        .env_clear()
        .env("HOME", "/nonexistent")
        .env("AWS_CONFIG_FILE", "/dev/null")
        .env("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
        .env("AWS_REGION", "us-east-1")
        .env("AWS_ENDPOINT_URL", rules_endpoint())
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .env("AWS_AUTH_SCHEME_PREFERENCE", "noAuth")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
}

#[cfg(unix)]
#[test]
fn remote_rules_load_when_credentials_take_longer_than_a_request_may() {
    use std::os::unix::fs::PermissionsExt;

    let endpoint = rules_endpoint();
    let runs = ["s3://rules-bucket/rules.json", "ssm:///ct/rules"].map(|uri| {
        let endpoint = endpoint.clone();
        std::thread::spawn(move || {
            let dir = temp_path("slow-credentials");
            std::fs::create_dir(&dir).unwrap();
            let (helper, starts, config) =
                (dir.join("helper"), dir.join("starts"), dir.join("config"));
            std::fs::write(
                &helper,
                format!(
                    "#!/bin/sh\necho x >> '{}'\nsleep 4\n\
                     echo '{{\"Version\":1,\"AccessKeyId\":\"x\",\"SecretAccessKey\":\"x\"}}'\n",
                    starts.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&helper, PermissionsExt::from_mode(0o700)).unwrap();
            std::fs::write(
                &config,
                format!("[default]\ncredential_process = {}\n", helper.display()),
            )
            .unwrap();
            let output = Command::cargo_bin("cloudtrail-rs")
                .unwrap()
                .args(["validate", uri])
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", "/nonexistent")
                .env("AWS_CONFIG_FILE", &config)
                .env("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
                .env("AWS_REGION", "us-east-1")
                .env("AWS_ENDPOINT_URL", endpoint)
                .env("AWS_EC2_METADATA_DISABLED", "true")
                .output()
                .unwrap();
            let starts = std::fs::read_to_string(&starts).unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
            (uri, output, starts)
        })
    });
    for run in runs {
        let (uri, output, starts) = run.join().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{uri}: {stderr}");
        assert_eq!(starts, "x\n", "{uri}: helper starts");
    }
}

#[test]
fn sso_and_credential_process_profiles_are_supported() {
    for (profile, reason) in [
        (
            "credential_process = /nonexistent/helper",
            "/nonexistent/helper",
        ),
        (
            "sso_start_url = http://127.0.0.1:9/start\nsso_region = us-east-1\n\
             sso_account_id = 123456789012\nsso_role_name = reader",
            "sso/cache",
        ),
        (
            "login_session = arn:aws:iam::123456789012:user/reader",
            "login/cache",
        ),
    ] {
        let config = temp_path("aws-config");
        std::fs::write(&config, format!("[default]\n{profile}\n")).unwrap();
        let output = Command::cargo_bin("cloudtrail-rs")
            .unwrap()
            .args(["validate", "s3://rules-bucket/rules.yaml"])
            .env_clear()
            .env("HOME", "/nonexistent")
            .env("AWS_CONFIG_FILE", &config)
            .env("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
            .env("AWS_REGION", "us-east-1")
            .env("AWS_ENDPOINT_URL", "http://127.0.0.1:9")
            .env("AWS_EC2_METADATA_DISABLED", "true")
            .output()
            .unwrap();
        std::fs::remove_file(&config).unwrap();

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{stderr}");
        assert!(!stderr.contains("cargo feature"), "{stderr}");
        assert!(stderr.contains(reason), "{stderr}");
    }
}

fn filter_command(source: &Path, dest: &Path, rules: &Path) -> Command {
    let mut command = Command::cargo_bin("cloudtrail-rs").unwrap();
    command
        .arg("filter")
        .args([source, dest])
        .arg("--rules")
        .arg(rules);
    command
}

fn settings_with(label: &str, extra: &str) -> PathBuf {
    write_settings(
        label,
        &format!(
            "source:\n  allowed_buckets: [source-bucket]\nrules:\n  uri: file:///unused.yaml\n\
             destination:\n  bucket: unused\n{extra}"
        ),
    )
}

/// An S3 endpoint that lists `keys`, serves `MIXED` for each and records the head of every object request.
fn s3_recording_requests(keys: &[&str]) -> (String, Arc<Mutex<Vec<String>>>) {
    let contents: String = keys
        .iter()
        .map(|key| format!("<Contents><Key>{key}</Key><Size>90</Size></Contents>"))
        .collect();
    let list =
        format!("<ListBucketResult><IsTruncated>false</IsTruncated>{contents}</ListBucketResult>");
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&requests);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let mut conn = conn.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && conn.read(&mut byte).unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .map_or(0, |n| n.parse().unwrap());
            std::io::copy(&mut (&conn).take(length), &mut std::io::sink()).unwrap();
            let body = if head.starts_with("put ") {
                recorded.lock().unwrap().push(head);
                Vec::new()
            } else if head.contains("list-type=2") {
                list.clone().into_bytes()
            } else {
                recorded.lock().unwrap().push(head);
                gzip_bytes(MIXED)
            };
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = conn.write_all(&[reply.as_bytes(), &body].concat());
        }
    });
    (endpoint, requests)
}

fn with_method(requests: &Mutex<Vec<String>>, method: &str) -> Vec<String> {
    let requests = requests.lock().unwrap();
    let matching = requests.iter().filter(|head| head.starts_with(method));
    matching.cloned().collect()
}

fn filter_s3(source: &str, dest: &str, rules: &Path, endpoint: &str) -> std::process::Output {
    filter_s3_command(source, dest, rules, endpoint)
        .output()
        .unwrap()
}

fn filter_s3_command(source: &str, dest: &str, rules: &Path, endpoint: &str) -> Command {
    let mut command = filter_command(Path::new(source), Path::new(dest), rules);
    command
        .env("AWS_ENDPOINT_URL", endpoint)
        .env_remove("AWS_ENDPOINT_URL_S3")
        .env("AWS_ACCESS_KEY_ID", "test")
        .env("AWS_SECRET_ACCESS_KEY", "test")
        .env("AWS_REGION", "us-east-1")
        .env("AWS_CONFIG_FILE", "/dev/null")
        .env("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
        .env_remove("AWS_PROFILE")
        .env_remove("AWS_SESSION_TOKEN");
    command
}

#[test]
fn filter_downloads_a_large_s3_object_once() {
    let rules = drop_decrypt_rules("s3-large-rules");
    let settings = settings_with(
        "s3-large-settings",
        "processing:\n  stream_threshold_bytes: 20\n  max_object_bytes: 30\n",
    );
    let (endpoint, requests) = s3_recording_requests(&["logs/a.json.gz"]);
    let output = filter_s3_command(
        "s3://source-bucket/logs/",
        "s3://dst/out/",
        &rules,
        &endpoint,
    )
    .arg("--settings")
    .arg(&settings)
    .output()
    .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(with_method(&requests, "get ").len(), 1);
    assert_eq!(with_method(&requests, "put ").len(), 1);
    std::fs::remove_file(&rules).unwrap();
    std::fs::remove_file(&settings).unwrap();
}

#[test]
fn filter_s3_to_s3_writes_only_in_scope_objects_under_the_destination_prefix() {
    let rules = drop_decrypt_rules("s3-batch-rules");
    let (endpoint, requests) = s3_recording_requests(&["logs/sub/a.json.gz", "logs/notes.txt"]);
    let output = filter_s3("s3://src/logs/", "s3://dst/out/", &rules, &endpoint);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");

    let puts = with_method(&requests, "put ");
    assert_eq!(puts.len(), 1, "{puts:?}");
    assert!(
        puts[0].starts_with("put /dst/out/sub/a.json.gz?")
            || puts[0].starts_with("put /dst/out/sub/a.json.gz "),
        "{}",
        puts[0]
    );
    assert!(
        puts[0].contains("\r\ncontent-encoding: gzip\r\n"),
        "{}",
        puts[0]
    );
    std::fs::remove_file(&rules).unwrap();
}

#[test]
fn filter_s3_refuses_to_write_over_its_source_objects() {
    let rules = drop_decrypt_rules("s3-overlap-rules");
    let (endpoint, requests) = s3_recording_requests(&["logs/a.json.gz"]);
    let output = filter_s3("s3://src/logs/", "s3://src/logs/", &rules, &endpoint);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("over a source object"), "{stderr}");
    assert!(with_method(&requests, "put ").is_empty());
    std::fs::remove_file(&rules).unwrap();
}

#[test]
fn filter_on_unrecognized_object_error_fails_the_object_in_every_mode() {
    let rules = drop_decrypt_rules("unrecognized-error-rules");
    let input = temp_path("unrecognized-error.json.gz");
    std::fs::write(&input, gzip_bytes(br#"{"other":1}"#)).unwrap();
    for mode in ["buffer", "stream"] {
        let settings = settings_with(
            "unrecognized-error-settings",
            &format!("processing:\n  mode: {mode}\nbehavior:\n  on_unrecognized_object: error\n"),
        );
        let out = temp_path("unrecognized-error-out.json.gz");
        let output = filter_command(&input, &out, &rules)
            .arg("--settings")
            .arg(&settings)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{mode}: {stderr}");
        assert!(stderr.contains("no Records array"), "{mode}: {stderr}");
        assert!(!out.exists(), "{mode}");
        std::fs::remove_file(&settings).unwrap();
    }
    std::fs::remove_file(&rules).unwrap();
    std::fs::remove_file(&input).unwrap();
}

#[test]
fn filter_dry_run_accepts_an_overlapping_destination_and_an_unparsable_object() {
    let rules = drop_decrypt_rules("dry-overlap-rules");
    let dir = temp_path("dry-overlap");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.json.gz"), gzip_bytes(MIXED)).unwrap();
    std::fs::write(dir.join("bad.json.gz"), b"not gzip").unwrap();
    for mode in ["buffer", "stream"] {
        let settings = settings_with(
            "dry-overlap-settings",
            &format!("processing:\n  mode: {mode}\nbehavior:\n  dry_run: true\n"),
        );
        let output = filter_command(&dir, &dir, &rules)
            .arg("--settings")
            .arg(&settings)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{mode}: {stderr}");
        assert!(stderr.contains("bad.json.gz did not parse"), "{stderr}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("2 object(s) evaluated (0 unrecognized, 1 unparsable, 0 failed)"),
            "{mode}: {stdout}"
        );
        assert_eq!(
            std::fs::read(dir.join("a.json.gz")).unwrap(),
            gzip_bytes(MIXED)
        );
        assert_eq!(std::fs::read(dir.join("bad.json.gz")).unwrap(), b"not gzip");
        std::fs::remove_file(&settings).unwrap();
    }
    std::fs::remove_file(&rules).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn filter_auto_mode_streams_only_above_the_threshold() {
    let rules = drop_decrypt_rules("auto-threshold-rules");
    let settings = settings_with(
        "auto-threshold-settings",
        "processing:\n  mode: auto\n  stream_threshold_bytes: 1024\n  max_object_bytes: 1024\n\
         behavior:\n  on_object_too_large: error\n",
    );
    let body = format!(
        r#"{{"Records":[{{"eventName":"ConsoleLogin","x":"{}"}}]}}"#,
        "a".repeat(4096)
    );
    let input = temp_path("auto-threshold.json.gz");
    let out = temp_path("auto-threshold-out.json.gz");
    for (object, streams) in [
        (gzip_bytes(body.as_bytes()), false),
        (gzip_stored(body.as_bytes()), true),
    ] {
        assert_eq!(object.len() > 1024, streams);
        std::fs::write(&input, object).unwrap();
        let output = filter_command(&input, &out, &rules)
            .arg("--settings")
            .arg(&settings)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), streams, "{stderr}");
        assert_eq!(out.exists(), streams);
    }
    for path in [&rules, &settings, &input, &out] {
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn filter_leaves_no_partial_file_when_the_final_rename_fails() {
    let rules = drop_decrypt_rules("rename-fails-rules");
    let input = temp_path("rename-fails.json.gz");
    std::fs::write(&input, gzip_bytes(MIXED)).unwrap();
    let parent = temp_path("rename-fails-out");
    let out = parent.join("a.json.gz");
    std::fs::create_dir_all(&out).unwrap();
    let output = filter_command(&input, &out, &rules).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("rename into"), "{stderr}");
    assert_eq!(std::fs::read_dir(&parent).unwrap().count(), 1);
    std::fs::remove_file(&rules).unwrap();
    std::fs::remove_file(&input).unwrap();
    std::fs::remove_dir_all(&parent).unwrap();
}

#[cfg(unix)]
#[test]
fn filter_lists_a_broken_symlink_as_failed() {
    let rules = drop_decrypt_rules("broken-link-rules");
    let src = temp_path("broken-link-src");
    let dst = temp_path("broken-link-dst");
    std::fs::create_dir_all(&src).unwrap();
    std::os::unix::fs::symlink("missing", src.join("a.json.gz")).unwrap();
    std::fs::write(src.join("b.json.gz"), gzip_bytes(MIXED)).unwrap();
    let output = filter_command(&src, &dst, &rules).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("a.json.gz -> FAILED"), "{stderr}");
    assert!(dst.join("b.json.gz").exists());
    std::fs::remove_file(&rules).unwrap();
    std::fs::remove_dir_all(&src).unwrap();
    std::fs::remove_dir_all(&dst).unwrap();
}

#[cfg(unix)]
#[test]
fn filter_stops_before_writing_when_a_subdirectory_cannot_be_listed() {
    use std::os::unix::fs::PermissionsExt;

    let rules = drop_decrypt_rules("unreadable-rules");
    let src = temp_path("unreadable-src");
    let dst = temp_path("unreadable-dst");
    let sub = src.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(src.join("a.json.gz"), gzip_bytes(MIXED)).unwrap();
    std::fs::set_permissions(&sub, PermissionsExt::from_mode(0o000)).unwrap();
    let runs_as_root = std::fs::read_dir(&sub).is_ok();
    let output = filter_command(&src, &dst, &rules).output().unwrap();
    std::fs::set_permissions(&sub, PermissionsExt::from_mode(0o700)).unwrap();
    if !runs_as_root {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{stderr}");
        assert!(stderr.contains("failed to read dir"), "{stderr}");
        assert!(!dst.exists());
    }
    std::fs::remove_file(&rules).unwrap();
    std::fs::remove_dir_all(&src).unwrap();
    let _ = std::fs::remove_dir_all(&dst);
}

#[test]
fn test_command_escapes_control_characters_in_rule_names() {
    let rules = temp_path("test-cmd-escape-rules.yaml");
    std::fs::write(
        &rules,
        "version: 2.0.0\nrules:\n  - name: \"a\\e[2K\\nKEEP  record 99\"\n    matches:\n      - field: eventName\n        equals: Decrypt\n",
    )
    .unwrap();
    let sample = temp_path("test-cmd-escape.json.gz");
    std::fs::write(
        &sample,
        gzip_bytes(br#"{"Records":[{"eventName":"Decrypt"}]}"#),
    )
    .unwrap();
    let output = Command::cargo_bin("cloudtrail-rs")
        .unwrap()
        .arg("test")
        .args([&rules, &sample])
        .output()
        .unwrap();
    std::fs::remove_file(&rules).unwrap();
    std::fs::remove_file(&sample).unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{output:?}");
    assert!(stdout.contains("DROP  record 1"), "{stdout:?}");
    assert!(!stdout.contains('\u{1b}'), "{stdout:?}");
    assert!(!stdout.contains("\nKEEP"), "{stdout:?}");
}

#[test]
fn validate_warns_only_about_local_rules_too_large_for_s3() {
    const LIMIT: usize = 4 << 20;
    for (size, warns) in [(LIMIT, false), (LIMIT + 1, true)] {
        let path = drop_decrypt_rules("validate-size");
        let mut rules = std::fs::read(&path).unwrap();
        rules.extend_from_slice(b"\n#");
        rules.resize(size, b'x');
        std::fs::write(&path, &rules).unwrap();
        let output = Command::cargo_bin("cloudtrail-rs")
            .unwrap()
            .arg("validate")
            .arg(&path)
            .output()
            .unwrap();
        std::fs::remove_file(&path).unwrap();

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert_eq!(
            stderr.contains("refuses to load"),
            warns,
            "{size}: {stderr}"
        );
    }
}

/// An S3 endpoint with `keys` objects of a claimed `size`. A GET is answered once `gate`
/// of them have been open together; the counter is the most that ever were.
fn s3_counting_open_gets(keys: usize, size: u64, gate: usize) -> (String, Arc<AtomicUsize>) {
    let contents: String = (0..keys)
        .map(|n| format!("<Contents><Key>logs/{n:02}.json.gz</Key><Size>{size}</Size></Contents>"))
        .collect();
    let list =
        format!("<ListBucketResult><IsTruncated>false</IsTruncated>{contents}</ListBucketResult>");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let peak = Arc::new(AtomicUsize::new(0));
    let (most, open) = (Arc::clone(&peak), Arc::new(AtomicUsize::new(0)));
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let mut conn = conn.unwrap();
            let (list, most, open) = (list.clone(), Arc::clone(&most), Arc::clone(&open));
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && conn.read(&mut byte).unwrap_or(0) == 1 {
                    head.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
                let body = if head.contains("list-type=2") {
                    list.into_bytes()
                } else {
                    let now = open.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(now, Ordering::SeqCst);
                    let start = std::time::Instant::now();
                    while most.load(Ordering::SeqCst) < gate && start.elapsed().as_secs() < 10 {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    open.fetch_sub(1, Ordering::SeqCst);
                    gzip_bytes(MIXED)
                };
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = conn.write_all(&[reply.as_bytes(), &body].concat());
            });
        }
    });
    (endpoint, peak)
}

fn open_gets_while_filtering(size: u64, gate: usize, args: &[&str]) -> usize {
    let rules = drop_decrypt_rules("overlap-rules");
    let out = temp_path("overlap-out");
    let settings = settings_with("overlap-settings", "processing:\n  mode: buffer\n");
    let (endpoint, peak) = s3_counting_open_gets(20, size, gate);
    let output = filter_s3_command(
        "s3://source-bucket/logs/",
        out.to_str().unwrap(),
        &rules,
        &endpoint,
    )
    .arg("--settings")
    .arg(&settings)
    .args(args)
    .output()
    .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 20);
    std::fs::remove_dir_all(&out).unwrap();
    std::fs::remove_file(&rules).unwrap();
    std::fs::remove_file(&settings).unwrap();
    peak.load(Ordering::SeqCst)
}

#[test]
fn filter_processes_as_many_objects_at_once_as_concurrency_allows() {
    assert_eq!(open_gets_while_filtering(90, 16, &[]), 16);
    assert_eq!(open_gets_while_filtering(90, 3, &["--concurrency", "3"]), 3);
    assert_eq!(open_gets_while_filtering(90, 1, &["--concurrency", "1"]), 1);
}

#[test]
fn filter_waits_for_memory_before_it_downloads_a_large_object() {
    let budget = ["--max-memory-mib", "64"];
    let mib = 1024 * 1024;
    assert_eq!(open_gets_while_filtering(5 * mib / 2, 2, &budget), 2);
    assert_eq!(open_gets_while_filtering(8 * mib, 1, &budget), 1);
    assert_eq!(open_gets_while_filtering(8 * 1024 * mib, 1, &budget), 1);
}

#[test]
fn filter_gives_the_same_result_at_any_concurrency() {
    let rules = drop_decrypt_rules("same-result-rules");
    let source = temp_path("same-result-in");
    std::fs::create_dir_all(source.join("sub")).unwrap();
    let decrypt = br#"{"Records":[{"eventName":"Decrypt"}]}"#;
    for n in 0..40 {
        let body = match n % 5 {
            0 => gzip_bytes(decrypt),
            1 => gzip_bytes(br#"{"other":1}"#),
            2 => b"not gzip".to_vec(),
            // A last member far smaller than the body: its size hint is too low.
            3 => {
                let (head, tail) = MIXED.split_at(MIXED.len() - 1);
                [gzip_bytes(head), gzip_bytes(tail)].concat()
            }
            _ => gzip_bytes(MIXED),
        };
        std::fs::write(source.join(format!("sub/{n:02}.json.gz")), body).unwrap();
    }
    let settings = settings_with(
        "same-result-settings",
        "behavior:\n  on_parse_error: error\n",
    );
    let out = temp_path("same-result-out");
    let run = |concurrency: &str| {
        let output = filter_command(&source, &out, &rules)
            .args(["--concurrency", concurrency, "--settings"])
            .arg(&settings)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let mut files: Vec<_> = std::fs::read_dir(out.join("sub"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .map(|path| (path.clone(), std::fs::read(path).unwrap()))
            .collect();
        files.sort();
        std::fs::remove_dir_all(&out).unwrap();
        (output.stdout, output.stderr, files)
    };
    let one = run("1");
    let summary = "processed 40 object(s): 16 written, 8 fully dropped, 8 copied verbatim, \
                   0 skipped, 8 failed";
    let stdout = String::from_utf8_lossy(&one.0);
    assert!(stdout.contains(summary), "{stdout}");
    assert_eq!(one.2.len(), 24);
    assert_eq!(kept_event_names(&one.2[1].1), kept_event_names(&one.2[2].1));
    assert!(one == run("16"));
    std::fs::remove_dir_all(&source).unwrap();
    std::fs::remove_file(&rules).unwrap();
    std::fs::remove_file(&settings).unwrap();
}

#[test]
fn filter_s3_overlap_is_refused_for_every_key_and_only_in_the_same_bucket() {
    let rules = drop_decrypt_rules("s3-overlap-keys-rules");
    let keys = ["logs/z.json.gz", "logs/sub/z.json.gz", "logs/a.json.gz"];
    for (dest, puts) in [("s3://src/logs/sub/", 2), ("s3://other/logs/sub/", 3)] {
        let (endpoint, requests) = s3_recording_requests(&keys);
        let output = filter_s3("s3://src/logs/", dest, &rules, &endpoint);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), puts == 3, "{stderr}");
        let written = with_method(&requests, "put ");
        assert_eq!(written.len(), puts, "{written:?}");
        if puts == 2 {
            assert!(
                stderr.contains("  z.json.gz -> FAILED: refusing"),
                "{stderr}"
            );
            assert!(
                !written
                    .iter()
                    .any(|p| p.starts_with("put /src/logs/sub/z."))
            );
        }
    }
    std::fs::remove_file(&rules).unwrap();
}
