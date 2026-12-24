//! `CT_LOG_LEVEL` must reach the subscriber `main` installs.

use cloudtrail_rs_testkit::cold_start_stdout;

const BIN: &str = env!("CARGO_BIN_EXE_bootstrap-eventbridge");
const START_LINE: &str = "cloudtrail-rs starting";

fn stdout_at(level: &str) -> String {
    cold_start_stdout(
        BIN,
        &[
            ("CT_DEST_BUCKET", "dest"),
            ("CT_SOURCE_BUCKETS", "trail-bucket"),
            ("CT_RULES_URI", "file:///nonexistent.yaml"),
            ("CT_LOG_LEVEL", level),
            ("AWS_REGION", "us-east-1"),
        ],
    )
}

#[test]
fn log_level_filters_the_lambda_log() {
    for level in ["info", "debug"] {
        assert!(stdout_at(level).contains(START_LINE), "level {level}");
    }

    let out = stdout_at("error");
    assert!(!out.contains(START_LINE), "{out}");
    assert!(out.contains("initial rules load failed"), "{out}");
}

#[test]
fn dry_run_is_reported_at_warn_level() {
    let stdout = |dry_run| {
        cold_start_stdout(
            BIN,
            &[
                ("CT_DEST_BUCKET", "dest"),
                ("CT_SOURCE_BUCKETS", "trail-bucket"),
                ("CT_RULES_URI", "file:///nonexistent.yaml"),
                ("CT_LOG_LEVEL", "warn"),
                ("CT_DRY_RUN", dry_run),
                ("AWS_REGION", "us-east-1"),
            ],
        )
    };
    assert!(stdout("true").contains("dry_run is on"));
    assert!(!stdout("false").contains("dry_run is on"));
}

#[test]
fn several_source_buckets_without_the_bucket_in_the_key_are_reported() {
    let warned = |buckets, include| {
        cold_start_stdout(
            BIN,
            &[
                ("CT_DEST_BUCKET", "dest"),
                ("CT_SOURCE_BUCKETS", buckets),
                ("CT_DEST_INCLUDE_SOURCE_BUCKET", include),
                ("CT_RULES_URI", "file:///nonexistent.yaml"),
                ("CT_LOG_LEVEL", "warn"),
                ("AWS_REGION", "us-east-1"),
            ],
        )
        .contains("objects with the same key overwrite each other")
    };
    assert!(warned("trail-a,trail-b", "false"));
    assert!(!warned("trail-a,trail-b", "true"));
    assert!(!warned("trail-a", "false"));
}

#[test]
fn start_line_is_logged_even_when_settings_are_invalid() {
    assert!(cold_start_stdout(BIN, &[]).contains(START_LINE));
}

#[test]
fn controls_and_unknown_variables_are_logged() {
    let out = cold_start_stdout(
        BIN,
        &[
            ("CT_DEST_BUCKET", "archive-bucket"),
            ("CT_KEY_PREFIX", "filtered/"),
            ("CT_RULES_URI", "file:///nonexistent.yaml"),
            ("CT_SOURCE_BUCKETS", "trail-bucket"),
            ("CT_SOURCE_ALLOWED_BUCKETS", "typo"),
            ("AWS_REGION", "us-east-1"),
        ],
    );
    assert!(out.contains("effective controls"), "{out}");
    assert!(out.contains("trail-bucket"), "{out}");
    assert!(out.contains("archive-bucket"), "{out}");
    assert!(out.contains("filtered/"), "{out}");
    assert!(out.contains("CT_SOURCE_ALLOWED_BUCKETS"), "{out}");
}
