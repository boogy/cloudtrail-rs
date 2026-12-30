//! `main` must hand failures back to Lambda and count them.

use std::time::Duration;

use cloudtrail_rs_testkit::{FakeRuntimeApi, LambdaProcess, Outcome};
use serde_json::json;

const TIMEOUT: Duration = Duration::from_secs(60);

fn spawn(api: &FakeRuntimeApi) -> LambdaProcess {
    LambdaProcess::spawn(
        env!("CARGO_BIN_EXE_bootstrap-sqs"),
        &api.addr(),
        &[
            ("CT_DEST_BUCKET", "dest"),
            ("CT_SOURCE_BUCKETS", "trail-bucket"),
            ("CT_RULES_URI", "file:///nonexistent.yaml"),
            ("AWS_REGION", "us-east-1"),
        ],
    )
}

#[test]
fn failures_are_returned_to_sqs_and_counted() {
    let api = FakeRuntimeApi::start(&[
        json!({}),
        json!({ "Records": [{ "messageId": "m-1", "body": "not json" }] }),
    ]);
    let mut lambda = spawn(&api);

    let outcomes = lambda.wait_for_outcomes(&api, 2, TIMEOUT);
    assert!(
        matches!(outcomes[0], Outcome::Failure { .. }),
        "{outcomes:?}"
    );
    let response: serde_json::Value = serde_json::from_str(outcomes[1].body()).unwrap();
    assert_eq!(
        response,
        json!({ "batchItemFailures": [{ "itemIdentifier": "m-1" }] })
    );

    let metrics = lambda.wait_for_metrics(TIMEOUT);
    assert_eq!(metrics["DecodeErrors"], 1, "{metrics}");
    assert_eq!(metrics["ConfigLoadErrors"], 1, "{metrics}");
}
