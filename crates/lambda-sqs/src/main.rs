//! Composition root for the SQS-triggered Lambda (`decode-sqs`).
//!
//! Every port is constructed exactly once here, in `main`, before
//! `lambda_runtime::run`; the handler closure captures only an `Arc<Pipeline>`
//! clone and never constructs an adapter.
//!
//! Unlike the other three binaries the handler returns a
//! `{"batchItemFailures":[...]}` document built from
//! `BatchOutcome::failed_ack_ids`. **This requires `ReportBatchItemFailures` on
//! the event source mapping**; otherwise failed messages are silently deleted.
#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use aws_config::BehaviorVersion;
use aws_config::SdkConfig;
use cloudtrail_rs_aws::{S3ConfigSource, S3ObjectStore, SsmConfigSource, load_aws_config};
use cloudtrail_rs_core::config::{
    ConfigStore, ConfigUri, FileConfigSource, MetricsMode, Observability, RuleSet, Settings,
};
use cloudtrail_rs_core::decode::sqs::SqsEventDecoder;
use cloudtrail_rs_core::filter::Engine;
use cloudtrail_rs_core::metrics::{EmfMetricsSink, Metrics, NoopMetricsSink};
use cloudtrail_rs_core::pipeline::{BatchOutcome, Pipeline};
use cloudtrail_rs_core::ports::{ConfigSource, MetricsSink};
use lambda_runtime::{LambdaEvent, service_fn};
use serde_json::{Value, json};

fn init_tracing(filter: &str) {
    tracing_subscriber::fmt()
        .json()
        .with_target(false)
        .with_env_filter(filter)
        .init();
}

/// Picks the `ConfigSource` adapter for `settings.rules.uri`'s scheme
/// (`ssm://` | `s3://` | `file://`).
fn build_config_source(
    settings: &Settings,
    sdk_conf: &aws_config::SdkConfig,
) -> anyhow::Result<Arc<dyn ConfigSource>> {
    Ok(match ConfigUri::parse(&settings.rules.uri)? {
        ConfigUri::Ssm { path } => Arc::new(SsmConfigSource::new(sdk_conf, path)),
        ConfigUri::S3 { bucket, key } => Arc::new(
            S3ConfigSource::new(sdk_conf, bucket, key)
                .with_expected_owner(settings.rules.expected_bucket_owner.clone()),
        ),
        ConfigUri::File { path } => Arc::new(FileConfigSource::new(path)),
    })
}

/// Picks the `MetricsSink` for `observability.metrics`.
fn build_sink(observability: &Observability) -> Arc<dyn MetricsSink> {
    match observability.metrics {
        MetricsMode::Emf => Arc::new(EmfMetricsSink::new(observability.namespace.clone())),
        MetricsMode::None => Arc::new(NoopMetricsSink),
    }
}

/// Builds the `S3ObjectStore` with the part size and expected bucket owners
/// from `settings`. Extracted out of `main` so a test can prove the wiring.
fn build_store(conf: &SdkConfig, settings: &Settings) -> S3ObjectStore {
    S3ObjectStore::from_settings(conf, &settings.processing).with_expected_owners(
        settings.source.expected_bucket_owner.clone(),
        settings.destination.expected_bucket_owner.clone(),
    )
}

/// The Lambda SQS partial-batch response: `failed_ack_ids` become
/// `itemIdentifier`s so the event source mapping re-drives only those
/// messages. An empty list yields `{"batchItemFailures":[]}`, which deletes
/// the whole (successful) batch.
fn batch_response(outcome: &BatchOutcome) -> Value {
    json!({
        "batchItemFailures": outcome
            .failed_ack_ids
            .iter()
            .map(|id| json!({ "itemIdentifier": id }))
            .collect::<Vec<_>>()
    })
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    // ---- INIT: once per container ----
    let settings = Settings::load().await;
    init_tracing(&match &settings {
        Ok(s) => s.observability.log_filter(),
        Err(_) => Observability::default().log_filter(),
    });
    tracing::info!(
        version = cloudtrail_rs_core::build_info::VERSION,
        git_sha = cloudtrail_rs_core::build_info::GIT_SHA,
        "cloudtrail-rs starting"
    );
    let settings = Arc::new(settings?);
    settings.log_controls();
    let sdk_conf = load_aws_config(BehaviorVersion::latest()).await;
    let store = Arc::new(build_store(&sdk_conf, &settings));
    let decoder = Arc::new(SqsEventDecoder::new(settings.sqs.body_format));
    let cfg_src = build_config_source(&settings, &sdk_conf)?;
    let metrics = Arc::new(Metrics::default());
    let sink = build_sink(&settings.observability);
    let cfg_store = Arc::new(ConfigStore::new(
        cfg_src,
        Duration::from_secs(settings.rules.ttl_seconds),
        Arc::new(|b: &[u8]| Ok(Arc::new(Engine::new(RuleSet::parse(b)?)?))),
        metrics.clone(),
    ));
    cfg_store.prime().await;
    let pipeline = Arc::new(Pipeline::new(
        settings, decoder, store, cfg_store, metrics, sink,
    ));

    // ---- RUN: closure owns only Arc clones ----
    lambda_runtime::run(service_fn(move |event: LambdaEvent<Value>| {
        let pipeline = pipeline.clone();
        async move {
            let payload = serde_json::to_vec(&event.payload)?;
            let outcome = pipeline.handle(&payload).await?;
            Ok::<Value, lambda_runtime::Error>(batch_response(&outcome))
        }
    }))
    .await
    .map_err(|e| anyhow::anyhow!("lambda runtime error: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{batch_response, build_config_source, build_store};
    use aws_config::{BehaviorVersion, Region, SdkConfig};
    use cloudtrail_rs_aws::DEFAULT_MULTIPART_PART_BYTES;
    use cloudtrail_rs_core::config::Settings;
    use cloudtrail_rs_core::pipeline::BatchOutcome;
    use cloudtrail_rs_testkit::capture_request;
    use serde_json::json;
    use std::time::Duration;

    /// A bare `SdkConfig` is enough: `build_store` only builds a client from
    /// it, no network call happens.
    fn test_sdk_config() -> SdkConfig {
        SdkConfig::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .build()
    }

    // `settings.processing.multipart_part_bytes` must reach the store `main`
    // actually builds, not just `S3ObjectStore::from_settings` in isolation.

    #[test]
    fn build_store_wires_part_size_and_expected_owners_through() {
        let env = |k: &str| {
            match k {
                "CT_DEST_BUCKET" => Some("dest"),
                "CT_SOURCE_BUCKETS" => Some("trail-bucket"),
                "CT_RULES_URI" => Some("file:///rules.yaml"),
                "CT_MULTIPART_PART_BYTES" => Some("16777216"),
                "CT_SOURCE_EXPECTED_BUCKET_OWNER" => Some("111111111111"),
                "CT_DEST_EXPECTED_BUCKET_OWNER" => Some("222222222222"),
                _ => None,
            }
            .map(str::to_string)
        };
        let settings = Settings::from_parts(None, &env).expect("valid settings");

        let store = build_store(&test_sdk_config(), &settings);

        assert_eq!(store.multipart_part_bytes(), 16 * 1024 * 1024);
        assert_ne!(store.multipart_part_bytes(), DEFAULT_MULTIPART_PART_BYTES);
        assert_eq!(
            store.expected_owners(),
            (Some("111111111111"), Some("222222222222"))
        );
    }

    #[tokio::test]
    async fn build_config_source_sends_the_expected_bucket_owner() {
        let env = |k: &str| {
            match k {
                "CT_DEST_BUCKET" => Some("dest"),
                "CT_SOURCE_BUCKETS" => Some("trail-bucket"),
                "CT_RULES_URI" => Some("s3://rules-bucket/rules.yaml"),
                "CT_RULES_EXPECTED_BUCKET_OWNER" => Some("333333333333"),
                _ => None,
            }
            .map(str::to_string)
        };
        let settings = Settings::from_parts(None, &env).expect("valid settings");
        let (conf, request) = capture_request();

        let source = build_config_source(&settings, &conf).expect("config source");
        source.fetch().await.expect_err("the endpoint answers 403");

        let head = request
            .recv_timeout(Duration::from_secs(10))
            .expect("captured request");
        assert!(
            head.contains("x-amz-expected-bucket-owner: 333333333333"),
            "{head}"
        );
    }

    #[test]
    fn empty_failed_ack_ids_yields_empty_batch_item_failures() {
        let outcome = BatchOutcome {
            failed_ack_ids: vec![],
        };
        assert_eq!(batch_response(&outcome), json!({ "batchItemFailures": [] }));
    }

    #[test]
    fn failed_ack_ids_become_item_identifiers() {
        let outcome = BatchOutcome {
            failed_ack_ids: vec!["msg-1".to_string(), "msg-2".to_string()],
        };
        assert_eq!(
            batch_response(&outcome),
            json!({
                "batchItemFailures": [
                    { "itemIdentifier": "msg-1" },
                    { "itemIdentifier": "msg-2" }
                ]
            })
        );
    }
}
