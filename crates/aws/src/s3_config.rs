//! S3-backed `ConfigSource`: the ruleset lives at a fixed bucket/key, and
//! `version` is a cheap `HeadObject` ETag check (no body transfer), the
//! caching design.

use std::time::Duration;

use async_trait::async_trait;
use aws_config::SdkConfig;
use aws_sdk_s3::Client;
use aws_smithy_types::error::display::DisplayErrorContext;
use cloudtrail_rs_core::error::{ConfigError, error_chain};
use cloudtrail_rs_core::model::VersionTag;
use cloudtrail_rs_core::ports::ConfigSource;

use crate::http_client::{CONFIG_OPERATION_TIMEOUT, config_timeouts, ring_http_client};

/// Largest rules object `fetch` reads; anything bigger is an error.
pub const MAX_RULES_BYTES: usize = 4 << 20;

pub struct S3ConfigSource {
    client: Client,
    bucket: String,
    key: String,
    expected_owner: Option<String>,
    fetch_timeout: Duration,
    max_bytes: usize,
}

impl S3ConfigSource {
    /// Builds the S3 client from `conf`, wired for rustls+ring.
    pub fn new(conf: &SdkConfig, bucket: impl Into<String>, key: impl Into<String>) -> Self {
        let s3_conf = aws_sdk_s3::config::Builder::from(conf)
            .http_client(ring_http_client())
            .timeout_config(config_timeouts())
            .build();
        Self::from_client(Client::from_conf(s3_conf), bucket, key)
    }

    /// For tests: wraps an already-built client directly, bypassing HTTP
    /// client construction entirely.
    pub fn from_client(client: Client, bucket: impl Into<String>, key: impl Into<String>) -> Self {
        Self {
            client,
            bucket: bucket.into(),
            key: key.into(),
            expected_owner: None,
            fetch_timeout: CONFIG_OPERATION_TIMEOUT,
            max_bytes: MAX_RULES_BYTES,
        }
    }

    /// `ExpectedBucketOwner` for the HEAD and GET of the config object.
    pub fn with_expected_owner(mut self, owner: Option<String>) -> Self {
        self.expected_owner = owner;
        self
    }

    async fn get_object(&self) -> Result<(Vec<u8>, VersionTag), ConfigError> {
        let mut out = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(&self.key)
            .set_expected_bucket_owner(self.expected_owner.clone())
            .send()
            .await
            .map_err(|e| ConfigError::Source(format!("{}", DisplayErrorContext(e))))?;
        let etag = out
            .e_tag()
            .ok_or_else(|| ConfigError::Source("GetObject response missing ETag".to_string()))?
            .to_string();
        let too_large =
            || ConfigError::Source(format!("config object exceeds {} bytes", self.max_bytes));
        let declared = out.content_length().unwrap_or(0);
        if usize::try_from(declared).map_or(true, |n| n > self.max_bytes) {
            return Err(too_large());
        }
        let mut bytes = Vec::with_capacity(usize::try_from(declared).unwrap_or(0));
        while let Some(chunk) = out.body.next().await {
            let chunk = chunk.map_err(|e| {
                ConfigError::Source(format!("reading config object body: {}", error_chain(&e)))
            })?;
            if bytes.len() + chunk.len() > self.max_bytes {
                return Err(too_large());
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok((bytes, VersionTag::Etag(etag)))
    }
}

#[async_trait]
impl ConfigSource for S3ConfigSource {
    async fn version(&self) -> Result<VersionTag, ConfigError> {
        let out = self
            .client
            .head_object()
            .bucket(&self.bucket)
            .key(&self.key)
            .set_expected_bucket_owner(self.expected_owner.clone())
            .send()
            .await
            .map_err(|e| ConfigError::Source(format!("{}", DisplayErrorContext(e))))?;
        let etag = out
            .e_tag()
            .ok_or_else(|| ConfigError::Source("HeadObject response missing ETag".to_string()))?;
        Ok(VersionTag::Etag(etag.to_string()))
    }

    async fn fetch(&self) -> Result<(Vec<u8>, VersionTag), ConfigError> {
        // The SDK's own timeouts end at the response headers, before the body.
        tokio::time::timeout(self.fetch_timeout, self.get_object())
            .await
            .map_err(|_| ConfigError::Source("timed out reading config object".to_string()))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_sdk_s3::operation::get_object::GetObjectOutput;
    use aws_sdk_s3::operation::head_object::{HeadObjectError, HeadObjectOutput};
    use aws_sdk_s3::types::error::NotFound;
    use aws_smithy_mocks::{RuleMode, mock, mock_client};
    use aws_smithy_types::byte_stream::ByteStream;

    #[tokio::test]
    async fn version_returns_etag_from_head_object() {
        let rule = mock!(Client::head_object)
            .match_requests(|r| r.bucket() == Some("b") && r.key() == Some("rules.json"))
            .then_output(|| HeadObjectOutput::builder().e_tag("\"abc123\"").build());
        let client = mock_client!(aws_sdk_s3, RuleMode::Sequential, &[&rule]);
        let source = S3ConfigSource::from_client(client, "b", "rules.json");

        let version = source.version().await.unwrap();

        assert!(matches!(version, VersionTag::Etag(t) if t == "\"abc123\""));
    }

    #[test]
    fn the_client_has_the_config_timeouts() {
        let conf = SdkConfig::builder()
            .behavior_version(aws_config::BehaviorVersion::latest())
            .region(aws_config::Region::new("us-east-1"))
            .build();
        let source = S3ConfigSource::new(&conf, "b", "k");
        assert_eq!(
            source.client.config().timeout_config(),
            Some(&config_timeouts())
        );
    }

    #[tokio::test]
    async fn every_request_names_the_expected_bucket_owner() {
        const OWNER: &str = "111111111111";
        let head = mock!(Client::head_object)
            .match_requests(|r| r.expected_bucket_owner() == Some(OWNER))
            .then_output(|| HeadObjectOutput::builder().e_tag("a").build());
        let get = mock!(Client::get_object)
            .match_requests(|r| r.expected_bucket_owner() == Some(OWNER))
            .then_output(|| {
                GetObjectOutput::builder()
                    .e_tag("a")
                    .body(ByteStream::from_static(b"{}"))
                    .build()
            });
        let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, &[&head, &get]);
        let source =
            S3ConfigSource::from_client(client, "b", "k").with_expected_owner(Some(OWNER.into()));

        source.version().await.unwrap();
        source.fetch().await.unwrap();
    }

    #[tokio::test]
    async fn version_maps_missing_object_to_config_source_error() {
        let rule = mock!(Client::head_object)
            .then_error(|| HeadObjectError::NotFound(NotFound::builder().build()));
        let client = mock_client!(aws_sdk_s3, RuleMode::Sequential, &[&rule]);
        let source = S3ConfigSource::from_client(client, "b", "missing.json");

        let err = source.version().await.unwrap_err();

        assert!(matches!(err, ConfigError::Source(_)));
    }

    #[tokio::test]
    async fn fetch_times_out_when_the_body_stalls() {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let (done, wait) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let _ = conn.read(&mut [0; 4096]);
            conn.write_all(b"HTTP/1.1 200 OK\r\nETag: \"a\"\r\nContent-Length: 9\r\n\r\n{")
                .unwrap();
            let _ = wait.recv();
        });
        let conf = aws_sdk_s3::Config::builder()
            .behavior_version(aws_sdk_s3::config::BehaviorVersion::latest())
            .region(aws_sdk_s3::config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_s3::config::Credentials::for_tests())
            .endpoint_url(endpoint)
            .force_path_style(true)
            .http_client(ring_http_client())
            .build();
        let mut source = S3ConfigSource::from_client(Client::from_conf(conf), "b", "rules.json");
        source.fetch_timeout = Duration::from_secs(1);

        let err = source.fetch().await.unwrap_err().to_string();

        drop(done);
        assert!(err.contains("timed out reading config object"), "{err}");
    }

    #[tokio::test]
    async fn fetch_returns_body_and_etag() {
        let rule = mock!(Client::get_object)
            .match_requests(|r| r.bucket() == Some("b") && r.key() == Some("rules.json"))
            .then_output(|| {
                GetObjectOutput::builder()
                    .e_tag("\"abc123\"")
                    .body(ByteStream::from_static(b"{}"))
                    .build()
            });
        let client = mock_client!(aws_sdk_s3, RuleMode::Sequential, &[&rule]);
        let source = S3ConfigSource::from_client(client, "b", "rules.json");

        let (bytes, version) = source.fetch().await.unwrap();

        assert_eq!(bytes, b"{}".to_vec());
        assert!(matches!(version, VersionTag::Etag(t) if t == "\"abc123\""));
    }

    async fn fetch_capped(content_length: Option<i64>, body: &'static [u8]) -> String {
        let rule = mock!(Client::get_object).then_output(move || {
            GetObjectOutput::builder()
                .e_tag("\"a\"")
                .set_content_length(content_length)
                .body(ByteStream::from_static(body))
                .build()
        });
        let client = mock_client!(aws_sdk_s3, RuleMode::Sequential, &[&rule]);
        let mut source = S3ConfigSource::from_client(client, "b", "rules.json");
        source.max_bytes = 4;
        match source.fetch().await {
            Ok(_) => "ok".to_string(),
            Err(e) => e.to_string(),
        }
    }

    #[tokio::test]
    async fn fetch_rejects_a_declared_length_over_the_cap() {
        let err = fetch_capped(Some(5), b"{}").await;
        assert!(err.contains("exceeds 4 bytes"), "{err}");
    }

    #[tokio::test]
    async fn fetch_rejects_a_body_over_the_cap_without_a_length() {
        let err = fetch_capped(None, b"{\"a\":1}").await;
        assert!(err.contains("exceeds 4 bytes"), "{err}");
    }

    #[tokio::test]
    async fn fetch_accepts_a_body_at_the_cap() {
        assert_eq!(fetch_capped(Some(4), b"{  }").await, "ok");
    }
}
