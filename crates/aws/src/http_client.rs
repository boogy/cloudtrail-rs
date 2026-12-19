//! The one HTTP client every adapter's SDK `Client` is built with: rustls
//! terminated by the `ring` crypto provider, never the `aws-lc-rs` default.
//! `aws-lc-rs` needs a working C toolchain for the musl cross-build and is
//! the usual cause of a `cargo lambda build --arm64` that works locally and
//! fails only in CI.

use aws_smithy_http_client::Builder;
use aws_smithy_http_client::tls::Provider;
use aws_smithy_http_client::tls::rustls_provider::CryptoMode;
use aws_smithy_runtime_api::client::http::SharedHttpClient;
use aws_smithy_types::timeout::TimeoutConfig;
use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// The SDK's read timeout spans sending the request body, so uploads need a longer one.
const UPLOAD_READ_TIMEOUT: Duration = Duration::from_secs(300);
const CONFIG_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);
/// Cap across retries; must stay under Lambda's 10 s init limit.
pub(crate) const CONFIG_OPERATION_TIMEOUT: Duration = Duration::from_secs(8);

/// Connect and read timeouts for every client. No operation timeout: a
/// streamed object upload legitimately runs for minutes.
pub fn data_timeouts() -> TimeoutConfig {
    TimeoutConfig::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .build()
}

/// Overrides [`data_timeouts`] on requests that carry or commit an upload.
pub(crate) fn upload_timeouts() -> TimeoutConfig {
    TimeoutConfig::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(UPLOAD_READ_TIMEOUT)
        .build()
}

/// [`data_timeouts`] plus short attempt and operation caps, for config fetches.
pub fn config_timeouts() -> TimeoutConfig {
    TimeoutConfig::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .operation_attempt_timeout(CONFIG_ATTEMPT_TIMEOUT)
        .operation_timeout(CONFIG_OPERATION_TIMEOUT)
        .build()
}

pub fn ring_http_client() -> SharedHttpClient {
    Builder::new()
        .tls_provider(Provider::Rustls(CryptoMode::Ring))
        .build_https()
}

/// Loads the default AWS configuration with the ring HTTP client attached.
///
/// `aws_config::load_defaults` cannot be used directly: it builds the default
/// region provider chain, which *eagerly constructs* an IMDS client, and that
/// construction panics with "a http_client is required" because this
/// workspace deliberately builds `aws-config` with `default-features = false`
/// (its `default-https-client` feature would pull in `aws-lc-rs`, which breaks
/// the musl cross-build — see this module's header). Supplying the client up
/// front satisfies IMDS without reintroducing `aws-lc-rs`.
pub async fn load_aws_config(
    behavior_version: aws_config::BehaviorVersion,
) -> aws_config::SdkConfig {
    aws_config::defaults(behavior_version)
        .http_client(ring_http_client())
        .timeout_config(data_timeouts())
        .load()
        .await
}
