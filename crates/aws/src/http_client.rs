//! The one HTTP client every adapter's SDK `Client` is built with: rustls
//! terminated by the `ring` crypto provider, never the `aws-lc-rs` default.
//! `aws-lc-rs` needs a working C toolchain for the musl cross-build and is
//! the usual cause of a `cargo lambda build --arm64` that works locally and
//! fails only in CI.

use aws_config::SdkConfig;
use aws_credential_types::provider::error::CredentialsError;
use aws_credential_types::provider::{ProvideCredentials, SharedCredentialsProvider};
use aws_smithy_http_client::Builder;
use aws_smithy_http_client::tls::Provider;
use aws_smithy_http_client::tls::rustls_provider::CryptoMode;
use aws_smithy_runtime_api::client::http::SharedHttpClient;
use aws_smithy_types::timeout::TimeoutConfig;
use cloudtrail_rs_core::error::{ConfigError, error_chain};
use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// The SDK's read timeout spans sending the request body, so uploads need a longer one.
const MAX_UPLOAD_READ_TIMEOUT: Duration = Duration::from_secs(300);
/// Slowest upload, in bytes per second, that [`upload_timeouts`] allows for.
const MIN_UPLOAD_RATE: u64 = 64 * 1024;
const CONFIG_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);
/// Cap across retries; must stay under Lambda's 10 s init limit.
pub(crate) const CONFIG_OPERATION_TIMEOUT: Duration = Duration::from_secs(8);
/// Leaves time to type an MFA code.
const CREDENTIALS_TIMEOUT: Duration = Duration::from_secs(60);

/// Connect and read timeouts for every client. No operation timeout: a
/// streamed object upload legitimately runs for minutes.
pub fn data_timeouts() -> TimeoutConfig {
    TimeoutConfig::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .build()
}

/// Overrides [`data_timeouts`] on a request that sends `body_len` bytes.
pub(crate) fn upload_timeouts(body_len: usize) -> TimeoutConfig {
    // The SDK keeps one connection pool per timeout, so few distinct values.
    let sending = match body_len as u64 / MIN_UPLOAD_RATE {
        0 => Duration::ZERO,
        seconds => Duration::from_secs(seconds.next_power_of_two()),
    };
    TimeoutConfig::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout((READ_TIMEOUT + sending).min(MAX_UPLOAD_READ_TIMEOUT))
        .build()
}

/// Overrides [`data_timeouts`] on `CompleteMultipartUpload`, which can take minutes.
pub(crate) fn commit_timeouts() -> TimeoutConfig {
    TimeoutConfig::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(MAX_UPLOAD_READ_TIMEOUT)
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
pub async fn load_aws_config(behavior_version: aws_config::BehaviorVersion) -> SdkConfig {
    aws_config::defaults(behavior_version)
        .http_client(ring_http_client())
        .timeout_config(data_timeouts())
        .load()
        .await
}

/// Resolves the credentials of `conf` now, outside the short caps of [`config_timeouts`].
pub async fn with_resolved_credentials(conf: SdkConfig) -> Result<SdkConfig, ConfigError> {
    let Some(provider) = conf.credentials_provider() else {
        return Ok(conf);
    };
    let resolved = tokio::time::timeout(CREDENTIALS_TIMEOUT, provider.provide_credentials())
        .await
        .map_err(|_| {
            ConfigError::Source(format!(
                "no AWS credentials after {} s",
                CREDENTIALS_TIMEOUT.as_secs()
            ))
        })?;
    let credentials = match resolved {
        Ok(credentials) => credentials,
        // An unsigned request needs none.
        Err(CredentialsError::CredentialsNotLoaded(_)) => return Ok(conf),
        Err(e) => {
            return Err(ConfigError::Source(format!(
                "AWS credentials: {}",
                error_chain(&e)
            )));
        }
    };
    Ok(conf
        .into_builder()
        .credentials_provider(SharedCredentialsProvider::new(credentials))
        .build())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_timeouts_take_few_values_and_cover_the_slowest_upload() {
        let mut distinct = std::collections::HashSet::new();
        for len in (0..64 << 20).step_by(4 << 10) {
            let timeout = upload_timeouts(len).read_timeout().unwrap();
            let sending = Duration::from_secs(len as u64 / MIN_UPLOAD_RATE);
            assert!(timeout >= (READ_TIMEOUT + sending).min(MAX_UPLOAD_READ_TIMEOUT));
            assert!(timeout <= (READ_TIMEOUT + sending * 2).min(MAX_UPLOAD_READ_TIMEOUT));
            distinct.insert(timeout);
        }
        assert!(distinct.len() <= 11, "{distinct:?}");
    }
}
