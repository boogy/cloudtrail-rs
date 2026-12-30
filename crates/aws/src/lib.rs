#![forbid(unsafe_code)]

mod error_text;
mod http_client;
mod s3_config;
mod s3_store;
mod ssm_config;

pub use http_client::{load_aws_config, ring_http_client, with_resolved_credentials};
pub use s3_config::{MAX_RULES_BYTES, S3ConfigSource};
pub use s3_store::{DEFAULT_MULTIPART_PART_BYTES, S3ObjectStore};
pub use ssm_config::SsmConfigSource;
