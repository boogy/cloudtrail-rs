//! S3-backed `ObjectStore`.

use async_trait::async_trait;
use aws_config::SdkConfig;
use aws_sdk_s3::Client;
use aws_sdk_s3::operation::get_object::GetObjectError;
use aws_sdk_s3::types::{CompletedMultipartUpload, CompletedPart};
use aws_smithy_types::byte_stream::ByteStream;
use aws_smithy_types::error::display::DisplayErrorContext;
use aws_smithy_types::timeout::TimeoutConfig;
use bytes::Bytes;
use cloudtrail_rs_core::config::Processing;
use cloudtrail_rs_core::error::{StoreError, error_chain};
use cloudtrail_rs_core::model::PutMeta;
use cloudtrail_rs_core::ports::ObjectStore;
use tokio::io::AsyncReadExt;

use crate::http_client::{commit_timeouts, ring_http_client, upload_timeouts};

/// Default multipart part size, matching `processing.multipart_part_bytes`'s
/// documented default. Override with `with_multipart_part_bytes`.
pub const DEFAULT_MULTIPART_PART_BYTES: usize = 8 * 1024 * 1024;

/// `T::try_from(v).unwrap_or(default)`. Generic rather than inlined in
/// `from_settings` so the overflow branch is provable in a test: on a 64-bit
/// target `u64::MAX` never overflows `usize`.
fn checked_or_default<T: TryFrom<u64>>(v: u64, default: T) -> T {
    T::try_from(v).unwrap_or(default)
}

fn with_timeouts(timeouts: TimeoutConfig) -> aws_sdk_s3::config::Builder {
    aws_sdk_s3::Config::builder().timeout_config(timeouts)
}

pub struct S3ObjectStore {
    client: Client,
    multipart_part_bytes: usize,
    source_owner: Option<String>,
    dest_owner: Option<String>,
}

impl S3ObjectStore {
    /// Builds the S3 client from `conf`, wired for rustls+ring.
    pub fn new(conf: &SdkConfig) -> Self {
        let s3_conf = aws_sdk_s3::config::Builder::from(conf)
            .http_client(ring_http_client())
            .build();
        Self::from_client(Client::from_conf(s3_conf))
    }

    /// The one constructor every composition root should use: builds the S3
    /// client from `conf` and carries `processing.multipart_part_bytes` through.
    ///
    /// That value is a `u64` and the store's `usize` cannot represent every
    /// `u64` on a 32-bit target; under `panic = "abort"` a panic here kills the
    /// Lambda at cold start, so a value that doesn't fit falls back to
    /// `DEFAULT_MULTIPART_PART_BYTES`. `Document::validate()` already rejects
    /// anything below S3's 5 MiB minimum.
    pub fn from_settings(conf: &SdkConfig, processing: &Processing) -> Self {
        let part_bytes = checked_or_default(
            processing.multipart_part_bytes,
            DEFAULT_MULTIPART_PART_BYTES,
        );
        Self::new(conf).with_multipart_part_bytes(part_bytes)
    }

    /// For tests: wraps an already-built client (e.g. an `aws-smithy-mocks`
    /// client) directly, bypassing HTTP client construction entirely.
    pub fn from_client(client: Client) -> Self {
        Self {
            client,
            multipart_part_bytes: DEFAULT_MULTIPART_PART_BYTES,
            source_owner: None,
            dest_owner: None,
        }
    }

    /// `ExpectedBucketOwner` for reads (`source`) and writes (`dest`).
    pub fn with_expected_owners(mut self, source: Option<String>, dest: Option<String>) -> Self {
        self.source_owner = source;
        self.dest_owner = dest;
        self
    }

    pub fn with_multipart_part_bytes(mut self, n: usize) -> Self {
        self.multipart_part_bytes = n;
        self
    }

    /// The `(source, destination)` expected bucket owners.
    pub fn expected_owners(&self) -> (Option<&str>, Option<&str>) {
        (self.source_owner.as_deref(), self.dest_owner.as_deref())
    }

    /// The multipart part size this store uploads with. Public so a composition
    /// root can prove `processing.multipart_part_bytes` reached the store it
    /// built, not just that it parsed.
    pub fn multipart_part_bytes(&self) -> usize {
        self.multipart_part_bytes
    }

    /// Lists every object key and size under `prefix` in `bucket`, following
    /// `ListObjectsV2` pagination to completion.
    ///
    /// Inherent rather than part of the `ObjectStore` port: only the CLI's
    /// batch mode enumerates a bucket, so `InMemoryStore` and every future
    /// adapter are spared a method they do not need.
    pub async fn list_objects(
        &self,
        bucket: &str,
        prefix: &str,
    ) -> Result<Vec<(String, Option<u64>)>, StoreError> {
        let mut objects = Vec::new();
        let mut continuation: Option<String> = None;
        loop {
            let mut req = self
                .client
                .list_objects_v2()
                .bucket(bucket)
                .prefix(prefix)
                .set_expected_bucket_owner(self.source_owner.clone());
            if let Some(token) = &continuation {
                req = req.continuation_token(token);
            }
            let out = req
                .send()
                .await
                .map_err(|e| StoreError::Backend(format!("{}", DisplayErrorContext(e))))?;
            for obj in out.contents() {
                if let Some(k) = obj.key() {
                    let size = obj.size().and_then(|n| u64::try_from(n).ok());
                    objects.push((k.to_string(), size));
                }
            }
            if out.is_truncated() != Some(true) {
                break;
            }
            let token = out.next_continuation_token().ok_or_else(|| {
                StoreError::Backend(format!(
                    "incomplete listing of s3://{bucket}/{prefix}: truncated page without a continuation token"
                ))
            })?;
            continuation = Some(token.to_string());
        }
        Ok(objects)
    }
}

#[async_trait]
impl ObjectStore for S3ObjectStore {
    async fn get(&self, b: &str, k: &str) -> Result<Bytes, StoreError> {
        let out = self
            .client
            .get_object()
            .bucket(b)
            .key(k)
            .set_expected_bucket_owner(self.source_owner.clone())
            .send()
            .await
            .map_err(|e| map_get_error(e, b, k))?;
        out.body
            .collect()
            .await
            .map(|agg| agg.into_bytes())
            .map_err(|e| StoreError::Backend(format!("reading object body: {}", error_chain(&e))))
    }

    async fn get_stream(
        &self,
        b: &str,
        k: &str,
    ) -> Result<Box<dyn tokio::io::AsyncRead + Send + Unpin>, StoreError> {
        let out = self
            .client
            .get_object()
            .bucket(b)
            .key(k)
            .set_expected_bucket_owner(self.source_owner.clone())
            .send()
            .await
            .map_err(|e| map_get_error(e, b, k))?;
        Ok(Box::new(tokio::io::BufReader::new(
            out.body.into_async_read(),
        )))
    }

    async fn put(&self, b: &str, k: &str, body: Bytes, meta: PutMeta) -> Result<(), StoreError> {
        // No `.server_side_encryption(...)`/`.ssekms_key_id(...)`: the bucket's
        // default encryption configuration applies, never a hardcoded key.
        let timeouts = upload_timeouts(body.len());
        self.client
            .put_object()
            .bucket(b)
            .set_expected_bucket_owner(self.dest_owner.clone())
            .key(k)
            .content_type(meta.content_type)
            .content_encoding(meta.content_encoding)
            .body(aws_smithy_types::byte_stream::ByteStream::from(body))
            .customize()
            .config_override(with_timeouts(timeouts))
            .send()
            .await
            .map_err(|e| StoreError::Backend(format!("{}", DisplayErrorContext(e))))?;
        Ok(())
    }

    async fn put_stream(
        &self,
        b: &str,
        k: &str,
        mut body: Box<dyn tokio::io::AsyncRead + Send + Unpin>,
        meta: PutMeta,
    ) -> Result<(), StoreError> {
        // Read before creating the upload: a body that fails or fits in one part
        // needs no multipart calls, and multipart cannot express 0 bytes.
        let first = self.read_part(body.as_mut()).await?;
        if first.len() < self.multipart_part_bytes {
            return self.put(b, k, Bytes::from(first), meta).await;
        }

        let created = self
            .client
            .create_multipart_upload()
            .bucket(b)
            .set_expected_bucket_owner(self.dest_owner.clone())
            .key(k)
            .content_type(meta.content_type)
            .content_encoding(meta.content_encoding)
            .send()
            .await
            .map_err(|e| StoreError::Backend(format!("{}", DisplayErrorContext(e))))?;
        let upload_id = created.upload_id().ok_or_else(|| {
            StoreError::Backend("CreateMultipartUpload response missing upload_id".to_string())
        })?;

        // Any failure past this point — including one surfaced by `body`
        // itself, or by CompleteMultipartUpload — must abort the upload so
        // no billable orphan parts remain.
        let parts = match self
            .upload_parts(b, k, upload_id, first, body.as_mut())
            .await
        {
            Ok(parts) => parts,
            Err(e) => {
                self.abort_upload(b, k, upload_id).await;
                return Err(e);
            }
        };

        let result = self
            .client
            .complete_multipart_upload()
            .bucket(b)
            .set_expected_bucket_owner(self.dest_owner.clone())
            .key(k)
            .upload_id(upload_id)
            .multipart_upload(
                CompletedMultipartUpload::builder()
                    .set_parts(Some(parts))
                    .build(),
            )
            .customize()
            .config_override(with_timeouts(commit_timeouts()))
            .send()
            .await
            .map(|_| ())
            .map_err(|e| StoreError::Backend(format!("{}", DisplayErrorContext(e))));

        if let Err(e) = result {
            self.abort_upload(b, k, upload_id).await;
            return Err(e);
        }
        Ok(())
    }
}

impl S3ObjectStore {
    /// Best-effort abort: a failure is logged, never returned.
    async fn abort_upload(&self, b: &str, k: &str, upload_id: &str) {
        let result = self
            .client
            .abort_multipart_upload()
            .bucket(b)
            .set_expected_bucket_owner(self.dest_owner.clone())
            .key(k)
            .upload_id(upload_id)
            .send()
            .await;
        if let Err(e) = result {
            tracing::warn!(
                bucket = b,
                key = k,
                upload_id,
                error = %DisplayErrorContext(e),
                "failed to abort multipart upload; its parts stay billed until a lifecycle rule removes them"
            );
        }
    }

    /// Reads up to `multipart_part_bytes`; a shorter result means end of body.
    async fn read_part(
        &self,
        body: &mut (dyn tokio::io::AsyncRead + Send + Unpin),
    ) -> Result<Vec<u8>, StoreError> {
        let mut buf = vec![0u8; self.multipart_part_bytes];
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = body.read(&mut buf[filled..]).await.map_err(|e| {
                StoreError::Backend(format!("reading upload body: {}", error_chain(&e)))
            })?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        buf.truncate(filled);
        Ok(buf)
    }

    /// Uploads `first`, then the rest of `body`, one part at a time. Returns the
    /// completed parts in order, ready for `CompleteMultipartUpload`.
    async fn upload_parts(
        &self,
        b: &str,
        k: &str,
        upload_id: &str,
        first: Vec<u8>,
        body: &mut (dyn tokio::io::AsyncRead + Send + Unpin),
    ) -> Result<Vec<CompletedPart>, StoreError> {
        let mut parts = Vec::new();
        let mut part_number: i32 = 1;
        let mut buf = first;

        while !buf.is_empty() {
            let is_last = buf.len() < self.multipart_part_bytes;
            let timeouts = upload_timeouts(buf.len());
            let out = self
                .client
                .upload_part()
                .bucket(b)
                .set_expected_bucket_owner(self.dest_owner.clone())
                .key(k)
                .upload_id(upload_id)
                .part_number(part_number)
                .body(ByteStream::from(buf))
                .customize()
                .config_override(with_timeouts(timeouts))
                .send()
                .await
                .map_err(|e| StoreError::Backend(format!("{}", DisplayErrorContext(e))))?;
            let e_tag = out.e_tag().ok_or_else(|| {
                StoreError::Backend("UploadPart response missing e_tag".to_string())
            })?;
            parts.push(
                CompletedPart::builder()
                    .part_number(part_number)
                    .e_tag(e_tag)
                    .build(),
            );

            if is_last {
                break;
            }
            part_number += 1;
            buf = self.read_part(body).await?;
        }

        Ok(parts)
    }
}

/// Maps a `GetObject` error to `StoreError`, folding `NoSuchKey` into the
/// distinct `NotFound` variant `on_missing_object` dispatches on.
fn map_get_error(
    err: aws_sdk_s3::error::SdkError<GetObjectError>,
    bucket: &str,
    key: &str,
) -> StoreError {
    match err.as_service_error() {
        Some(GetObjectError::NoSuchKey(_)) => StoreError::NotFound {
            bucket: bucket.to_string(),
            key: key.to_string(),
        },
        _ => StoreError::Backend(format!("{}", DisplayErrorContext(err))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_sdk_s3::operation::get_object::GetObjectError;
    use aws_sdk_s3::operation::get_object::GetObjectOutput;
    use aws_sdk_s3::types::error::NoSuchKey;
    use aws_smithy_mocks::{RuleMode, mock, mock_client};
    use aws_smithy_types::byte_stream::ByteStream;

    /// A bare `SdkConfig` is enough: `S3ObjectStore::new`/`from_settings`
    /// only build a client from it, no network call happens.
    fn test_sdk_config() -> SdkConfig {
        SdkConfig::builder()
            .behavior_version(aws_config::BehaviorVersion::latest())
            .region(aws_config::Region::new("us-east-1"))
            .build()
    }

    // --- F6: `processing.multipart_part_bytes` must reach the store -------

    #[test]
    fn from_settings_carries_a_non_default_multipart_part_bytes_through() {
        let processing = Processing {
            multipart_part_bytes: 16 * 1024 * 1024,
            ..Processing::default()
        };

        let store = S3ObjectStore::from_settings(&test_sdk_config(), &processing);

        assert_eq!(store.multipart_part_bytes(), 16 * 1024 * 1024);
        assert_ne!(store.multipart_part_bytes(), DEFAULT_MULTIPART_PART_BYTES);
    }

    #[test]
    fn checked_or_default_passes_through_a_value_that_fits() {
        assert_eq!(checked_or_default::<u32>(42, 8), 42);
    }

    /// `from_settings` calls this with `T = usize`, where `u64::MAX` cannot
    /// overflow on a 64-bit target; `u32` forces the identical fallback branch.
    #[test]
    fn checked_or_default_falls_back_when_the_value_overflows_the_target_type() {
        assert_eq!(checked_or_default::<u32>(u64::MAX, 8), 8);
    }

    #[tokio::test]
    async fn get_returns_object_bytes() {
        let rule = mock!(Client::get_object)
            .match_requests(|r| r.bucket() == Some("b") && r.key() == Some("k"))
            .then_output(|| {
                GetObjectOutput::builder()
                    .body(ByteStream::from_static(b"hello"))
                    .build()
            });
        let client = mock_client!(aws_sdk_s3, RuleMode::Sequential, &[&rule]);
        let store = S3ObjectStore::from_client(client);

        let bytes = store.get("b", "k").await.unwrap();

        assert_eq!(bytes, Bytes::from_static(b"hello"));
    }

    #[tokio::test]
    async fn get_maps_no_such_key_to_not_found() {
        let rule = mock!(Client::get_object)
            .then_error(|| GetObjectError::NoSuchKey(NoSuchKey::builder().build()));
        let client = mock_client!(aws_sdk_s3, RuleMode::Sequential, &[&rule]);
        let store = S3ObjectStore::from_client(client);

        let err = store.get("b", "missing").await.unwrap_err();

        assert!(matches!(
            err,
            StoreError::NotFound { bucket, key }
                if bucket == "b" && key == "missing"
        ));
    }

    #[tokio::test]
    async fn get_stream_reads_object_bytes() {
        use tokio::io::AsyncReadExt;

        let rule = mock!(Client::get_object).then_output(|| {
            GetObjectOutput::builder()
                .body(ByteStream::from_static(b"streamed"))
                .build()
        });
        let client = mock_client!(aws_sdk_s3, RuleMode::Sequential, &[&rule]);
        let store = S3ObjectStore::from_client(client);

        let mut reader = store.get_stream("b", "k").await.unwrap();
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).await.unwrap();

        assert_eq!(buf, b"streamed");
    }

    #[tokio::test]
    async fn put_sends_body_and_gzip_metadata() {
        use aws_sdk_s3::operation::put_object::PutObjectOutput;

        let rule = mock!(Client::put_object)
            .match_requests(|r| {
                r.bucket() == Some("b")
                    && r.key() == Some("k")
                    && r.content_type() == Some("application/x-gzip")
                    && r.content_encoding() == Some("gzip")
                    && r.server_side_encryption().is_none()
            })
            .then_output(|| PutObjectOutput::builder().build());
        let client = mock_client!(aws_sdk_s3, RuleMode::Sequential, &[&rule]);
        let store = S3ObjectStore::from_client(client);
        let meta = PutMeta {
            content_type: "application/x-gzip",
            content_encoding: "gzip",
        };

        store
            .put("b", "k", Bytes::from_static(b"payload"), meta)
            .await
            .unwrap();
    }

    /// Minimal in-memory `AsyncRead` that always completes a `poll_read`
    /// immediately (no pending state), serving bytes from a `Vec<u8>`.
    struct BytesReader {
        data: Vec<u8>,
        pos: usize,
    }

    impl BytesReader {
        fn new(data: impl Into<Vec<u8>>) -> Self {
            Self {
                data: data.into(),
                pos: 0,
            }
        }
    }

    impl tokio::io::AsyncRead for BytesReader {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let this = self.get_mut();
            let remaining = &this.data[this.pos..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            this.pos += n;
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// Serves `first_chunk` once, then fails every subsequent read — the shape
    /// that cancels an in-flight upload.
    struct FailingReader {
        first_chunk: Option<Vec<u8>>,
    }

    impl tokio::io::AsyncRead for FailingReader {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match self.get_mut().first_chunk.take() {
                Some(chunk) => {
                    buf.put_slice(&chunk);
                    std::task::Poll::Ready(Ok(()))
                }
                None => std::task::Poll::Ready(Err(std::io::Error::other("reader exploded"))),
            }
        }
    }

    #[tokio::test]
    async fn list_objects_follows_pagination_across_pages() {
        use aws_sdk_s3::operation::list_objects_v2::ListObjectsV2Output;
        use aws_sdk_s3::types::Object;

        let page1 = mock!(Client::list_objects_v2)
            .match_requests(|r| {
                r.bucket() == Some("b")
                    && r.prefix() == Some("logs/")
                    && r.continuation_token().is_none()
            })
            .then_output(|| {
                ListObjectsV2Output::builder()
                    .contents(Object::builder().key("logs/a.json.gz").size(7).build())
                    .contents(Object::builder().key("logs/b.json.gz").build())
                    .is_truncated(true)
                    .next_continuation_token("tok-2")
                    .build()
            });
        let page2 = mock!(Client::list_objects_v2)
            .match_requests(|r| r.continuation_token() == Some("tok-2"))
            .then_output(|| {
                ListObjectsV2Output::builder()
                    .contents(Object::builder().key("logs/c.json.gz").size(-1).build())
                    .is_truncated(false)
                    .build()
            });
        let client = mock_client!(aws_sdk_s3, RuleMode::Sequential, &[&page1, &page2]);
        let store = S3ObjectStore::from_client(client);

        let objects = store.list_objects("b", "logs/").await.unwrap();

        assert_eq!(
            objects,
            [
                ("logs/a.json.gz".to_string(), Some(7)),
                ("logs/b.json.gz".to_string(), None),
                ("logs/c.json.gz".to_string(), None),
            ]
        );
    }

    #[tokio::test]
    async fn list_objects_refuses_a_truncated_page_without_a_token() {
        use aws_sdk_s3::operation::list_objects_v2::ListObjectsV2Output;
        use aws_sdk_s3::types::Object;

        let page = mock!(Client::list_objects_v2).then_output(|| {
            ListObjectsV2Output::builder()
                .contents(Object::builder().key("logs/a.json.gz").build())
                .is_truncated(true)
                .build()
        });
        let store = S3ObjectStore::from_client(mock_client!(aws_sdk_s3, [&page]));

        let err = store.list_objects("b", "logs/").await.unwrap_err();

        assert!(err.to_string().contains("incomplete"), "{err}");
    }

    #[tokio::test]
    async fn every_request_names_the_expected_bucket_owner() {
        use aws_sdk_s3::operation::abort_multipart_upload::AbortMultipartUploadOutput;
        use aws_sdk_s3::operation::complete_multipart_upload::CompleteMultipartUploadOutput;
        use aws_sdk_s3::operation::create_multipart_upload::CreateMultipartUploadOutput;
        use aws_sdk_s3::operation::list_objects_v2::ListObjectsV2Output;
        use aws_sdk_s3::operation::put_object::PutObjectOutput;
        use aws_sdk_s3::operation::upload_part::UploadPartOutput;

        const SOURCE: &str = "111111111111";
        const DEST: &str = "222222222222";
        const META: PutMeta = PutMeta {
            content_type: "application/x-gzip",
            content_encoding: "gzip",
        };

        let list = mock!(Client::list_objects_v2)
            .match_requests(|r| r.expected_bucket_owner() == Some(SOURCE))
            .then_output(|| ListObjectsV2Output::builder().build());
        let get = mock!(Client::get_object)
            .match_requests(|r| r.expected_bucket_owner() == Some(SOURCE))
            .then_output(|| GetObjectOutput::builder().build());
        let put = mock!(Client::put_object)
            .match_requests(|r| r.expected_bucket_owner() == Some(DEST))
            .then_output(|| PutObjectOutput::builder().build());
        let create = mock!(Client::create_multipart_upload)
            .match_requests(|r| r.expected_bucket_owner() == Some(DEST))
            .then_output(|| {
                CreateMultipartUploadOutput::builder()
                    .upload_id("up1")
                    .build()
            });
        let part = mock!(Client::upload_part)
            .match_requests(|r| r.expected_bucket_owner() == Some(DEST))
            .then_output(|| UploadPartOutput::builder().e_tag("e").build());
        let complete = mock!(Client::complete_multipart_upload)
            .match_requests(|r| r.expected_bucket_owner() == Some(DEST))
            .then_output(|| CompleteMultipartUploadOutput::builder().build());
        let abort = mock!(Client::abort_multipart_upload)
            .match_requests(|r| r.expected_bucket_owner() == Some(DEST))
            .then_output(|| AbortMultipartUploadOutput::builder().build());
        let client = mock_client!(
            aws_sdk_s3,
            RuleMode::MatchAny,
            &[&list, &get, &put, &create, &part, &complete, &abort]
        );
        let store = S3ObjectStore::from_client(client)
            .with_expected_owners(Some(SOURCE.into()), Some(DEST.into()))
            .with_multipart_part_bytes(4);

        store.list_objects("b", "").await.unwrap();
        store.get("b", "k").await.unwrap();
        store.get_stream("b", "k").await.map(drop).unwrap();
        store.put("b", "k", Bytes::new(), META).await.unwrap();
        store
            .put_stream("b", "k", Box::new(BytesReader::new(*b"123456")), META)
            .await
            .unwrap();
        let failing = FailingReader {
            first_chunk: Some(b"1234".to_vec()),
        };
        store
            .put_stream("b", "k", Box::new(failing), META)
            .await
            .unwrap_err();
        assert_eq!(abort.num_calls(), 1);
    }

    #[tokio::test]
    async fn put_stream_uploads_body_in_parts_and_completes() {
        use aws_sdk_s3::operation::complete_multipart_upload::CompleteMultipartUploadOutput;
        use aws_sdk_s3::operation::create_multipart_upload::CreateMultipartUploadOutput;
        use aws_sdk_s3::operation::upload_part::UploadPartOutput;

        let create_rule = mock!(Client::create_multipart_upload)
            .match_requests(|r| {
                r.bucket() == Some("b")
                    && r.key() == Some("k")
                    && r.content_type() == Some("application/x-gzip")
                    && r.content_encoding() == Some("gzip")
            })
            .then_output(|| {
                CreateMultipartUploadOutput::builder()
                    .upload_id("up1")
                    .build()
            });
        let part1 = mock!(Client::upload_part)
            .match_requests(|r| r.upload_id() == Some("up1") && r.part_number() == Some(1))
            .then_output(|| UploadPartOutput::builder().e_tag("etag-1").build());
        let part2 = mock!(Client::upload_part)
            .match_requests(|r| r.upload_id() == Some("up1") && r.part_number() == Some(2))
            .then_output(|| UploadPartOutput::builder().e_tag("etag-2").build());
        let part3 = mock!(Client::upload_part)
            .match_requests(|r| r.upload_id() == Some("up1") && r.part_number() == Some(3))
            .then_output(|| UploadPartOutput::builder().e_tag("etag-3").build());
        let complete_rule = mock!(Client::complete_multipart_upload)
            .match_requests(|r| {
                r.upload_id() == Some("up1")
                    && r.multipart_upload().map(|m| m.parts().len()) == Some(3)
                    && r.multipart_upload().unwrap().parts()[0].part_number() == Some(1)
                    && r.multipart_upload().unwrap().parts()[0].e_tag() == Some("etag-1")
                    && r.multipart_upload().unwrap().parts()[2].part_number() == Some(3)
                    && r.multipart_upload().unwrap().parts()[2].e_tag() == Some("etag-3")
            })
            .then_output(|| CompleteMultipartUploadOutput::builder().build());
        let client = mock_client!(
            aws_sdk_s3,
            RuleMode::Sequential,
            &[&create_rule, &part1, &part2, &part3, &complete_rule]
        );
        let store = S3ObjectStore::from_client(client).with_multipart_part_bytes(4);
        let meta = PutMeta {
            content_type: "application/x-gzip",
            content_encoding: "gzip",
        };
        let body = Box::new(BytesReader::new(*b"abcdefghij"));

        store.put_stream("b", "k", body, meta).await.unwrap();

        assert_eq!(complete_rule.num_calls(), 1);
    }

    #[tokio::test]
    async fn put_stream_aborts_multipart_upload_on_reader_error() {
        use aws_sdk_s3::operation::abort_multipart_upload::AbortMultipartUploadOutput;
        use aws_sdk_s3::operation::create_multipart_upload::CreateMultipartUploadOutput;
        use aws_sdk_s3::operation::upload_part::UploadPartOutput;

        let create_rule = mock!(Client::create_multipart_upload).then_output(|| {
            CreateMultipartUploadOutput::builder()
                .upload_id("up1")
                .build()
        });
        let part1 = mock!(Client::upload_part)
            .match_requests(|r| r.upload_id() == Some("up1") && r.part_number() == Some(1))
            .then_output(|| UploadPartOutput::builder().e_tag("etag-1").build());
        let abort_rule = mock!(Client::abort_multipart_upload)
            .match_requests(|r| {
                r.bucket() == Some("b") && r.key() == Some("k") && r.upload_id() == Some("up1")
            })
            .then_output(|| AbortMultipartUploadOutput::builder().build());
        let client = mock_client!(
            aws_sdk_s3,
            RuleMode::Sequential,
            &[&create_rule, &part1, &abort_rule]
        );
        let store = S3ObjectStore::from_client(client).with_multipart_part_bytes(4);
        let meta = PutMeta {
            content_type: "application/x-gzip",
            content_encoding: "gzip",
        };
        // First read serves a full part; the second fails, cancelling the
        // in-flight upload.
        let body = Box::new(FailingReader {
            first_chunk: Some(b"abcd".to_vec()),
        });

        let err = store.put_stream("b", "k", body, meta).await.unwrap_err();

        assert!(matches!(err, StoreError::Backend(_)));
        assert_eq!(abort_rule.num_calls(), 1);
    }

    #[tokio::test]
    async fn put_stream_aborts_multipart_upload_on_complete_error() {
        use aws_sdk_s3::operation::abort_multipart_upload::AbortMultipartUploadOutput;
        use aws_sdk_s3::operation::complete_multipart_upload::CompleteMultipartUploadError;
        use aws_sdk_s3::operation::create_multipart_upload::CreateMultipartUploadOutput;
        use aws_sdk_s3::operation::upload_part::UploadPartOutput;
        use aws_smithy_types::error::ErrorMetadata;

        let create_rule = mock!(Client::create_multipart_upload).then_output(|| {
            CreateMultipartUploadOutput::builder()
                .upload_id("up1")
                .build()
        });
        let part1 = mock!(Client::upload_part)
            .match_requests(|r| r.upload_id() == Some("up1") && r.part_number() == Some(1))
            .then_output(|| UploadPartOutput::builder().e_tag("etag-1").build());
        let complete_rule = mock!(Client::complete_multipart_upload)
            .match_requests(|r| r.upload_id() == Some("up1"))
            .then_error(|| {
                CompleteMultipartUploadError::generic(
                    ErrorMetadata::builder()
                        .code("InternalError")
                        .message("simulated CompleteMultipartUpload failure")
                        .build(),
                )
            });
        let abort_rule = mock!(Client::abort_multipart_upload)
            .match_requests(|r| {
                r.bucket() == Some("b") && r.key() == Some("k") && r.upload_id() == Some("up1")
            })
            .then_output(|| AbortMultipartUploadOutput::builder().build());
        let client = mock_client!(
            aws_sdk_s3,
            RuleMode::Sequential,
            &[&create_rule, &part1, &complete_rule, &abort_rule]
        );
        let store = S3ObjectStore::from_client(client).with_multipart_part_bytes(4);
        let meta = PutMeta {
            content_type: "application/x-gzip",
            content_encoding: "gzip",
        };
        let body = Box::new(BytesReader::new(*b"abcd"));

        let err = store.put_stream("b", "k", body, meta).await.unwrap_err();

        assert!(
            matches!(err, StoreError::Backend(msg) if msg.contains("simulated CompleteMultipartUpload failure"))
        );
        assert_eq!(abort_rule.num_calls(), 1);
    }

    #[tokio::test]
    async fn put_stream_writes_a_body_shorter_than_one_part_with_a_single_put() {
        use aws_sdk_s3::operation::put_object::PutObjectOutput;

        for content in ["", "abc"] {
            let put_rule = mock!(Client::put_object)
                .match_requests(move |r| {
                    r.bucket() == Some("b")
                        && r.key() == Some("k")
                        && r.content_type() == Some("application/x-gzip")
                        && r.content_encoding() == Some("gzip")
                        && r.body().bytes() == Some(content.as_bytes())
                })
                .then_output(|| PutObjectOutput::builder().build());
            let client = mock_client!(aws_sdk_s3, RuleMode::Sequential, &[&put_rule]);
            let store = S3ObjectStore::from_client(client).with_multipart_part_bytes(4);
            let meta = PutMeta {
                content_type: "application/x-gzip",
                content_encoding: "gzip",
            };
            let body = Box::new(BytesReader::new(content.as_bytes()));

            store.put_stream("b", "k", body, meta).await.unwrap();

            assert_eq!(put_rule.num_calls(), 1, "{content:?}");
        }
    }

    #[tokio::test]
    async fn put_stream_sends_nothing_when_the_reader_fails_within_the_first_part() {
        use aws_sdk_s3::operation::create_multipart_upload::CreateMultipartUploadOutput;
        use aws_sdk_s3::operation::put_object::PutObjectOutput;

        for first_chunk in [None, Some(b"ab".to_vec())] {
            let create_rule = mock!(Client::create_multipart_upload)
                .then_output(|| CreateMultipartUploadOutput::builder().build());
            let put_rule =
                mock!(Client::put_object).then_output(|| PutObjectOutput::builder().build());
            let client = mock_client!(aws_sdk_s3, RuleMode::MatchAny, &[&create_rule, &put_rule]);
            let store = S3ObjectStore::from_client(client).with_multipart_part_bytes(4);
            let meta = PutMeta {
                content_type: "application/x-gzip",
                content_encoding: "gzip",
            };

            let err = store
                .put_stream("b", "k", Box::new(FailingReader { first_chunk }), meta)
                .await
                .unwrap_err();

            assert!(matches!(err, StoreError::Backend(msg) if msg.contains("reading upload body")));
            assert_eq!(create_rule.num_calls() + put_rule.num_calls(), 0);
        }
    }

    #[derive(Debug, Clone, Default)]
    struct TimeoutRecorder(std::sync::Arc<std::sync::Mutex<Vec<Option<std::time::Duration>>>>);

    impl aws_smithy_runtime_api::client::http::HttpClient for TimeoutRecorder {
        fn http_connector(
            &self,
            settings: &aws_smithy_runtime_api::client::http::HttpConnectorSettings,
            _: &aws_smithy_runtime_api::client::runtime_components::RuntimeComponents,
        ) -> aws_smithy_runtime_api::client::http::SharedHttpConnector {
            self.0.lock().unwrap().push(settings.read_timeout());
            aws_smithy_runtime_api::client::http::SharedHttpConnector::new(MultipartOnlyConnector)
        }
    }

    #[derive(Debug)]
    struct MultipartOnlyConnector;

    impl aws_smithy_runtime_api::client::http::HttpConnector for MultipartOnlyConnector {
        fn call(
            &self,
            request: aws_smithy_runtime_api::client::orchestrator::HttpRequest,
        ) -> aws_smithy_runtime_api::client::http::HttpConnectorFuture {
            use aws_smithy_runtime_api::client::orchestrator::HttpResponse;

            let ok = |body: &'static str| {
                let mut response = HttpResponse::new(200.try_into().unwrap(), body.into());
                response.headers_mut().insert("etag", "e");
                Ok(response)
            };
            let uri = request.uri();
            let reply = if uri.contains("?uploads") {
                ok(
                    "<InitiateMultipartUploadResult><UploadId>id</UploadId></InitiateMultipartUploadResult>",
                )
            } else if uri.contains("/multipart?") && uri.contains("partNumber=") {
                ok("")
            } else {
                Err(aws_smithy_runtime_api::client::result::ConnectorError::user("refused".into()))
            };
            aws_smithy_runtime_api::client::http::HttpConnectorFuture::ready(reply)
        }
    }

    #[tokio::test]
    async fn upload_read_timeouts_follow_the_body_size() {
        let recorder = TimeoutRecorder::default();
        let conf = aws_sdk_s3::Config::builder()
            .behavior_version(aws_config::BehaviorVersion::latest())
            .region(aws_sdk_s3::config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_s3::config::Credentials::for_tests())
            .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled())
            .timeout_config(crate::http_client::data_timeouts())
            .http_client(recorder.clone())
            .build();
        let store = S3ObjectStore::from_client(Client::from_conf(conf));
        let last = || {
            *recorder
                .0
                .lock()
                .unwrap()
                .last()
                .expect("a request was sent")
        };

        store.get("b", "k").await.unwrap_err();
        assert_eq!(last(), crate::http_client::data_timeouts().read_timeout());

        let meta = PutMeta {
            content_type: "application/json",
            content_encoding: "gzip",
        };
        store
            .put("b", "k", Bytes::from_static(b"x"), meta)
            .await
            .unwrap_err();
        assert_eq!(last(), upload_timeouts(1).read_timeout());

        store
            .upload_parts("b", "k", "id", b"x".to_vec(), &mut &b""[..])
            .await
            .unwrap_err();
        assert_eq!(last(), upload_timeouts(1).read_timeout());

        let big = 8 << 20;
        store
            .put("b", "k", Bytes::from(vec![0; big]), meta)
            .await
            .unwrap_err();
        assert_eq!(last(), Some(std::time::Duration::from_secs(158)));

        store
            .upload_parts("b", "k", "id", vec![0; big], &mut &b""[..])
            .await
            .unwrap_err();
        assert_eq!(last(), Some(std::time::Duration::from_secs(158)));

        recorder.0.lock().unwrap().clear();
        let body = std::io::Cursor::new(vec![0; big]);
        store
            .put_stream("b", "multipart", Box::new(body), meta)
            .await
            .unwrap_err();
        let seconds: Vec<_> = recorder
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|t| t.map(|t| t.as_secs()))
            .collect();
        assert_eq!(
            seconds,
            [Some(30), Some(158), Some(300), Some(30)],
            "create, part, complete, abort"
        );
    }
}
