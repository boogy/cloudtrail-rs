//! Event-source decoders. Each `EventDecoder` impl is gated behind its own Cargo
//! feature so a compiled Lambda binary carries exactly one.
//!
//! `sns` and `sqs` both unwrap their envelope and parse the result as an S3
//! event, so `s3`'s parsing helpers compile under `decode-sns` or `decode-sqs`
//! alone — but `S3EventDecoder` itself stays behind `decode-s3`.

#[cfg(any(feature = "decode-s3", feature = "decode-sns", feature = "decode-sqs"))]
pub mod s3;

#[cfg(feature = "decode-sns")]
pub mod sns;

#[cfg(feature = "decode-sqs")]
pub mod sqs;

#[cfg(feature = "decode-eventbridge")]
pub mod eventbridge;

/// S3's limit on an object key, in UTF-8 bytes.
#[cfg(any(
    feature = "decode-s3",
    feature = "decode-sns",
    feature = "decode-sqs",
    feature = "decode-eventbridge"
))]
const MAX_KEY_BYTES: usize = 1024;
/// The longest bucket name S3 ever allowed (us-east-1, before March 2018).
#[cfg(any(
    feature = "decode-s3",
    feature = "decode-sns",
    feature = "decode-sqs",
    feature = "decode-eventbridge"
))]
const MAX_BUCKET_BYTES: usize = 255;

/// An `ObjectRef` S3 could have sent. The error gives lengths, not the values.
#[cfg(any(
    feature = "decode-s3",
    feature = "decode-sns",
    feature = "decode-sqs",
    feature = "decode-eventbridge"
))]
fn object_ref(
    bucket: String,
    key: String,
    size: Option<u64>,
) -> Result<crate::model::ObjectRef, crate::error::DecodeError> {
    if bucket.len() > MAX_BUCKET_BYTES || key.len() > MAX_KEY_BYTES {
        return Err(crate::error::DecodeError::invalid(format!(
            "no S3 object has a bucket name of {} bytes and a key of {} bytes: \
             the limits are {MAX_BUCKET_BYTES} and {MAX_KEY_BYTES}",
            bucket.len(),
            key.len()
        )));
    }
    Ok(crate::model::ObjectRef { bucket, key, size })
}
