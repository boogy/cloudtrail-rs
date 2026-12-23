//! Error types for the ports defined in `ports.rs`.

use thiserror::Error;

/// `e` and each of its sources, joined with `: `. The SDK's body errors say
/// only "streaming error" and keep the cause in `source()`.
pub fn error_chain(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut source = e.source();
    while let Some(s) = source {
        let cause = s.to_string();
        if !text.ends_with(&cause) {
            text.push_str(": ");
            text.push_str(&cause);
        }
        source = s.source();
    }
    text
}

/// Failure decoding a raw event payload into `SourceItem`s.
#[derive(Debug, Error)]
pub enum DecodeError {
    #[error("failed to decode event payload: {0}")]
    InvalidPayload(String),
}

/// Longest text a [`DecodeError`] keeps from the payload that caused it.
const MAX_DECODE_ERROR_BYTES: usize = 512;

impl DecodeError {
    /// `InvalidPayload` with the middle of an over-long `text` cut out: serde
    /// quotes a wrongly typed string whole, and the sender chooses its length.
    pub fn invalid(text: impl std::fmt::Display) -> Self {
        let text = text.to_string();
        if text.len() <= MAX_DECODE_ERROR_BYTES {
            return DecodeError::InvalidPayload(text);
        }
        let half = MAX_DECODE_ERROR_BYTES / 2;
        let head = &text[..text.floor_char_boundary(half)];
        let tail = &text[text.ceil_char_boundary(text.len() - half)..];
        let cut = text.len() - head.len() - tail.len();
        DecodeError::InvalidPayload(format!("{head}...[{cut} bytes cut]...{tail}"))
    }
}

/// Failure performing an `ObjectStore` operation. `NotFound` is distinct
/// because `on_missing_object` dispatches on it.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("object not found: {bucket}/{key}")]
    NotFound { bucket: String, key: String },
    #[error("object store operation failed: {0}")]
    Backend(String),
}

/// Failure performing a `ConfigSource` operation, or parsing/compiling what
/// it returned.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("config source operation failed: {0}")]
    Source(String),
    #[error("failed to parse config: {0}")]
    Parse(String),
}

/// What `buffer_run`/`stream_run`/`Pipeline::handle` return on failure.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// The *source* object's own bytes would not inflate. Only this and
    /// [`CoreError::Json`] are what `on_parse_error: copy` fails open on.
    #[error("failed to decompress gzip: {0}")]
    Gzip(String),
    /// The *source* object's own bytes are not JSON.
    #[error("failed to parse JSON: {0}")]
    Json(String),
    /// Producing the output failed, or a worker task panicked. Never a verdict
    /// on the source bytes, so `on_parse_error: copy` must not fail open on it:
    /// the object may already have been filtered, and copying it verbatim would
    /// forward the dropped records.
    #[error("internal processing failure: {0}")]
    Internal(String),
    #[error(
        "object exceeds max_object_bytes ({limit} bytes), compressed or decompressed: buffer \
         mode refuses to keep reading rather than risk OOM on an oversized or bomb-like object"
    )]
    ObjectTooLarge { limit: u64 },
    /// Failure decoding the raw event payload: no `SourceItem`s at all.
    #[error("failed to decode event payload: {0}")]
    Decode(#[from] DecodeError),
    /// Safety invariant #1: destination `(bucket, key)` equals the source's.
    /// Refusing the write is what stops an infinite self-trigger loop.
    #[error(
        "destination ({dest_bucket}/{dest_key}) equals source: refusing to process to avoid an infinite self-triggering loop"
    )]
    SelfTrigger {
        dest_bucket: String,
        dest_key: String,
    },
    /// The object parsed as JSON but had no `Records` array, under
    /// `behavior.on_unrecognized_object = error`.
    #[error("unrecognized object shape ({bucket}/{key}): on_unrecognized_object is 'error'")]
    UnrecognizedObject { bucket: String, key: String },
}

impl CoreError {
    /// Whether this is the *source* object's own bytes failing to parse — the
    /// only class `behavior.on_parse_error: copy` may fail open on.
    ///
    /// `Internal` is excluded deliberately: the object may already have been
    /// decompressed, parsed and filtered, so copying its source verbatim would
    /// forward every record the rules dropped. `Store` must retry and
    /// `ObjectTooLarge` is `on_object_too_large`'s business.
    pub fn is_unparsable_source(&self) -> bool {
        matches!(self, CoreError::Gzip(_) | CoreError::Json(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_error_cuts_only_the_middle_of_long_text() {
        let short = "x".repeat(MAX_DECODE_ERROR_BYTES);
        let DecodeError::InvalidPayload(kept) = DecodeError::invalid(&short);
        assert_eq!(kept, short);

        let long = format!("start {} end", "\u{20ac}".repeat(100_000));
        let DecodeError::InvalidPayload(cut) = DecodeError::invalid(&long);
        assert!(cut.starts_with("start ") && cut.ends_with(" end"), "{cut}");
        assert!(cut.contains("bytes cut"), "{cut}");
        assert!(cut.len() < MAX_DECODE_ERROR_BYTES + 64, "{}", cut.len());
    }

    #[test]
    fn error_chain_names_every_cause_once() {
        #[derive(Debug, Error)]
        #[error("connection reset")]
        struct Reset;
        #[derive(Debug, Error)]
        #[error("streaming error")]
        struct Opaque(#[source] Reset);
        #[derive(Debug, Error)]
        #[error("body: {0}")]
        struct Repeats(#[source] Reset);

        let wrapped = std::io::Error::other(Opaque(Reset));
        assert_eq!(error_chain(&wrapped), "streaming error: connection reset");
        assert_eq!(error_chain(&Repeats(Reset)), "body: connection reset");
    }

    /// Falsifiable: admit `Internal` here and a compression or worker-task
    /// failure on a filtered object makes `on_parse_error: copy` write the
    /// unfiltered source to the destination.
    #[test]
    fn only_source_side_parse_failures_are_unparsable_sources() {
        assert!(CoreError::Gzip("bad source".into()).is_unparsable_source());
        assert!(CoreError::Json("bad source".into()).is_unparsable_source());

        assert!(!CoreError::Internal("worker panicked".into()).is_unparsable_source());
        assert!(!CoreError::ObjectTooLarge { limit: 1 }.is_unparsable_source());
        assert!(
            !CoreError::Store(StoreError::NotFound {
                bucket: "b".into(),
                key: "k".into(),
            })
            .is_unparsable_source()
        );
    }
}
