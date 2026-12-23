//! Decodes S3 EventBridge notifications (feature `decode-eventbridge`).
//!
//! Only `detail-type: "Object Created"` carries an object worth copying; every
//! other S3 notification decodes to an empty `Vec`. An `aws.s3` event of any
//! other shape is an error, so a wrong rule never passes silently. EventBridge
//! keys are **not** form-urlencoded — never apply `s3.rs`'s
//! `decode_form_urlencoded_key` here (safety invariant 4).

use crate::decode::object_ref;
use crate::error::DecodeError;
use crate::model::SourceItem;
use crate::ports::EventDecoder;
use serde::Deserialize;

/// Decodes an S3 EventBridge notification delivered directly to Lambda.
pub struct EventBridgeDecoder;

impl EventBridgeDecoder {
    pub fn new() -> Self {
        EventBridgeDecoder
    }
}

impl Default for EventBridgeDecoder {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Deserialize)]
struct EventBridgeEvent {
    source: String,
    #[serde(rename = "detail-type")]
    detail_type: String,
    detail: Detail,
}

#[derive(Debug, Deserialize)]
struct Detail {
    #[serde(rename = "event-version")]
    event_version: String,
    bucket: Bucket,
    object: ObjectDetail,
}

#[derive(Debug, Deserialize)]
struct Bucket {
    name: String,
}

#[derive(Debug, Deserialize)]
struct ObjectDetail {
    key: String,
    size: Option<u64>,
}

const OBJECT_CREATED: &str = "Object Created";
/// `PutEvents` refuses `aws.*` sources, so this proves the event came from S3.
const S3_SOURCE: &str = "aws.s3";

impl EventDecoder for EventBridgeDecoder {
    fn decode(&self, payload: &[u8]) -> Result<Vec<SourceItem>, DecodeError> {
        let event: EventBridgeEvent =
            serde_json::from_slice(payload).map_err(DecodeError::invalid)?;

        if event.source != S3_SOURCE {
            return Err(DecodeError::invalid(format!(
                "unexpected event source {:?}: expected {S3_SOURCE:?}",
                event.source
            )));
        }

        if event.detail_type != OBJECT_CREATED {
            return Ok(Vec::new());
        }

        let major = event_version_major(&event.detail.event_version)?;
        if major != 1 {
            return Err(DecodeError::invalid(format!(
                "unsupported detail.event-version {:?}: expected major version 1",
                event.detail.event_version
            )));
        }

        Ok(vec![SourceItem::new(
            None,
            // Key verbatim — EventBridge keys are not url-encoded.
            vec![object_ref(
                event.detail.bucket.name,
                event.detail.object.key,
                event.detail.object.size,
            )?],
        )])
    }
}

fn event_version_major(event_version: &str) -> Result<u64, DecodeError> {
    event_version
        .split('.')
        .next()
        .and_then(|major| major.parse::<u64>().ok())
        .ok_or_else(|| {
            DecodeError::invalid(format!("invalid detail.event-version {event_version:?}"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ObjectRef;

    const OBJECT_CREATED_EVENT: &[u8] =
        include_bytes!("../../tests/fixtures/eventbridge-object-created.json");
    const OBJECT_CREATED_PLUS_KEY: &[u8] =
        include_bytes!("../../tests/fixtures/eventbridge-object-created-plus-key.json");
    const OBJECT_CREATED_UNSUPPORTED_VERSION: &[u8] =
        include_bytes!("../../tests/fixtures/eventbridge-object-created-unsupported-version.json");
    const OBJECT_DELETED: &[u8] =
        include_bytes!("../../tests/fixtures/eventbridge-object-deleted.json");
    const OBJECT_RESTORE_COMPLETED: &[u8] =
        include_bytes!("../../tests/fixtures/eventbridge-object-restore-completed.json");
    const OBJECT_ANNOTATION_CREATED: &[u8] =
        include_bytes!("../../tests/fixtures/eventbridge-object-annotation-created.json");

    #[test]
    fn decodes_object_created_event() {
        let decoder = EventBridgeDecoder::new();
        let items = decoder.decode(OBJECT_CREATED_EVENT).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].ack_id, None);
        assert_eq!(items[0].objects.len(), 1);
        assert_eq!(
            items[0].objects[0],
            ObjectRef {
                bucket: "amzn-s3-demo-bucket1".to_string(),
                key: "example-key".to_string(),
                size: Some(5),
            }
        );
    }

    #[test]
    fn key_containing_plus_is_used_verbatim_not_decoded() {
        // Opposite of the S3 decoder: EventBridge keys are not
        // form-urlencoded, so a literal `+` must survive untouched.
        let decoder = EventBridgeDecoder::new();
        let items = decoder.decode(OBJECT_CREATED_PLUS_KEY).unwrap();
        assert_eq!(items[0].objects[0].key, "my+file.json.gz");
    }

    #[test]
    fn unsupported_major_event_version_is_a_decode_error() {
        let decoder = EventBridgeDecoder::new();
        assert!(decoder.decode(OBJECT_CREATED_UNSUPPORTED_VERSION).is_err());
    }

    #[test]
    fn object_deleted_decodes_to_empty_not_error() {
        let decoder = EventBridgeDecoder::new();
        let items = decoder.decode(OBJECT_DELETED).unwrap();
        assert!(items.is_empty());
    }

    #[test]
    fn object_restore_completed_decodes_to_empty_not_error() {
        let decoder = EventBridgeDecoder::new();
        let items = decoder.decode(OBJECT_RESTORE_COMPLETED).unwrap();
        assert!(items.is_empty());
    }

    #[test]
    fn object_annotation_created_decodes_to_empty_not_error() {
        let decoder = EventBridgeDecoder::new();
        let items = decoder.decode(OBJECT_ANNOTATION_CREATED).unwrap();
        assert!(items.is_empty());
    }

    #[test]
    fn a_non_s3_source_is_a_decode_error() {
        let forged = String::from_utf8(OBJECT_CREATED_EVENT.to_vec())
            .unwrap()
            .replace("\"aws.s3\"", "\"custom.forger\"");
        assert!(forged.contains("custom.forger"));
        assert!(EventBridgeDecoder::new().decode(forged.as_bytes()).is_err());
    }

    #[test]
    fn an_s3_event_that_is_not_a_notification_is_a_decode_error() {
        let api_call = br#"{"source":"aws.s3","detail-type":"AWS API Call via CloudTrail",
          "detail":{"eventName":"PutObject","requestParameters":{"bucketName":"b","key":"k"}}}"#;
        assert!(EventBridgeDecoder::new().decode(api_call).is_err());
    }

    #[test]
    fn garbage_payload_is_a_decode_error() {
        let decoder = EventBridgeDecoder::new();
        assert!(decoder.decode(b"not json").is_err());
    }

    #[test]
    fn over_long_values_are_refused_without_being_quoted_whole() {
        let long = "A".repeat(100_000);
        let event = |source: &str, version: &str, bucket: &str, key: &str| {
            serde_json::json!({
                "source": source,
                "detail-type": "Object Created",
                "detail": {
                    "event-version": version,
                    "bucket": {"name": bucket},
                    "object": {"key": key}
                }
            })
            .to_string()
        };
        assert!(
            EventBridgeDecoder::new()
                .decode(event("aws.s3", "1.0", "b", &"k".repeat(1024)).as_bytes())
                .is_ok()
        );
        for payload in [
            format!(r#""{long}""#),
            event(&long, "1.0", "b", "k"),
            event("aws.s3", &long, "b", "k"),
            event("aws.s3", &format!("2.{long}"), "b", "k"),
            event("aws.s3", "1.0", &long, "k"),
            event("aws.s3", "1.0", "b", &long),
        ] {
            let err = EventBridgeDecoder::new()
                .decode(payload.as_bytes())
                .unwrap_err();
            assert!(err.to_string().len() < 1024, "{}", err.to_string().len());
        }
    }
}
