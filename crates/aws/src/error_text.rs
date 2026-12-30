use aws_sdk_s3::error::{ProvideErrorMetadata, SdkError};
use aws_smithy_runtime_api::client::orchestrator::HttpResponse;
use cloudtrail_rs_core::error::error_chain;

/// An SDK error without the raw response, which can echo the session token.
pub(crate) fn sdk_error_text<E>(err: &SdkError<E, HttpResponse>) -> String
where
    E: ProvideErrorMetadata + std::error::Error + Send + Sync + 'static,
{
    let mut text = match err {
        SdkError::ServiceError(e) => format!(
            "service error: {}: {}",
            e.err().code().unwrap_or("unknown code"),
            redact(e.err().message().unwrap_or("no message")),
        ),
        _ => redact(&error_chain(err)),
    };
    if let Some(raw) = err.raw_response() {
        text.push_str(&format!(" (HTTP {}", raw.status().as_u16()));
        for name in ["x-amz-request-id", "x-amzn-requestid", "x-amz-id-2"] {
            if let Some(value) = raw.headers().get(name) {
                text.push_str(&format!(", {name}: {value}"));
            }
        }
        text.push(')');
    }
    text
}

// SigV4 mismatch messages from JSON services quote the signed headers.
fn redact(text: &str) -> String {
    match text.split_once("x-amz-security-token") {
        Some((head, _)) => format!("{head}[redacted]"),
        None => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use crate::{S3ObjectStore, SsmConfigSource};
    use aws_smithy_mocks::{RuleMode, mock, mock_client};
    use aws_smithy_runtime_api::client::orchestrator::HttpResponse;
    use aws_smithy_types::body::SdkBody;
    use cloudtrail_rs_core::ports::{ConfigSource, ObjectStore};

    const TOKEN: &str = "SECRETSESSIONTOKEN";

    fn response(status: u16, body: String) -> HttpResponse {
        let mut r = HttpResponse::new(status.try_into().unwrap(), SdkBody::from(body));
        r.headers_mut().insert("x-amz-request-id", "REQ1");
        r
    }

    async fn s3_get_error(body: String) -> String {
        let rule = mock!(aws_sdk_s3::Client::get_object)
            .then_http_response(move || response(400, body.clone()));
        let client = mock_client!(aws_sdk_s3, RuleMode::Sequential, [&rule]);
        let err = S3ObjectStore::from_client(client).get("b", "k").await;
        err.unwrap_err().to_string()
    }

    #[tokio::test]
    async fn service_error_text_omits_the_response_body() {
        let text = s3_get_error(format!(
            "<Error><Code>InvalidToken</Code><Message>bad</Message><Token-0>{TOKEN}</Token-0></Error>"
        ))
        .await;
        assert!(!text.contains(TOKEN), "{text}");
        for part in ["InvalidToken", "bad", "HTTP 400", "REQ1"] {
            assert!(text.contains(part), "{part} missing: {text}");
        }
    }

    #[tokio::test]
    async fn unparsable_response_text_omits_the_response_body() {
        let text = s3_get_error(format!("<Error><Token-0>{TOKEN}</Token-0><oops")).await;
        assert!(!text.contains(TOKEN), "{text}");
    }

    #[tokio::test]
    async fn service_error_message_quoting_the_token_header_is_redacted() {
        let rule = mock!(aws_sdk_ssm::Client::get_parameter).then_http_response(|| {
            response(
                400,
                format!(
                    r#"{{"__type":"InvalidSignatureException","message":"mismatch\nx-amz-security-token:{TOKEN}\n"}}"#
                ),
            )
        });
        let client = mock_client!(aws_sdk_ssm, RuleMode::Sequential, [&rule]);
        let err = SsmConfigSource::from_client(client, "p").version().await;
        let text = err.unwrap_err().to_string();
        assert!(!text.contains(TOKEN), "{text}");
        assert!(text.contains("InvalidSignatureException"), "{text}");
    }
}
