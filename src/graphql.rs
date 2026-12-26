use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use async_graphql_parser::{
    parse_query,
    types::{DocumentOperations, OperationType},
};
use axum::body::{Body, Bytes};
use http_body::{Body as HttpBody, Frame, SizeHint};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

// Match the GraphQL endpoint's observation ceiling without changing its body limit.
const CAPTURE_BYTES: usize = 64 * 1024;
const TEXT_BYTES: usize = 2048;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[schema(as = AuditGraphqlMode)]
#[serde(rename_all = "snake_case")]
pub(crate) enum GraphqlMode {
    Metadata,
    Hash,
    Redacted,
}

impl GraphqlMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Metadata => "metadata",
            Self::Hash => "hash",
            Self::Redacted => "redacted",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "metadata" => Some(Self::Metadata),
            "hash" => Some(Self::Hash),
            "redacted" => Some(Self::Redacted),
            _ => None,
        }
    }
}

#[derive(Serialize, ToSchema)]
#[schema(as = AuditGraphqlOperationKind)]
#[serde(rename_all = "lowercase")]
pub(crate) enum OperationKind {
    Query,
    Mutation,
    Subscription,
}

#[derive(Serialize, ToSchema)]
#[schema(as = AuditGraphqlDetails)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GraphqlAudit {
    mode: GraphqlMode,
    kind: OperationKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation_text: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Envelope<'a> {
    #[serde(borrow)]
    query: std::borrow::Cow<'a, str>,
    operation_name: Option<String>,
}

fn details(bytes: &[u8], mode: GraphqlMode) -> Option<GraphqlAudit> {
    let body = serde_json::from_slice::<Envelope<'_>>(bytes).ok()?;
    let redacted = inspect(&body.query, mode == GraphqlMode::Redacted)?;
    let document = parse_query(body.query.as_ref()).ok()?;
    let (name, operation) = match (&document.operations, body.operation_name.as_deref()) {
        (DocumentOperations::Single(operation), None) => (None, operation),
        (DocumentOperations::Multiple(operations), Some(name)) => {
            (Some(name), operations.get(name)?)
        }
        (DocumentOperations::Multiple(operations), None) if operations.len() == 1 => {
            let (name, operation) = operations.iter().next()?;
            (Some(name.as_str()), operation)
        }
        _ => return None,
    };
    let kind = match operation.node.ty {
        OperationType::Query => OperationKind::Query,
        OperationType::Mutation => OperationKind::Mutation,
        OperationType::Subscription => OperationKind::Subscription,
    };
    Some(GraphqlAudit {
        mode,
        kind,
        operation_name: name
            .filter(|name| mode == GraphqlMode::Metadata && name.len() <= 80)
            .map(str::to_owned),
        sha256: (mode == GraphqlMode::Hash)
            .then(|| format!("{:x}", Sha256::digest(body.query.as_bytes()))),
        operation_text: redacted,
    })
}

// Emit only fixed, safe tokens; names can carry secrets too (for example aliases or enum values).
// Bound nesting before handing a document to the recursive parser.
fn inspect(source: &str, render: bool) -> Option<Option<String>> {
    let mut text = render.then(String::new);
    let mut rest = source.as_bytes();
    let mut depth = 0u8;
    while let Some((&first, tail)) = rest.split_first() {
        let token = match first {
            b' ' | b'\t' | b'\r' | b'\n' | b',' => {
                rest = tail;
                continue;
            }
            0xef if rest.starts_with(b"\xef\xbb\xbf") => {
                rest = &rest[3..];
                continue;
            }
            b'#' => {
                rest = &tail[tail
                    .iter()
                    .position(|b| matches!(b, b'\r' | b'\n'))
                    .unwrap_or(tail.len())..];
                continue;
            }
            b'"' => {
                let block = rest.starts_with(b"\"\"\"");
                let mut quoted = if block { &rest[3..] } else { tail };
                loop {
                    if block && quoted.starts_with(b"\\\"\"\"") {
                        quoted = &quoted[4..];
                    } else if block && quoted.starts_with(b"\"\"\"") {
                        rest = &quoted[3..];
                        break;
                    } else {
                        let (&b, after) = quoted.split_first()?;
                        if !block && b == b'"' {
                            rest = after;
                            break;
                        }
                        quoted = if !block && b == b'\\' {
                            after.get(1..)?
                        } else {
                            after
                        };
                    }
                }
                "\"[redacted]\""
            }
            b'_' | b'a'..=b'z' | b'A'..=b'Z' => {
                let end = tail
                    .iter()
                    .position(|b| !b.is_ascii_alphanumeric() && *b != b'_')
                    .map_or(rest.len(), |index| index + 1);
                let token = match &rest[..end] {
                    b"query" => "query",
                    b"mutation" => "mutation",
                    b"subscription" => "subscription",
                    b"fragment" => "fragment",
                    b"on" => "on",
                    _ => "name",
                };
                rest = &rest[end..];
                token
            }
            b'-' | b'0'..=b'9' => {
                let end = tail
                    .iter()
                    .position(|b| !matches!(b, b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-'))
                    .map_or(rest.len(), |index| index + 1);
                rest = &rest[end..];
                "0"
            }
            b'.' if rest.starts_with(b"...") => {
                rest = &rest[3..];
                "..."
            }
            b'{' | b'[' | b'(' | b'}' | b']' | b')' | b'$' | b'!' | b':' | b'=' | b'@' | b'|'
            | b'&' => {
                if matches!(first, b'{' | b'[' | b'(') {
                    depth += 1;
                    if depth > 64 {
                        return None;
                    }
                } else if matches!(first, b'}' | b']' | b')') {
                    depth = depth.checked_sub(1)?;
                }
                let punct = std::str::from_utf8(&rest[..1]).ok()?;
                rest = tail;
                punct
            }
            _ => return None,
        };
        if let Some(output) = text.as_mut() {
            if output.len() + token.len() + 1 > TEXT_BYTES {
                text = None;
            } else {
                if !output.is_empty() && !output.ends_with('$') {
                    output.push(' ');
                }
                output.push_str(token);
            }
        }
    }
    (depth == 0).then_some(text)
}

#[derive(Default)]
pub(crate) struct Capture {
    bytes: Vec<u8>,
    complete: bool,
    discarded: bool,
}

impl Capture {
    pub(crate) fn wrap(body: Body) -> (Body, Arc<Mutex<Self>>) {
        let capture = Arc::new(Mutex::new(Self::default()));
        (
            Body::new(ObserveBody {
                body,
                capture: capture.clone(),
            }),
            capture,
        )
    }

    pub(crate) fn details(&self, mode: GraphqlMode) -> Option<GraphqlAudit> {
        (self.complete && !self.discarded)
            .then(|| details(&self.bytes, mode))
            .flatten()
    }
}

struct ObserveBody {
    body: Body,
    capture: Arc<Mutex<Capture>>,
}

impl HttpBody for ObserveBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let result = Pin::new(&mut self.body).poll_frame(cx);
        if let Poll::Ready(frame) = &result
            && let Ok(mut capture) = self.capture.lock()
        {
            if let Some(Ok(frame)) = frame
                && let Some(data) = frame.data_ref()
                && !capture.discarded
            {
                if data.len() > CAPTURE_BYTES - capture.bytes.len() {
                    capture.discarded = true;
                    capture.bytes.clear();
                } else {
                    capture.bytes.extend_from_slice(data);
                }
            }
            capture.discarded |= matches!(frame, Some(Err(_)));
            capture.complete = frame.is_none() || self.body.is_end_stream();
        }
        result
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graph_modes_never_record_variable_values_or_comments() -> anyhow::Result<()> {
        let payload = serde_json::to_vec(&serde_json::json!({
            "query": r#"query Fetch($privateName: Int = 42) {
                privateAlias: get(secret: "a\"b", secretBlock: """c\"""d""", input: {key: PRIVATE_ENUM n: -34.5e+9})
                # PRIVATE_COMMENT
                list(value: $privateName)
            }"#,
            "operationName": "Fetch",
            "variables": {"privateName": "PRIVATE_VALUE"},
            "extensions": {"key": "PRIVATE_EXTENSION"}
        }))?;
        let redact = serde_json::to_value(details(&payload, GraphqlMode::Redacted))?;
        let text = redact["operationText"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("no redacted operation"))?;
        assert_eq!(
            text,
            "query name ( $name : name = 0 ) { name : name ( name : \"[redacted]\" name : \"[redacted]\" name : { name : name name : 0 } ) name ( name : $name ) }"
        );
        let metadata = serde_json::to_value(details(&payload, GraphqlMode::Metadata))?;
        assert_eq!(
            metadata,
            serde_json::json!({"mode":"metadata","kind":"query","operationName":"Fetch"})
        );
        let hash = serde_json::to_value(details(&payload, GraphqlMode::Hash))?;
        assert_eq!(hash["sha256"].as_str().map(str::len), Some(64));
        assert!(hash.get("operationText").is_none());
        assert!(hash.get("operationName").is_none());
        Ok(())
    }

    #[tokio::test]
    async fn observing_the_body_preserves_json_extraction_and_the_route_limit() -> anyhow::Result<()>
    {
        use axum::{
            Json, Router,
            body::to_bytes,
            extract::DefaultBodyLimit,
            http::{Request, StatusCode, header},
            routing::post,
        };
        use serde_json::Value;
        use tower::ServiceExt;

        let router = Router::new()
            .route(
                "/graphql",
                post(|Json(value): Json<Value>| async {
                    (
                        StatusCode::ACCEPTED,
                        [(header::CACHE_CONTROL, "no-store")],
                        Json(value),
                    )
                }),
            )
            .layer(DefaultBodyLimit::max(CAPTURE_BYTES));
        let payload = br#"{"query":"{ node }","variables":{"preserved":true}}"#;
        let (body, capture) = Capture::wrap(Body::from(payload.as_slice()));
        let request = Request::post("/graphql")
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)?;
        let response = router.clone().oneshot(request).await?;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body = to_bytes(response.into_body(), CAPTURE_BYTES).await?;
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            serde_json::from_slice::<Value>(payload)?
        );
        assert!(
            capture
                .lock()
                .ok()
                .and_then(|capture| capture.details(GraphqlMode::Metadata))
                .is_some()
        );

        let (body, capture) = Capture::wrap(Body::from(vec![b' '; CAPTURE_BYTES + 1]));
        let request = Request::post("/graphql")
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)?;
        let response = router.oneshot(request).await?;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(
            capture
                .lock()
                .ok()
                .and_then(|capture| capture.details(GraphqlMode::Metadata))
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn invalid_or_ambiguous_documents_store_no_user_supplied_metadata() {
        for query in [
            r#"{"query":"query One { a } query Two { b }"}"#,
            r#"{"query":"query Other { a }", "operationName":"Forged"}"#,
            r#"{"query":"{ broken( x: \"unclosed }"}"#,
        ] {
            assert!(details(query.as_bytes(), GraphqlMode::Metadata).is_none());
        }
    }
}
