//! What every route shares: the state, errors, and JSON bodies.

use std::{borrow::Cow, sync::Arc};

use axum::{
    Json,
    body::Bytes,
    extract::{FromRequest, Request},
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use sea_orm::{ConnAcquireErr, DatabaseConnection, DbErr, TransactionError};
use serde::de::DeserializeOwned;

/// What the routes share.
#[derive(Clone)]
pub struct AppState {
    pub db: DatabaseConnection,
    /// The shared pool new zones go to (`--default-pool`); `None`: the only
    /// shared pool, if there is exactly one.
    pub default_pool: Option<String>,
    /// Wakes the sync streams of a pool whose log grew.
    pub wakes: crate::changelog::Wakes,
    /// The open sync streams of the nodes.
    pub sessions: crate::nodes::Sessions,
    /// The gRPC endpoint as nodes reach it and the CA's fingerprint: what
    /// join tokens carry.
    pub grpc_url: Arc<str>,
    pub ca_fingerprint: Arc<str>,
    /// Seals private DNSSEC keys; `None`: DNSSEC is not set up.
    pub sealer: Option<Arc<crate::sealer::Sealer>>,
    /// Asks parents for DS records; `None`: no resolver to find them.
    pub ds_prober: Option<Arc<crate::dsprobe::Prober>>,
    /// Quotas of every account.
    pub limits: crate::limits::Limits,
    /// Secondary zones' transfers and NOTIFYs: their settings, and what
    /// wakes their scheduler.
    pub transfers: Arc<crate::secondary::Transfers>,
    /// What health checks may be.
    pub health: crate::health::Settings,
    /// Whether zones without apex NS records get them when a pool's name
    /// servers are set (`--apex-ns-backfill`).
    pub apex_ns_backfill: crate::nameservers::Backfill,
    /// The names of the SOA in exports and NOTIFYs.
    pub soa_names: crate::zonefile::SoaNames,
}

impl AppState {
    /// The join token of setup key `key`.
    pub fn join_token(&self, key: &str) -> String {
        crate::nodes::join_token(&self.grpc_url, &self.ca_fingerprint, key)
    }
}

/// An error answer: `{"error":{"message":"...","status":404}}`. Clients
/// can use the optional error code without parsing the message.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: Cow<'static, str>,
    /// The message as plain text, as for a path no route matches.
    plain: bool,
    code: Option<&'static str>,
    /// Seconds for a `Retry-After` header: the request may well work then.
    retry_after: Option<u32>,
}

/// What a busy answer ([`ApiError::busy`]) tells the client to wait.
const RETRY_AFTER_SECONDS: u32 = 1;

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<Cow<'static, str>>) -> ApiError {
        ApiError {
            status,
            message: message.into(),
            code: None,
            plain: false,
            retry_after: None,
        }
    }

    pub fn standing(code: &'static str, message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            code: Some(code),
            ..Self::new(StatusCode::PAYMENT_REQUIRED, message)
        }
    }

    /// `404 page not found` in plain text: a path no route matches.
    pub fn page_not_found() -> ApiError {
        ApiError {
            status: StatusCode::NOT_FOUND,
            message: Cow::Borrowed("404 page not found"),
            code: None,
            plain: true,
            retry_after: None,
        }
    }

    /// 503 with `Retry-After`: the control plane is too busy right now (no
    /// database connection free in time, say), the request itself is fine.
    pub fn busy(message: &'static str) -> ApiError {
        ApiError {
            retry_after: Some(RETRY_AFTER_SECONDS),
            ..ApiError::new(StatusCode::SERVICE_UNAVAILABLE, message)
        }
    }

    pub fn unauthorized() -> ApiError {
        ApiError::new(StatusCode::UNAUTHORIZED, "Not Authorized")
    }

    pub fn forbidden() -> ApiError {
        ApiError::new(StatusCode::FORBIDDEN, "Forbidden")
    }

    pub fn not_found(message: &'static str) -> ApiError {
        ApiError::new(StatusCode::NOT_FOUND, message)
    }

    pub fn bad_request(message: impl Into<Cow<'static, str>>) -> ApiError {
        ApiError::new(StatusCode::BAD_REQUEST, message)
    }

    pub fn internal() -> ApiError {
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.status.as_u16(), self.message)
    }
}

impl std::error::Error for ApiError {}

impl From<DbErr> for ApiError {
    fn from(e: DbErr) -> ApiError {
        // No connection free in time: every one is in use, nothing broke.
        if matches!(e, DbErr::ConnectionAcquire(ConnAcquireErr::Timeout)) {
            tracing::warn!("database: {e}");
            return ApiError::busy("The control plane is busy, try again later");
        }
        // The text stays in the log, never goes to the client.
        tracing::error!("database: {e}");
        ApiError::internal()
    }
}

impl From<TransactionError<ApiError>> for ApiError {
    fn from(e: TransactionError<ApiError>) -> ApiError {
        match e {
            TransactionError::Connection(e) => e.into(),
            TransactionError::Transaction(e) => e,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if self.plain {
            return (
                self.status,
                [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                format!("{}\n", self.message),
            )
                .into_response();
        }
        let mut body = serde_json::json!({
            "error": { "message": self.message, "status": self.status.as_u16() }
        });
        if let Some(code) = self.code {
            body["error"]["code"] = code.into();
        }
        let mut response = (self.status, Json(body)).into_response();
        if let Some(seconds) = self.retry_after {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, seconds.into());
        }
        response
    }
}

/// A JSON request body, whatever its Content-Type: an object without NUL
/// characters in any string (Postgres refuses them in text). One that does
/// not decode, is no object (or none) is 400 `invalid body`, one that is
/// too large 413.
pub struct JsonBody<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for JsonBody<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = Bytes::from_request(req, state).await.map_err(|e| {
            if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
                ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "request body too large")
            } else {
                ApiError::bad_request("invalid body")
            }
        })?;
        parse_object(&bytes).map(JsonBody)
    }
}

/// The JSON object in `bytes` as a `T`; see [`JsonBody`].
pub fn parse_object<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ApiError> {
    let invalid = || ApiError::bad_request("invalid body");
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    // Structs would also take an array, field by field.
    if !value.is_object() {
        return Err(invalid());
    }
    if has_nul(&value) {
        return Err(ApiError::bad_request(
            "strings must not contain NUL characters",
        ));
    }
    serde_json::from_value(value).map_err(|_| invalid())
}

fn has_nul(value: &serde_json::Value) -> bool {
    use serde_json::Value;
    match value {
        Value::String(s) => s.contains('\0'),
        Value::Array(a) => a.iter().any(has_nul),
        Value::Object(o) => o.iter().any(|(k, v)| k.contains('\0') || has_nul(v)),
        _ => false,
    }
}

/// Middleware: a path with a control character (percent-encoded or not) is
/// 400; no id or name has one, and Postgres refuses NUL in text.
pub async fn reject_control_chars(req: Request, next: Next) -> Response {
    if path_has_control_char(req.uri().path()) {
        return ApiError::bad_request("path must not contain control characters").into_response();
    }
    next.run(req).await
}

fn path_has_control_char(path: &str) -> bool {
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let mut byte = bytes[i];
        if byte == b'%'
            && let Some(hex) = path.get(i + 1..i + 3)
            && let Ok(decoded) = u8::from_str_radix(hex, 16)
        {
            byte = decoded;
            i += 2;
        }
        if byte < 0x20 || byte == 0x7f {
            return true;
        }
        i += 1;
    }
    false
}

/// `name` trimmed, if it has 1 to 100 characters; else a 400 naming `what`.
pub fn check_name(name: &str, what: &str) -> Result<String, ApiError> {
    let name = name.trim();
    let chars = name.chars().count();
    if !(1..=100).contains(&chars) {
        return Err(ApiError::bad_request(format!(
            "{what} must have 1 to 100 characters"
        )));
    }
    Ok(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn standing_response_has_a_machine_readable_code() {
        let err = ApiError::standing("zone_limit", "limit reached");
        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::PAYMENT_REQUIRED);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let decoded: miggidns_api::types::ErrorBody = serde_json::from_slice(&body).unwrap();
        assert_eq!(decoded.error.code.as_deref(), Some("zone_limit"));
        assert_eq!(decoded.error.message, "limit reached");
    }

    #[test]
    fn no_free_connection_is_503_with_retry_after() {
        let e: ApiError = DbErr::ConnectionAcquire(ConnAcquireErr::Timeout).into();
        let response = e.into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::RETRY_AFTER], "1");

        let e: ApiError = DbErr::Custom("broken".into()).into();
        let response = e.into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(response.headers().get(header::RETRY_AFTER).is_none());
    }
}
