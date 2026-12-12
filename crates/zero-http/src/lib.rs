//! Shared HTTP scaffolding for the 0 suite.
//!
//! The seed is [`AppError`]: one application error type that maps to clean HTTP responses and **never leaks
//! internals** — database and internal errors are logged and returned as a generic 500, while the
//! caller-facing variants carry a short message. Every 0-suite backend returns the same shapes, so clients
//! (and agents) see a consistent error contract.
//!
//! An app re-exports it so call sites stay put:
//!
//! ```ignore
//! // crates/server/src/error.rs
//! pub use zero_http::{AppError, Result};
//! ```

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

/// Application error type. Maps to HTTP responses and never leaks internals.
#[derive(Debug)]
pub enum AppError {
    /// 400 — a caller mistake, with a short, safe message.
    BadRequest(&'static str),
    /// 401 — not authenticated.
    Unauthorized,
    /// 403 — authenticated but not allowed.
    Forbidden,
    /// 404 — no such resource.
    NotFound,
    /// 409 — conflicts with current state, with a short, safe message.
    Conflict(&'static str),
    /// 429 — too many requests (e.g. a login lockout). `Some(secs)` sets a `Retry-After` header.
    TooManyRequests(Option<u64>),
    /// A database error — logged, returned as a generic 500.
    Db(sqlx::Error),
    /// Any other internal failure — logged, returned as a generic 500.
    Internal(anyhow::Error),
}

/// Convenience alias for a handler/command result.
pub type Result<T> = std::result::Result<T, AppError>;

impl From<sqlx::Error> for AppError {
    fn from(e: sqlx::Error) -> Self {
        AppError::Db(e)
    }
}

impl From<anyhow::Error> for AppError {
    fn from(e: anyhow::Error) -> Self {
        AppError::Internal(e)
    }
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AppError::BadRequest(m) => write!(f, "bad request: {m}"),
            AppError::Unauthorized => f.write_str("unauthorized"),
            AppError::Forbidden => f.write_str("forbidden"),
            AppError::NotFound => f.write_str("not found"),
            AppError::Conflict(m) => write!(f, "conflict: {m}"),
            AppError::TooManyRequests(_) => f.write_str("too many requests"),
            AppError::Db(_) => f.write_str("database error"),
            AppError::Internal(_) => f.write_str("internal error"),
        }
    }
}

impl std::error::Error for AppError {}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        // Capture any Retry-After before `self` is consumed by the match below.
        let retry_after = match &self {
            AppError::TooManyRequests(secs) => *secs,
            _ => None,
        };
        let (status, msg) = match self {
            AppError::BadRequest(m) => (StatusCode::BAD_REQUEST, m.to_string()),
            AppError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized".to_string()),
            AppError::Forbidden => (StatusCode::FORBIDDEN, "forbidden".to_string()),
            AppError::NotFound => (StatusCode::NOT_FOUND, "not found".to_string()),
            AppError::Conflict(m) => (StatusCode::CONFLICT, m.to_string()),
            AppError::TooManyRequests(_) => (
                StatusCode::TOO_MANY_REQUESTS,
                "too many requests".to_string(),
            ),
            AppError::Db(e) => {
                tracing::error!("database error: {e}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal error".to_string(),
                )
            }
            AppError::Internal(e) => {
                tracing::error!("internal error: {e:#}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal error".to_string(),
                )
            }
        };
        let mut resp = (status, Json(json!({ "error": msg }))).into_response();
        if let Some(secs) = retry_after {
            if let Ok(v) = axum::http::HeaderValue::from_str(&secs.to_string()) {
                resp.headers_mut()
                    .insert(axum::http::header::RETRY_AFTER, v);
            }
        }
        resp
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    fn status_of(e: AppError) -> StatusCode {
        e.into_response().status()
    }

    #[test]
    fn maps_to_expected_statuses() {
        assert_eq!(
            status_of(AppError::BadRequest("x")),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(status_of(AppError::Unauthorized), StatusCode::UNAUTHORIZED);
        assert_eq!(status_of(AppError::Forbidden), StatusCode::FORBIDDEN);
        assert_eq!(status_of(AppError::NotFound), StatusCode::NOT_FOUND);
        assert_eq!(status_of(AppError::Conflict("x")), StatusCode::CONFLICT);
        assert_eq!(
            status_of(AppError::TooManyRequests(Some(5))),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            status_of(AppError::Internal(anyhow::anyhow!("boom"))),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
