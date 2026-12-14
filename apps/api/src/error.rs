//! Opaque error handling.
//!
//! Clients only ever see a short, fixed message plus a request id. Internal
//! details (SQL errors, stack context, upstream responses) are logged through
//! `tracing` with the same request id and never serialized into responses.

use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, Request};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::de::DeserializeOwned;
use serde_json::json;
use validator::Validate;

tokio::task_local! {
    static REQUEST_ID: String;
}

/// Current request id (set by [`request_context`]), or "-" outside a request.
pub fn current_request_id() -> String {
    REQUEST_ID
        .try_with(|id| id.clone())
        .unwrap_or_else(|_| "-".to_string())
}

/// Makes the request id (assigned by `SetRequestIdLayer`) available to error
/// rendering for the lifetime of the request.
pub async fn request_context(req: Request, next: Next) -> Response {
    let id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .filter(|v| v.len() <= 64 && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        .map(str::to_owned)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    REQUEST_ID.scope(id, next.run(req)).await
}

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("bad request: {0}")]
    BadRequest(&'static str),
    #[error("validation failed")]
    Validation(Vec<String>),
    #[error("unsupported media type")]
    UnsupportedMediaType,
    #[error("unauthorized")]
    Unauthorized,
    #[error("forbidden")]
    Forbidden,
    #[error("not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(&'static str),
    /// The org's plan does not include this feature (HTTP 402).
    #[error("payment required: {0}")]
    PaymentRequired(&'static str),
    #[error("payload too large")]
    PayloadTooLarge,
    #[error("rate limited")]
    RateLimited { retry_after_secs: u64 },
    #[error("service unavailable")]
    ServiceUnavailable,
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

impl From<sqlx::Error> for AppError {
    fn from(e: sqlx::Error) -> Self {
        AppError::Internal(anyhow::Error::new(e).context("database error"))
    }
}

impl From<redis::RedisError> for AppError {
    fn from(e: redis::RedisError) -> Self {
        AppError::Internal(anyhow::Error::new(e).context("redis error"))
    }
}

impl AppError {
    pub fn status(&self) -> StatusCode {
        match self {
            AppError::BadRequest(_) | AppError::Validation(_) => StatusCode::BAD_REQUEST,
            AppError::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            AppError::Unauthorized => StatusCode::UNAUTHORIZED,
            AppError::Forbidden => StatusCode::FORBIDDEN,
            AppError::NotFound => StatusCode::NOT_FOUND,
            AppError::Conflict(_) => StatusCode::CONFLICT,
            AppError::PaymentRequired(_) => StatusCode::PAYMENT_REQUIRED,
            AppError::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            AppError::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            AppError::ServiceUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            AppError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let request_id = current_request_id();
        let status = self.status();
        let body = match &self {
            AppError::Internal(err) => {
                tracing::error!(request_id = %request_id, error = ?err, "internal error");
                json!({ "error": "Internal error", "request_id": request_id })
            }
            AppError::ServiceUnavailable => {
                tracing::warn!(request_id = %request_id, "dependency unavailable");
                json!({ "error": "Service unavailable", "request_id": request_id })
            }
            AppError::Validation(fields) => {
                json!({ "error": "Validation failed", "fields": fields, "request_id": request_id })
            }
            AppError::BadRequest(msg) => json!({ "error": msg, "request_id": request_id }),
            AppError::Conflict(msg) | AppError::PaymentRequired(msg) => {
                json!({ "error": msg, "request_id": request_id })
            }
            AppError::UnsupportedMediaType => {
                json!({ "error": "Content-Type must be application/json", "request_id": request_id })
            }
            AppError::Unauthorized => json!({ "error": "Unauthorized", "request_id": request_id }),
            AppError::Forbidden => json!({ "error": "Forbidden", "request_id": request_id }),
            AppError::NotFound => json!({ "error": "Not found", "request_id": request_id }),
            AppError::PayloadTooLarge => {
                json!({ "error": "Payload too large", "request_id": request_id })
            }
            AppError::RateLimited { .. } => {
                json!({ "error": "Too many requests", "request_id": request_id })
            }
        };
        let mut resp = (status, Json(body)).into_response();
        if let AppError::RateLimited { retry_after_secs } = self {
            if let Ok(v) = HeaderValue::from_str(&retry_after_secs.max(1).to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, v);
            }
        }
        resp
    }
}

/// Used by `CatchPanicLayer`: a panic becomes an opaque 500, details only in logs.
pub fn panic_response(err: Box<dyn std::any::Any + Send + 'static>) -> Response {
    let detail = err
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| err.downcast_ref::<&str>().copied())
        .unwrap_or("unknown panic");
    AppError::Internal(anyhow::anyhow!("handler panicked: {detail}")).into_response()
}

/// Fallback for unknown routes: identical shape to every other 404.
pub async fn not_found() -> AppError {
    AppError::NotFound
}

/// JSON body extractor that (1) requires `application/json`, (2) maps every
/// serde/size rejection to a sanitized error and (3) runs `validator` rules.
pub struct ValidatedJson<T>(pub T);

impl<S, T> FromRequest<S> for ValidatedJson<T>
where
    T: DeserializeOwned + Validate,
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let value = match Json::<T>::from_request(req, state).await {
            Ok(Json(v)) => v,
            Err(JsonRejection::MissingJsonContentType(_)) => {
                return Err(AppError::UnsupportedMediaType)
            }
            Err(JsonRejection::BytesRejection(r))
                if r.status() == StatusCode::PAYLOAD_TOO_LARGE =>
            {
                return Err(AppError::PayloadTooLarge)
            }
            Err(_) => return Err(AppError::BadRequest("Malformed JSON body")),
        };
        value.validate().map_err(|errs| {
            let mut fields: Vec<String> =
                errs.field_errors().keys().map(|k| k.to_string()).collect();
            fields.sort();
            AppError::Validation(fields)
        })?;
        Ok(ValidatedJson(value))
    }
}
