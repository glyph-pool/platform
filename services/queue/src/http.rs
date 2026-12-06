use std::{env, sync::Arc};

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::model::{EnqueueOutcome, EnqueueRequest, Queue};
use crate::{ConfigError, QueueError, QueueMode, Store};

const INTERNAL_TOKEN_HEADER: &str = "x-internal-token";

/// Queue service state. `pool` is optional so the binary can start without a
/// database and report `503 database_unavailable` instead of crashing.
#[derive(Clone)]
pub struct Service {
    pool: Option<PgPool>,
    mode: QueueMode,
    token: Option<String>,
}

impl Service {
    pub fn new(pool: Option<PgPool>, mode: QueueMode, token: Option<String>) -> Self {
        Self { pool, mode, token }
    }

    /// Read `QUEUE_MODE` and `QUEUE_INTERNAL_TOKEN`.
    pub fn from_env(pool: Option<PgPool>) -> Result<Self, ConfigError> {
        let mode = QueueMode::from_env()?;
        let token = env::var("QUEUE_INTERNAL_TOKEN")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        Ok(Self { pool, mode, token })
    }

    pub fn mode(&self) -> QueueMode {
        self.mode
    }

    pub fn pool(&self) -> Option<&PgPool> {
        self.pool.as_ref()
    }

    fn store(&self) -> Option<Store> {
        self.pool.clone().map(Store::new)
    }
}

/// Router for the queue service. Tests mount the same routes.
pub fn app(state: Arc<Service>) -> Router {
    Router::new()
        .route("/v1/queue/enqueue", post(enqueue_handler))
        .route("/v1/queue/claim", post(claim_handler))
        .route("/v1/queue/ack", post(ack_handler))
        .route("/v1/queue/fail", post(fail_handler))
        .route("/v1/queue/heartbeat", post(heartbeat_handler))
        .route("/v1/queue/stats", get(stats_handler))
        .with_state(state)
}

async fn enqueue_handler(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(response) = authorize(&service, &headers) {
        return response;
    }
    if !service.mode.may_enqueue() {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "queue_disabled");
    }
    let Ok(request) = serde_json::from_slice::<EnqueueRequest>(&body) else {
        return api_error(StatusCode::UNPROCESSABLE_ENTITY, "malformed_request");
    };
    let Some(store) = service.store() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
    };
    match store.enqueue(&request).await {
        Ok(EnqueueOutcome::Created(id)) => {
            (StatusCode::CREATED, Json(json!({ "id": id }))).into_response()
        }
        Ok(EnqueueOutcome::Duplicate { id, state }) => {
            (StatusCode::OK, Json(json!({ "id": id, "state": state }))).into_response()
        }
        Ok(EnqueueOutcome::Backpressure) => api_error(StatusCode::TOO_MANY_REQUESTS, "queue_full"),
        Err(error) => store_error(error),
    }
}

#[derive(Debug, Deserialize)]
struct ClaimBody {
    queue: Queue,
    owner: String,
    #[serde(default = "default_lease_secs")]
    lease_secs: f64,
    #[serde(default = "default_limit")]
    limit: i64,
    #[serde(default = "default_aging_secs")]
    aging_secs: f64,
}

fn default_lease_secs() -> f64 {
    30.0
}

fn default_limit() -> i64 {
    1
}

fn default_aging_secs() -> f64 {
    60.0
}

async fn claim_handler(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(response) = authorize(&service, &headers) {
        return response;
    }
    let Ok(request) = serde_json::from_slice::<ClaimBody>(&body) else {
        return api_error(StatusCode::UNPROCESSABLE_ENTITY, "malformed_request");
    };
    if !service.mode.may_claim() {
        if service.mode == QueueMode::Shadow {
            return (StatusCode::OK, Json(json!({ "claims": [] }))).into_response();
        }
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "queue_disabled");
    }
    let Some(store) = service.store() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
    };
    let Some(lease) = positive_duration(request.lease_secs) else {
        return api_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_lease");
    };
    let Some(aging) = positive_duration(request.aging_secs) else {
        return api_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_aging");
    };
    match store
        .claim(request.queue, &request.owner, lease, request.limit, aging)
        .await
    {
        Ok(claims) => (StatusCode::OK, Json(json!({ "claims": claims }))).into_response(),
        Err(error) => store_error(error),
    }
}

#[derive(Debug, Deserialize)]
struct AckBody {
    job_id: Uuid,
    token: Uuid,
    #[serde(default)]
    receipt_key: Option<String>,
}

async fn ack_handler(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(response) = authorize(&service, &headers) {
        return response;
    }
    let Ok(body) = serde_json::from_slice::<AckBody>(&body) else {
        return api_error(StatusCode::UNPROCESSABLE_ENTITY, "malformed_request");
    };
    let Some(store) = service.store() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
    };
    match store.ack(body.job_id, body.token, body.receipt_key).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => store_error(error),
    }
}

#[derive(Debug, Deserialize)]
struct FailBody {
    job_id: Uuid,
    token: Uuid,
    error: String,
    #[serde(default)]
    retryable: bool,
}

async fn fail_handler(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(response) = authorize(&service, &headers) {
        return response;
    }
    let Ok(body) = serde_json::from_slice::<FailBody>(&body) else {
        return api_error(StatusCode::UNPROCESSABLE_ENTITY, "malformed_request");
    };
    let Some(store) = service.store() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
    };
    match store
        .fail(body.job_id, body.token, &body.error, body.retryable)
        .await
    {
        Ok(state) => (StatusCode::OK, Json(json!({ "state": state }))).into_response(),
        Err(error) => store_error(error),
    }
}

#[derive(Debug, Deserialize)]
struct HeartbeatBody {
    job_id: Uuid,
    token: Uuid,
    lease_secs: f64,
}

async fn heartbeat_handler(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(response) = authorize(&service, &headers) {
        return response;
    }
    let Ok(body) = serde_json::from_slice::<HeartbeatBody>(&body) else {
        return api_error(StatusCode::UNPROCESSABLE_ENTITY, "malformed_request");
    };
    let Some(store) = service.store() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
    };
    let Some(lease) = positive_duration(body.lease_secs) else {
        return api_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_lease");
    };
    match store.heartbeat(body.job_id, body.token, lease).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => store_error(error),
    }
}

async fn stats_handler(State(service): State<Arc<Service>>, headers: HeaderMap) -> Response {
    if let Err(response) = authorize(&service, &headers) {
        return response;
    }
    let Some(store) = service.store() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
    };
    match store.stats().await {
        Ok(queues) => (StatusCode::OK, Json(json!({ "queues": queues }))).into_response(),
        Err(error) => store_error(error),
    }
}

fn authorize(service: &Service, headers: &HeaderMap) -> Result<(), Response> {
    let Some(expected) = service.token.as_deref() else {
        return Ok(());
    };
    let supplied = headers
        .get(INTERNAL_TOKEN_HEADER)
        .and_then(|value| value.to_str().ok());
    if supplied.is_some_and(|value| value == expected) {
        Ok(())
    } else {
        Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"))
    }
}

fn store_error(error: QueueError) -> Response {
    let status = match &error {
        QueueError::Database(_) | QueueError::InvalidData(_) => {
            tracing::error!(error = ?error, "queue database operation failed");
            StatusCode::INTERNAL_SERVER_ERROR
        }
        QueueError::StaleLease => StatusCode::CONFLICT,
        QueueError::NotFound => StatusCode::NOT_FOUND,
        QueueError::DeliveryNotStarted
        | QueueError::UnresolvedDelivery
        | QueueError::AlreadyPosted
        | QueueError::IdempotencyKeyMismatch
        | QueueError::NotSubmit => StatusCode::CONFLICT,
        QueueError::InvalidRequest(_) => StatusCode::UNPROCESSABLE_ENTITY,
    };
    let code = match &error {
        QueueError::Database(_) => "database_error",
        QueueError::InvalidData(_) => "invalid_data",
        QueueError::StaleLease => "stale_lease",
        QueueError::NotFound => "not_found",
        QueueError::DeliveryNotStarted => "delivery_not_started",
        QueueError::UnresolvedDelivery => "unresolved_delivery",
        QueueError::AlreadyPosted => "already_posted",
        QueueError::IdempotencyKeyMismatch => "idempotency_key_mismatch",
        QueueError::NotSubmit => "not_submit",
        QueueError::InvalidRequest(detail) => {
            return (
                status,
                Json(json!({ "error": "invalid_request", "detail": detail })),
            )
                .into_response();
        }
    };
    api_error(status, code)
}

fn api_error(status: StatusCode, code: &'static str) -> Response {
    (status, Json(json!({ "error": code }))).into_response()
}

fn positive_duration(seconds: f64) -> Option<std::time::Duration> {
    std::time::Duration::try_from_secs_f64(seconds)
        .ok()
        .filter(|duration| !duration.is_zero())
}
