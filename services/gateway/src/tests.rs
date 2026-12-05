use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use glyph_pool_common::Metrics;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::{router, GatewayState};

fn test_app() -> Router {
    router(GatewayState::new(Metrics::new("gateway")))
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Option<Value>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let request = match body {
        Some(body) => builder
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = if bytes.is_empty() {
        None
    } else {
        Some(serde_json::from_slice(&bytes).unwrap())
    };
    (status, value)
}

async fn register(app: &Router, name: &str) -> (String, String) {
    let (status, body) = call(
        app,
        "POST",
        "/v1/workers/register",
        None,
        Some(json!({"name": name, "version": "0.1.0"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body = body.unwrap();
    (
        body["worker_id"].as_str().unwrap().to_owned(),
        body["token"].as_str().unwrap().to_owned(),
    )
}

async fn pull(app: &Router, worker_id: &str, token: &str) -> Value {
    let (status, body) = call(
        app,
        "POST",
        "/v1/leases:pull",
        Some(token),
        Some(json!({"worker_id": worker_id, "max_leases": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    body.unwrap()["lease"].clone()
}

fn candidate(lease: &Value, worker_id: &str, nonce: u64, score: u64) -> Value {
    json!({
        "lease_id": lease["lease_id"],
        "worker_id": worker_id,
        "nonce": nonce,
        "score": score,
        "payload_hash": "ab".repeat(32)
    })
}

#[tokio::test]
async fn register_returns_worker_id_and_token() {
    let app = test_app();
    let (status, body) = call(
        &app,
        "POST",
        "/v1/workers/register",
        None,
        Some(json!({"name": "rig-1", "version": "0.1.0"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body = body.unwrap();
    assert!(body["worker_id"].as_str().unwrap().starts_with("w_"));
    assert!(body["token"].as_str().unwrap().starts_with("wk_"));
}

#[tokio::test]
async fn register_rejects_blank_name() {
    let app = test_app();
    let (status, _) = call(
        &app,
        "POST",
        "/v1/workers/register",
        None,
        Some(json!({"name": "  ", "version": "0.1.0"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn pull_requires_bearer_token() {
    let app = test_app();
    let (status, body) = call(
        &app,
        "POST",
        "/v1/leases:pull",
        None,
        Some(json!({"worker_id": "w_000001", "max_leases": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body.unwrap()["error"], "missing_bearer_token");
}

#[tokio::test]
async fn pull_rejects_invalid_token() {
    let app = test_app();
    let (status, body) = call(
        &app,
        "POST",
        "/v1/leases:pull",
        Some("wk_not-real"),
        Some(json!({"worker_id": "w_000001", "max_leases": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body.unwrap()["error"], "invalid_token");
}

#[tokio::test]
async fn pull_rejects_worker_mismatch() {
    let app = test_app();
    let (worker_a, _) = register(&app, "rig-a").await;
    let (_, token_b) = register(&app, "rig-b").await;

    let (status, body) = call(
        &app,
        "POST",
        "/v1/leases:pull",
        Some(&token_b),
        Some(json!({"worker_id": worker_a, "max_leases": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body.unwrap()["error"], "worker_mismatch");
}

#[tokio::test]
async fn pull_returns_lease_with_contract_fields() {
    let app = test_app();
    let (worker_id, token) = register(&app, "rig-a").await;
    let lease = pull(&app, &worker_id, &token).await;

    assert!(lease["lease_id"].as_str().unwrap().starts_with("l_"));
    assert_eq!(lease["identity"], "ID-0001");
    assert_eq!(lease["epoch"], 228);
    assert_eq!(lease["anchor_tick"], 0);
    assert_eq!(lease["nonce_count"], 1_000);
    assert_eq!(lease["expires_at_tick"], 120);
    assert_eq!(lease["task_hash"].as_str().unwrap().len(), 64);
}

#[tokio::test]
async fn valid_candidate_is_accepted_and_counted() {
    let app = test_app();
    let (worker_id, token) = register(&app, "rig-a").await;
    let lease = pull(&app, &worker_id, &token).await;
    let nonce = lease["nonce_start"].as_u64().unwrap() + 7;

    let (status, body) = call(
        &app,
        "POST",
        "/v1/candidates",
        Some(&token),
        Some(candidate(&lease, &worker_id, nonce, 456)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body = body.unwrap();
    assert_eq!(body["status"], "accepted");
    assert!(body["candidate_id"].as_str().unwrap().starts_with("c_"));
    assert!(body["reason"].is_null());

    let (_, summary) = call(&app, "GET", "/v1/pool/summary", None, None).await;
    let summary = summary.unwrap();
    assert_eq!(summary["workers_online"], 1);
    assert_eq!(summary["leases_active"], 1);
    assert_eq!(summary["candidates_verified"], 1);
}

#[tokio::test]
async fn nonce_outside_lease_is_rejected() {
    let app = test_app();
    let (worker_id, token) = register(&app, "rig-a").await;
    let lease = pull(&app, &worker_id, &token).await;
    let nonce = lease["nonce_start"].as_u64().unwrap() + lease["nonce_count"].as_u64().unwrap();

    let (status, body) = call(
        &app,
        "POST",
        "/v1/candidates",
        Some(&token),
        Some(candidate(&lease, &worker_id, nonce, 456)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body = body.unwrap();
    assert_eq!(body["status"], "rejected");
    assert_eq!(body["reason"], "nonce_out_of_range");
}

#[tokio::test]
async fn zero_score_is_rejected() {
    let app = test_app();
    let (worker_id, token) = register(&app, "rig-a").await;
    let lease = pull(&app, &worker_id, &token).await;
    let nonce = lease["nonce_start"].as_u64().unwrap();

    let (_, body) = call(
        &app,
        "POST",
        "/v1/candidates",
        Some(&token),
        Some(candidate(&lease, &worker_id, nonce, 0)),
    )
    .await;
    assert_eq!(body.unwrap()["reason"], "score_not_positive");
}

#[tokio::test]
async fn candidate_from_another_worker_is_rejected() {
    let app = test_app();
    let (worker_a, token_a) = register(&app, "rig-a").await;
    let (worker_b, token_b) = register(&app, "rig-b").await;
    let lease = pull(&app, &worker_a, &token_a).await;
    let nonce = lease["nonce_start"].as_u64().unwrap();

    let (_, body) = call(
        &app,
        "POST",
        "/v1/candidates",
        Some(&token_b),
        Some(candidate(&lease, &worker_b, nonce, 456)),
    )
    .await;
    let body = body.unwrap();
    assert_eq!(body["status"], "rejected");
    assert_eq!(body["reason"], "lease_worker_mismatch");
}

#[tokio::test]
async fn unknown_lease_is_rejected() {
    let app = test_app();
    let (worker_id, token) = register(&app, "rig-a").await;
    let lease = json!({"lease_id": "l_999999"});

    let (_, body) = call(
        &app,
        "POST",
        "/v1/candidates",
        Some(&token),
        Some(candidate(&lease, &worker_id, 0, 1)),
    )
    .await;
    assert_eq!(body.unwrap()["reason"], "lease_not_found");
}

#[tokio::test]
async fn expired_lease_is_rejected() {
    let state = GatewayState::new(Metrics::new("gateway"));
    let app = router(state.clone());
    let (worker_id, token) = register(&app, "rig-a").await;
    let lease = pull(&app, &worker_id, &token).await;
    for record in state.write().leases.values_mut() {
        record.lease.expires_at_tick = 0;
    }

    let nonce = lease["nonce_start"].as_u64().unwrap();
    let (_, body) = call(
        &app,
        "POST",
        "/v1/candidates",
        Some(&token),
        Some(candidate(&lease, &worker_id, nonce, 456)),
    )
    .await;
    assert_eq!(body.unwrap()["reason"], "lease_expired");
}

#[tokio::test]
async fn malformed_payload_hash_is_rejected() {
    let app = test_app();
    let (worker_id, token) = register(&app, "rig-a").await;
    let lease = pull(&app, &worker_id, &token).await;
    let nonce = lease["nonce_start"].as_u64().unwrap();
    let mut payload = candidate(&lease, &worker_id, nonce, 456);
    payload["payload_hash"] = json!("not-hex");

    let (_, body) = call(&app, "POST", "/v1/candidates", Some(&token), Some(payload)).await;
    assert_eq!(body.unwrap()["reason"], "invalid_payload_hash");
}

#[tokio::test]
async fn candidate_requires_bearer_token() {
    let app = test_app();
    let (worker_id, token) = register(&app, "rig-a").await;
    let lease = pull(&app, &worker_id, &token).await;
    let nonce = lease["nonce_start"].as_u64().unwrap();

    let (status, _) = call(
        &app,
        "POST",
        "/v1/candidates",
        None,
        Some(candidate(&lease, &worker_id, nonce, 456)),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn pool_summary_matches_contract_defaults() {
    let app = test_app();
    let (status, body) = call(&app, "GET", "/v1/pool/summary", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let summary = body.unwrap();
    assert_eq!(summary["epoch"], 228);
    assert_eq!(summary["tick"], 0);
    assert_eq!(summary["workers_online"], 0);
    assert_eq!(summary["leases_active"], 0);
    assert_eq!(summary["candidates_verified"], 0);
    assert_eq!(summary["seats"]["target"], 225);
    assert_eq!(summary["seats"]["active"], 0);
    assert_eq!(summary["fees"]["pool_percent"], 1.2);
    assert_eq!(summary["fees"]["provider_percent"], 6.0);
}

#[tokio::test]
async fn governance_proposals_are_public_and_empty() {
    let app = test_app();
    let (status, body) = call(&app, "GET", "/v1/governance/proposals", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.unwrap(), json!({"proposals": []}));
}
