use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use chrono::{Duration as ChronoDuration, Utc};
use glyph_pool_common::Metrics;
use glyph_pool_coordinator::{router, Coordinator, CoordinatorConfig, DbSnapshot, Inventory};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

#[derive(Clone)]
struct FixedInventory(DbSnapshot);

impl Inventory for FixedInventory {
    fn load<'a>(
        &'a self,
        _worker_stale_after: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<DbSnapshot, String>> + Send + 'a>> {
        let snapshot = self.0.clone();
        Box::pin(async move { Ok(snapshot) })
    }
}

fn snapshot() -> DbSnapshot {
    DbSnapshot {
        epoch: 242,
        tick: 92_900_000,
        last_success_at: Some(Utc::now()),
        assignments: 180,
        live: 150,
        should_mine_for: 140,
        qualified: 120,
        free_identities: 136,
        workers_active: 3,
        workers_stale: 0,
        workers_disabled: 0,
        leases_active: 4,
        oldest_lease_age_secs: 42,
        expired_open: 0,
    }
}

fn config(server: &MockServer) -> CoordinatorConfig {
    let mut config = CoordinatorConfig::new("postgres://coordinator-test/not-used");
    config.gateway_url = Some(server.uri());
    config.indexer_url = Some(server.uri());
    config.scheduler_url = Some(server.uri());
    config.submitter_url = Some(server.uri());
    config.http_timeout = Duration::from_secs(2);
    config
}

async fn mount_gateway(server: &MockServer, live: bool) {
    Mock::given(method("GET"))
        .and(path("/v1/pool/summary"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "mode": if live { "live" } else { "demo" },
            "epoch": 242,
            "tick": 92_900_000,
            "stale": !live,
            "last_success_at": Utc::now().to_rfc3339(),
            "age_secs": 5,
            "counters_source": "database",
            "workers_online": 3,
            "leases_active": 4,
            "candidates_verified": 7,
            "seats": { "target": 180, "active": 120, "known": true },
            "fees": { "pool_percent": 2.0, "provider_percent": 6.0 }
        })))
        .mount(server)
        .await;
}

async fn mount_indexer(server: &MockServer, fresh: bool) {
    let last_success = if fresh {
        Utc::now()
    } else {
        Utc::now() - ChronoDuration::seconds(600)
    };
    Mock::given(method("GET"))
        .and(path("/v1/indexer/status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "epoch": 242,
            "tick": 92_900_000,
            "assignments": 180,
            "live": 150,
            "should_mine_for": 140,
            "qualified": 120,
            "seats_known": true,
            "last_success_at": last_success.to_rfc3339(),
            "stale": !fresh,
            "ready": fresh,
            "last_error": null
        })))
        .mount(server)
        .await;
}

async fn mount_scheduler(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/v1/scheduler/status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "ok",
            "draining": false,
            "seat_mode": "incumbent"
        })))
        .mount(server)
        .await;
}

async fn mount_submitter(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/v1/submitter/status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "ok",
            "mode": "canary",
            "open": false,
            "reason": null,
            "database": true,
            "submissions": {
                "total": 30,
                "pending": 1,
                "accepted": 20,
                "rejected": 9,
                "expired": 0,
                "retracted": 0,
                "retryable": 0
            }
        })))
        .mount(server)
        .await;
}

async fn mount_healthy(server: &MockServer) {
    mount_gateway(server, true).await;
    mount_indexer(server, true).await;
    mount_scheduler(server).await;
    mount_submitter(server).await;
}

async fn get_status(coordinator: Coordinator) -> (StatusCode, Value) {
    let response = router(coordinator)
        .oneshot(
            Request::builder()
                .uri("/v1/coordinator/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
async fn healthy_sources_report_ok() {
    let server = MockServer::start().await;
    mount_healthy(&server).await;
    let metrics = Metrics::new("coordinator");
    let coordinator = Coordinator::new(
        config(&server),
        Arc::new(FixedInventory(snapshot())),
        metrics.clone(),
    );

    let assessment = coordinator.poll_once().await;
    assert!(assessment.ready, "{assessment:?}");
    assert_eq!(assessment.status, "ok");
    assert_eq!(assessment.free_identities, Some(136));
    assert_eq!(assessment.workers.active, Some(3));
    assert_eq!(assessment.leases.oldest_age_secs, Some(42));
    assert_eq!(assessment.sources.len(), 5);
    assert!(coordinator.is_ready());

    let (code, body) = get_status(coordinator).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["status"], "ok");
    assert_eq!(body["ready"], true);
    assert_eq!(body["free_identities"], 136);
    assert_eq!(body["actions"]["mode"], "observe_only");
    assert_eq!(body["actions"]["applied"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn stale_provider_fails_closed() {
    let server = MockServer::start().await;
    mount_gateway(&server, true).await;
    mount_indexer(&server, false).await;
    mount_scheduler(&server).await;
    mount_submitter(&server).await;
    let metrics = Metrics::new("coordinator");
    let coordinator = Coordinator::new(
        config(&server),
        Arc::new(FixedInventory(snapshot())),
        metrics.clone(),
    );

    let assessment = coordinator.poll_once().await;
    assert!(!assessment.ready, "{assessment:?}");
    assert_eq!(assessment.status, "stale");
    assert!(assessment
        .recommendations
        .iter()
        .any(|recommendation| recommendation.code == "provider_stale"));
    assert!(!coordinator.is_ready());
    assert!(metrics.render().contains("glyph_pool_coordinator_phase 3"));

    let (code, body) = get_status(coordinator).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["status"], "stale");
    assert_eq!(body["ready"], false);
}

#[tokio::test]
async fn unavailable_optional_source_degrades_without_stale_data() {
    let server = MockServer::start().await;
    mount_gateway(&server, true).await;
    mount_indexer(&server, true).await;
    mount_scheduler(&server).await;
    // No submitter mock: the endpoint returns 404.
    let metrics = Metrics::new("coordinator");
    let coordinator = Coordinator::new(
        config(&server),
        Arc::new(FixedInventory(snapshot())),
        metrics.clone(),
    );

    let assessment = coordinator.poll_once().await;
    assert!(assessment.ready, "{assessment:?}");
    assert_eq!(assessment.status, "degraded");
    assert!(!assessment.submissions.source_ok);
    assert!(assessment
        .recommendations
        .iter()
        .any(|recommendation| recommendation.code == "submitter_unreachable"));
}
