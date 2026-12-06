use std::time::Duration;

use glyph_pool_provider_write::{
    AntVerdictBody, ProviderWriter, SolutionSubmission, WriteConfig, WriteError,
};
use serde_json::json;
use wiremock::{
    matchers::{body_json, header, method, path},
    Mock, MockServer, ResponseTemplate,
};

fn submission() -> SolutionSubmission {
    SolutionSubmission {
        epoch: 242,
        identity: "A".repeat(60),
        parent_tick: 0,
        parent_index: 0xFFFF_FFFF,
        anchor_tick: 92_900_000,
        claimed_score: 5258,
        nonce: "01220000000000000000000000000000000000000000000000000000000000ff".to_owned(),
    }
}

fn verdict_body() -> serde_json::Value {
    json!({
        "mode": "live",
        "dedupId": "ant-00000000000000ff",
        "status": "accepted",
        "verdict": "accepted",
        "verdictCode": 0,
        "epoch": 242,
        "receivedTick": 92_900_012,
        "hosted": true
    })
}

fn writer(server: &MockServer, max_retries: u32) -> ProviderWriter {
    let config = WriteConfig::new(server.uri(), "secret-token")
        .unwrap()
        .with_timeout(Duration::from_secs(2))
        .with_max_retries(max_retries);
    ProviderWriter::new(config).unwrap()
}

#[tokio::test]
async fn submit_posts_exact_body_with_bearer_and_decodes_verdict() {
    let server = MockServer::start().await;
    let expected = submission();
    Mock::given(method("POST"))
        .and(path("/v1/ant/solutions"))
        .and(header("authorization", "Bearer secret-token"))
        .and(body_json(json!({
            "epoch": 242,
            "identity": "A".repeat(60),
            "parentTick": 0,
            "parentIndex": 4294967295i64,
            "anchorTick": 92900000,
            "claimedScore": 5258,
            "nonce": "01220000000000000000000000000000000000000000000000000000000000ff"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(verdict_body()))
        .expect(1)
        .mount(&server)
        .await;

    let verdict: AntVerdictBody = writer(&server, 0).submit(&expected).await.unwrap();
    assert_eq!(
        verdict,
        AntVerdictBody {
            mode: "live".into(),
            dedup_id: "ant-00000000000000ff".into(),
            status: "accepted".into(),
            verdict: "accepted".into(),
            verdict_code: 0,
            epoch: 242,
            received_tick: 92_900_012,
            hosted: true,
        }
    );

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.path(), "/v1/ant/solutions");
}

#[tokio::test]
async fn transient_failure_reposts_the_identical_bytes() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/ant/solutions"))
        .respond_with(ResponseTemplate::new(503).set_body_string("busy"))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/ant/solutions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(verdict_body()))
        .mount(&server)
        .await;

    writer(&server, 1).submit(&submission()).await.unwrap();
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2, "one bounded retry is expected");
    assert_eq!(requests[0].body, requests[1].body);
    assert_eq!(requests[0].url.path(), "/v1/ant/solutions");
    assert_eq!(requests[1].url.path(), "/v1/ant/solutions");
}

#[tokio::test]
async fn unauthorized_is_not_retried() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/ant/solutions"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;

    let error = writer(&server, 3).submit(&submission()).await.unwrap_err();
    assert!(matches!(error, WriteError::Unauthorized));
    assert!(error.is_unauthorized());
    assert!(!error.is_transient());
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn conflict_surfaces_without_retry() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/ant/solutions"))
        .respond_with(
            ResponseTemplate::new(409)
                .set_body_json(json!({"title": "Conflict", "detail": "stale epoch"})),
        )
        .mount(&server)
        .await;

    let error = writer(&server, 3).submit(&submission()).await.unwrap_err();
    match error {
        WriteError::Conflict { detail } => assert_eq!(detail, "stale epoch"),
        other => panic!("expected conflict, got {other:?}"),
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn validation_problem_surfaces_the_field_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/ant/solutions"))
        .respond_with(ResponseTemplate::new(422).set_body_json(json!({
            "title": "Unprocessable Entity",
            "status": 422,
            "errors": [
                {"location": "body.anchorTick", "message": "outside the freshness window"}
            ]
        })))
        .mount(&server)
        .await;

    let error = writer(&server, 0).submit(&submission()).await.unwrap_err();
    match error {
        WriteError::Status { status, detail } => {
            assert_eq!(status, 422);
            assert_eq!(detail, "body.anchorTick: outside the freshness window");
        }
        other => panic!("expected status error, got {other:?}"),
    }
}

#[tokio::test]
async fn verdict_extra_fields_are_ignored() {
    let server = MockServer::start().await;
    let mut body = verdict_body();
    body["$schema"] = json!("https://qubic-sol-submit.minerlab.io/schemas/AntVerdictBody.json");
    Mock::given(method("POST"))
        .and(path("/v1/ant/solutions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&server)
        .await;

    let verdict = writer(&server, 0).submit(&submission()).await.unwrap();
    assert_eq!(verdict.dedup_id, "ant-00000000000000ff");
    assert_eq!(verdict.status, "accepted");
}

#[tokio::test]
async fn no_claim_or_release_endpoint_is_ever_called() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/ant/solutions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(verdict_body()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/computors/claim"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/computors/release"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    writer(&server, 0).submit(&submission()).await.unwrap();
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.path(), "/v1/ant/solutions");
}
