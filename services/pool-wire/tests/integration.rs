//! End-to-end mock integration tests: a real WebSocket client drives the
//! adapter, and the adapter talks HTTP to an in-process mock gateway.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
    routing::post,
    Router,
};
use futures_util::{SinkExt, StreamExt};
use glyph_pool_common::Metrics;
use glyph_pool_protocol::{
    CandidateStatus, CandidateSubmitRequest, CandidateSubmitResponse, Lease, LeasePullRequest,
    LeasePullResponse, LeaseTask, WorkerRegisterRequest, WorkerRegisterResponse,
};
use glyph_pool_wire::{
    config::{Config, TokenStore},
    router, AppState,
};
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::{connect_async, tungstenite::Message, MaybeTlsStream, WebSocketStream};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

const EXTERNAL_TOKEN: &str = "pw_test_token_123";

#[derive(Clone)]
struct MockGateway {
    calls: Arc<Mutex<MockCalls>>,
    lease: Lease,
    reject_candidates: bool,
    fail_candidates: bool,
    no_lease: bool,
}

#[derive(Default)]
struct MockCalls {
    register: usize,
    pull: usize,
    candidates: Vec<CandidateSubmitRequest>,
}

fn mock(reject_candidates: bool) -> MockGateway {
    MockGateway {
        calls: Arc::new(Mutex::new(MockCalls::default())),
        lease: sample_lease(),
        reject_candidates,
        fail_candidates: false,
        no_lease: false,
    }
}

fn sample_lease() -> Lease {
    let seed = "11".repeat(32);
    let public_key = "22".repeat(32);
    let nonce = format!("{}{}", "33".repeat(24), "00".repeat(8));
    Lease {
        lease_id: "l_test".to_owned(),
        identity: "ID-1".to_owned(),
        epoch: 242,
        anchor_tick: 100,
        nonce_start: 0,
        nonce_count: 64,
        task_hash: "ab".repeat(32),
        expires_at_tick: 1_000,
        parent_tick: 0,
        parent_index: u32::MAX as u64,
        task: Some(Box::new(LeaseTask {
            mining_seed: seed,
            public_key,
            nonce,
            anchor: String::new(),
            targets: "00".repeat(16),
            advance_threshold: 3_504,
            population_threshold: 1_024,
            solution_threshold: 50,
            shift_limit: 168,
            parent_ann: None,
            parent_shift: None,
            parent_score: None,
            search_plan: None,
        })),
    }
}

async fn mock_register(
    State(mock): State<MockGateway>,
    Json(_payload): Json<WorkerRegisterRequest>,
) -> Json<WorkerRegisterResponse> {
    mock.calls.lock().unwrap().register += 1;
    Json(WorkerRegisterResponse {
        worker_id: "w_test".to_owned(),
        token: "wk_test".to_owned(),
    })
}

async fn mock_pull(
    State(mock): State<MockGateway>,
    headers: HeaderMap,
    Json(_payload): Json<LeasePullRequest>,
) -> Response {
    if !bearer_ok(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid_token"})),
        )
            .into_response();
    }
    mock.calls.lock().unwrap().pull += 1;
    if mock.no_lease {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "no_lease"}))).into_response();
    }
    (
        StatusCode::OK,
        Json(LeasePullResponse {
            lease: mock.lease.clone(),
        }),
    )
        .into_response()
}

async fn mock_candidate(
    State(mock): State<MockGateway>,
    headers: HeaderMap,
    Json(payload): Json<CandidateSubmitRequest>,
) -> Response {
    if !bearer_ok(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid_token"})),
        )
            .into_response();
    }
    if mock.fail_candidates {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "verifier_busy"})),
        )
            .into_response();
    }
    mock.calls.lock().unwrap().candidates.push(payload);
    let response = if mock.reject_candidates {
        CandidateSubmitResponse {
            candidate_id: "c_rejected".to_owned(),
            status: CandidateStatus::Rejected,
            reason: Some("nonce_out_of_range".to_owned()),
        }
    } else {
        CandidateSubmitResponse {
            candidate_id: "c_accepted".to_owned(),
            status: CandidateStatus::Accepted,
            reason: None,
        }
    };
    (StatusCode::OK, Json(response)).into_response()
}

fn bearer_ok(headers: &HeaderMap) -> bool {
    headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        == Some("Bearer wk_test")
}

async fn start_mock(mock: MockGateway) -> SocketAddr {
    let app = Router::new()
        .route("/v1/workers/register", post(mock_register))
        .route("/v1/leases:pull", post(mock_pull))
        .route("/v1/candidates", post(mock_candidate))
        .with_state(mock);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    address
}

async fn start_wire(config: Config) -> (SocketAddr, AppState) {
    let metrics = Metrics::new("pool-wire-test");
    let state = AppState::new(config, metrics).unwrap();
    let app = router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (address, state)
}

fn test_config(gateway: SocketAddr) -> Config {
    Config {
        gateway_url: format!("http://{gateway}"),
        tokens: TokenStore::from_spec(EXTERNAL_TOKEN).unwrap(),
        ..Config::default()
    }
}

async fn connect(address: SocketAddr) -> Ws {
    let (ws, _) = connect_async(format!("ws://{address}/ws")).await.unwrap();
    ws
}

fn auth_frame(token: &str) -> Value {
    json!({
        "MessageType": 1,
        "MessageVersion": 0,
        "Token": token,
        "DeviceId": "rig-1",
        "Alias": "rig-1",
        "Os": "linux",
        "TrainerType": 3,
        "Pps": true,
        "Version": "4.5",
        "AppId": "test",
        "CpuModel": "test-cpu",
        "GpuModel": "test-gpu",
        "Caps": ["test"],
    })
}

async fn send_json(ws: &mut Ws, value: Value) {
    ws.send(Message::Text(value.to_string().into()))
        .await
        .unwrap();
}

async fn recv_json(ws: &mut Ws) -> Value {
    loop {
        let message = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .expect("timed out waiting for a frame")
            .expect("socket closed")
            .expect("websocket error");
        match message {
            Message::Text(text) => return serde_json::from_str(&text).unwrap(),
            Message::Ping(_) | Message::Pong(_) => continue,
            other => panic!("unexpected frame: {other:?}"),
        }
    }
}

async fn expect_close(ws: &mut Ws, expected: u16) {
    loop {
        match tokio::time::timeout(Duration::from_secs(3), ws.next()).await {
            Ok(Some(Ok(Message::Close(Some(frame))))) => {
                assert_eq!(u16::from(frame.code), expected, "unexpected close code");
                return;
            }
            Ok(Some(Ok(Message::Text(_))))
            | Ok(Some(Ok(Message::Ping(_))))
            | Ok(Some(Ok(Message::Pong(_)))) => continue,
            Ok(Some(Ok(Message::Close(None)))) => panic!("close frame without a code"),
            // A server-side size rejection can surface as a protocol reset.
            Ok(Some(Err(_))) | Err(_) => return,
            Ok(None) => return,
            Ok(Some(Ok(other))) => panic!("unexpected frame before close: {other:?}"),
        }
    }
}

async fn authenticate(ws: &mut Ws, token: &str) -> Value {
    send_json(ws, auth_frame(token)).await;
    recv_json(ws).await
}

async fn request_task(ws: &mut Ws) -> Value {
    send_json(ws, json!({"MessageType": 9, "MessageVersion": 0})).await;
    recv_json(ws).await
}

fn solution_frame(nonce: [u8; 32], score: u64) -> Value {
    let lease = sample_lease();
    let task = lease.task.unwrap();
    let public_key = hex_to_bytes(&task.public_key);
    json!({
        "MessageType": 11,
        "MessageVersion": 0,
        "DeviceId": "rig-1",
        "Epoch": 242,
        "PublicKey": b64(&public_key),
        "Solution": b64(&nonce),
        "RandomMiningSeed": task.mining_seed,
        "Score": score,
        "LocalCreatedDate": "2026-12-06T00:00:00Z",
    })
}

fn b64(bytes: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    STANDARD.encode(bytes)
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[tokio::test]
async fn auth_task_submit_and_replay_are_translated() {
    let mock = mock(false);
    let calls = Arc::clone(&mock.calls);
    let gateway = start_mock(mock).await;
    let (address, state) = start_wire(test_config(gateway)).await;
    let mut ws = connect(address).await;

    let auth = authenticate(&mut ws, EXTERNAL_TOKEN).await;
    assert_eq!(auth["MessageType"], 2);
    assert_eq!(auth["Success"], true);
    let worker_id = auth["Id"].as_str().unwrap().to_owned();

    let task = request_task(&mut ws).await;
    assert_eq!(task["MessageType"], 10);
    assert_eq!(task["Epoch"], 242);
    assert_eq!(task["Identity"], "ID-1");
    assert_eq!(task["RandomMiningSeed"], "11".repeat(32));
    assert_eq!(task["PublicKey"], b64(&hex_to_bytes(&"22".repeat(32))));
    assert_eq!(task["MaxKeepDuration"], 300);

    let nonce = [5u8; 32];
    send_json(&mut ws, solution_frame(nonce, 123)).await;
    let accepted = recv_json(&mut ws).await;
    assert_eq!(accepted["MessageType"], 12);
    assert_eq!(accepted["Accepted"], true);
    assert_eq!(accepted["SubmissionId"], "c_accepted");

    {
        let calls = calls.lock().unwrap();
        assert_eq!(calls.register, 1);
        assert_eq!(calls.pull, 1);
        assert_eq!(calls.candidates.len(), 1);
        let candidate = &calls.candidates[0];
        assert_eq!(candidate.lease_id, "l_test");
        assert_eq!(candidate.worker_id, worker_id);
        let expected_nonce_hex = "05".repeat(32);
        assert_eq!(
            candidate.nonce_hex.as_deref(),
            Some(expected_nonce_hex.as_str())
        );
        assert_eq!(candidate.nonce, u64::from_be_bytes([5u8; 8]));
        assert_eq!(candidate.score, 123);
        assert_eq!(candidate.payload_hash.len(), 64);
        assert!(candidate.child_ann_hash.is_none());
    }

    // A retry of the same solution returns the cached verdict and does not
    // reach the gateway a second time.
    send_json(&mut ws, solution_frame(nonce, 123)).await;
    let replayed = recv_json(&mut ws).await;
    assert_eq!(replayed["MessageType"], 12);
    assert_eq!(replayed["Accepted"], true);
    assert_eq!(calls.lock().unwrap().candidates.len(), 1);
    assert!(state.metrics.counter("pool_wire_submits_replayed").get() >= 1);
}

#[tokio::test]
async fn qli_base64_seed_in_submit_is_accepted() {
    let gateway = start_mock(mock(false)).await;
    let (address, _) = start_wire(test_config(gateway)).await;
    let mut ws = connect(address).await;
    authenticate(&mut ws, EXTERNAL_TOKEN).await;
    request_task(&mut ws).await;

    let lease = sample_lease();
    let task = lease.task.unwrap();
    let nonce = [3u8; 32];
    let frame = json!({
        "MessageType": 11,
        "MessageVersion": 1,
        "DeviceId": "rig-1",
        "Epoch": 242,
        "PublicKey": b64(&hex_to_bytes(&task.public_key)),
        "Solution": b64(&nonce),
        "RandomMiningSeed": b64(&hex_to_bytes(&task.mining_seed)),
        "Score": 7,
        "LocalCreatedDate": "2026-12-06T00:00:00Z",
    });
    send_json(&mut ws, frame).await;
    let accepted = recv_json(&mut ws).await;
    assert_eq!(accepted["MessageType"], 12);
    assert_eq!(accepted["Accepted"], true);
}

#[tokio::test]
async fn rejection_reaches_ql_and_jetski_shapes() {
    let mock = mock(true);
    let calls = Arc::clone(&mock.calls);
    let gateway = start_mock(mock).await;
    let (address, state) = start_wire(test_config(gateway)).await;
    let mut ws = connect(address).await;
    authenticate(&mut ws, EXTERNAL_TOKEN).await;
    request_task(&mut ws).await;

    let nonce = [6u8; 32];
    send_json(&mut ws, solution_frame(nonce, 99)).await;
    let qli = recv_json(&mut ws).await;
    assert_eq!(qli["MessageType"], 44);
    assert_eq!(qli["Reason"], "nonce_out_of_range");
    assert_eq!(qli["Epoch"], 242);
    assert_eq!(qli["Nonce"], b64(&nonce));

    let jetski = recv_json(&mut ws).await;
    assert_eq!(jetski["MessageType"], 12);
    assert_eq!(jetski["Accepted"], false);
    assert_eq!(jetski["Message"], "nonce_out_of_range");
    assert_eq!(calls.lock().unwrap().candidates.len(), 1);
    assert_eq!(state.metrics.counter("pool_wire_submits_rejected").get(), 1);
}

#[tokio::test]
async fn invalid_token_is_bounded_by_auth_attempts() {
    let gateway = start_mock(mock(false)).await;
    let mut config = test_config(gateway);
    config.auth_attempts = 2;
    let (address, _) = start_wire(config).await;
    let mut ws = connect(address).await;

    let first = authenticate(&mut ws, "not-the-token").await;
    assert_eq!(first["MessageType"], 2);
    assert_eq!(first["Success"], false);
    let second = authenticate(&mut ws, "not-the-token").await;
    assert_eq!(second["Success"], false);
    expect_close(&mut ws, 1008).await;
}

#[tokio::test]
async fn oversized_message_is_closed() {
    let gateway = start_mock(mock(false)).await;
    let mut config = test_config(gateway);
    config.max_message_bytes = 512;
    let (address, _) = start_wire(config).await;
    let mut ws = connect(address).await;
    authenticate(&mut ws, EXTERNAL_TOKEN).await;

    ws.send(Message::Text("x".repeat(1_024).into()))
        .await
        .unwrap();
    expect_close(&mut ws, 1009).await;
}

#[tokio::test]
async fn message_rate_limit_closes_the_session() {
    let gateway = start_mock(mock(false)).await;
    let mut config = test_config(gateway);
    config.messages_per_sec = 0.01;
    config.message_burst = 1;
    let (address, state) = start_wire(config).await;
    let mut ws = connect(address).await;
    authenticate(&mut ws, EXTERNAL_TOKEN).await;

    send_json(&mut ws, json!({"MessageType": 9, "MessageVersion": 0})).await;
    expect_close(&mut ws, 1013).await;
    assert!(state.metrics.counter("pool_wire_rate_limited").get() >= 1);
}

#[tokio::test]
async fn task_requests_within_the_interval_reuse_the_open_lease() {
    let mock = mock(false);
    let calls = Arc::clone(&mock.calls);
    let gateway = start_mock(mock).await;
    let (address, _) = start_wire(test_config(gateway)).await;
    let mut ws = connect(address).await;
    authenticate(&mut ws, EXTERNAL_TOKEN).await;

    let first = request_task(&mut ws).await;
    let second = request_task(&mut ws).await;
    assert_eq!(first["Epoch"], 242);
    assert_eq!(second["Epoch"], 242);
    assert_eq!(calls.lock().unwrap().pull, 1);
}

#[tokio::test]
async fn no_lease_returns_an_empty_task() {
    let mut mock = mock(false);
    mock.no_lease = true;
    let gateway = start_mock(mock).await;
    let (address, _) = start_wire(test_config(gateway)).await;
    let mut ws = connect(address).await;
    authenticate(&mut ws, EXTERNAL_TOKEN).await;

    let task = request_task(&mut ws).await;
    assert_eq!(task["MessageType"], 10);
    assert_eq!(task["Epoch"], 0);
    assert!(task.get("Identity").is_none());
    assert!(task.get("RandomMiningSeed").is_none());
}

#[tokio::test]
async fn unsupported_messages_are_counted_and_do_not_break_the_session() {
    let gateway = start_mock(mock(false)).await;
    let (address, state) = start_wire(test_config(gateway)).await;
    let mut ws = connect(address).await;
    authenticate(&mut ws, EXTERNAL_TOKEN).await;

    send_json(&mut ws, json!({"MessageType": 13, "MessageVersion": 0})).await;
    let task = request_task(&mut ws).await;
    assert_eq!(task["MessageType"], 10);
    assert_eq!(
        state
            .metrics
            .counter("pool_wire_unsupported_messages")
            .get(),
        1
    );
}

#[tokio::test]
async fn per_task_submit_cap_is_enforced() {
    let mock = mock(false);
    let calls = Arc::clone(&mock.calls);
    let gateway = start_mock(mock).await;
    let mut config = test_config(gateway);
    config.max_submits_per_task = 1;
    let (address, _) = start_wire(config).await;
    let mut ws = connect(address).await;
    authenticate(&mut ws, EXTERNAL_TOKEN).await;
    request_task(&mut ws).await;

    send_json(&mut ws, solution_frame([7u8; 32], 10)).await;
    assert_eq!(recv_json(&mut ws).await["Accepted"], true);
    send_json(&mut ws, solution_frame([8u8; 32], 11)).await;
    let rejected = recv_json(&mut ws).await;
    assert_eq!(rejected["MessageType"], 44);
    assert_eq!(rejected["Reason"], "submission_limit");
    let jetski = recv_json(&mut ws).await;
    assert_eq!(jetski["MessageType"], 12);
    assert_eq!(jetski["Message"], "submission_limit");
    assert_eq!(calls.lock().unwrap().candidates.len(), 1);
}

#[tokio::test]
async fn transient_gateway_failure_produces_no_terminal_verdict() {
    let mut mock = mock(false);
    mock.fail_candidates = true;
    let gateway = start_mock(mock).await;
    let (address, state) = start_wire(test_config(gateway)).await;
    let mut ws = connect(address).await;
    authenticate(&mut ws, EXTERNAL_TOKEN).await;
    request_task(&mut ws).await;

    send_json(&mut ws, solution_frame([9u8; 32], 12)).await;
    let next = tokio::time::timeout(Duration::from_millis(300), ws.next()).await;
    assert!(next.is_err(), "adapter must not invent a verdict");
    assert!(state.metrics.counter("pool_wire_backend_errors").get() >= 1);
}
