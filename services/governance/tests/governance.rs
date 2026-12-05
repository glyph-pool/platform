use std::{
    env,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use glyph_pool_governance::{
    decode::{hex_decode, hex_encode},
    router, GovernanceConfig, GovernanceState,
};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};
use tower::ServiceExt;
use wiremock::{
    matchers::{method, path, path_regex},
    Mock, MockServer, ResponseTemplate,
};

static SCHEMA_COUNTER: AtomicU64 = AtomicU64::new(0);

const INDICES_6: &str = "2c000100020003000400050006000700080009000a000b000c000d000e00\
0f0010001100120013001400150016001700180019001a001b001c001d00\
1e001f0020002100220023002400250026002700280029002a002b002c00\
000000000000000000000000000000000000000000000000000000000000\
00000000000000000000";

const INDICES_8: &str = "40000100020003000400050006000700080009000a000b000c000d000e00\
0f0010001100120013001400150016001700180019001a001b001c001d00\
1e001f0020002100220023002400250026002700280029002a002b002c00\
2d002e002f0030003100320033003400350036003700380039003a003b00\
3c003d003e003f004000";

// GetProposal sample: epoch 212, type 2, tick 51507507.
const PROPOSAL: &str = "0100000000000000c945f30a47fa83c72fb0e1ff3b387c269d1e29482484\
bdb374d80768ecd4031168747470733a2f2f7072697661746562696e2e6e\
65742f3f303065316561323137373339336336302335593637675a533969\
5469775153774252337a55424831744d68546f3571523573654237777758\
686d78536a00000000000000000000000000000000000000000000000000\
000000000000000000000000000000000000000000000000000000000000\
000000000000000000000000000000000000000000000000000000000000\
000000000000000000000000000000000000000000000000000000000000\
000000000000000000000000000000000000000000000000000000000000\
0000000000000000000000000000000000000000000000000000d4000200\
33f111030000000000000000000000000000000000000000000000000000\
000000000000000000000000000000000000000000000000000000000000\
0000000000000000";

const PROPOSAL_TICK: u32 = 51_507_507;

// GetVotingResults sample for index 1: optionCount 2, authorized 676,
// casted 648, counts 165 / 483. Its tick is rewritten per index in the mock.
const RESULTS: &str = "010000000000000001000200ec1fcf03a402000088020000a5000000e301\
0000000000000000000000000000000000000000000000000000";

fn output(value: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "data": {
            "bytes": value.len() / 2,
            "output": value,
        }
    }))
}

fn results_for(index: u16) -> String {
    let mut bytes = hex_decode(RESULTS).unwrap();
    bytes[8..10].copy_from_slice(&index.to_le_bytes());
    bytes[12..16].copy_from_slice(&PROPOSAL_TICK.to_le_bytes());
    hex_encode(&bytes)
}

fn contract_responder() -> impl Fn(&wiremock::Request) -> ResponseTemplate + Send + Sync {
    |request: &wiremock::Request| {
        let body: Value = request.body_json().unwrap_or_default();
        let input_type = body["input_type"].as_u64().unwrap_or(0);
        let input = body["input"].as_str().unwrap_or("");
        let ccf = request.url.path().contains("/8/");
        match input_type {
            1 => output(if ccf { INDICES_8 } else { INDICES_6 }),
            2 => output(PROPOSAL),
            4 => {
                let bytes = hex_decode(input).unwrap_or_default();
                let index = if bytes.len() >= 2 {
                    u16::from_le_bytes([bytes[0], bytes[1]])
                } else {
                    0
                };
                output(&results_for(index))
            }
            _ => ResponseTemplate::new(400),
        }
    }
}

async fn mock_glyph() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "head": {"epoch": 242, "tick": 92_900_696},
                "backfill": {"initial_tick": 92_700_000, "epoch_ticks": 200_700},
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path_regex(r"^/v1/live/contracts/(6|8)/query$"))
        .respond_with(contract_responder())
        .mount(&server)
        .await;
    server
}

async fn test_pool() -> Option<PgPool> {
    let url = env::var("TEST_DATABASE_URL")
        .or_else(|_| env::var("DATABASE_URL"))
        .ok()?;
    if url.trim().is_empty() {
        return None;
    }
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(url.trim())
        .await
        .ok()?;
    let schema = format!(
        "governance_test_{}_{}",
        std::process::id(),
        SCHEMA_COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&admin)
        .await
        .ok()?;
    let options = url
        .trim()
        .parse::<sqlx::postgres::PgConnectOptions>()
        .ok()?
        .options([("search_path", schema)]);
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options)
        .await
        .ok()?;
    for migration in [
        include_str!("../../../migrations/0001_init.sql"),
        include_str!("../../../migrations/0004_control_plane.sql"),
        include_str!("../../../migrations/0005_accounting.sql"),
        include_str!("../../../migrations/0007_governance.sql"),
    ] {
        sqlx::raw_sql(migration).execute(&pool).await.ok()?;
    }
    admin.close().await;
    Some(pool)
}

fn config(server: &MockServer, token: Option<&str>) -> Arc<GovernanceConfig> {
    Arc::new(
        GovernanceConfig::new(
            &server.uri(),
            None,
            Some(Duration::from_secs(120)),
            token.map(str::to_owned),
        )
        .unwrap(),
    )
}

async fn call(app: &Router, method: &str, uri: &str, token: Option<&str>) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("x-governance-token", token);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, value)
}

#[tokio::test]
async fn client_reads_contract_and_status_without_database() {
    let server = mock_glyph().await;
    let client = glyph_pool_governance::GlyphClient::new(
        url::Url::parse(&format!("{}/", server.uri())).unwrap(),
    )
    .unwrap();
    let results = client
        .contract_query(6, 4, &1u16.to_le_bytes())
        .await
        .unwrap();
    assert_eq!(results.len(), 56);
    let live = client.live_status().await.unwrap();
    assert_eq!(live.epoch, 242);
    assert_eq!(live.tick, 92_900_696);
    assert_eq!(live.epoch_start_tick, Some(92_700_000));
    assert_eq!(live.epoch_ticks, Some(200_700));
}

#[tokio::test]
async fn refresh_requires_token_and_disables_without_one() {
    let server = mock_glyph().await;
    let disabled = GovernanceState::new(config(&server, None), None).unwrap();
    let (status, body) = call(
        &router(disabled),
        "POST",
        "/v1/governance/refresh",
        Some("x"),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "refresh_disabled");

    let guarded = GovernanceState::new(config(&server, Some("secret")), None).unwrap();
    let app = router(guarded);
    let (status, body) = call(&app, "POST", "/v1/governance/refresh", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "unauthorized");
    let (status, body) = call(&app, "POST", "/v1/governance/refresh", Some("wrong")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "unauthorized");
    let (status, body) = call(&app, "POST", "/v1/governance/refresh", Some("secret")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "database_not_configured");
}

#[tokio::test]
async fn ingest_is_idempotent_and_public_shape_is_stable() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    let server = mock_glyph().await;
    let config = Arc::new(
        GovernanceConfig::new(
            &server.uri(),
            Some("unused".to_owned()),
            Some(Duration::from_secs(120)),
            None,
        )
        .unwrap(),
    );
    let state = GovernanceState::new(config, Some(pool.clone())).unwrap();

    let report = state.refresh().await.unwrap();
    assert_eq!(report.failed, 0, "{:?}", report.errors);
    assert_eq!(report.stored, 44 + 64);
    assert_eq!(report.results, 44 + 64);

    let report = state.refresh().await.unwrap();
    assert_eq!(report.failed, 0, "{:?}", report.errors);
    assert_eq!(report.stored, 44 + 64);
    assert_eq!(report.results, 44 + 64);

    let proposals: i64 = sqlx::query_scalar("SELECT count(*) FROM proposals")
        .fetch_one(&pool)
        .await
        .unwrap();
    let results: i64 = sqlx::query_scalar("SELECT count(*) FROM governance_results")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(proposals, 44 + 64);
    assert_eq!(results, 44 + 64);

    let (status, body) = call(&router(state), "GET", "/v1/governance/proposals", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["count"], 108);
    let proposals = body["proposals"].as_array().unwrap();
    let sample = proposals
        .iter()
        .find(|proposal| proposal["proposal_id"] == "6:1:51507507")
        .expect("contract 6 index 1");
    assert_eq!(sample["contract"], "6");
    assert_eq!(sample["index"], 1);
    assert_eq!(sample["proposal_tick"], 51_507_507);
    assert_eq!(sample["status"], "closed");
    assert_eq!(sample["kind"], "gqmpoprop");
    assert_eq!(sample["title"], "GQMPROP proposal 1");
    assert_eq!(
        sample["url"],
        "https://privatebin.net/?00e1ea2177393c60#5Y67gZS9iTiwQSwBR3zUBH1tMhTo5qR5seB7wwXhmxSj"
    );
    assert_eq!(sample["proposal_type"], "2");
    assert_eq!(
        sample["proposer"],
        "c945f30a47fa83c72fb0e1ff3b387c269d1e29482484bdb374d80768ecd40311"
    );
    assert_eq!(sample["results"]["index"], 1);
    assert_eq!(sample["results"]["option_count"], 2);
    assert_eq!(sample["results"]["total_votes_authorized"], 676);
    assert_eq!(sample["results"]["total_votes_casted"], 648);
    assert_eq!(sample["results"]["option_counts"], json!([165, 483]));
}
