use std::time::Duration;

use glyph_pool_provider::{ProviderClient, ProviderConfig, ProviderError, SolutionLookupRequest};
use serde_json::json;
use wiremock::{
    matchers::{header, method, path},
    Mock, MockServer, ResponseTemplate,
};

fn context_body() -> serde_json::Value {
    json!({
        "mode": "live",
        "networkEpoch": 242,
        "activatesAtEpoch": 228,
        "epoch": 242,
        "tick": 92_900_000,
        "initialTick": 92_800_000,
        "threshold": 4350,
        "advanceThreshold": 3504,
        "populationThreshold": 1024,
        "freshnessWindowTicks": 15000,
        "spectrumDigest": "11".repeat(32),
        "topologyHash": "22".repeat(32),
        "dataHash": "33".repeat(32),
        "solutionCount": 7,
        "freeAnnSlots": 3,
        "maxChildrenPerParent": 0,
        "nonceRules": {
            "modeMin": 2, "modeMax": 2, "lMask": 15, "algoByte": 1,
            "lMin": 1, "lMax": 10, "kMin": 0, "kMax": 255
        }
    })
}

fn identity(character: char) -> String {
    character.to_string().repeat(60)
}

fn client(server: &MockServer, token: Option<&str>) -> ProviderClient {
    ProviderClient::new(ProviderConfig::new(server.uri(), token).unwrap()).unwrap()
}

#[tokio::test]
async fn context_200_preserves_raw_bytes_etag_and_tick_header() {
    let server = MockServer::start().await;
    let body = context_body();
    Mock::given(method("GET"))
        .and(path("/v1/ant/context"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "\"ctx-1\"")
                .insert_header("X-Ant-Tick", "92900123")
                .set_body_json(body.clone()),
        )
        .mount(&server)
        .await;

    let fetched = match client(&server, Some("tok")).context(None).await.unwrap() {
        glyph_pool_provider::FetchedOrNotModified::Fetched(fetched) => fetched,
        other => panic!("expected a body, got {other:?}"),
    };

    assert_eq!(fetched.value.epoch, 242);
    assert_eq!(fetched.value.tick, 92_900_000);
    assert_eq!(fetched.value.initial_tick, Some(92_800_000));
    assert_eq!(fetched.value.nonce_rules.k_max, 255);
    assert_eq!(fetched.etag.as_deref(), Some("\"ctx-1\""));
    assert_eq!(fetched.ant_tick, Some(92_900_123));
    let raw: serde_json::Value = serde_json::from_slice(&fetched.raw).unwrap();
    assert_eq!(raw, body);
}

#[tokio::test]
async fn context_304_returns_not_modified_without_body() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/ant/context"))
        .and(header("if-none-match", "\"ctx-1\""))
        .respond_with(
            ResponseTemplate::new(304)
                .insert_header("ETag", "\"ctx-1\"")
                .insert_header("X-Ant-Tick", "92900456"),
        )
        .mount(&server)
        .await;

    match client(&server, Some("tok"))
        .context(Some("\"ctx-1\""))
        .await
        .unwrap()
    {
        glyph_pool_provider::FetchedOrNotModified::NotModified { etag, ant_tick } => {
            assert_eq!(etag.as_deref(), Some("\"ctx-1\""));
            assert_eq!(ant_tick, Some(92_900_456));
        }
        other => panic!("expected not modified, got {other:?}"),
    }
}

#[tokio::test]
async fn assignments_send_bearer_token_and_decode_seeds() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/pool/assignments"))
        .and(header("authorization", "Bearer secret-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "epoch": 242,
            "qualifiedIndexed": true,
            "miningLimit": 1,
            "tenant": "tenant-a",
            "wallets": null,
            "seeds": [{
                "id": "provider-id-1",
                "alias": "rig-a",
                "tenant": "tenant-a",
                "identity": identity('A'),
                "publicKey": "cHVibGljLWtleQ==",
                "shouldMineFor": true,
                "live": true,
                "priority": 1,
                "qualified": false,
                "effectiveBcScore": 0
            }]
        })))
        .mount(&server)
        .await;

    let fetched = client(&server, Some("secret-token"))
        .assignments()
        .await
        .unwrap();
    assert_eq!(fetched.value.epoch, 242);
    assert!(fetched.value.qualified_indexed);
    let seeds = fetched.value.seeds.unwrap();
    assert_eq!(seeds.len(), 1);
    assert_eq!(seeds[0].identity, identity('A'));
    assert!(seeds[0].should_mine_for);
    assert_eq!(seeds[0].node, None);
}

#[tokio::test]
async fn unauthorized_is_not_retried() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/pool/assignments"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;

    let error = client(&server, Some("bad"))
        .assignments()
        .await
        .unwrap_err();
    assert!(matches!(error, ProviderError::Unauthorized));
    assert!(error.is_unauthorized());
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1, "401 must not be retried");
}

#[tokio::test]
async fn too_many_requests_is_retried_then_succeeds() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/ant/context"))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "0"))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/ant/context"))
        .respond_with(ResponseTemplate::new(200).set_body_json(context_body()))
        .mount(&server)
        .await;

    let fetched = match client(&server, Some("tok")).context(None).await.unwrap() {
        glyph_pool_provider::FetchedOrNotModified::Fetched(fetched) => fetched,
        other => panic!("expected a body, got {other:?}"),
    };
    assert_eq!(fetched.value.epoch, 242);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2, "429 should be retried once");
}

#[tokio::test]
async fn request_timeout_surfaces_as_transport_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/ant/context"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(1500))
                .set_body_json(context_body()),
        )
        .mount(&server)
        .await;

    let config = ProviderConfig::new(server.uri(), Some("tok"))
        .unwrap()
        .with_timeout(Duration::from_millis(150))
        .with_max_retries(0);
    let client = ProviderClient::new(config).unwrap();

    let error = client.context(None).await.unwrap_err();
    assert!(
        matches!(error, ProviderError::Transport(_)),
        "unexpected error: {error:?}"
    );
    assert!(error.is_transient());
}

#[tokio::test]
async fn malformed_json_is_reported_as_decode_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/tenant"))
        .respond_with(ResponseTemplate::new(200).set_body_raw("{not json", "application/json"))
        .mount(&server)
        .await;

    let error = client(&server, Some("tok")).tenant().await.unwrap_err();
    assert!(matches!(error, ProviderError::Decode(_)), "got {error:?}");
}

#[tokio::test]
async fn documented_read_only_lookup_posts_json() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/ant/solutions/lookup"))
        .and(header("authorization", "Bearer tok"))
        .and(wiremock::matchers::body_string_contains(
            "ant-00000000000000ff",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "count": 0,
            "solutions": []
        })))
        .mount(&server)
        .await;

    let request = SolutionLookupRequest {
        dedup_ids: vec!["ant-00000000000000ff".to_owned()],
        with_posted_by: false,
    };
    let fetched = client(&server, Some("tok"))
        .lookup_solutions(&request)
        .await
        .unwrap();
    assert_eq!(fetched.value.count, 0);
    assert!(fetched.value.solutions.unwrap().is_empty());
}

#[tokio::test]
async fn token_is_redacted_in_debug_output() {
    let config = ProviderConfig::new("http://127.0.0.1:9/", Some("super-secret-token")).unwrap();
    let rendered = format!("{config:?}");
    assert!(!rendered.contains("super-secret-token"), "{rendered}");
    let client = ProviderClient::new(config).unwrap();
    assert!(!format!("{client:?}").contains("super-secret-token"));
}

#[tokio::test]
async fn balance_reads_the_documented_path_and_preserves_raw() {
    let server = MockServer::start().await;
    let body = json!({
        "identity": identity('A'),
        "epoch": 242,
        "tick": 92_900_000,
        "balance": 3_000_000,
        "found": true
    });
    Mock::given(method("GET"))
        .and(path(format!("/v1/ant/balance/{}", identity('A'))))
        .and(header("authorization", "Bearer tok"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body.clone()))
        .mount(&server)
        .await;

    let fetched = client(&server, Some("tok"))
        .balance(&identity('A'))
        .await
        .unwrap();
    assert_eq!(fetched.value.epoch, 242);
    assert_eq!(fetched.value.balance, 3_000_000);
    assert!(fetched.value.found);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&fetched.raw).unwrap(),
        body
    );
}

#[tokio::test]
async fn computors_and_batches_decode_the_inventory_feeds() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/computors/mine"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "partner": "tenant-a",
            "pools": ["tenant-a"],
            "epoch": 242,
            "qualifiedIndexed": true,
            "count": 1,
            "identities": [{
                "identity": identity('A'),
                "pool": "tenant-a",
                "stage": "hosted",
                "node": "leaf-a",
                "live": true,
                "qualified": true,
                "inscribedThisEpoch": 2,
                "issuedAt": "2026-12-01T00:00:00Z"
            }],
            "note": "ok"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/ids/batches"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "partner": "tenant-a",
            "epoch": 242,
            "batches": [{
                "label": "batch one",
                "addedAt": "2026-12-01T00:00:00Z",
                "ids": 180,
                "issued": 0,
                "entered": 180,
                "archived": 0
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/ids/batches/batch%20one"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "partner": "tenant-a",
            "label": "batch one",
            "count": 1,
            "identities": [identity('A')]
        })))
        .mount(&server)
        .await;

    let mine = client(&server, Some("tok")).computors_mine().await.unwrap();
    assert_eq!(mine.value.count, 1);
    let ids = mine.value.identities.unwrap();
    assert_eq!(ids[0].stage, "hosted");
    assert!(ids[0].live);

    let batches = client(&server, Some("tok")).ids_batches().await.unwrap();
    assert_eq!(batches.value.batches.unwrap()[0].ids, 180);

    let batch = client(&server, Some("tok"))
        .ids_batch("batch one")
        .await
        .unwrap();
    assert_eq!(batch.value.label, "batch one");
    assert_eq!(batch.value.identities.unwrap(), vec![identity('A')]);
}

#[tokio::test]
async fn identity_and_batch_paths_are_validated_before_any_request() {
    let server = MockServer::start().await;
    let client = client(&server, Some("tok"));

    for bad in ["short", "../escape", &format!("{}/extra", identity('A'))] {
        let error = client.balance(bad).await.unwrap_err();
        assert!(
            matches!(error, ProviderError::InvalidArgument(_)),
            "identity {bad:?} gave {error:?}"
        );
    }
    for bad in ["", ".", ".."] {
        let error = client.ids_batch(bad).await.unwrap_err();
        assert!(
            matches!(error, ProviderError::InvalidArgument(_)),
            "label {bad:?} gave {error:?}"
        );
    }
    for bad in ["", "has/slash", "space here", "x".repeat(65).as_str()] {
        let error = client.solution(bad).await.unwrap_err();
        assert!(
            matches!(error, ProviderError::InvalidArgument(_)),
            "dedup {bad:?} gave {error:?}"
        );
    }
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "invalid paths must not reach the provider"
    );
}
