//! Mock-provider latency/throughput harness for the write path.
//!
//! These tests are ignored by default because they measure wall-clock numbers.
//! Run them with:
//!
//! ```text
//! cargo test -p glyph-pool-provider-write --test perf -- --ignored --nocapture
//! ```

mod support;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use glyph_pool_provider_write::{ProviderWriter, SolutionSubmission, WriteConfig};
use support::{MockProvider, Mode};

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

fn writer(server: &MockProvider, timeout: Duration, max_retries: u32) -> ProviderWriter {
    let config = WriteConfig::new(server.base_url(), "perf-token")
        .expect("write config")
        .with_timeout(timeout)
        .with_max_retries(max_retries);
    ProviderWriter::new(config).expect("provider writer")
}

fn percentiles(samples: &mut [Duration]) -> (Duration, Duration) {
    samples.sort_unstable();
    let p50 = samples[samples.len() / 2];
    let p99 = samples[(samples.len() * 99 / 100).min(samples.len() - 1)];
    (p50, p99)
}

#[tokio::test]
#[ignore = "perf harness; run explicitly with --ignored"]
async fn sequential_success_latency() {
    const REQUESTS: usize = 400;
    let server = MockProvider::start(Mode::AlwaysOk);
    let writer = writer(&server, Duration::from_secs(2), 0);
    let submission = submission();

    for _ in 0..32 {
        writer.submit(&submission).await.expect("warmup submit");
    }
    let established = server.accepted();

    let mut samples = Vec::with_capacity(REQUESTS);
    let started = Instant::now();
    for _ in 0..REQUESTS {
        let request = Instant::now();
        writer.submit(&submission).await.expect("submit");
        samples.push(request.elapsed());
    }
    let elapsed = started.elapsed();
    let (p50, p99) = percentiles(&mut samples);

    println!(
        "sequential success: {REQUESTS} submits in {elapsed:?} ({:.0} req/s), \
         p50 {p50:?}, p99 {p99:?}, new TcpStreams {}",
        REQUESTS as f64 / elapsed.as_secs_f64(),
        server.accepted() - established
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "perf harness; run explicitly with --ignored"]
async fn concurrent_success_throughput() {
    const WORKERS: usize = 16;
    const PER_WORKER: usize = 25;
    const TOTAL: usize = WORKERS * PER_WORKER;

    let server = MockProvider::start(Mode::AlwaysOk);
    let writer = Arc::new(writer(&server, Duration::from_secs(2), 0));
    let submission = submission();
    writer.submit(&submission).await.expect("warmup submit");
    let established = server.accepted();

    let started = Instant::now();
    let mut workers = Vec::with_capacity(WORKERS);
    for _ in 0..WORKERS {
        let writer = Arc::clone(&writer);
        let submission = submission.clone();
        workers.push(tokio::spawn(async move {
            for _ in 0..PER_WORKER {
                writer.submit(&submission).await.expect("submit");
            }
        }));
    }
    for worker in workers {
        worker.await.expect("worker");
    }
    let elapsed = started.elapsed();

    println!(
        "concurrent success: {TOTAL} submits, {WORKERS} in flight, in {elapsed:?} \
         ({:.0} req/s), new TcpStreams {}",
        TOTAL as f64 / elapsed.as_secs_f64(),
        server.accepted() - established
    );
}

#[tokio::test]
#[ignore = "perf harness; run explicitly with --ignored"]
async fn transient_retry_path() {
    const SUBMITS: usize = 10;
    let server = MockProvider::start(Mode::FailThenOk);
    let writer = writer(&server, Duration::from_secs(2), 1);
    let submission = submission();

    writer.submit(&submission).await.expect("warmup submit");
    let established = server.accepted();
    let requests = server.requests();

    let started = Instant::now();
    for _ in 0..SUBMITS {
        writer.submit(&submission).await.expect("retry submit");
    }
    let elapsed = started.elapsed();

    let bodies = server.bodies();
    let identical = bodies
        .chunks(2)
        .all(|pair| pair.len() == 2 && pair[0] == pair[1]);
    println!(
        "transient retry: {SUBMITS} submits in {elapsed:?} ({:.0} submits/s), \
         {} requests, {} new TcpStreams, identical re-POSTs {identical}",
        SUBMITS as f64 / elapsed.as_secs_f64(),
        server.requests() - requests,
        server.accepted() - established
    );
}

#[tokio::test]
#[ignore = "perf harness; run explicitly with --ignored"]
async fn hung_provider_retry_latency() {
    let server = MockProvider::start(Mode::Hang);
    let config = WriteConfig::new(server.base_url(), "perf-token")
        .expect("write config")
        .with_timeout(Duration::from_millis(500))
        .with_max_retries(3)
        .with_retry_budget(Duration::from_secs(1));
    let writer = ProviderWriter::new(config).expect("provider writer");
    let submission = submission();

    let started = Instant::now();
    let result = writer.submit(&submission).await;
    let elapsed = started.elapsed();

    println!(
        "hung provider: one submit returned {:?} after {elapsed:?} with {} request(s)",
        result.as_ref().err().map(ToString::to_string),
        server.requests()
    );
}
