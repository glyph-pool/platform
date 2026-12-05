//! Shared HTTP runtime for the Glyph Pool control plane.
//!
//! Every service uses [`serve`] (or [`serve_with_metrics`] when it records its
//! own counters) to get consistent tracing, graceful shutdown and the
//! `/healthz`, `/readyz` and `/metrics` endpoints.

use std::{
    collections::BTreeMap,
    env,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, RwLock,
    },
    time::Instant,
};

use anyhow::{Context, Result};
use axum::{
    http::{header, StatusCode},
    response::{IntoResponse, Json, Response},
    routing::get,
    Router,
};
use serde::Serialize;
use tower_http::trace::TraceLayer;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

/// Port used when `PORT` is unset or empty.
pub const DEFAULT_PORT: u16 = 8080;

const METRIC_PREFIX: &str = "glyph_pool_";

/// Resolve the service name, allowing `SERVICE_NAME` to override the default.
pub fn service_name(default: &str) -> String {
    env::var("SERVICE_NAME")
        .ok()
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| default.to_owned())
}

/// Install the tracing subscriber. Reads `RUST_LOG`, defaulting to `info`.
pub fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer())
        .try_init();
}

/// Shared metrics registry backing `GET /metrics`.
#[derive(Clone)]
pub struct Metrics {
    inner: Arc<MetricsInner>,
}

struct MetricsInner {
    service: String,
    started: Instant,
    ready: AtomicBool,
    counters: RwLock<BTreeMap<String, Arc<AtomicU64>>>,
    gauges: RwLock<BTreeMap<String, Arc<AtomicU64>>>,
}

impl Metrics {
    /// Create an empty registry labelled with the service name.
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            inner: Arc::new(MetricsInner {
                service: service.into(),
                started: Instant::now(),
                ready: AtomicBool::new(false),
                counters: RwLock::new(BTreeMap::new()),
                gauges: RwLock::new(BTreeMap::new()),
            }),
        }
    }

    /// Service label reported by `/healthz`, `/readyz` and `/metrics`.
    pub fn service(&self) -> &str {
        &self.inner.service
    }

    /// Version shared by every workspace crate.
    pub fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    /// Get (or create) a counter. Counter names are sanitized and prefixed
    /// with `glyph_pool_` when rendered.
    pub fn counter(&self, name: &str) -> Counter {
        let mut counters = self
            .inner
            .counters
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let value = counters
            .entry(name.to_owned())
            .or_insert_with(|| Arc::new(AtomicU64::new(0)));
        Counter {
            value: Arc::clone(value),
        }
    }

    /// Get (or create) a gauge. Gauge names are sanitized and prefixed with
    /// `glyph_pool_` when rendered.
    pub fn gauge(&self, name: &str) -> Gauge {
        let mut gauges = self
            .inner
            .gauges
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let value = gauges
            .entry(name.to_owned())
            .or_insert_with(|| Arc::new(AtomicU64::new(0)));
        Gauge {
            value: Arc::clone(value),
        }
    }

    /// Mark the service as ready for `/readyz`.
    pub fn set_ready(&self, ready: bool) {
        self.inner.ready.store(ready, Ordering::Relaxed);
    }

    /// Whether `/readyz` should report ready.
    pub fn is_ready(&self) -> bool {
        self.inner.ready.load(Ordering::Relaxed)
    }

    /// Render the registry in Prometheus text exposition format.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("# HELP glyph_pool_info Service build information.\n");
        out.push_str("# TYPE glyph_pool_info gauge\n");
        out.push_str(&format!(
            "glyph_pool_info{{service=\"{}\",version=\"{}\"}} 1\n",
            escape_label(self.service()),
            escape_label(self.version())
        ));
        out.push_str("# HELP glyph_pool_ready Whether the service reports itself ready.\n");
        out.push_str("# TYPE glyph_pool_ready gauge\n");
        let ready = u8::from(self.is_ready());
        out.push_str(&format!("glyph_pool_ready {ready}\n"));
        out.push_str("# HELP glyph_pool_uptime_seconds Seconds since process start.\n");
        out.push_str("# TYPE glyph_pool_uptime_seconds gauge\n");
        out.push_str(&format!(
            "glyph_pool_uptime_seconds {:.3}\n",
            self.inner.started.elapsed().as_secs_f64()
        ));

        let counters = self
            .inner
            .counters
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (name, value) in counters.iter() {
            let metric = metric_name(name);
            out.push_str(&format!(
                "# HELP {metric} Number of {name} events.\n# TYPE {metric} counter\n{metric} {}\n",
                value.load(Ordering::Relaxed)
            ));
        }

        let gauges = self
            .inner
            .gauges
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (name, value) in gauges.iter() {
            let metric = metric_name(name);
            out.push_str(&format!(
                "# HELP {metric} Current value of {name}.\n# TYPE {metric} gauge\n{metric} {}\n",
                value.load(Ordering::Relaxed)
            ));
        }
        out
    }
}

/// Handle to a single counter.
#[derive(Clone)]
pub struct Counter {
    value: Arc<AtomicU64>,
}

impl Counter {
    /// Increment the counter by one.
    pub fn inc(&self) {
        self.add(1);
    }

    /// Increment the counter by `delta`.
    pub fn add(&self, delta: u64) {
        self.value.fetch_add(delta, Ordering::Relaxed);
    }

    /// Current value.
    pub fn get(&self) -> u64 {
        self.value.load(Ordering::Relaxed)
    }
}

/// Handle to a single gauge.
#[derive(Clone)]
pub struct Gauge {
    value: Arc<AtomicU64>,
}

impl Gauge {
    /// Set the gauge to `value`.
    pub fn set(&self, value: u64) {
        self.value.store(value, Ordering::Relaxed);
    }

    /// Current value.
    pub fn get(&self) -> u64 {
        self.value.load(Ordering::Relaxed)
    }
}

/// Run a service with standard endpoints and no custom counters.
pub async fn serve(service_name: impl Into<String>, router: Router) -> Result<()> {
    let name = service_name.into();
    let metrics = Metrics::new(name.clone());
    serve_with_metrics(name, router, metrics).await
}

/// Run a service with the given metrics registry.
///
/// The router must already have its state applied (`Router<()>`). Standard
/// endpoints are merged in and win over nothing: services must not define
/// their own `/healthz`, `/readyz` or `/metrics`.
pub async fn serve_with_metrics(
    service_name: impl Into<String>,
    router: Router,
    metrics: Metrics,
) -> Result<()> {
    serve_inner(service_name, router, metrics, true).await
}

/// Like [`serve_with_metrics`], but the caller owns readiness: the service
/// starts unready and must call [`Metrics::set_ready`] once it can serve.
/// Used by the indexer, whose readiness depends on the first successful poll.
pub async fn serve_with_metrics_managed(
    service_name: impl Into<String>,
    router: Router,
    metrics: Metrics,
) -> Result<()> {
    serve_inner(service_name, router, metrics, false).await
}

async fn serve_inner(
    service_name: impl Into<String>,
    router: Router,
    metrics: Metrics,
    ready_on_start: bool,
) -> Result<()> {
    init_tracing();

    let name = service_name.into();
    let port = port()?;
    let app = router
        .merge(standard_routes(metrics.clone()))
        .layer(TraceLayer::new_for_http());

    let address = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .with_context(|| format!("failed to bind {address}"))?;
    if ready_on_start {
        metrics.set_ready(true);
    }

    tracing::info!(
        service = %name,
        version = metrics.version(),
        %address,
        "service listening"
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("http server error")
}

fn port() -> Result<u16> {
    match env::var("PORT") {
        Ok(value) if !value.trim().is_empty() => value
            .trim()
            .parse::<u16>()
            .with_context(|| format!("invalid PORT value {value:?}")),
        _ => Ok(DEFAULT_PORT),
    }
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    service: String,
    version: &'static str,
}

fn standard_routes(metrics: Metrics) -> Router {
    let health = metrics.clone();
    let readiness = metrics.clone();
    let scrape = metrics;

    Router::new()
        .route(
            "/healthz",
            get(move || {
                let metrics = health.clone();
                async move {
                    Json(HealthResponse {
                        status: "ok",
                        service: metrics.service().to_owned(),
                        version: metrics.version(),
                    })
                }
            }),
        )
        .route(
            "/readyz",
            get(move || {
                let metrics = readiness.clone();
                async move {
                    if metrics.is_ready() {
                        (
                            StatusCode::OK,
                            Json(HealthResponse {
                                status: "ready",
                                service: metrics.service().to_owned(),
                                version: metrics.version(),
                            }),
                        )
                    } else {
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(HealthResponse {
                                status: "starting",
                                service: metrics.service().to_owned(),
                                version: metrics.version(),
                            }),
                        )
                    }
                }
            }),
        )
        .route(
            "/metrics",
            get(move || {
                let metrics = scrape.clone();
                async move {
                    (
                        [(
                            header::CONTENT_TYPE,
                            "text/plain; version=0.0.4; charset=utf-8",
                        )],
                        metrics.render(),
                    )
                }
            }),
        )
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "failed to install Ctrl-C handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => {
                tracing::error!(%error, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("shutdown signal received, draining connections");
}

/// Response helper for services whose behaviour is not implemented yet.
pub fn not_implemented(service: &str) -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(serde_json::json!({"status": "not_implemented", "service": service})),
    )
        .into_response()
}

fn metric_name(name: &str) -> String {
    let mut base = String::with_capacity(name.len() + METRIC_PREFIX.len());
    for character in name.chars() {
        if character.is_ascii_alphanumeric() || character == '_' {
            base.push(character);
        } else {
            base.push('_');
        }
    }
    if base.is_empty() {
        base.push_str("unnamed");
    }
    if base.starts_with(|character: char| character.is_ascii_digit()) {
        base.insert(0, '_');
    }
    if base.starts_with(METRIC_PREFIX) {
        base
    } else {
        format!("{METRIC_PREFIX}{base}")
    }
}

fn escape_label(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            _ => escaped.push(character),
        }
    }
    escaped
}
