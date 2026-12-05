use glyph_pool_common::{service_name, Metrics};
use glyph_pool_gateway::{router, GatewayState};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let service = service_name("gateway");
    let metrics = Metrics::new(&service);
    let state = GatewayState::new(metrics.clone());

    glyph_pool_common::serve_with_metrics(service, router(state), metrics).await
}
