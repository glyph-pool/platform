use abysspool_common::{service_name, Metrics};
use abysspool_gateway::{router, GatewayState};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let service = service_name("gateway");
    let metrics = Metrics::new(&service);
    let state = GatewayState::new(metrics.clone());

    abysspool_common::serve_with_metrics(service, router(state), metrics).await
}
