//! Standalone SFU relay server binary.

use std::sync::Arc;

use tracing::info;
use tracing_subscriber::EnvFilter;

use voicechat_core::adapters::quic::server::SfuServer;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    // VOICECHAT_BIND overrides the UDP address the relay listens on.
    let bind = std::env::var("VOICECHAT_BIND").unwrap_or_else(|_| "0.0.0.0:4433".into());
    let addr: std::net::SocketAddr = bind.parse().map_err(|e| {
        anyhow::anyhow!("VOICECHAT_BIND={bind:?} is not an address like 0.0.0.0:4433: {e}")
    })?;
    info!(%addr, "SFU server starting");
    let server = Arc::new(SfuServer::new(addr)?);
    server.run().await
}
