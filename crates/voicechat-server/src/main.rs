//! Standalone SFU relay server binary.

use std::sync::Arc;

use tracing::info;
use tracing_subscriber::EnvFilter;

use voicechat_core::adapters::quic::pinning::RelayIdentity;
use voicechat_core::adapters::quic::server::SfuServer;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let addr: std::net::SocketAddr = "0.0.0.0:4433".parse()?;
    info!(%addr, "SFU server starting");
    // A certificate kept across restarts, so clients can pin its fingerprint
    // (VOICECHAT_RELAY_FINGERPRINT on the client). The private key lives in
    // this folder: keep it out of version control and backups others can read.
    let dir = std::env::var("VOICECHAT_RELAY_DIR").unwrap_or_else(|_| "relay-identity".into());
    let identity = RelayIdentity::load_or_create(std::path::Path::new(&dir))?;
    info!(
        fingerprint = %identity.fingerprint(),
        "Relay certificate (in {dir}/). Clients pin it with VOICECHAT_RELAY_FINGERPRINT={}",
        identity.fingerprint()
    );
    let server = Arc::new(SfuServer::with_identity(addr, identity)?);
    server.run().await
}
