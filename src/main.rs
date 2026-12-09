use clap::Parser;
use meshnote::config::{CliArgs, RuntimeConfig};
use meshnote::start_node;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = CliArgs::parse();
    let config = RuntimeConfig::from_cli(args)?;

    tracing::info!(
        "Starting MeshNote v{} [{}] ({}) cluster={}",
        config.app_version,
        config.node_name,
        config.platform,
        config.cluster_id
    );
    tracing::info!("Shared folder: {}", config.shared_dir.display());
    tracing::info!("DAG & blobs store: {}", config.meta_dir.display());

    let node = start_node(config.clone()).await?;
    tracing::info!(
        "Web UI listening on http://{}:{}",
        config.http_bind,
        node.http_port
    );
    for ip in meshnote::config::detect_lan_ipv4s() {
        tracing::info!("LAN Web UI & One-Click Install: http://{}:{}", ip, node.http_port);
    }
    tracing::info!("P2P TCP listening on port {}", node.p2p_port);

    tokio::signal::ctrl_c().await?;
    tracing::info!("Shutting down MeshNote...");
    Ok(())
}
