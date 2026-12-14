use clap::parser::ValueSource;
use clap::{CommandFactory, FromArgMatches};
use meshnote::config::{CliArgs, RuntimeConfig};
use meshnote::{mcp, start_node};
use tracing_subscriber::EnvFilter;

/// Maps a clap argument id to the `settings.json` field it pins. When one of
/// these comes from the command line (or its MESHNOTE_* env var), the saved Web
/// UI value must not win — an explicit flag beats a click in the browser.
const CLI_LOCKABLE: &[(&str, &str)] = &[
    ("name", "node_name"),
    ("secret", "secret"),
    ("http_bind", "http_bind"),
    ("http_port", "http_port"),
    ("p2p_port", "p2p_port"),
    ("discovery_port", "discovery_port"),
    ("no_auto_update", "auto_update"),
    ("github_repo", "github_repo"),
];

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let matches = CliArgs::command().get_matches();
    let mut cli_locked = Vec::new();
    for (arg_id, field) in CLI_LOCKABLE {
        if matches!(matches.value_source(arg_id), Some(ValueSource::CommandLine) | Some(ValueSource::EnvVariable)) {
            cli_locked.push((*field).to_string());
        }
    }
    let args = <CliArgs as FromArgMatches>::from_arg_matches(&matches)?;
    let run_mcp = args.mcp;
    let config = RuntimeConfig::from_cli(args, cli_locked)?;

    // `meshnote mcp`: minimal stdio MCP server on the same data dir — no P2P,
    // no Web UI. External processes (e.g. Claude Desktop) spawn this directly.
    if run_mcp {
        let workspace = meshnote::workspace::WorkspaceManager::open(config)?;
        // Same startup as the web mode's start_node: files that exist on disk
        // must be committed into the DAG/chain before the tools can see them.
        workspace.initialize_and_reconcile().await?;
        mcp::serve_stdio(
            workspace,
            tokio::io::stdin(),
            tokio::io::stdout(),
        )
        .await?;
        return Ok(());
    }

    tracing::info!(
        "Starting MeshNote v{} [{}] ({}) cluster={}",
        config.app_version,
        config.node_name,
        config.platform,
        config.cluster_id
    );
    tracing::info!("Shared folder: {}", config.shared_dir.display());
    tracing::info!("DAG & blobs store: {}", config.meta_dir.display());
    if config.settings_file.is_file() {
        tracing::info!("Web settings applied from {}", config.settings_file.display());
    }
    if !config.cli_locked.is_empty() {
        tracing::info!(
            "Pinned by command line, Web UI cannot override: {}",
            config.cli_locked.join(", ")
        );
    }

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
