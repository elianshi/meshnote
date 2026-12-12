pub mod chain;
pub mod totp;
pub mod config;
pub mod crypto;
pub mod dag;
pub mod db;
pub mod github;
pub mod p2p;
pub mod updater;
pub mod web;
pub mod workspace;

use crate::config::RuntimeConfig;
use crate::github::GithubReleaseService;
use crate::p2p::{bind_tcp_listener_with_retry, P2pEngine};
use crate::updater::UpdateManager;
use crate::web::{build_router, AppState};
use crate::workspace::WorkspaceManager;
use anyhow::Result;
use notify::RecommendedWatcher;
use std::sync::Arc;

pub struct RunningNode {
    pub workspace: Arc<WorkspaceManager>,
    pub p2p: Arc<P2pEngine>,
    pub updater: Arc<UpdateManager>,
    pub github: Arc<GithubReleaseService>,
    pub http_port: u16,
    pub p2p_port: u16,
    _watcher: RecommendedWatcher,
}

pub async fn start_node(config: RuntimeConfig) -> Result<RunningNode> {
    let updater = UpdateManager::open(&config)?;
    let workspace = WorkspaceManager::open(config.clone())?;
    let github = GithubReleaseService::open(
        Arc::clone(workspace.db()),
        &config.meta_dir,
        config.github_repo.clone(),
        config.app_version.clone(),
    );
    workspace.initialize_and_reconcile().await?;

    let watcher = workspace.spawn_file_watcher()?;
    let p2p = P2pEngine::new(Arc::clone(&workspace), Arc::clone(&updater));
    let p2p_port = p2p.start().await?;

    let http_bind = format!("{}:{}", config.http_bind, config.http_port);
    let http_listener = bind_tcp_listener_with_retry(&http_bind, config.wait_bind).await?;
    let http_port = http_listener.local_addr()?.port();

    let state = AppState {
        workspace: Arc::clone(&workspace),
        p2p: Arc::clone(&p2p),
        updater: Arc::clone(&updater),
        github: Arc::clone(&github),
        http_port,
        vault_sessions: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        unlock_attempts: Arc::new(std::sync::Mutex::new(web::IpAttemptTracker {
            counts: std::collections::HashMap::new(),
        })),
    };
    let app = build_router(state);

    tokio::spawn(async move {
        if let Err(e) = axum::serve(
            http_listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        ).await {
            tracing::error!("HTTP server exited: {}", e);
        }
    });

    Ok(RunningNode {
        workspace,
        p2p,
        updater,
        github,
        http_port,
        p2p_port,
        _watcher: watcher,
    })
}
