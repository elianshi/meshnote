use crate::chain::ChainOverview;
use crate::config::{save_settings, SettingsOverrides};
use crate::dag::{ItemKind, MemoPayload};
use crate::github::GithubReleaseService;
use crate::p2p::P2pEngine;
use crate::updater::{UpdateManager, UpdateStatusView};
use crate::workspace::{sanitize_rel_path, WorkspaceManager};
use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::connect_info::ConnectInfo;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::header::SET_COOKIE;
use std::collections::HashMap;
use std::net::SocketAddr;
use rand::RngCore;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::Mutex;
use crate::db::TotpEntryRow;
use crate::totp;
use tower_http::cors::CorsLayer;

/// Per-client vault session
#[derive(Clone)]
pub struct VaultSession {
    key: [u8; 32],
    pub passphrase: String,
}

/// Per-IP unlock attempt tracker
pub struct IpAttemptTracker {
    pub counts: HashMap<std::net::IpAddr, (u32, std::time::Instant)>,
}

#[derive(Clone)]
pub struct AppState {
    pub workspace: Arc<WorkspaceManager>,
    pub p2p: Arc<P2pEngine>,
    pub updater: Arc<UpdateManager>,
    pub github: Arc<GithubReleaseService>,
    pub http_port: u16,
    pub vault_sessions: Arc<Mutex<HashMap<String, VaultSession>>>,
    pub unlock_attempts: Arc<Mutex<IpAttemptTracker>>,
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index_html))
        .route("/install.sh", get(install_unix_script))
        .route("/install.ps1", get(install_windows_ps1))
        .route("/install.cmd", get(install_windows_cmd))
        .route("/deploy/windows", get(install_windows_cmd))
        .route("/deploy/linux", get(deploy_linux_script))
        .route("/deploy/macos.zip", get(deploy_macos_zip))
        .route("/api/info", get(get_info))
        .route("/api/settings", get(get_settings).put(update_settings))
        .route("/api/peers", get(get_peers).post(add_peer))
        .route("/api/sync", post(trigger_sync))
        .route("/api/updates", get(get_updates))
        .route("/api/updates/upload", post(upload_update_artifact))
        .route("/api/updates/check", post(check_updates_now))
        .route("/api/github/releases", get(get_github_releases))
        .route("/api/github/cache", post(cache_github_release_asset))
        .route("/api/install/download", get(download_platform_binary))
        .route("/api/memos", get(list_memos).post(create_memo))
        .route("/api/memos/import", post(import_memos))
        .route("/api/memos/:id", put(update_memo).delete(delete_memo))
        .route("/api/memos/:id/export", get(export_memo_md))
        .route("/api/files", get(list_files).delete(delete_file))
        .route("/api/files/upload", post(upload_files))
        .route("/api/files/text", put(save_text_file))
        .route("/api/files/download", get(download_file))
        .route("/api/files/preview", get(preview_file))
        .route("/api/nodes", get(list_nodes))
        .route("/api/nodes/:id/content", get(get_node_content))
        .route("/api/items/dag", get(get_item_dag))
        .route("/api/items/rollback", post(rollback_item))
        .route("/api/items/resolve", post(resolve_conflict))
        .route("/api/diff", get(diff_nodes))
        .route("/api/chain/overview", get(get_chain_overview))
        .route("/api/chain/blocks", get(get_chain_blocks))
        .route("/api/chain/block/:hash", get(get_chain_block))
        .route("/api/chain/rollback", post(rollback_chain))
        .route("/api/totp/vault/setup", post(totp_vault_setup))
        .route("/api/totp/vault/unlock", post(totp_vault_unlock))
        .route("/api/totp/vault/lock", post(totp_vault_lock))
        .route("/api/totp/vault/status", get(totp_vault_status))
        .route("/api/totp/entries", get(totp_list_entries).post(totp_create_entry))
        .route("/api/totp/entries/:id", put(totp_update_entry).delete(totp_delete_entry))
        .route("/api/totp/entries/:id/code", get(totp_get_code))
        .route("/api/totp/reconcile", post(totp_reconcile_handler))
        .route("/ws", get(ws_handler))
        .layer(DefaultBodyLimit::max(512 * 1024 * 1024))
        .layer(CorsLayer::permissive())
        .layer(axum::middleware::from_fn(allow_private_network_header))
        .with_state(state)
}

async fn allow_private_network_header(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut resp = next.run(req).await;
    resp.headers_mut().insert(
        header::HeaderName::from_static("access-control-allow-private-network"),
        HeaderValue::from_static("true"),
    );
    resp
}

async fn index_html() -> impl IntoResponse {
    (
        [(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, no-cache, must-revalidate"),
        )],
        Html(include_str!("ui.html")),
    )
}

#[derive(Serialize)]
struct InfoStats {
    memos: usize,
    files: usize,
    nodes: usize,
    conflicts: usize,
    peers: usize,
}

#[derive(Serialize)]
struct InfoResponse {
    node_id: String,
    node_name: String,
    os_name: String,
    platform: String,
    app_version: String,
    github_repo: String,
    cluster_id: String,
    http_bind: String,
    http_port: u16,
    p2p_port: u16,
    discovery_port: u16,
    lan_ips: Vec<String>,
    shared_dir: String,
    memos_dir: String,
    data_dir: String,
    db_path: String,
    db_size_bytes: u64,
    chain: ChainOverview,
    update_status: UpdateStatusView,
    stats: InfoStats,
}

async fn get_info(State(state): State<AppState>) -> Json<InfoResponse> {
    let cfg = &state.workspace.config;
    let p2p_port = state.p2p.p2p_port().await;
    let peers = state.p2p.list_peers().await;
    let update_status = state.updater.status().await;
    let lan_ips = crate::config::detect_lan_ipv4s();
    let db_path = state.workspace.db().db_path().display().to_string();
    let db_size_bytes = state.workspace.db().db_size_bytes();
    let chain = state.workspace.chain_overview().await;

    Json(InfoResponse {
        node_id: cfg.node_id.clone(),
        node_name: cfg.node_name.clone(),
        os_name: cfg.os_name.clone(),
        platform: cfg.platform.clone(),
        app_version: cfg.app_version.clone(),
        github_repo: cfg.github_repo.clone(),
        cluster_id: cfg.cluster_id.clone(),
        http_bind: cfg.http_bind.clone(),
        http_port: state.http_port,
        p2p_port,
        discovery_port: cfg.discovery_port,
        lan_ips,
        shared_dir: cfg.shared_dir.display().to_string(),
        memos_dir: state.workspace.memos_md_dir().display().to_string(),
        data_dir: cfg.data_dir.display().to_string(),
        db_path,
        db_size_bytes,
        stats: InfoStats {
            memos: chain.associated_memos,
            files: chain.associated_files,
            nodes: chain.total_txs,
            conflicts: chain.conflicted_items,
            peers: peers.len(),
        },
        chain,
        update_status,
    })
}

#[derive(Deserialize)]
struct GithubReleasesQuery {
    #[serde(default)]
    refresh: Option<String>,
}

fn is_truthy_param(val: &Option<String>) -> bool {
    matches!(
        val.as_deref().map(str::trim),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

async fn get_github_releases(
    State(state): State<AppState>,
    Query(q): Query<GithubReleasesQuery>,
) -> impl IntoResponse {
    Json(state.github.get_releases(is_truthy_param(&q.refresh)).await)
}

#[derive(Deserialize)]
struct CacheGithubAssetReq {
    version: String,
    platform: String,
    download_url: String,
}

async fn cache_github_release_asset(
    State(state): State<AppState>,
    Json(req): Json<CacheGithubAssetReq>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let artifact = state
        .github
        .cache_asset_to_updater(
            &state.updater,
            &req.version,
            &req.platform,
            &req.download_url,
        )
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(Json(serde_json::json!({ "ok": true, "artifact": artifact })))
}

#[derive(Deserialize)]
struct InstallBinaryQuery {
    platform: String,
    version: Option<String>,
}

async fn download_platform_binary(
    State(state): State<AppState>,
    Query(q): Query<InstallBinaryQuery>,
) -> Result<Response, (StatusCode, String)> {
    let mut artifact = match q.version.as_deref().filter(|s| !s.is_empty()) {
        Some(ver) => state.updater.get_artifact(ver, &q.platform).await,
        None => {
            if let Some(info) = state.updater.best_artifact_for_platform(&q.platform).await {
                state.updater.get_artifact(&info.version, &info.platform).await
            } else {
                None
            }
        }
    };

    // If not locally cached yet (or GitHub has a newer version), auto-fetch & cache from GitHub Releases!
    if q.version.is_none() {
        if let Some((gh_ver, gh_asset)) = state.github.find_best_asset_for_platform(&q.platform).await
        {
            let should_fetch = match &artifact {
                None => true,
                Some(local) => crate::updater::is_higher_version(&gh_ver, &local.info.version),
            };
            if should_fetch
                && state
                    .github
                    .cache_asset_to_updater(
                        &state.updater,
                        &gh_ver,
                        &q.platform,
                        &gh_asset.download_url,
                    )
                    .await
                    .is_ok()
            {
                artifact = state.updater.get_artifact(&gh_ver, &q.platform).await;
            }
        }
    }

    let Some(art) = artifact else {
        return Err((
            StatusCode::NOT_FOUND,
            format!(
                "No executable package indexed locally or on GitHub Releases ({}) for platform '{}'.",
                state.github.repo, q.platform
            ),
        ));
    };

    let bytes = std::fs::read(&art.path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let bin_name = if art.info.platform.starts_with("windows-") {
        "meshnote.exe"
    } else {
        "meshnote"
    };

    let mut resp = Response::new(Body::from(bytes));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    let disp = format!("attachment; filename=\"{}\"", bin_name);
    if let Ok(val) = HeaderValue::from_str(&disp) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, val);
    }
    Ok(resp)
}

#[derive(Deserialize)]
struct ScriptQuery {
    #[serde(default)]
    download: Option<String>,
}

fn resolve_reachable_host_and_base(headers: &HeaderMap, state: &AppState) -> (String, String) {
    let fallback_ip = crate::config::detect_lan_ipv4s()
        .into_iter()
        .next()
        .unwrap_or_else(|| "127.0.0.1".to_string());

    if let Some(host_hdr) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        let safe: String = host_hdr
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '[' | ']'))
            .collect();
        if !safe.is_empty() {
            let host_only = if safe.starts_with('[') {
                safe.split(']')
                    .next()
                    .map(|s| format!("{}]", s))
                    .unwrap_or_else(|| fallback_ip.clone())
            } else {
                safe.split(':').next().unwrap_or(&fallback_ip).to_string()
            };
            let peer_host = if host_only == "127.0.0.1" || host_only == "localhost" {
                fallback_ip
            } else {
                host_only
            };
            return (peer_host, format!("http://{}", safe));
        }
    }

    let base = format!("http://{}:{}", fallback_ip, state.http_port);
    (fallback_ip, base)
}

fn escape_sh_single(s: &str) -> String {
    s.replace('\'', "'\"'\"'")
}

fn escape_ps_single(s: &str) -> String {
    s.replace('\'', "''")
}

async fn install_unix_script(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ScriptQuery>,
) -> Response {
    let (peer_host, http_base) = resolve_reachable_host_and_base(&headers, &state);
    let p2p_port = state.p2p.p2p_port().await;
    let secret = escape_sh_single(&state.workspace.config.secret);
    let peer_addr = format!("{}:{}", peer_host, p2p_port);

    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail

OS_RAW="$(uname -s)"
ARCH_RAW="$(uname -m)"

case "$OS_RAW" in
  Darwin) OS="macos" ;;
  Linux)  OS="linux" ;;
  *) echo "Unsupported OS: $OS_RAW"; exit 1 ;;
esac

case "$ARCH_RAW" in
  x86_64|amd64) ARCH="x86_64" ;;
  arm64|aarch64) ARCH="aarch64" ;;
  *) echo "Unsupported architecture: $ARCH_RAW"; exit 1 ;;
esac

PLATFORM="${{OS}}-${{ARCH}}"
INSTALL_DIR="$HOME/.meshnote-bin"
BIN="$INSTALL_DIR/meshnote"
mkdir -p "$INSTALL_DIR"

echo "[MeshNote] Downloading $PLATFORM binary from {http_base}..."
curl -fL "{http_base}/api/install/download?platform=$PLATFORM" -o "$BIN.tmp"
mv "$BIN.tmp" "$BIN"
chmod +x "$BIN"
if [ "$OS" = "macos" ]; then
  xattr -d com.apple.quarantine "$BIN" 2>/dev/null || true
  if command -v codesign >/dev/null 2>&1; then
    codesign -v "$BIN" >/dev/null 2>&1 || codesign -s - --force "$BIN" >/dev/null 2>&1 || true
  fi
fi

pkill -f "$BIN" 2>/dev/null || true
sleep 0.4
nohup "$BIN" --wait-bind --secret '{secret}' --peer '{peer_addr}' >/tmp/meshnote.log 2>&1 &
sleep 1.5
if ! pgrep -f "$BIN" >/dev/null 2>&1; then
  echo "[MeshNote] Service failed to start. Log:"
  tail -n 30 /tmp/meshnote.log 2>/dev/null || true
  exit 1
fi
echo "[MeshNote] Started! Syncing with {peer_addr}"
echo "[MeshNote] SQLite3 DB: $HOME/.meshnote-workspace/.meshnote/meshnote.db"
echo "[MeshNote] Web UI: http://127.0.0.1:8765"
if command -v open >/dev/null 2>&1; then open "http://127.0.0.1:8765" >/dev/null 2>&1 || true; fi
if command -v xdg-open >/dev/null 2>&1; then xdg-open "http://127.0.0.1:8765" >/dev/null 2>&1 || true; fi
"#,
        http_base = http_base,
        secret = secret,
        peer_addr = peer_addr
    );

    let mut resp = Response::new(Body::from(script));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/x-shellscript; charset=utf-8"),
    );
    if is_truthy_param(&q.download) {
        resp.headers_mut().insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"meshnote-join.sh\""),
        );
    }
    resp
}

async fn install_windows_ps1(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ScriptQuery>,
) -> Response {
    let (peer_host, http_base) = resolve_reachable_host_and_base(&headers, &state);
    let p2p_port = state.p2p.p2p_port().await;
    let secret = escape_ps_single(&state.workspace.config.secret);
    let peer_addr = format!("{}:{}", peer_host, p2p_port);

    let script = format!(
        r#"$ErrorActionPreference = 'Stop'
$Arch = if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'Arm64') {{ 'aarch64' }} else {{ 'x86_64' }}
$Platform = "windows-$Arch"
$InstallDir = Join-Path $env:USERPROFILE ".meshnote-bin"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$BinPath = Join-Path $InstallDir "meshnote.exe"

Write-Host "[MeshNote] Downloading $Platform from {http_base}..."
Invoke-WebRequest -Uri "{http_base}/api/install/download?platform=$Platform" -OutFile "$BinPath.tmp" -UseBasicParsing
Get-Process -Name "meshnote" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300
Move-Item -Force "$BinPath.tmp" $BinPath

$Args = @('--secret', '{secret}', '--peer', '{peer_addr}')
Start-Process -FilePath $BinPath -ArgumentList $Args -WindowStyle Minimized
Start-Sleep -Seconds 1
Write-Host "[MeshNote] Started and syncing with {peer_addr} -> http://127.0.0.1:8765"
Start-Process "http://127.0.0.1:8765"
"#,
        http_base = http_base,
        secret = secret,
        peer_addr = peer_addr
    );

    let mut resp = Response::new(Body::from(script));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if is_truthy_param(&q.download) {
        resp.headers_mut().insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"meshnote-join.ps1\""),
        );
    }
    resp
}

async fn install_windows_cmd(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let (_peer_host, http_base) = resolve_reachable_host_and_base(&headers, &state);
    let cmd = format!(
        "@echo off\r\nchcp 65001 >nul\r\necho [MeshNote] One-click deploying local service & SQLite3 workspace...\r\npowershell -NoProfile -ExecutionPolicy Bypass -Command \"irm '{http_base}/install.ps1' | iex\"\r\nif errorlevel 1 pause\r\n",
        http_base = http_base
    );

    let mut resp = Response::new(Body::from(cmd));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    resp.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"MeshNote-Deploy.cmd\""),
    );
    resp
}

async fn deploy_linux_script(State(state): State<AppState>, headers: HeaderMap) -> Response {
    install_unix_script(
        State(state),
        headers,
        Query(ScriptQuery {
            download: Some("true".to_string()),
        }),
    )
    .await
}

async fn deploy_macos_zip(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let (peer_host, http_base) = resolve_reachable_host_and_base(&headers, &state);
    let p2p_port = state.p2p.p2p_port().await;
    let secret = escape_sh_single(&state.workspace.config.secret);
    let peer_addr = format!("{}:{}", peer_host, p2p_port);

    let command_script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail

on_err() {{
  echo ""
  echo "[MeshNote] 部署失败，请检查网络连接或手动执行："
  echo "  curl -fsSL '{http_base}/install.sh' | bash"
  read -r -n 1 -p "按任意键退出..." || true
}}
trap on_err ERR

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  arm64|aarch64) PLAT="macos-aarch64" ;;
  x86_64|amd64) PLAT="macos-x86_64" ;;
  *) echo "Unsupported Mac arch: $ARCH_RAW"; exit 1 ;;
esac

INSTALL_DIR="$HOME/.meshnote-bin"
BIN="$INSTALL_DIR/meshnote"
mkdir -p "$INSTALL_DIR"

echo "[MeshNote] 正在从 {http_base} 下载 $PLAT 可执行文件..."
curl -fL "{http_base}/api/install/download?platform=$PLAT" -o "$BIN.tmp"
mv "$BIN.tmp" "$BIN"
chmod +x "$BIN"
xattr -d com.apple.quarantine "$BIN" 2>/dev/null || true
if command -v codesign >/dev/null 2>&1; then
  codesign -v "$BIN" >/dev/null 2>&1 || codesign -s - --force "$BIN" >/dev/null 2>&1 || true
fi

pkill -f "$BIN" 2>/dev/null || true
sleep 0.4
nohup "$BIN" --wait-bind --secret '{secret}' --peer '{peer_addr}' >/tmp/meshnote.log 2>&1 &
sleep 1.5
if ! pgrep -f "$BIN" >/dev/null 2>&1; then
  echo "[MeshNote] 本地服务启动失败，日志如下："
  tail -n 30 /tmp/meshnote.log 2>/dev/null || true
  exit 1
fi
echo "[MeshNote] 本机服务已启动！SQLite3 DB: $HOME/.meshnote-workspace/.meshnote/meshnote.db"
echo "[MeshNote] Web UI: http://127.0.0.1:8765"
open "http://127.0.0.1:8765" >/dev/null 2>&1 || true
"#,
        http_base = http_base,
        secret = secret,
        peer_addr = peer_addr
    );

    let zip_bytes = build_single_executable_zip("MeshNote-Deploy.command", command_script.as_bytes());
    let mut resp = Response::new(Body::from(zip_bytes));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    resp.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"MeshNote-Deploy-macOS.zip\""),
    );
    resp
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn build_single_executable_zip(filename: &str, data: &[u8]) -> Vec<u8> {
    let name_bytes = filename.as_bytes();
    let crc = crc32_ieee(data);
    let size = data.len() as u32;
    let name_len = name_bytes.len() as u16;

    let mut out = Vec::with_capacity(data.len() + 128);
    // Local file header
    out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // method: STORE
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(data);

    let cd_offset = out.len() as u32;
    // Central directory header (Unix version made by = 3, mode 0100755)
    out.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
    out.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes()); // version made by: Unix
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // method: STORE
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out.extend_from_slice(&0u16.to_le_bytes()); // disk start
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    out.extend_from_slice(&(0o100755u32 << 16).to_le_bytes()); // external attrs (+x)
    out.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    out.extend_from_slice(name_bytes);

    let cd_size = (out.len() as u32) - cd_offset;
    // End of central directory
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

async fn get_updates(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.updater.status().await)
}

async fn check_updates_now(State(state): State<AppState>) -> impl IntoResponse {
    let synced = state.p2p.sync_all_peers().await;
    let status = state.updater.status().await;
    Json(serde_json::json!({ "ok": true, "synced_nodes": synced, "status": status }))
}

async fn upload_update_artifact(
    State(state): State<AppState>,
    mut multipart: Multipart,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let mut version = String::new();
    let mut platform = String::new();
    let mut binary_bytes: Option<Vec<u8>> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
    {
        let name = field.name().unwrap_or("").to_string();
        if name == "version" {
            version = field
                .text()
                .await
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        } else if name == "platform" {
            platform = field
                .text()
                .await
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        } else if name == "file" {
            let data = field
                .bytes()
                .await
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            binary_bytes = Some(data.to_vec());
        }
    }

    let bytes = binary_bytes.ok_or_else(|| (StatusCode::BAD_REQUEST, "missing file field".to_string()))?;
    let artifact = state
        .updater
        .register_uploaded_artifact(&version, &platform, &bytes)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    Ok(Json(serde_json::json!({ "ok": true, "artifact": artifact })))
}

async fn get_peers(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.p2p.list_peers().await)
}

#[derive(Deserialize)]
struct AddPeerReq {
    addr: String,
}

async fn add_peer(
    State(state): State<AppState>,
    Json(req): Json<AddPeerReq>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let synced = state
        .p2p
        .add_manual_peer(req.addr)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(Json(serde_json::json!({ "ok": true, "new_nodes": synced })))
}

async fn trigger_sync(State(state): State<AppState>) -> impl IntoResponse {
    let new_nodes = state.p2p.sync_all_peers().await;
    Json(serde_json::json!({ "ok": true, "new_nodes": new_nodes }))
}

async fn list_memos(State(state): State<AppState>) -> impl IntoResponse {
    let memos = state.workspace.list_memos().await;
    let filtered: Vec<_> = memos.into_iter()
        .filter(|m| !crate::totp::is_totp_memo(&m.id))
        .collect();
    Json(filtered)
}

#[derive(Deserialize)]
struct SaveMemoReq {
    id: Option<String>,
    title: String,
    content: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    pinned: bool,
}

async fn create_memo(
    State(state): State<AppState>,
    Json(req): Json<SaveMemoReq>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    if req.id.as_deref().map(crate::totp::is_totp_memo).unwrap_or(false) {
        return Err((StatusCode::FORBIDDEN, "Reserved memo id prefix".into()));
    }
    let (memo, node) = state
        .workspace
        .save_memo(req.id, req.title, req.content, req.tags, req.pinned)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({ "memo": memo, "node": node })))
}

async fn update_memo(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<SaveMemoReq>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    if crate::totp::is_totp_memo(&id) {
        return Err((StatusCode::FORBIDDEN, "Reserved memo id prefix".into()));
    }
    let (memo, node) = state
        .workspace
        .save_memo(Some(id), req.title, req.content, req.tags, req.pinned)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({ "memo": memo, "node": node })))
}

async fn delete_memo(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    if crate::totp::is_totp_memo(&id) {
        return Err((StatusCode::FORBIDDEN, "Reserved memo id prefix".into()));
    }
    let node = state
        .workspace
        .delete_memo(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({ "ok": true, "node": node })))
}

async fn export_memo_md(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Response, (StatusCode, String)> {
    if crate::totp::is_totp_memo(&id) {
        return Err((StatusCode::FORBIDDEN, "Reserved memo id prefix".into()));
    }
    let (filename, bytes) = state
        .workspace
        .export_memo_markdown(&id)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
    let ascii_fallback: String = filename
        .chars()
        .map(|c| if c.is_ascii() && c != '"' && c != '\\' { c } else { '_' })
        .collect();
    let encoded_name = percent_encode_component(&filename);
    let disposition = format!(
        "attachment; filename=\"{}\"; filename*=UTF-8''{}",
        ascii_fallback, encoded_name
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/markdown; charset=utf-8")
        .header(header::CONTENT_DISPOSITION, disposition)
        .body(Body::from(bytes))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

#[derive(Deserialize)]
struct ImportMemoJsonReq {
    #[serde(default)]
    filename: Option<String>,
    markdown: String,
}

async fn import_memos(
    State(state): State<AppState>,
    req: axum::extract::Request,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    use axum::extract::FromRequest;

    let ct = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let mut entries: Vec<(Option<String>, Vec<u8>)> = Vec::new();
    if ct.starts_with("multipart/form-data") {
        let mut mp = Multipart::from_request(req, &state)
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        while let Some(field) = mp
            .next_field()
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
        {
            let fname = field.file_name().map(|s| s.to_string());
            let data = field
                .bytes()
                .await
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            if !data.is_empty() {
                entries.push((fname, data.to_vec()));
            }
        }
    } else {
        let body = axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024)
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        if ct.contains("application/json") {
            if let Ok(single) = serde_json::from_slice::<ImportMemoJsonReq>(&body) {
                entries.push((single.filename, single.markdown.into_bytes()));
            } else {
                let list = serde_json::from_slice::<Vec<ImportMemoJsonReq>>(&body)
                    .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid JSON body: {e}")))?;
                for item in list {
                    entries.push((item.filename, item.markdown.into_bytes()));
                }
            }
        } else {
            entries.push((None, body.to_vec()));
        }
    }

    if entries.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "No markdown content provided".into()));
    }

    let mut imported = Vec::new();
    for (fname, raw_bytes) in entries {
        let mut payload = MemoPayload::from_blob_bytes(None, &raw_bytes)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        if payload.title == "未命名备忘录" {
            if let Some(ref name) = fname {
                let stem = std::path::Path::new(name)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(stem) = stem {
                    payload.title = stem.to_string();
                }
            }
        }
        let (memo, _node) = state
            .workspace
            .save_memo(
                Some(payload.id),
                payload.title,
                payload.content,
                payload.tags,
                payload.pinned,
            )
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        imported.push(memo);
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "count": imported.len(),
        "memos": imported,
    })))
}

fn percent_encode_component(input: &str) -> String {
    let mut out = String::new();
    for b in input.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                out.push(*b as char);
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

async fn list_files(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.workspace.list_files().await)
}

#[derive(Deserialize)]
struct PathQuery {
    path: String,
}

async fn delete_file(
    State(state): State<AppState>,
    Query(q): Query<PathQuery>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let node = state
        .workspace
        .delete_shared_file(&q.path)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::json!({ "ok": true, "node": node })))
}

#[derive(Deserialize)]
struct SaveTextFileReq {
    path: String,
    content: String,
}

async fn save_text_file(
    State(state): State<AppState>,
    Json(req): Json<SaveTextFileReq>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let node = state
        .workspace
        .save_uploaded_file(&req.path, req.content.as_bytes())
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::json!({ "ok": true, "node": node })))
}

async fn upload_files(
    State(state): State<AppState>,
    mut multipart: Multipart,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let mut folder_prefix = String::new();
    let mut uploaded = Vec::new();

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
    {
        let name = field.name().unwrap_or("").to_string();
        if name == "folder" {
            let txt = field
                .text()
                .await
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            folder_prefix = txt.trim().trim_matches('/').replace('\\', "/");
            continue;
        }
        let file_name = field
            .file_name()
            .map(|s| s.to_string())
            .unwrap_or_else(|| "uploaded.bin".to_string());
        let data = field
            .bytes()
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

        let raw_rel = if folder_prefix.is_empty() {
            file_name
        } else {
            format!("{}/{}", folder_prefix, file_name)
        };
        let clean = sanitize_rel_path(&raw_rel)
            .ok_or_else(|| (StatusCode::BAD_REQUEST, format!("invalid path: {}", raw_rel)))?;
        let node = state
            .workspace
            .save_uploaded_file(&clean, &data)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        uploaded.push(node);
    }

    Ok(Json(serde_json::json!({ "ok": true, "nodes": uploaded })))
}

async fn download_file(
    State(state): State<AppState>,
    Query(q): Query<PathQuery>,
) -> Result<Response, (StatusCode, String)> {
    serve_shared_file(&state, &q.path, true).await
}

async fn preview_file(
    State(state): State<AppState>,
    Query(q): Query<PathQuery>,
) -> Result<Response, (StatusCode, String)> {
    serve_shared_file(&state, &q.path, false).await
}

async fn serve_shared_file(
    state: &AppState,
    raw_path: &str,
    attachment: bool,
) -> Result<Response, (StatusCode, String)> {
    let clean = sanitize_rel_path(raw_path)
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid path".to_string()))?;
    let item_key = format!("file:{}", clean);
    let bytes = {
        let chain = state.workspace.chain.read().await;
        let (hash_opt, deleted) = chain
            .active_blob_for_item(&item_key)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "file not found".to_string()))?;
        if deleted {
            return Err((StatusCode::NOT_FOUND, "file is deleted".to_string()));
        }
        let hash = hash_opt.ok_or_else(|| (StatusCode::NOT_FOUND, "file is deleted".to_string()))?;
        let dag = state.workspace.dag.read().await;
        dag.read_blob_bytes(&hash)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    };

    let mime = mime_guess::from_path(&clean).first_or_octet_stream();
    let filename = std::path::Path::new(&clean)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");

    let mut resp = Response::new(Body::from(bytes));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(mime.as_ref()).unwrap_or(HeaderValue::from_static("application/octet-stream")),
    );
    if attachment {
        let disp = format!("attachment; filename=\"{}\"", filename.replace('"', "_"));
        if let Ok(val) = HeaderValue::from_str(&disp) {
            resp.headers_mut().insert(header::CONTENT_DISPOSITION, val);
        }
    }
    Ok(resp)
}

#[derive(Deserialize)]
struct NodesQuery {
    item_key: Option<String>,
    limit: Option<usize>,
}

async fn list_nodes(
    State(state): State<AppState>,
    Query(q): Query<NodesQuery>,
) -> impl IntoResponse {
    let nodes = state
        .workspace
        .list_nodes(q.item_key.as_deref(), q.limit.unwrap_or(200))
        .await;
    Json(nodes)
}

async fn get_node_content(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let node = state
        .workspace
        .get_node_view(&id)
        .await
        .ok_or_else(|| (StatusCode::NOT_FOUND, "node/tx not found".to_string()))?;

    let Some(ref hash) = node.blob_hash else {
        return Ok(Json(serde_json::json!({
            "node": node,
            "deleted": true,
            "is_text": true,
            "text": "",
        })));
    };

    let bytes = {
        let dag = state.workspace.dag.read().await;
        dag.read_blob_bytes(hash)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    };

    match node.kind {
        ItemKind::Memo => {
            let memo = MemoPayload::from_blob_bytes(node.item_key.strip_prefix("memo:"), &bytes)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let markdown_doc = String::from_utf8_lossy(&memo.to_markdown_bytes()).to_string();
            Ok(Json(serde_json::json!({
                "node": node,
                "deleted": false,
                "is_text": true,
                "memo": memo,
                "text": markdown_doc,
            })))
        }
        ItemKind::File => {
            let is_text = bytes.len() <= 2 * 1024 * 1024
                && !bytes.contains(&0)
                && std::str::from_utf8(&bytes).is_ok();
            let text = if is_text {
                String::from_utf8_lossy(&bytes).to_string()
            } else {
                String::new()
            };
            Ok(Json(serde_json::json!({
                "node": node,
                "deleted": false,
                "is_text": is_text,
                "text": text,
            })))
        }
    }
}

#[derive(Deserialize)]
struct ItemDagQuery {
    item_key: String,
}

async fn get_item_dag(
    State(state): State<AppState>,
    Query(q): Query<ItemDagQuery>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let dag = state
        .workspace
        .get_item_dag(&q.item_key)
        .await
        .ok_or_else(|| (StatusCode::NOT_FOUND, "item not found".to_string()))?;
    Ok(Json(dag))
}

#[derive(Deserialize)]
struct RollbackReq {
    item_key: String,
    target_node_id: String,
}

async fn rollback_item(
    State(state): State<AppState>,
    Json(req): Json<RollbackReq>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let node = state
        .workspace
        .rollback_item(&req.item_key, &req.target_node_id)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::json!({ "ok": true, "node": node })))
}

#[derive(Deserialize)]
struct ResolveReq {
    item_key: String,
    chosen_node_id: String,
    #[serde(default)]
    keep_other_as_copy: bool,
}

async fn resolve_conflict(
    State(state): State<AppState>,
    Json(req): Json<ResolveReq>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let node = state
        .workspace
        .resolve_item_conflict(&req.item_key, &req.chosen_node_id, req.keep_other_as_copy)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::json!({ "ok": true, "node": node })))
}

#[derive(Deserialize)]
struct DiffQuery {
    a: String,
    b: String,
}

async fn diff_nodes(
    State(state): State<AppState>,
    Query(q): Query<DiffQuery>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let diff = state
        .workspace
        .diff_nodes(&q.a, &q.b)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(diff))
}

#[derive(Deserialize)]
struct BlocksQuery {
    limit: Option<usize>,
}

async fn get_chain_overview(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.workspace.chain_overview().await)
}

async fn get_chain_blocks(
    State(state): State<AppState>,
    Query(q): Query<BlocksQuery>,
) -> impl IntoResponse {
    Json(state.workspace.list_blocks(q.limit.unwrap_or(100)).await)
}

async fn get_chain_block(
    State(state): State<AppState>,
    Path(hash): Path<String>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let block = state
        .workspace
        .get_block(&hash)
        .await
        .ok_or_else(|| (StatusCode::NOT_FOUND, "block not found".to_string()))?;
    Ok(Json(block))
}

#[derive(Deserialize)]
struct ChainRollbackReq {
    target_block_hash: String,
}

async fn rollback_chain(
    State(state): State<AppState>,
    Json(req): Json<ChainRollbackReq>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let block = state
        .workspace
        .rollback_chain_to_block(&req.target_block_hash)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::json!({ "ok": true, "block": block })))
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws(socket, state))
}

async fn handle_ws(mut socket: WebSocket, state: AppState) {
    let mut rx = state.workspace.events_tx.subscribe();
    loop {
        tokio::select! {
            ev = rx.recv() => {
                match ev {
                    Ok(event) => {
                        if let Ok(txt) = serde_json::to_string(&event) {
                            if socket.send(Message::Text(txt)).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// TOTP Authenticator / Vault — session-isolated, loopback-only
// ---------------------------------------------------------------------------

const TOTP_SESSION_COOKIE: &str = "meshnote_totp_session";
const UNLOCK_WINDOW_SECS: u64 = 60;
const UNLOCK_MAX_FAILURES: u32 = 5;

fn is_loopback(addr: &SocketAddr) -> bool {
    addr.ip().is_loopback()
}

fn totp_error(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({ "ok": false, "error": message }))).into_response()
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for cookie in headers.get_all("cookie") {
        if let Ok(val) = cookie.to_str() {
            for part in val.split(';') {
                let part = part.trim();
                if let Some(v) = part.strip_prefix(TOTP_SESSION_COOKIE) {
                    let v = v.strip_prefix('=').unwrap_or(v);
                    if !v.is_empty() { return Some(v.to_string()); }
                }
            }
        }
    }
    None
}

fn make_session_cookie(session_id: &str) -> String {
    format!(
        "{}={} ; Path=/api/totp; HttpOnly; SameSite=Strict; Max-Age=86400",
        TOTP_SESSION_COOKIE, session_id
    )
}

fn totp_mask_secret(secret_b64: &str) -> String {
    if let Ok(bytes) = totp::b64_decode(secret_b64) {
        let raw = totp::base32_decode(String::from_utf8_lossy(&bytes).as_ref()).unwrap_or(bytes);
        if raw.len() > 4 {
            let tail: String = raw[raw.len()-4..].iter().map(|b| *b as char).collect();
            format!("****{}", tail)
        } else { "****".to_string() }
    } else { "****".to_string() }
}

fn totp_entry_view(row: &TotpEntryRow) -> serde_json::Value {
    serde_json::json!({
        "id": row.id, "issuer": row.issuer, "account": row.account,
        "secret_masked": totp_mask_secret(&row.secret_enc),
        "password_masked": row.password_enc.as_ref().map(|_| "\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}"),
        "digits": row.digits, "period": row.period, "algorithm": row.algorithm,
        "created_at": row.created_at, "updated_at": row.updated_at,
    })
}

fn require_unlocked_session(
    state: &AppState,
    peer: &SocketAddr,
    headers: &HeaderMap,
) -> Result<VaultSession, Response> {
    if !is_loopback(peer) {
        return Err(totp_error(StatusCode::FORBIDDEN, "TOTP 接口仅允许本机访问"));
    }
    let session_id = extract_session_cookie(headers)
        .ok_or_else(|| totp_error(StatusCode::UNAUTHORIZED, "未解锁"))?;
    let sessions = state.vault_sessions.lock().unwrap();
    match sessions.get(&session_id) {
        Some(sess) => Ok(sess.clone()),
        None => Err(totp_error(StatusCode::UNAUTHORIZED, "会话已过期，请重新解锁")),
    }
}

/// Read the local vault salt (base64) from vault_meta for embedding in sync memos.
fn get_local_salt_b64(state: &AppState) -> Option<String> {
    let db = state.workspace.db();
    db.vault_meta_get().map(|(salt, _, _)| salt)
}

/// Commit a TOTP entry change as a memo for P2P sync.
async fn totp_commit_memo(
    workspace: &WorkspaceManager,
    entry_id: &str,
    encrypted_content: &str,
) -> anyhow::Result<()> {
    let memo_id = crate::totp::totp_memo_id(entry_id);
    workspace.save_memo(Some(memo_id), format!("TOTP:{}", entry_id), encrypted_content.to_string(), vec![], false).await?;
    Ok(())
}

/// Reconcile local totp_entries with TOTP memos from P2P sync.
async fn totp_reconcile_from_memos(state: &AppState, session: &VaultSession) -> anyhow::Result<()> {
    let memos = state.workspace.list_memos().await;
    let db = state.workspace.db();

    // Collect candidate salts: local vault salt + any salts seen in memos
    let mut candidate_salts: Vec<String> = Vec::new();
    if let Some((local_salt, _, _)) = db.vault_meta_get() {
        candidate_salts.push(local_salt);
    }

    let mut decrypt_ok = 0u32;
    let mut decrypt_fail = 0u32;

    for memo in &memos {
        if !crate::totp::is_totp_memo(&memo.id) || memo.deleted { continue; }

        // Try decrypting with the session passphrase + candidate salts
        let result = match crate::totp::decrypt_sync_payload_multi(
            &session.passphrase, &candidate_salts, &memo.content,
        ) {
            Ok(r) => r,
            Err(_e) => {
                decrypt_fail += 1;
                tracing::warn!(
                    "TOTP reconcile: failed to decrypt memo {} (possibly wrong passphrase or corrupted data)",
                    memo.id
                );
                continue;
            }
        };

        // Add the salt from this memo to candidates if not already present
        if !candidate_salts.contains(&result.salt_b64) {
            candidate_salts.push(result.salt_b64.clone());
        }

        decrypt_ok += 1;
        let payload = result.payload;
        let entry_id = payload.id.clone();

        if payload.deleted {
            let _ = db.totp_delete(&entry_id);
            continue;
        }

        let local = db.totp_get(&entry_id)?;
        let local_ts = local.as_ref().and_then(|row| {
            chrono::DateTime::parse_from_rfc3339(&row.updated_at)
                .ok()
                .map(|dt| dt.timestamp_millis())
        });
        if let Some(local_ms) = local_ts {
            if local_ms >= payload.updated_at_ms { continue; }
        }

        // Re-encrypt inner fields (secret_enc, password_enc) with the local key
        // so that local code generation works with the local vault key.
        let local_salt_bytes = db.vault_meta_get()
            .and_then(|(s, _, _)| crate::totp::b64_decode(&s).ok())
            .ok_or_else(|| anyhow::anyhow!("local vault salt missing"))?;
        let local_key = crate::totp::derive_vault_key(&session.passphrase, &local_salt_bytes)?;

        let remote_salt_bytes = crate::totp::b64_decode(&result.salt_b64)?;
        let remote_key = crate::totp::derive_vault_key(&session.passphrase, &remote_salt_bytes)?;

        // Decrypt inner secret_enc with remote key, re-encrypt with local key
        let plain_secret = crate::totp::decrypt_string(&remote_key, &payload.secret_enc)?;
        let local_secret_enc = crate::totp::encrypt_string(&local_key, &plain_secret)?;

        let local_password_enc = if let Some(ref remote_pw_enc) = payload.password_enc {
            let plain_pw = crate::totp::decrypt_string(&remote_key, remote_pw_enc)?;
            Some(crate::totp::encrypt_string(&local_key, &plain_pw)?)
        } else {
            None
        };

        let now = chrono::Utc::now().to_rfc3339();
        let row = TotpEntryRow {
            id: entry_id,
            issuer: payload.issuer,
            account: payload.account,
            password_enc: local_password_enc,
            secret_enc: local_secret_enc,
            digits: payload.digits as i64,
            period: payload.period as i64,
            algorithm: payload.algorithm,
            created_at: local.as_ref().map(|l| l.created_at.clone()).unwrap_or(now.clone()),
            updated_at: now,
        };
        if local.is_some() { db.totp_update(&row)?; } else { db.totp_insert(&row)?; }
    }

    tracing::debug!(
        "TOTP reconcile: {} decrypted, {} failed, {} candidate salts",
        decrypt_ok, decrypt_fail, candidate_salts.len()
    );
    Ok(())
}

#[derive(Deserialize)]
struct VaultSetupReq { passphrase: String }

async fn totp_vault_setup(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    _headers: HeaderMap,
    Json(req): Json<VaultSetupReq>,
) -> Response {
    if !is_loopback(&peer) { return totp_error(StatusCode::FORBIDDEN, "TOTP 接口仅允许本机访问"); }
    if req.passphrase.len() < 6 { return totp_error(StatusCode::BAD_REQUEST, "保险库口令至少 6 个字符"); }
    let db = state.workspace.db();
    if db.vault_meta_exists() { return totp_error(StatusCode::CONFLICT, "保险库已设置，请使用解锁接口"); }

    let mut salt_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut salt_bytes);
    let salt_b64 = totp::b64_encode(&salt_bytes);
    let pass = req.passphrase.clone();
    let salt_copy = salt_bytes.to_vec();
    let key = match tokio::task::spawn_blocking(move || totp::derive_vault_key(&pass, &salt_copy)).await {
        Ok(Ok(k)) => k,
        _ => return totp_error(StatusCode::INTERNAL_SERVER_ERROR, "口令派生失败"),
    };

    let verifier_enc = match totp::vault_encrypt(&key, b"meshnote-vault-v1") {
        Ok(v) => totp::b64_encode(&v),
        Err(_) => return totp_error(StatusCode::INTERNAL_SERVER_ERROR, "验证器生成失败"),
    };
    if let Err(e) = db.vault_meta_set(&salt_b64, &verifier_enc) {
        tracing::warn!("vault_meta_set failed: {}", e);
        return totp_error(StatusCode::INTERNAL_SERVER_ERROR, "保存保险库失败");
    }

    let session_id = uuid::Uuid::new_v4().to_string();
    state.vault_sessions.lock().unwrap().insert(session_id.clone(), VaultSession { key, passphrase: req.passphrase.clone() });
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    if let Ok(val) = HeaderValue::from_str(&make_session_cookie(&session_id)) { resp.headers_mut().insert(SET_COOKIE, val); }
    resp
}

#[derive(Deserialize)]
struct VaultUnlockReq { passphrase: String }

async fn totp_vault_unlock(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    _headers: HeaderMap,
    Json(req): Json<VaultUnlockReq>,
) -> Response {
    if !is_loopback(&peer) { return totp_error(StatusCode::FORBIDDEN, "TOTP 接口仅允许本机访问"); }
    let client_ip = peer.ip();

    // Per-IP backoff
    {
        let mut tracker = state.unlock_attempts.lock().unwrap();
        let entry = tracker.counts.entry(client_ip).or_insert((0, std::time::Instant::now()));
        if entry.1.elapsed().as_secs() > UNLOCK_WINDOW_SECS { *entry = (0, std::time::Instant::now()); }
        if entry.0 >= UNLOCK_MAX_FAILURES { return totp_error(StatusCode::TOO_MANY_REQUESTS, "尝试次数过多，请稍后再试"); }
    }

    let db = state.workspace.db();
    let Some((salt_b64, verifier_enc, _)) = db.vault_meta_get() else { return totp_error(StatusCode::NOT_FOUND, "保险库尚未设置"); };
    let salt_bytes = match totp::b64_decode(&salt_b64) { Ok(s) => s, Err(_) => return totp_error(StatusCode::INTERNAL_SERVER_ERROR, "salt 解码失败") };

    let pass = req.passphrase.clone();
    let salt_copy = salt_bytes.to_vec();
    let key = match tokio::task::spawn_blocking(move || totp::derive_vault_key(&pass, &salt_copy)).await {
        Ok(Ok(k)) => k,
        _ => { state.unlock_attempts.lock().unwrap().counts.entry(client_ip).or_insert((0, std::time::Instant::now())).0 += 1; return totp_error(StatusCode::UNAUTHORIZED, "保险库口令错误"); }
    };

    match totp::vault_decrypt(&key, &totp::b64_decode(&verifier_enc).unwrap_or_default()) {
        Ok(plain) if plain == b"meshnote-vault-v1".to_vec() => {
            state.unlock_attempts.lock().unwrap().counts.remove(&client_ip);
            let session_id = uuid::Uuid::new_v4().to_string();
            state.vault_sessions.lock().unwrap().insert(session_id.clone(), VaultSession { key, passphrase: req.passphrase.clone() });
            let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
            if let Ok(val) = HeaderValue::from_str(&make_session_cookie(&session_id)) { resp.headers_mut().insert(SET_COOKIE, val); }
            resp
        }
        _ => { state.unlock_attempts.lock().unwrap().counts.entry(client_ip).or_insert((0, std::time::Instant::now())).0 += 1; totp_error(StatusCode::UNAUTHORIZED, "保险库口令错误") }
    }
}

async fn totp_vault_lock(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !is_loopback(&peer) { return totp_error(StatusCode::FORBIDDEN, "TOTP 接口仅允许本机访问"); }
    if let Some(sid) = extract_session_cookie(&headers) { state.vault_sessions.lock().unwrap().remove(&sid); }
    let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
    if let Ok(val) = HeaderValue::from_str(&format!("{}=; Path=/api/totp; HttpOnly; SameSite=Strict; Max-Age=0", TOTP_SESSION_COOKIE)) { resp.headers_mut().insert(SET_COOKIE, val); }
    resp
}

async fn totp_vault_status(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !is_loopback(&peer) { return totp_error(StatusCode::FORBIDDEN, "TOTP 接口仅允许本机访问"); }
    let db = state.workspace.db();
    let configured = db.vault_meta_exists();
    let unlocked = extract_session_cookie(&headers).map(|sid| state.vault_sessions.lock().unwrap().contains_key(&sid)).unwrap_or(false);
    Json(serde_json::json!({ "configured": configured, "unlocked": unlocked })).into_response()
}

#[derive(Deserialize)]
struct TotpCreateReq {
    issuer: Option<String>, account: Option<String>, password: Option<String>,
    secret: Option<String>, otpauth_uri: Option<String>,
    digits: Option<u32>, period: Option<u32>, algorithm: Option<String>,
}

fn build_sync_payload(row: &TotpEntryRow, deleted: bool) -> crate::totp::TotpSyncPayload {
    crate::totp::TotpSyncPayload {
        id: row.id.clone(), issuer: row.issuer.clone(), account: row.account.clone(),
        password_enc: row.password_enc.clone(), secret_enc: row.secret_enc.clone(),
        digits: row.digits as u32, period: row.period as u32, algorithm: row.algorithm.clone(),
        updated_at_ms: chrono::Utc::now().timestamp_millis(), deleted,
        tombstone_ts_ms: if deleted { Some(chrono::Utc::now().timestamp_millis()) } else { None },
    }
}

async fn totp_list_entries(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let session = match require_unlocked_session(&state, &peer, &headers) { Ok(s) => s, Err(r) => return r };
    let key = session.key;
    let _ = key;
    let db = state.workspace.db();
    let entries = match db.totp_list() { Ok(e) => e, Err(e) => { tracing::warn!("totp_list: {}", e); return totp_error(StatusCode::INTERNAL_SERVER_ERROR, "读取条目失败"); } };
    let views: Vec<_> = entries.iter().map(totp_entry_view).collect();
    Json(serde_json::json!({ "entries": views })).into_response()
}

async fn totp_create_entry(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<TotpCreateReq>,
) -> Response {
    let session = match require_unlocked_session(&state, &peer, &headers) { Ok(s) => s, Err(r) => return r };
    let key = session.key;
    let (issuer, account, secret_b32, digits, period, algorithm, password) = if let Some(ref uri) = req.otpauth_uri {
        match totp::parse_otpauth_uri(uri) {
            Ok(p) => (p.issuer.or(req.issuer.clone()), if p.label.is_empty() { req.account.clone() } else { Some(p.label.clone()) }, p.secret, p.digits.or(req.digits).unwrap_or(6), p.period.or(req.period).unwrap_or(30), p.algorithm.unwrap_or(totp::TotpAlgorithm::Sha1), req.password.clone()),
            Err(_) => { tracing::warn!("otpauth URI parse failed"); return totp_error(StatusCode::BAD_REQUEST, "otpauth URI 格式无效"); }
        }
    } else if let Some(ref sec) = req.secret {
        (req.issuer.clone(), req.account.clone(), sec.clone(), req.digits.unwrap_or(6), req.period.unwrap_or(30), req.algorithm.as_deref().and_then(|a| totp::TotpAlgorithm::from_str(a).ok()).unwrap_or(totp::TotpAlgorithm::Sha1), req.password.clone())
    } else { return totp_error(StatusCode::BAD_REQUEST, "必须提供 secret 或 otpauth_uri"); };

    if totp::base32_decode(&secret_b32).is_err() { return totp_error(StatusCode::BAD_REQUEST, "secret 不是有效的 Base32 编码"); }
    let algo_str = match algorithm { totp::TotpAlgorithm::Sha1 => "SHA1", totp::TotpAlgorithm::Sha256 => "SHA256", totp::TotpAlgorithm::Sha512 => "SHA512" };
    let secret_enc = match totp::encrypt_string(&key, &secret_b32) { Ok(s) => s, Err(_) => return totp_error(StatusCode::INTERNAL_SERVER_ERROR, "加密失败") };
    let password_enc = if let Some(ref pw) = password { match totp::encrypt_string(&key, pw) { Ok(p) => Some(p), Err(_) => return totp_error(StatusCode::INTERNAL_SERVER_ERROR, "密码加密失败") } } else { None };

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let row = TotpEntryRow { id: id.clone(), issuer, account, password_enc, secret_enc, digits: digits as i64, period: period as i64, algorithm: algo_str.to_string(), created_at: now.clone(), updated_at: now };
    let db = state.workspace.db();
    if let Err(e) = db.totp_insert(&row) { tracing::warn!("totp_insert: {}", e); return totp_error(StatusCode::INTERNAL_SERVER_ERROR, "保存条目失败"); }

    let sync = build_sync_payload(&row, false);
    let mut sync_warning: Option<&str> = None;
    if let Some(salt_b64) = get_local_salt_b64(&state) {
        if let Ok(enc) = crate::totp::encrypt_sync_payload_with_salt(&key, &salt_b64, &sync) {
            if let Err(e) = totp_commit_memo(&state.workspace, &row.id, &enc).await {
                tracing::error!("TOTP sync commit failed for create {}: {}", row.id, e);
                sync_warning = Some("本地已保存但同步写入失败");
            }
        } else {
            sync_warning = Some("本地已保存但同步加密失败");
        }
    } else {
        sync_warning = Some("本地已保存但同步 salt 缺失");
    }
    let mut resp = serde_json::json!({ "ok": true, "entry": totp_entry_view(&row) });
    if let Some(w) = sync_warning { resp["sync_warning"] = serde_json::Value::String(w.to_string()); }
    Json(resp).into_response()
}

async fn totp_update_entry(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<TotpCreateReq>,
) -> Response {
    let session = match require_unlocked_session(&state, &peer, &headers) { Ok(s) => s, Err(r) => return r };
    let key = session.key;
    let db = state.workspace.db();
    let mut row = match db.totp_get(&id) { Ok(Some(r)) => r, Ok(None) => return totp_error(StatusCode::NOT_FOUND, "条目不存在"), Err(e) => { tracing::warn!("totp_get: {}", e); return totp_error(StatusCode::INTERNAL_SERVER_ERROR, "读取条目失败"); } };

    if let Some(ref uri) = req.otpauth_uri {
        match totp::parse_otpauth_uri(uri) {
            Ok(p) => {
                if let Some(iss) = p.issuer { row.issuer = Some(iss); }
                if !p.label.is_empty() { row.account = Some(p.label); }
                row.digits = p.digits.unwrap_or(row.digits as u32) as i64;
                row.period = p.period.unwrap_or(row.period as u32) as i64;
                if let Some(a) = p.algorithm { row.algorithm = match a { totp::TotpAlgorithm::Sha1 => "SHA1", totp::TotpAlgorithm::Sha256 => "SHA256", totp::TotpAlgorithm::Sha512 => "SHA512" }.to_string(); }
                if totp::base32_decode(&p.secret).is_err() { return totp_error(StatusCode::BAD_REQUEST, "otpauth URI 中的 secret 无效"); }
                match totp::encrypt_string(&key, &p.secret) { Ok(enc) => row.secret_enc = enc, Err(_) => return totp_error(StatusCode::INTERNAL_SERVER_ERROR, "加密失败") }
            }
            Err(_) => { tracing::warn!("otpauth URI parse failed in update"); return totp_error(StatusCode::BAD_REQUEST, "otpauth URI 格式无效"); }
        }
    }
    if let Some(iss) = req.issuer { row.issuer = if iss.is_empty() { None } else { Some(iss) }; }
    if let Some(acct) = req.account { row.account = if acct.is_empty() { None } else { Some(acct) }; }
    if let Some(sec) = req.secret {
        if totp::base32_decode(&sec).is_err() { return totp_error(StatusCode::BAD_REQUEST, "secret 不是有效的 Base32 编码"); }
        match totp::encrypt_string(&key, &sec) { Ok(enc) => row.secret_enc = enc, Err(_) => return totp_error(StatusCode::INTERNAL_SERVER_ERROR, "加密失败") }
    }
    if let Some(pw) = req.password {
        if pw.is_empty() { row.password_enc = None; } else { match totp::encrypt_string(&key, &pw) { Ok(enc) => row.password_enc = Some(enc), Err(_) => return totp_error(StatusCode::INTERNAL_SERVER_ERROR, "密码加密失败") } }
    }
    if let Some(d) = req.digits { row.digits = d as i64; }
    if let Some(p) = req.period { row.period = p as i64; }
    row.updated_at = chrono::Utc::now().to_rfc3339();

    if let Err(e) = db.totp_update(&row) { tracing::warn!("totp_update: {}", e); return totp_error(StatusCode::INTERNAL_SERVER_ERROR, "更新条目失败"); }
    let sync = build_sync_payload(&row, false);
    let mut sync_warning: Option<&str> = None;
    if let Some(salt_b64) = get_local_salt_b64(&state) {
        if let Ok(enc) = crate::totp::encrypt_sync_payload_with_salt(&key, &salt_b64, &sync) {
            if let Err(e) = totp_commit_memo(&state.workspace, &row.id, &enc).await {
                tracing::error!("TOTP sync commit failed for update {}: {}", row.id, e);
                sync_warning = Some("本地已更新但同步写入失败");
            }
        } else {
            sync_warning = Some("本地已更新但同步加密失败");
        }
    } else {
        sync_warning = Some("本地已更新但同步 salt 缺失");
    }
    let mut resp = serde_json::json!({ "ok": true, "entry": totp_entry_view(&row) });
    if let Some(w) = sync_warning { resp["sync_warning"] = serde_json::Value::String(w.to_string()); }
    Json(resp).into_response()
}

async fn totp_delete_entry(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let session = match require_unlocked_session(&state, &peer, &headers) { Ok(s) => s, Err(r) => return r };
    let key = session.key;
    let db = state.workspace.db();
    match db.totp_delete(&id) {
        Ok(true) => {
            let sync = crate::totp::TotpSyncPayload { id: id.clone(), issuer: None, account: None, password_enc: None, secret_enc: String::new(), digits: 6, period: 30, algorithm: "SHA1".to_string(), updated_at_ms: chrono::Utc::now().timestamp_millis(), deleted: true, tombstone_ts_ms: Some(chrono::Utc::now().timestamp_millis()) };
            let mut sync_warning: Option<&str> = None;
            if let Some(salt_b64) = get_local_salt_b64(&state) {
                if let Ok(enc) = crate::totp::encrypt_sync_payload_with_salt(&key, &salt_b64, &sync) {
                    if let Err(e) = totp_commit_memo(&state.workspace, &id, &enc).await {
                        tracing::error!("TOTP sync commit failed for delete {}: {}", id, e);
                        sync_warning = Some("本地已删除但同步写入失败");
                    }
                } else {
                    sync_warning = Some("本地已删除但同步加密失败");
                }
            } else {
                sync_warning = Some("本地已删除但同步 salt 缺失");
            }
            let mut resp = serde_json::json!({ "ok": true });
            if let Some(w) = sync_warning { resp["sync_warning"] = serde_json::Value::String(w.to_string()); }
            Json(resp).into_response()
        }
        Ok(false) => totp_error(StatusCode::NOT_FOUND, "条目不存在"),
        Err(e) => { tracing::warn!("totp_delete: {}", e); totp_error(StatusCode::INTERNAL_SERVER_ERROR, "删除条目失败") }
    }
}

async fn totp_reconcile_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let session = match require_unlocked_session(&state, &peer, &headers) { Ok(s) => s, Err(r) => return r };
    match totp_reconcile_from_memos(&state, &session).await {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(e) => { tracing::warn!("totp_reconcile: {}", e); totp_error(StatusCode::INTERNAL_SERVER_ERROR, "同步对账失败") }
    }
}

async fn totp_get_code(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let session = match require_unlocked_session(&state, &peer, &headers) { Ok(s) => s, Err(r) => return r };
    let key = session.key;
    let db = state.workspace.db();
    let row = match db.totp_get(&id) { Ok(Some(r)) => r, Ok(None) => return totp_error(StatusCode::NOT_FOUND, "条目不存在"), Err(e) => { tracing::warn!("totp_get code: {}", e); return totp_error(StatusCode::INTERNAL_SERVER_ERROR, "读取条目失败"); } };
    let secret_b32 = match totp::decrypt_string(&key, &row.secret_enc) { Ok(s) => s, Err(_) => return totp_error(StatusCode::INTERNAL_SERVER_ERROR, "解密失败") };
    let secret_bytes = match totp::base32_decode(&secret_b32) { Ok(b) => b, Err(_) => return totp_error(StatusCode::INTERNAL_SERVER_ERROR, "密钥格式错误") };
    let algo = match totp::TotpAlgorithm::from_str(&row.algorithm) { Ok(a) => a, Err(_) => return totp_error(StatusCode::INTERNAL_SERVER_ERROR, "算法配置错误") };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let period = row.period.max(1) as u32;
    let digits = row.digits.max(6) as u32;
    match totp::totp_generate(&secret_bytes, now, period, digits, algo) {
        Ok(code) => Json(serde_json::json!({ "code": code, "period_remaining": totp::totp_period_remaining(now, period), "period": period })).into_response(),
        Err(_) => totp_error(StatusCode::INTERNAL_SERVER_ERROR, "验证码生成失败"),
    }
}

// Settings (Web UI editable, defaults untouched)
// ---------------------------------------------------------------------------
//
// The compiled-in defaults stay exactly as shipped (bind 0.0.0.0, fixed default
// passphrase). This endpoint only layers an *optional* override file on top, and
// an explicit CLI flag / MESHNOTE_* env var still wins over anything saved here.

/// Compares only fields the file actually overrides; `None` means "inherit",
/// which can never be a pending restart. Fields pinned by an explicit CLI flag
/// are skipped too: a restart would not change them either, and pretending
/// otherwise sends the user hunting for a setting that can never apply.
fn pending_restart(
    saved: &SettingsOverrides,
    running: &SettingsOverrides,
    locked: &[String],
) -> Vec<String> {
    fn differs<T: PartialEq>(saved: &Option<T>, running: &Option<T>) -> bool {
        match saved {
            Some(v) => running.as_ref() != Some(v),
            None => false,
        }
    }
    let pinned = |field: &str| locked.iter().any(|f| f == field);
    let mut out = Vec::new();
    if differs(&saved.node_name, &running.node_name) && !pinned("node_name") {
        out.push("node_name".to_string());
    }
    if differs(&saved.secret, &running.secret) && !pinned("secret") {
        out.push("secret".to_string());
    }
    if differs(&saved.http_bind, &running.http_bind) && !pinned("http_bind") {
        out.push("http_bind".to_string());
    }
    if differs(&saved.http_port, &running.http_port) && !pinned("http_port") {
        out.push("http_port".to_string());
    }
    if differs(&saved.p2p_port, &running.p2p_port) && !pinned("p2p_port") {
        out.push("p2p_port".to_string());
    }
    if differs(&saved.discovery_port, &running.discovery_port) && !pinned("discovery_port") {
        out.push("discovery_port".to_string());
    }
    if differs(&saved.auto_update, &running.auto_update) && !pinned("auto_update") {
        out.push("auto_update".to_string());
    }
    if differs(&saved.github_repo, &running.github_repo) && !pinned("github_repo") {
        out.push("github_repo".to_string());
    }
    out
}

fn mask_secret(settings: &SettingsOverrides) -> (SettingsOverrides, bool) {
    let mut copy = settings.clone();
    let set = copy.secret.as_ref().is_some_and(|v| !v.trim().is_empty());
    copy.secret = None;
    (copy, set)
}

async fn get_settings(State(state): State<AppState>) -> Json<serde_json::Value> {
    let cfg = &state.workspace.config;
    let effective = cfg.effective_settings();
    let saved = crate::config::load_settings(&cfg.meta_dir);
    let needs_restart = pending_restart(&saved, &effective, &cfg.cli_locked);
    let (effective_masked, secret_set) = mask_secret(&effective);
    let (saved_masked, _) = mask_secret(&saved);
    Json(serde_json::json!({
        "effective": effective_masked,
        "saved": saved_masked,
        "defaults": mask_secret(&crate::config::compiled_defaults()).0,
        "secret_set": secret_set,
        "cli_locked": cfg.cli_locked,
        "needs_restart": needs_restart,
        "settings_file": cfg.settings_file.display().to_string(),
        "app_version": cfg.app_version,
        "restart_hint": restart_hint(cfg),
    }))
}

/// Best-effort human hint for how this process was started, so the page can tell
/// the user what to run again after changing listen addresses.
fn restart_hint(cfg: &crate::config::RuntimeConfig) -> String {
    let mut parts = vec![cfg.app_version.clone()];
    parts.push(format!("--name '{}'", cfg.node_name));
    if cfg.cli_locked.iter().any(|f| f == "http_bind") {
        parts.push(format!("--http-bind {}", cfg.http_bind));
    }
    if cfg.cli_locked.iter().any(|f| f == "http_port") {
        parts.push(format!("--http-port {}", cfg.http_port));
    }
    format!("meshnote {}", parts.join(" "))
}

#[derive(Deserialize, Default)]
struct SettingsUpdate {
    #[serde(default)]
    node_name: Option<String>,
    /// Empty / absent means "keep the current passphrase unchanged".
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    http_bind: Option<String>,
    #[serde(default)]
    http_port: Option<u16>,
    #[serde(default)]
    p2p_port: Option<u16>,
    #[serde(default)]
    discovery_port: Option<u16>,
    #[serde(default)]
    auto_update: Option<bool>,
    #[serde(default)]
    github_repo: Option<String>,
    /// Current passphrase proving the caller is allowed to change the node.
    /// The Web UI is otherwise unauthenticated, so a settings write must not be
    /// open to every host on the LAN.
    #[serde(default)]
    confirm_secret: Option<String>,
}

fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (
        status,
        Json(serde_json::json!({ "ok": false, "error": message.into() })),
    )
        .into_response()
}

fn validate_settings_update(
    effective: &SettingsOverrides,
    saved: &SettingsOverrides,
    locked: &[String],
    update: SettingsUpdate,
) -> Result<SettingsOverrides, Vec<String>> {
    let mut errors: Vec<String> = Vec::new();
    let mut out = SettingsOverrides::default();

    match update.node_name.as_deref().map(str::trim) {
        None | Some("") => {}
        Some(v) => {
            if v.chars().count() > 64 {
                errors.push("节点名称最长 64 个字符".to_string());
            } else if v.chars().any(|c| c.is_control()) {
                errors.push("节点名称不能包含控制字符".to_string());
            } else {
                out.node_name = Some(v.to_string());
            }
        }
    }

    // Blank secret = unchanged. Never let a page save silently drop the
    // passphrase back to the shipped default.
    match update.secret.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => out.secret = saved.secret.clone(),
        Some(v) => {
            if v.chars().count() < 8 {
                errors.push("房间口令至少 8 个字符".to_string());
            } else if v.chars().count() > 128 {
                errors.push("房间口令最长 128 个字符".to_string());
            } else {
                out.secret = Some(v.to_string());
            }
        }
    }

    match update.http_bind.as_deref().map(str::trim) {
        None | Some("") => {}
        Some(v) => match v.parse::<std::net::IpAddr>() {
            Ok(ip) => out.http_bind = Some(ip.to_string()),
            Err(_) => errors.push(format!(
                "监听地址必须是 IP，例如 0.0.0.0（局域网可访问）或 127.0.0.1（仅本机）；收到 {v}"
            )),
        },
    }

    match update.http_port {
        None => {}
        Some(0) => errors.push("HTTP 端口不能为 0".to_string()),
        Some(p) => out.http_port = Some(p),
    }
    match update.p2p_port {
        // 0 is meaningful for P2P: let the OS assign a free port.
        None => {}
        Some(p) => out.p2p_port = Some(p),
    }
    match update.discovery_port {
        None => {}
        Some(0) => errors.push("发现端口不能为 0".to_string()),
        Some(p) => out.discovery_port = Some(p),
    }

    out.auto_update = update.auto_update;

    match update.github_repo.as_deref().map(str::trim) {
        None | Some("") => {}
        Some(v) => {
            let parts: Vec<&str> = v.split('/').collect();
            if parts.len() != 2 || parts.iter().any(|p| p.trim().is_empty()) {
                errors.push(format!("GitHub 仓库格式应为 owner/repo，收到 {v}"));
            } else if v.chars().any(char::is_whitespace) {
                errors.push("GitHub 仓库不能包含空格".to_string());
            } else {
                out.github_repo = Some(v.to_string());
            }
        }
    }

    // Any value pinned by an explicit CLI flag cannot be overridden here; say so
    // instead of writing a file that would be ignored on next start.
    let string_fields: [(&str, Option<&str>, Option<&str>); 4] = [
        ("node_name", out.node_name.as_deref(), effective.node_name.as_deref()),
        ("secret", out.secret.as_deref(), effective.secret.as_deref()),
        ("http_bind", out.http_bind.as_deref(), effective.http_bind.as_deref()),
        ("github_repo", out.github_repo.as_deref(), effective.github_repo.as_deref()),
    ];
    for (field, wanted, running) in string_fields {
        // `None` means "leave this to the default", which cannot conflict with a
        // pinned flag — only an actual value that differs does.
        if locked.iter().any(|f| f == field) && wanted.is_some() && wanted != running {
            errors.push(format!("{field} 已由命令行参数固定，请修改启动参数而不是这里"));
        }
    }
    let port_fields: [(&str, Option<u16>, Option<u16>); 3] = [
        ("http_port", out.http_port, effective.http_port),
        ("p2p_port", out.p2p_port, effective.p2p_port),
        ("discovery_port", out.discovery_port, effective.discovery_port),
    ];
    for (field, wanted, running) in port_fields {
        if locked.iter().any(|f| f == field) && wanted.is_some() && wanted != running {
            errors.push(format!("{field} 已由命令行参数固定，请修改启动参数而不是这里"));
        }
    }
    if locked.iter().any(|f| f == "auto_update") && out.auto_update != effective.auto_update {
        errors.push("自动更新已由命令行参数（--no-auto-update）固定".to_string());
    }

    if errors.is_empty() {
        Ok(out)
    } else {
        Err(errors)
    }
}

async fn update_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(update): Json<SettingsUpdate>,
) -> Response {
    let cfg = &state.workspace.config;

    let provided = headers
        .get("x-meshnote-secret")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    // The page posts the passphrase in the body; a header is accepted too so the
    // endpoint is usable from curl without putting the secret in the JSON.
    let provided = if provided.is_empty() {
        update.confirm_secret.as_deref().unwrap_or_default()
    } else {
        provided
    };
    if !ct_eq(provided, &cfg.secret) {
        return json_error(
            StatusCode::UNAUTHORIZED,
            "需要提供当前房间口令才能修改配置",
        );
    }

    let effective = cfg.effective_settings();
    let saved_before = crate::config::load_settings(&cfg.meta_dir);
    let next = match validate_settings_update(
        &effective,
        &saved_before,
        &cfg.cli_locked,
        update,
    ) {
        Ok(next) => next,
        Err(errors) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": errors.join("；"), "errors": errors })),
            )
                .into_response()
        }
    };

    if let Err(err) = save_settings(&cfg.meta_dir, &next) {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("写入设置失败：{err}"),
        );
    }

    let needs_restart = pending_restart(&next, &effective, &cfg.cli_locked);
    let mut warnings = Vec::new();
    if needs_restart.iter().any(|f| f == "secret") {
        warnings.push(
            "房间口令已修改：重启后生效，其他设备必须用新口令重新接入，旧设备会连不上。".to_string(),
        );
    }
    if needs_restart
        .iter()
        .any(|f| f == "http_bind" || f == "http_port")
    {
        warnings.push(format!(
            "监听地址已修改：重启后请用 http://{}:{} 访问（当前仍是 {}:{}）。",
            next.http_bind.as_deref().unwrap_or(&cfg.http_bind),
            next.http_port.unwrap_or(cfg.http_port),
            cfg.http_bind,
            cfg.http_port
        ));
    }
    if needs_restart.iter().any(|f| f == "p2p_port" || f == "discovery_port") {
        warnings.push("端口已修改：重启后局域网其他设备需重新发现本节点。".to_string());
    }

    let (saved_masked, _) = mask_secret(&next);
    Json(serde_json::json!({
        "ok": true,
        "saved": saved_masked,
        "needs_restart": needs_restart,
        "warnings": warnings,
        "settings_file": cfg.settings_file.display().to_string(),
        "restart_hint": restart_hint(cfg),
    }))
    .into_response()
}
