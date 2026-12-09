use crate::chain::ChainOverview;
use crate::dag::{ItemKind, MemoPayload};
use crate::github::GithubReleaseService;
use crate::p2p::P2pEngine;
use crate::updater::{UpdateManager, UpdateStatusView};
use crate::workspace::{sanitize_rel_path, WorkspaceManager};
use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tower_http::cors::CorsLayer;

#[derive(Clone)]
pub struct AppState {
    pub workspace: Arc<WorkspaceManager>,
    pub p2p: Arc<P2pEngine>,
    pub updater: Arc<UpdateManager>,
    pub github: Arc<GithubReleaseService>,
    pub http_port: u16,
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
    Json(state.workspace.list_memos().await)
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
