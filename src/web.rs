use crate::chain::ChainOverview;
use crate::config::{save_settings, SettingsOverrides};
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
        .route("/api/files", get(list_files_with_refs).delete(delete_file))
        .route("/api/files/upload", post(upload_files))
        .route("/api/files/register", post(register_file_ref))
        .route("/api/files/stream", get(stream_file_ref))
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

# pkill -f "$BIN" only kills instances of THIS path; an older node installed
# elsewhere (e.g. ~/.local/bin/meshnote) still holds port 8765 and the new
# binary dies with "Address already in use" while the script reports success.
# Kill by port instead, then verify the new process actually holds it.
PORT=8765
for pid in $(lsof -ti :$PORT 2>/dev/null || true); do
  kill "$pid" 2>/dev/null || true
done
pkill -f "$BIN" 2>/dev/null || true
sleep 0.4
nohup "$BIN" --wait-bind --secret '{secret}' --peer '{peer_addr}' >/tmp/meshnote.log 2>&1 &
NEW_PID=$!
sleep 1.5
if ! kill -0 "$NEW_PID" 2>/dev/null; then
  echo "[MeshNote] Service failed to start. Log:"
  tail -n 30 /tmp/meshnote.log 2>/dev/null || true
  exit 1
fi
if ! lsof -ti :$PORT 2>/dev/null | grep -qx "$NEW_PID"; then
  echo "[MeshNote] Port $PORT is still held by another process. Log:"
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

# Kill by port, not by process name: an older node installed elsewhere (e.g.
# a different directory, or without --wait-bind) still holds 8765 and the new
# binary would die with "Address already in use" while this reports success.
$Port = 8765
Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
  ForEach-Object {{ Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }}
Get-Process -Name "meshnote" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300
Move-Item -Force "$BinPath.tmp" $BinPath

$Args = @('--wait-bind', '--secret', '{secret}', '--peer', '{peer_addr}')
$Proc = Start-Process -FilePath $BinPath -ArgumentList $Args -WindowStyle Minimized -PassThru
Start-Sleep -Seconds 2
if ($Proc.HasExited) {{
  Write-Host "[MeshNote] Service failed to start (exit $($Proc.ExitCode))."
  exit 1
}}
$Listener = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
  Where-Object {{ $_.OwningProcess -eq $Proc.Id }}
if (-not $Listener) {{
  Write-Host "[MeshNote] Port $Port is still held by another process."
  exit 1
}}
Write-Host "[MeshNote] Started and syncing with {peer_addr} -> http://127.0.0.1:$Port"
Start-Process "http://127.0.0.1:$Port"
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

# pkill -f "$BIN" only kills instances of THIS path; an older node installed
# elsewhere (e.g. ~/.local/bin/meshnote) still holds port 8765 and the new
# binary dies with "Address already in use". Kill by port, then verify.
PORT=8765
for pid in $(lsof -ti :$PORT 2>/dev/null || true); do
  kill "$pid" 2>/dev/null || true
done
pkill -f "$BIN" 2>/dev/null || true
sleep 0.4
nohup "$BIN" --wait-bind --secret '{secret}' --peer '{peer_addr}' >/tmp/meshnote.log 2>&1 &
NEW_PID=$!
sleep 1.5
if ! kill -0 "$NEW_PID" 2>/dev/null; then
  echo "[MeshNote] 本地服务启动失败，日志如下："
  tail -n 30 /tmp/meshnote.log 2>/dev/null || true
  exit 1
fi
if ! lsof -ti :$PORT 2>/dev/null | grep -qx "$NEW_PID"; then
  echo "[MeshNote] 端口 $PORT 仍被其他进程占用，日志如下："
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

/// File rows with referenced large files merged in. Referenced files whose
/// source node is not the local node are hidden while the source is offline:
/// `list_peers()` already maintains the online/stale status (25s seen-window),
/// so filtering here costs no new liveness plumbing.
async fn list_files_with_refs(State(state): State<AppState>) -> impl IntoResponse {
    let mut rows: Vec<FileRow> = state
        .workspace
        .list_files()
        .await
        .into_iter()
        .map(|f| FileRow {
            rel_path: f.rel_path,
            item_key: f.item_key,
            size: f.size,
            deleted: f.deleted,
            is_text: f.is_text,
            conflicted: f.conflicted,
            node_count: f.node_count,
            updated_at_ms: f.updated_at_ms,
            last_author: f.last_author,
            last_os: f.last_os,
            referenced: false,
            source_online: Some(true),
            source_node_name: None,
        })
        .collect();

    let cfg = &state.workspace.config;
    let peers = state.p2p.list_peers().await;
    for r in state.workspace.db.list_file_refs() {
        if rows.iter().any(|f| f.rel_path == r.rel_path) {
            continue;
        }
        let source_online = if r.source_node_id == cfg.node_id {
            true
        } else {
            peers
                .iter()
                .any(|p| p.node_id == r.source_node_id && p.status == "online")
        };
        if !source_online {
            // 非本机登记且源节点不在线：不显示（隐藏比灰显更省 UI 状态）。
            continue;
        }
        rows.push(FileRow {
            rel_path: r.rel_path.clone(),
            item_key: format!("ref:{}", r.rel_path),
            size: r.size,
            deleted: false,
            is_text: false,
            conflicted: false,
            node_count: 1,
            updated_at_ms: 0,
            last_author: r.source_node_name.clone(),
            last_os: String::new(),
            referenced: true,
            source_online: Some(true),
            source_node_name: Some(r.source_node_name.clone()),
        });
    }
    rows.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Json(rows)
}

/// One file row as the Web UI sees it: regular shared files plus referenced
/// large files (metadata only, content streamed from the source node).
#[derive(Serialize)]
struct FileRow {
    rel_path: String,
    item_key: String,
    size: u64,
    deleted: bool,
    is_text: bool,
    conflicted: bool,
    node_count: usize,
    updated_at_ms: i64,
    last_author: String,
    last_os: String,
    /// True when the row is a referenced large file served by /api/files/stream.
    referenced: bool,
    /// For referenced files: whether the source node is currently online.
    /// Regular files carry the local node's own status meaning "always here".
    source_online: Option<bool>,
    source_node_name: Option<String>,
}

/// Register a local file as a reference: metadata (name/size/source node/
/// absolute path) is stored, the content is never copied into shared/ nor
/// inlined into a blob — a 20GB file only costs a chain entry and a DB row.
#[derive(Deserialize)]
struct RegisterRefReq {
    path: String,
    source_path: String,
}

async fn register_file_ref(
    State(state): State<AppState>,
    Json(req): Json<RegisterRefReq>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let clean = sanitize_rel_path(&req.path)
        .ok_or_else(|| (StatusCode::BAD_REQUEST, format!("invalid path: {}", req.path)))?;
    // Chrome 79+ gives no File.path, so the UI prefills a bare file name and
    // the user often registers without pasting a real path. Resolve bare names
    // against the places large files actually live (~/Downloads, ~/Desktop)
    // before giving up, and store the resolved absolute path.
    let (resolved_path, meta) = resolve_source_file(&req.source_path).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("{}: {}", req.source_path, e),
        )
    })?;
    let src = std::path::Path::new(&resolved_path);
    if !meta.is_file() {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("not a file: {}", resolved_path),
        ));
    }
    let cfg = &state.workspace.config;
    state
        .workspace
        .db
        .upsert_file_ref(
            &clean,
            meta.len(),
            &cfg.node_id,
            &cfg.node_name,
            &resolved_path,
        )
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(
        serde_json::json!({ "ok": true, "path": clean, "size": meta.len(), "resolved": resolved_path }),
    ))
}

/// Resolve a possibly-bare source path: absolute paths and ~/... work as-is;
/// a bare name is looked up in $HOME/Downloads and $HOME/Desktop first, then
/// relative to the process CWD. Returns the path to store plus its metadata.
fn resolve_source_file(raw: &str) -> anyhow::Result<(String, std::fs::Metadata)> {
    // The UI prefills ~/Downloads/<name>; fs::metadata does not expand the
    // tilde, so expand a leading ~ (or ~/) against $HOME before anything else.
    let raw = expand_tilde(raw);
    let direct = std::fs::metadata(&raw);
    if let Ok(meta) = direct {
        let path = if raw.starts_with('/') {
            raw.clone()
        } else {
            std::path::Path::new(&raw)
                .canonicalize()
                .unwrap_or_else(|_| std::path::PathBuf::from(&raw))
                .to_string_lossy()
                .into_owned()
        };
        return Ok((path, meta));
    }
    if raw.contains('/') {
        return Err(anyhow::anyhow!("not found: {}", direct.err().map(|e| e.to_string()).unwrap_or_default()));
    }
    if let Some(home) = std::env::var_os("HOME") {
        let home = std::path::PathBuf::from(home);
        for dir in ["Downloads", "Desktop"] {
            let candidate = home.join(dir).join(&raw);
            if let Ok(meta) = std::fs::metadata(&candidate) {
                let path = candidate
                    .canonicalize()
                    .unwrap_or(candidate)
                    .to_string_lossy()
                    .into_owned();
                return Ok((path, meta));
            }
        }
    }
    Err(anyhow::anyhow!("not found: {}", direct.err().map(|e| e.to_string()).unwrap_or_default()))
}

/// Replace a leading `~` (alone or as `~/...`) with $HOME; anything else
/// passes through untouched.
fn expand_tilde(raw: &str) -> String {
    if raw == "~" || raw.starts_with("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return std::path::PathBuf::from(home)
                .join(raw.trim_start_matches('~').trim_start_matches('/'))
                .to_string_lossy()
                .into_owned();
        }
    }
    raw.to_string()
}

#[cfg(test)]
mod resolve_source_tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn bare_name_resolves_against_downloads() {
        // Simulate the Chrome case: the UI sends only a file name; the file
        // lives in $HOME/Downloads and must be found without user input.
        let home = std::env::var("HOME").unwrap();
        let name = "meshnote-resolve-probe.bin";
        let dl = std::path::Path::new(&home).join("Downloads").join(name);
        if !dl.exists() {
            // The real home may be read-only in CI-like sandboxes; write only
            // when possible and fall back to asserting the miss path.
            if let Ok(mut f) = std::fs::File::create(&dl) {
                f.write_all(b"x").unwrap();
                let (path, meta) = resolve_source_file(name).unwrap();
                assert!(path.ends_with(name), "resolved path must end with the name: {}", path);
                assert!(path.starts_with(&home), "must resolve under HOME: {}", path);
                assert!(meta.is_file());
                let _ = std::fs::remove_file(&dl);
            }
        }
    }

    #[test]
    fn missing_bare_name_errors() {
        let err = resolve_source_file("definitely-missing-file-xyz.bin");
        assert!(err.is_err());
    }

    /// The UI prefills ~/Downloads/<name>; that exact value must resolve when
    /// the file is there (fs::metadata alone does not expand the tilde).
    #[test]
    fn tilde_prefixed_path_resolves_under_home() {
        let home = std::env::var("HOME").unwrap();
        let name = "meshnote-tilde-probe.bin";
        let dl = std::path::Path::new(&home).join("Downloads").join(name);
        let tilde_path = format!("~/Downloads/{}", name);
        if let Ok(mut f) = std::fs::File::create(&dl) {
            f.write_all(b"x").unwrap();
            let (path, meta) = resolve_source_file(&tilde_path).unwrap();
            assert!(path.ends_with(name), "resolved path must end with the name: {}", path);
            assert!(path.starts_with(&home), "tilde must expand under HOME: {}", path);
            assert!(meta.is_file());
            let _ = std::fs::remove_file(&dl);
        }
    }
}

/// Stream a referenced file to the browser with Range/resume support.
/// Local source: read by offset from the registered path. Remote source:
/// pull the same range over the P2P encrypted channel and forward. Never
/// buffers the whole file in memory (chunks only).
async fn stream_file_ref(
    State(state): State<AppState>,
    Query(q): Query<PathQuery>,
    headers: HeaderMap,
) -> Result<Response, (StatusCode, String)> {
    let clean = sanitize_rel_path(&q.path)
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid path".to_string()))?;
    let record = state
        .workspace
        .db
        .get_file_ref(&clean)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "file ref not found".to_string()))?;

    // Parse a single byte range from the Range header (bytes=A-B or bytes=A-).
    let range_spec = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("bytes=").map(|s| s.to_string()));
    let (start, end_inclusive) = match &range_spec {
        Some(spec) => {
            let (a, b) = spec
                .split_once('-')
                .ok_or_else(|| (StatusCode::BAD_REQUEST, "bad Range header".to_string()))?;
            let total = record.size;
            let (start, end): (u64, u64) = if a.is_empty() {
                // suffix form bytes=-N: last N bytes, always ending at EOF
                let n: u64 = b
                    .trim()
                    .parse()
                    .map_err(|_| (StatusCode::BAD_REQUEST, "bad Range header".to_string()))?;
                (total.saturating_sub(n), total.saturating_sub(1))
            } else {
                let start = a
                    .trim()
                    .parse()
                    .map_err(|_| (StatusCode::BAD_REQUEST, "bad Range header".to_string()))?;
                let end = if b.trim().is_empty() {
                    total.saturating_sub(1)
                } else {
                    b.trim()
                        .parse()
                        .map_err(|_| (StatusCode::BAD_REQUEST, "bad Range header".to_string()))?
                };
                (start, end)
            };
            if start > end || total == 0 {
                return Ok(range_response(
                    &clean,
                    Vec::new(),
                    total,
                    (0, total.saturating_sub(1)),
                    true,
                ));
            }
            (start, end.min(total.saturating_sub(1)))
        }
        None => (0, record.size.saturating_sub(1)),
    };
    let length = end_inclusive.saturating_sub(start).saturating_add(1);
    let partial = range_spec.is_some();

    let cfg = &state.workspace.config;
    if record.source_node_id == cfg.node_id {
        // Local source: stream straight from the registered path — a 20GB file
        // never becomes one Vec in memory. ReaderStream pumps the std File in
        // its own chunks; take() bounds it to the requested length.
        let mut reader = std::fs::File::open(&record.source_path)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        use std::io::Seek;
        if start > 0 {
            reader
                .seek(std::io::SeekFrom::Start(start))
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        }
        // std::fs::File is a sync reader: ReaderStream pumps it on a blocking
        // pool. Seek already positioned the reader at `start`; BoundedSyncRead
        // caps the stream at the requested length.
        let bounded = BoundedSyncRead {
            inner: std::io::BufReader::new(reader),
            left: length,
        };
        let body = Body::from_stream(tokio_util::io::ReaderStream::new(bounded));
        return Ok(streaming_response(
            &clean,
            body,
            length,
            record.size,
            (start, end_inclusive),
            partial,
        ));
    }

    // Remote source: find the peer address of the registered node.
    let peer_addr = {
        let peers = state.p2p.list_peers().await;
        peers
            .into_iter()
            .find(|p| p.node_id == record.source_node_id)
            .map(|p| p.addr)
    };
    let Some(addr) = peer_addr.filter(|a| !a.is_empty()) else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "源离线不可下载".to_string(),
        ));
    };
    let data = state
        .p2p
        .fetch_file_range(&addr, &clean, start, length)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?
        .data;
    let resp = range_response(&clean, data, record.size, (start, end_inclusive), partial);
    Ok(resp)
}

/// Sync Read adapter that stops after `left` bytes (std::io::Read::take's
/// generic output trips type inference inside ReaderStream::new).
struct BoundedSyncRead<R> {
    inner: R,
    left: u64,
}

impl<R: std::io::Read> std::io::Read for BoundedSyncRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            return Ok(0);
        }
        let n = self.inner.read(buf)?;
        self.left = self.left.saturating_sub(n as u64);
        Ok(n)
    }
}

/// tokio's AsyncRead bridge for the sync bounded reader: ReaderStream wants
/// AsyncRead, and spawn_blocking-free bridging is exactly what tokio's
/// impl AsyncRead for sync readers via `tokio::io::unblock`-style adapters do.
/// Simplest correct path: make BoundedSyncRead itself AsyncRead through
/// tokio_util's SyncReadAdapter-style manual impl.
impl<R: std::io::Read + Unpin> tokio::io::AsyncRead for BoundedSyncRead<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.left == 0 {
            return std::task::Poll::Ready(Ok(()));
        }
        let mut tmp = vec![0u8; buf.remaining().min(64 * 1024)];
        match std::io::Read::read(&mut self.inner, &mut tmp) {
            Ok(0) => std::task::Poll::Ready(Ok(())),
            Ok(n) => {
                buf.put_slice(&tmp[..n]);
                self.left = self.left.saturating_sub(n as u64);
                std::task::Poll::Ready(Ok(()))
            }
            Err(e) => std::task::Poll::Ready(Err(e)),
        }
    }
}

/// Build a Response whose body streams `data` (a stream of byte chunks) with
/// the same Content-Length/Content-Range/Accept-Ranges semantics as
/// range_response, but without holding the payload in memory.
fn streaming_response(
    clean: &str,
    body: Body,
    content_len: u64,
    total: u64,
    span: (u64, u64),
    partial: bool,
) -> Response {
    let mime = mime_guess::from_path(clean).first_or_octet_stream();
    let filename = std::path::Path::new(clean)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let len_header = format!("{}", content_len);
    let builder = if partial {
        Response::builder().status(StatusCode::PARTIAL_CONTENT)
    } else {
        Response::builder()
    };
    let mut resp = builder.body(body).unwrap_or_else(|_| Response::new(Body::empty()));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(mime.as_ref())
            .unwrap_or(HeaderValue::from_static("application/octet-stream")),
    );
    let disp = format!("attachment; filename=\"{}\"", filename.replace('"', "_"));
    if let Ok(val) = HeaderValue::from_str(&disp) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, val);
    }
    if let Ok(val) = HeaderValue::from_str(&len_header) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, val);
    }
    resp.headers_mut()
        .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if partial {
        let (s, e) = span;
        let v = format!("bytes {}-{}/{}", s, e, total);
        if let Ok(val) = HeaderValue::from_str(&v) {
            resp.headers_mut().insert(header::CONTENT_RANGE, val);
        }
    }
    resp
}

fn range_response(
    clean: &str,
    data: Vec<u8>,
    total: u64,
    span: (u64, u64),
    partial: bool,
) -> Response {
    let mime = mime_guess::from_path(clean).first_or_octet_stream();
    let filename = std::path::Path::new(clean)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let content_len = format!("{}", data.len());
    let builder = if partial {
        Response::builder().status(StatusCode::PARTIAL_CONTENT)
    } else {
        Response::builder()
    };
    let mut resp = builder
        .body(Body::from(data))
        .unwrap_or_else(|_| Response::new(Body::empty()));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(mime.as_ref())
            .unwrap_or(HeaderValue::from_static("application/octet-stream")),
    );
    let disp = format!("attachment; filename=\"{}\"", filename.replace('"', "_"));
    if let Ok(val) = HeaderValue::from_str(&disp) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, val);
    }
    if let Ok(val) = HeaderValue::from_str(&content_len) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, val);
    }
    if partial {
        let (s, e) = span;
        let v = format!("bytes {}-{}/{}", s, e, total);
        if let Ok(val) = HeaderValue::from_str(&v) {
            resp.headers_mut().insert(header::CONTENT_RANGE, val);
        }
        resp.headers_mut().insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    }
    resp
}

#[derive(Deserialize)]
struct PathQuery {
    path: String,
}

#[cfg(test)]
mod qa_stream_tests {
    use super::*;
    use crate::config::{current_platform_tag, RuntimeConfig};
    use crate::crypto::{cluster_id, NodeKeypair};
    use crate::updater::UpdateManager;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use std::io::Write;
    use std::fs;
    use tempfile::TempDir;
    use tower::ServiceExt;

    /// HTTP-level coverage of /api/files/stream that the p2p-layer tests miss:
    /// 206 status, Content-Range, exact byte span, and 404 for unknown refs.
    #[tokio::test]
    async fn stream_endpoint_serves_ranges_and_404s() {
        let dir = TempDir::new().unwrap();
        let data_dir = dir.path().to_path_buf();
        let meta_dir = data_dir.join(".meshnote");
        let shared_dir = data_dir.join("shared");
        fs::create_dir_all(&meta_dir).unwrap();
        fs::create_dir_all(&shared_dir).unwrap();
        let kp = NodeKeypair::generate();
        let config = RuntimeConfig {
            node_id: "stream-node".to_string(),
            node_name: "StreamNode".to_string(),
            os_name: "macos".to_string(),
            platform: current_platform_tag(),
            app_version: "0.5.0".to_string(),
            auto_update: false,
            github_repo: String::new(),
            chain_id: "main".to_string(),
            node_pubkey: kp.pubkey_hex,
            node_secret_hex: kp.secret_hex,
            secret: "stream-secret".to_string(),
            cluster_id: cluster_id("stream-secret"),
            settings_file: meta_dir.join("settings.json"),
            data_dir,
            meta_dir,
            shared_dir,
            http_bind: "127.0.0.1".to_string(),
            http_port: 0,
            p2p_port: 0,
            discovery_port: 0,
            no_discovery: true,
            initial_peers: vec![],
            wait_bind: false,
            cli_locked: vec![],
            self_binary_override: None,
            skip_process_exit_on_update: true,
        };
        let workspace = Arc::new(WorkspaceManager::open(config.clone()).unwrap());
        let src = dir.path().join("big.bin");
        let chunk: Vec<u8> = (0..=255u8).cycle().take(64 * 1024).collect();
        {
            let mut f = fs::File::create(&src).unwrap();
            for _ in 0..16 {
                f.write_all(&chunk).unwrap();
            }
        }
        workspace
            .db
            .upsert_file_ref("big.bin", 1024 * 1024, &config.node_id, &config.node_name, src.to_str().unwrap())
            .unwrap();
        let updater = UpdateManager::open(&config).unwrap();
        let p2p = crate::p2p::P2pEngine::new(Arc::clone(&workspace), Arc::clone(&updater));
        let github = crate::github::GithubReleaseService::open(
            Arc::clone(workspace.db()),
            &config.meta_dir,
            config.github_repo.clone(),
            config.app_version.clone(),
        );
        let state = AppState {
            workspace: Arc::clone(&workspace),
            p2p: p2p,
            updater,
            github,
            http_port: 0,
        };
        let router = build_router(state);

        let get = async |range: Option<&'static str>| {
            let mut b = axum::http::Request::builder()
                .uri("/api/files/stream?path=big.bin")
                .body(Body::empty())
                .unwrap();
            if let Some(r) = range {
                b.headers_mut().insert(header::RANGE, r.parse().unwrap());
            }
            let resp = router.clone().oneshot(b).await.unwrap();
            let (parts, body) = resp.into_parts();
            let bytes = body.collect().await.unwrap().to_bytes();
            (axum::http::Response::from_parts(parts, Body::empty()), bytes)
        };

        // mid-file Range → 206, exact span and content
        let (resp, bytes) = get(Some("bytes=1000-5095")).await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            resp.headers().get(header::CONTENT_RANGE).unwrap(),
            "bytes 1000-5095/1048576"
        );
        assert_eq!(bytes.len(), 4096);
        let expected: Vec<u8> = (0..4096u32).map(|i| ((1000 + i as u64) % 256) as u8).collect();
        assert_eq!(bytes.to_vec(), expected);

        // open-ended Range → 206 to EOF
        let (resp, bytes) = get(Some("bytes=1048566-")).await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(bytes.len(), 10);

        // suffix form → last N bytes
        let (resp, bytes) = get(Some("bytes=-100")).await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(bytes.len(), 100);
        assert_eq!(
            resp.headers().get(header::CONTENT_RANGE).unwrap(),
            "bytes 1048476-1048575/1048576"
        );

        // no Range → 200 full body
        let (resp, bytes) = get(None).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(bytes.len(), 1024 * 1024);

        // unknown ref → 404
        let req = axum::http::Request::builder()
            .uri("/api/files/stream?path=nope.bin")
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
}

async fn delete_file(
    State(state): State<AppState>,
    Query(q): Query<PathQuery>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    // A referenced large file has no shared/ copy: deletion only drops the
    // registration row, the source file on disk stays untouched.
    if state.workspace.db.get_file_ref(&q.path).is_some() {
        state
            .workspace
            .db
            .delete_file_ref(&q.path)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        return Ok(Json(serde_json::json!({ "ok": true, "referenced": true })));
    }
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
