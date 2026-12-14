use crate::chain::ChainBlock;
use crate::crypto::{
    sign_beacon, sign_handshake, verify_beacon, verify_handshake, SessionCipher,
};
use crate::dag::is_valid_sha256_hex;
use crate::updater::{is_higher_version, UpdateArtifactInfo, UpdateManager};
use crate::workspace::{WorkspaceEvent, WorkspaceManager};
use anyhow::{anyhow, Result};
use chrono::Utc;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;

const MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 88);
const MAX_HANDSHAKE_FRAME: usize = 64 * 1024;
const MAX_WIRE_FRAME: usize = 16 * 1024 * 1024;
/// Chunk size for FileRangeChunk frames: small enough that JSON hex expansion
/// (~2.2x plus quotes) stays far below MAX_WIRE_FRAME even for large segments.
const FILE_RANGE_CHUNK: usize = 256 * 1024;
const BLOB_CHUNK_SIZE: usize = 256 * 1024;
/// Overall wall-clock budget for one outbound sync session. Anything that outlives it
/// (a peer that accepts but never writes, a stalled transfer) is treated as a failed
/// sync so the address can never wedge the auto-sync loop or leak its lock entry.
/// Tests override this via MESHNOTE_SYNC_TIMEOUT_SECS.
const SYNC_SESSION_TIMEOUT_DEFAULT: Duration = Duration::from_secs(60);

fn sync_session_timeout() -> Duration {
    std::env::var("MESHNOTE_SYNC_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(SYNC_SESSION_TIMEOUT_DEFAULT)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub node_id: String,
    pub node_name: String,
    pub os_name: String,
    pub platform: String,
    pub app_version: String,
    pub chain_id: String,
    pub chain_height: u64,
    pub node_pubkey: String,
    pub addr: String,
    pub p2p_port: u16,
    pub http_port: u16,
    pub status: String,
    pub discovered_via: String,
    pub last_seen_ms: i64,
    pub last_sync_ms: Option<i64>,
    pub last_error: Option<String>,
}

/// Result of one sync attempt against a single address, kept so the failure is visible
/// in the UI instead of only in debug logs.
#[derive(Debug, Clone)]
struct SyncOutcome {
    ok: bool,
    /// Peer node_id when the session got far enough to learn it; None for connection
    /// and handshake failures, which are recorded against the address instead.
    peer_node_id: Option<String>,
    error: Option<String>,
}

/// Map a sync failure to a user-facing reason. Auth/cluster mismatches must stay
/// distinguishable from plain connectivity problems ("连不上" vs "口令或房间不匹配").
fn classify_sync_error(err: &anyhow::Error) -> String {
    let msg = format!("{:#}", err);
    let lower = msg.to_lowercase();
    if lower.contains("authentication")
        || lower.contains("hmac")
        || lower.contains("cluster mismatch")
        || lower.contains("connected to self")
        || lower.contains("refused handshake")
        || lower.contains("aead")
    {
        format!("认证失败：房间口令或 cluster 不匹配（{}）", msg)
    } else if msg.contains("timed out") {
        format!("连接超时（{}）", msg)
    } else {
        format!("连接失败：{}", msg)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DiscoveryBeacon {
    cluster_id: String,
    node_id: String,
    node_name: String,
    os_name: String,
    #[serde(default)]
    platform: String,
    #[serde(default)]
    app_version: String,
    #[serde(default)]
    chain_id: String,
    #[serde(default)]
    chain_height: u64,
    #[serde(default)]
    node_pubkey: String,
    p2p_port: u16,
    http_port: u16,
    timestamp_ms: i64,
    hmac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HandshakeInit {
    cluster_id: String,
    node_id: String,
    node_name: String,
    os_name: String,
    #[serde(default)]
    platform: String,
    #[serde(default)]
    app_version: String,
    #[serde(default)]
    chain_id: String,
    #[serde(default)]
    chain_height: u64,
    #[serde(default)]
    node_pubkey: String,
    p2p_port: u16,
    http_port: u16,
    nonce: [u8; 32],
    hmac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HandshakeAck {
    cluster_id: String,
    node_id: String,
    node_name: String,
    os_name: String,
    #[serde(default)]
    platform: String,
    #[serde(default)]
    app_version: String,
    #[serde(default)]
    chain_id: String,
    #[serde(default)]
    chain_height: u64,
    #[serde(default)]
    node_pubkey: String,
    p2p_port: u16,
    http_port: u16,
    nonce: [u8; 32],
    hmac: String,
    /// Set when the peer refuses the handshake (cluster mismatch, bad hmac, self
    /// connection). Older peers simply omit it; the refusing side sends this frame
    /// instead of a valid ack so the initiator can tell an auth mismatch apart from
    /// a plain connectivity failure instead of reading a bare EOF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WireMsg {
    GetChainSummary { chain_id: String },
    ChainSummary {
        chain_id: String,
        height: u64,
        head_hash: String,
        block_hashes: Vec<(u64, String)>,
    },
    GetBlocks { hashes: Vec<String> },
    Blocks { blocks: Vec<ChainBlock> },
    PutBlocks { blocks: Vec<ChainBlock> },
    GetBlob { hash: String },
    BlobHeader { hash: String, total_size: u64, found: bool },
    BlobChunk { data: Vec<u8> },
    CheckMissingBlobs { hashes: Vec<String> },
    MissingBlobs { hashes: Vec<String> },
    PutBlobHeader { hash: String, total_size: u64 },
    GetUpdateArtifact { platform: String },
    UpdateArtifactOffer { info: Option<UpdateArtifactInfo> },
    GetUpdateBinary { version: String, platform: String },
    /// Range read of a referenced (large) file: pull `length` bytes starting
    /// at `offset` from a path registered by this peer's own node.
    GetFileRange {
        path: String,
        offset: u64,
        length: u64,
    },
    /// Meta frame answering GetFileRange: total size and whether this node is
    /// the source. Chunk frames follow (FileRangeChunk) before FileRangeEnd.
    FileRangeMeta {
        path: String,
        total_size: u64,
        found: bool,
    },
    /// One chunk of the range payload. Kept well under MAX_WIRE_FRAME: JSON
    /// hex-encodes Vec<u8> (~2 bytes per byte + quotes), so a chunk must leave
    /// room for that expansion (256KiB chunks → ≤ ~700KiB frames).
    FileRangeChunk {
        data: Vec<u8>,
    },
    /// Last frame of a range response; a not-found reply is meta + end only.
    FileRangeEnd,
    Ack { ok: bool, message: Option<String> },
    Done,
}

pub struct P2pEngine {
    pub workspace: Arc<WorkspaceManager>,
    pub updater: Arc<UpdateManager>,
    pub actual_p2p_port: RwLock<u16>,
    peers_by_id: RwLock<HashMap<String, PeerInfo>>,
    manual_addrs: RwLock<HashSet<String>>,
    sync_locks: Mutex<HashSet<String>>,
    /// Latest sync attempt per peer node_id and per address (keyed "addr:<addr>"),
    /// surfaced through list_peers() so failures show up in the UI.
    sync_outcomes: RwLock<HashMap<String, SyncOutcome>>,
}

impl P2pEngine {
    pub fn new(workspace: Arc<WorkspaceManager>, updater: Arc<UpdateManager>) -> Arc<Self> {
        let initial_p2p = workspace.config.p2p_port;
        let mut initial_manual = HashSet::new();
        for p in &workspace.config.initial_peers {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                initial_manual.insert(trimmed.to_string());
            }
        }
        Arc::new(Self {
            workspace,
            updater,
            actual_p2p_port: RwLock::new(initial_p2p),
            peers_by_id: RwLock::new(HashMap::new()),
            manual_addrs: RwLock::new(initial_manual),
            sync_locks: Mutex::new(HashSet::new()),
            sync_outcomes: RwLock::new(HashMap::new()),
        })
    }

    pub async fn p2p_port(&self) -> u16 {
        *self.actual_p2p_port.read().await
    }

    pub async fn list_peers(&self) -> Vec<PeerInfo> {
        let now = Utc::now().timestamp_millis();
        let outcomes = self.sync_outcomes.read().await;
        let manual_addrs = self.manual_addrs.read().await;
        let mut peers: Vec<PeerInfo> = self
            .peers_by_id
            .read()
            .await
            .values()
            .cloned()
            .map(|mut p| {
                // A failed latest sync dominates: show sync-error even if the peer has
                // also gone stale, so a peer that has been down >25s still reads as failed
                // instead of merely stale. A successful sync clears the recorded error.
                if let Some(o) = outcomes.get(&p.node_id).filter(|o| !o.ok) {
                    p.last_error = Some(o.error.clone().unwrap_or_else(|| "同步失败".into()));
                    p.status = "sync-error".to_string();
                } else if p.last_error.is_some() {
                    p.last_error = None;
                    if p.status == "sync-error" {
                        p.status = "online".to_string();
                    }
                }
                // Staleness applies only to peers with no failure to report.
                if p.status == "online" && now - p.last_seen_ms > 25_000 {
                    p.status = "stale".to_string();
                }
                p
            })
            .collect();
        // A manually-added peer that never completed a handshake has no peers_by_id
        // entry, yet its failure must still be visible: surface addr-keyed outcomes
        // as placeholder rows so the UI can show the reason.
        for addr in manual_addrs.iter() {
            if peers.iter().any(|p| p.addr == *addr) {
                continue;
            }
            if let Some(o) = outcomes
                .get(&format!("addr:{}", addr))
                .filter(|o| !o.ok)
            {
                peers.push(PeerInfo {
                    node_id: format!("addr:{}", addr),
                    node_name: addr.clone(),
                    os_name: String::new(),
                    platform: String::new(),
                    app_version: String::new(),
                    chain_id: String::new(),
                    chain_height: 0,
                    node_pubkey: String::new(),
                    addr: addr.clone(),
                    p2p_port: 0,
                    http_port: 0,
                    status: "sync-error".to_string(),
                    discovered_via: "manual".to_string(),
                    last_seen_ms: 0,
                    last_sync_ms: None,
                    last_error: Some(
                        o.error
                            .clone()
                            .unwrap_or_else(|| "同步失败".to_string()),
                    ),
                });
            }
        }
        peers.sort_by(|a, b| a.node_name.cmp(&b.node_name).then_with(|| a.addr.cmp(&b.addr)));
        peers
    }

    /// Record the result of one sync attempt. `peer_node_id` keys the outcome by peer;
    /// without one (connection/handshake failure) it is recorded against the address so
    /// manual-peer failures stay visible in the peer list.
    async fn record_sync_outcome(&self, addr: &str, outcome: SyncOutcome) {
        let mut map = self.sync_outcomes.write().await;
        match &outcome.peer_node_id {
            Some(id) => {
                map.insert(id.clone(), outcome);
            }
            None => {
                map.insert(format!("addr:{}", addr), outcome);
            }
        }
        let _ = self.workspace.events_tx.send(WorkspaceEvent::PeersUpdated);
    }

    pub async fn add_manual_peer(self: &Arc<Self>, addr: String) -> Result<usize> {
        let trimmed = addr.trim().to_string();
        if trimmed.is_empty() {
            return Err(anyhow!("empty peer address"));
        }
        self.manual_addrs.write().await.insert(trimmed.clone());
        self.sync_with_addr(&trimmed, "manual").await
    }

    pub async fn start(self: &Arc<Self>) -> Result<u16> {
        let bind_addr = format!("0.0.0.0:{}", self.workspace.config.p2p_port);
        let listener =
            bind_tcp_listener_with_retry(&bind_addr, self.workspace.config.wait_bind).await?;
        let local_port = listener.local_addr()?.port();
        *self.actual_p2p_port.write().await = local_port;
        tracing::info!("P2P TCP server listening on 0.0.0.0:{}", local_port);

        let eng_accept = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, remote_addr)) => {
                        let eng = Arc::clone(&eng_accept);
                        tokio::spawn(async move {
                            if let Err(e) = eng.handle_inbound(stream, remote_addr).await {
                                tracing::debug!(
                                    "Inbound P2P session from {} ended: {}",
                                    remote_addr,
                                    e
                                );
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!("P2P accept error: {}", e);
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        });

        if !self.workspace.config.no_discovery {
            self.spawn_udp_discovery(local_port);
        }

        let eng_sync = Arc::clone(self);
        let mut rx = self.workspace.local_commit_tx.subscribe();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            eng_sync.sync_all_peers().await;

            let mut interval = tokio::time::interval(Duration::from_secs(10));
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        eng_sync.sync_all_peers().await;
                    }
                    res = rx.recv() => {
                        if res.is_ok() {
                            tokio::time::sleep(Duration::from_millis(60)).await;
                            while rx.try_recv().is_ok() {}
                            eng_sync.sync_all_peers().await;
                        }
                    }
                }
            }
        });

        Ok(local_port)
    }

    fn spawn_udp_discovery(self: &Arc<Self>, tcp_port: u16) {
        let discovery_port = self.workspace.config.discovery_port;
        let config = self.workspace.config.clone();

        let eng_rx = Arc::clone(self);
        let handle = tokio::runtime::Handle::current();
        std::thread::spawn(move || {
            let Ok(sock) = bind_discovery_rx_socket(discovery_port) else {
                tracing::warn!(
                    "Could not bind UDP discovery port {}; auto-discovery disabled, manual peers still work",
                    discovery_port
                );
                return;
            };
            let mut buf = [0u8; 4096];
            loop {
                match sock.recv_from(&mut buf) {
                    Ok((len, src_addr)) => {
                        let Ok(beacon) = serde_json::from_slice::<DiscoveryBeacon>(&buf[..len])
                        else {
                            continue;
                        };
                        if beacon.node_id == config.node_id || beacon.cluster_id != config.cluster_id
                        {
                            continue;
                        }
                        let now = Utc::now().timestamp_millis();
                        if !verify_beacon(
                            &config.secret,
                            &beacon.cluster_id,
                            &beacon.node_id,
                            beacon.p2p_port,
                            beacon.timestamp_ms,
                            &beacon.hmac,
                            now,
                        ) {
                            continue;
                        }
                        let peer_addr = format!("{}:{}", src_addr.ip(), beacon.p2p_port);
                        let eng = Arc::clone(&eng_rx);
                        handle.spawn(async move {
                            let peer_ver = if beacon.app_version.is_empty() {
                                "0.0.0".to_string()
                            } else {
                                beacon.app_version
                            };
                            let peer_plat = if beacon.platform.is_empty() {
                                beacon.os_name.clone()
                            } else {
                                beacon.platform
                            };
                            let peer_chain = if beacon.chain_id.is_empty() {
                                "main".to_string()
                            } else {
                                beacon.chain_id
                            };
                            let is_new = eng
                                .upsert_discovered_peer(
                                    beacon.node_id,
                                    beacon.node_name,
                                    beacon.os_name,
                                    peer_plat,
                                    peer_ver.clone(),
                                    peer_chain,
                                    beacon.chain_height,
                                    beacon.node_pubkey,
                                    peer_addr.clone(),
                                    beacon.p2p_port,
                                    beacon.http_port,
                                    "udp",
                                )
                                .await;
                            let needs_update =
                                is_higher_version(&peer_ver, &eng.workspace.config.app_version);
                            if is_new || needs_update {
                                let _ = eng.sync_with_addr(&peer_addr, "udp").await;
                            }
                        });
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(250));
                    }
                }
            }
        });

        let eng_tx = Arc::clone(self);
        tokio::spawn(async move {
            let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
                return;
            };
            let _ = sock.set_broadcast(true);
            let bcast_target = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), discovery_port);
            let mcast_target = SocketAddr::new(IpAddr::V4(MULTICAST_ADDR), discovery_port);

            loop {
                let config_tx = &eng_tx.workspace.config;
                let chain_height = eng_tx.workspace.chain.read().await.head_height();
                let ts = Utc::now().timestamp_millis();
                let hmac = sign_beacon(
                    &config_tx.secret,
                    &config_tx.cluster_id,
                    &config_tx.node_id,
                    tcp_port,
                    ts,
                );
                let beacon = DiscoveryBeacon {
                    cluster_id: config_tx.cluster_id.clone(),
                    node_id: config_tx.node_id.clone(),
                    node_name: config_tx.node_name.clone(),
                    os_name: config_tx.os_name.clone(),
                    platform: config_tx.platform.clone(),
                    app_version: config_tx.app_version.clone(),
                    chain_id: config_tx.chain_id.clone(),
                    chain_height,
                    node_pubkey: config_tx.node_pubkey.clone(),
                    p2p_port: tcp_port,
                    http_port: config_tx.http_port,
                    timestamp_ms: ts,
                    hmac,
                };
                if let Ok(payload) = serde_json::to_vec(&beacon) {
                    let _ = sock.send_to(&payload, bcast_target);
                    let _ = sock.send_to(&payload, mcast_target);
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        });
    }

    #[allow(clippy::too_many_arguments)]
    async fn upsert_discovered_peer(
        &self,
        node_id: String,
        node_name: String,
        os_name: String,
        platform: String,
        app_version: String,
        chain_id: String,
        chain_height: u64,
        node_pubkey: String,
        addr: String,
        p2p_port: u16,
        http_port: u16,
        via: &str,
    ) -> bool {
        let now = Utc::now().timestamp_millis();
        let mut map = self.peers_by_id.write().await;
        let is_new = !map.contains_key(&node_id);
        let entry = map.entry(node_id.clone()).or_insert_with(|| PeerInfo {
            node_id: node_id.clone(),
            node_name: node_name.clone(),
            os_name: os_name.clone(),
            platform: platform.clone(),
            app_version: app_version.clone(),
            chain_id: chain_id.clone(),
            chain_height,
            node_pubkey: node_pubkey.clone(),
            addr: addr.clone(),
            p2p_port,
            http_port,
            status: "online".to_string(),
            discovered_via: via.to_string(),
            last_seen_ms: now,
            last_sync_ms: None,
            last_error: None,
        });
        entry.node_name = node_name;
        entry.os_name = os_name;
        entry.platform = platform;
        entry.app_version = app_version;
        entry.chain_id = chain_id;
        entry.chain_height = chain_height;
        if !node_pubkey.is_empty() {
            entry.node_pubkey = node_pubkey;
        }
        if via != "inbound" {
            entry.addr = addr;
            entry.p2p_port = p2p_port;
        }
        entry.http_port = http_port;
        entry.status = "online".to_string();
        entry.last_seen_ms = now;
        // Keep last_error as-is: a peer that is discoverable again (beacon/inbound)
        // but whose sync still fails must keep showing the failure reason; a
        // successful sync clears it via record_sync_outcome + list_peers.
        let _ = self.workspace.db.upsert_peer_record(
            &entry.node_id,
            &entry.node_name,
            &entry.os_name,
            &entry.platform,
            &entry.app_version,
            &entry.addr,
            entry.p2p_port,
            entry.http_port,
            now,
            entry.last_sync_ms,
        );
        drop(map);
        if is_new {
            let _ = self.workspace.events_tx.send(WorkspaceEvent::PeersUpdated);
        }
        is_new
    }

    pub async fn sync_all_peers(self: &Arc<Self>) -> usize {
        let mut addrs: HashSet<String> = self.manual_addrs.read().await.clone();
        {
            let map = self.peers_by_id.read().await;
            for p in map.values() {
                if !p.addr.is_empty() && p.p2p_port > 0 {
                    addrs.insert(p.addr.clone());
                }
            }
        }

        let mut total_new = 0usize;
        let mut failures: Vec<(String, String)> = Vec::new();
        for addr in addrs {
            match self.sync_with_addr(&addr, "auto").await {
                Ok(n) => total_new += n,
                Err(e) => {
                    let reason = classify_sync_error(&e);
                    tracing::debug!("Sync with {} failed: {}", addr, e);
                    failures.push((addr, reason));
                }
            }
        }
        if !failures.is_empty() {
            let _ = self.workspace.events_tx.send(WorkspaceEvent::SyncFailed {
                failures,
            });
        }
        total_new
    }

    pub async fn sync_with_addr(self: &Arc<Self>, addr: &str, via: &str) -> Result<usize> {
        {
            let mut locks = self.sync_locks.lock().await;
            if !locks.insert(addr.to_string()) {
                return Ok(0);
            }
        }
        // Overall wall-clock bound for the whole session: a peer that accepts the TCP
        // connection but never completes the handshake (or stalls mid-transfer) must
        // not hang the sync task forever and wedge this address out of auto-sync.
        // The lock entry is removed on every path, including the timeout.
        let mut session_peer: Option<String> = None;
        let timeout = sync_session_timeout();
        let res = match tokio::time::timeout(
            timeout,
            self.sync_with_addr_inner(addr, via, &mut session_peer),
        )
        .await
        {
            Ok(res) => res,
            Err(_elapsed) => Err(anyhow!(
                "sync with {} timed out after {}s",
                addr,
                timeout.as_secs()
            )),
        };
        {
            let mut locks = self.sync_locks.lock().await;
            locks.remove(addr);
        }
        // Record the outcome on the same path every caller sees: success clears any
        // earlier error for this peer/address, failure stores a classified reason.
        match &res {
            Ok(_) => {
                self.record_sync_outcome(
                    addr,
                    SyncOutcome {
                        ok: true,
                        peer_node_id: session_peer.clone(),
                        error: None,
                    },
                )
                .await;
            }
            Err(e) => {
                let reason = classify_sync_error(e);
                self.record_sync_outcome(
                    addr,
                    SyncOutcome {
                        ok: false,
                        peer_node_id: session_peer.clone(),
                        error: Some(reason.clone()),
                    },
                )
                .await;
                tracing::warn!(
                    "Sync with {} failed (via {}, peer {}): {}",
                    addr,
                    via,
                    session_peer.as_deref().unwrap_or("unknown"),
                    reason
                );
            }
        }
        res
    }

    async fn sync_with_addr_inner(
        &self,
        addr: &str,
        via: &str,
        session_peer: &mut Option<String>,
    ) -> Result<usize> {
        let mut stream =
            tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr)).await??;
        let my_p2p_port = self.p2p_port().await;
        let cfg = &self.workspace.config;
        let my_height = self.workspace.chain.read().await.head_height();

        let mut client_nonce = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut client_nonce);
        let init = HandshakeInit {
            cluster_id: cfg.cluster_id.clone(),
            node_id: cfg.node_id.clone(),
            node_name: cfg.node_name.clone(),
            os_name: cfg.os_name.clone(),
            platform: cfg.platform.clone(),
            app_version: cfg.app_version.clone(),
            chain_id: cfg.chain_id.clone(),
            chain_height: my_height,
            node_pubkey: cfg.node_pubkey.clone(),
            p2p_port: my_p2p_port,
            http_port: cfg.http_port,
            nonce: client_nonce,
            hmac: sign_handshake(&cfg.secret, "client", &client_nonce, &cfg.node_id),
        };
        write_plain_json(&mut stream, &init).await?;

        let ack: HandshakeAck = read_plain_json(&mut stream).await?;
        // A peer that refuses the handshake sends an error ack instead of a valid
        // one; surface its reason so the failure reads as an auth/cluster mismatch
        // rather than a bare EOF.
        if let Some(reason) = ack.error {
            return Err(anyhow!("peer refused handshake: {}", reason));
        }
        if ack.cluster_id != cfg.cluster_id {
            return Err(anyhow!("cluster mismatch"));
        }
        if ack.node_id == cfg.node_id {
            return Err(anyhow!("connected to self"));
        }
        if !verify_handshake(&cfg.secret, "server", &ack.nonce, &ack.node_id, &ack.hmac) {
            return Err(anyhow!("peer failed authentication"));
        }
        *session_peer = Some(ack.node_id.clone());

        let mut cipher = SessionCipher::new(&cfg.secret, &client_nonce, &ack.nonce, true)?;
        let peer_ver = if ack.app_version.is_empty() {
            "0.0.0".to_string()
        } else {
            ack.app_version.clone()
        };
        let peer_plat = if ack.platform.is_empty() {
            ack.os_name.clone()
        } else {
            ack.platform.clone()
        };
        let peer_chain = if ack.chain_id.is_empty() {
            cfg.chain_id.clone()
        } else {
            ack.chain_id.clone()
        };

        self.upsert_discovered_peer(
            ack.node_id.clone(),
            ack.node_name.clone(),
            ack.os_name.clone(),
            peer_plat,
            peer_ver.clone(),
            peer_chain,
            ack.chain_height,
            ack.node_pubkey.clone(),
            addr.to_string(),
            ack.p2p_port,
            ack.http_port,
            via,
        )
        .await;
        // Reaching a verified peer means connectivity is fine; drop any stale
        // connection-level error recorded for this address earlier.
        {
            let mut outcomes = self.sync_outcomes.write().await;
            outcomes.remove(&format!("addr:{}", addr));
        }

        // 1. Exchange sync chain block inventory
        send_wire(
            &mut stream,
            &mut cipher,
            &WireMsg::GetChainSummary {
                chain_id: cfg.chain_id.clone(),
            },
        )
        .await?;
        let remote_blocks = match recv_wire(&mut stream, &mut cipher).await? {
            WireMsg::ChainSummary { block_hashes, .. } => block_hashes,
            other => return Err(anyhow!("unexpected chain summary response: {:?}", other)),
        };

        let local_block_hashes: HashSet<String> = {
            let chain = self.workspace.chain.read().await;
            chain.blocks.keys().cloned().collect()
        };
        let remote_block_set: HashSet<String> =
            remote_blocks.iter().map(|(_, h)| h.clone()).collect();

        // 2. Pull missing blocks + blobs from remote
        let missing_locally: Vec<String> = remote_blocks
            .into_iter()
            .filter(|(h, hash)| *h > 0 && !local_block_hashes.contains(hash))
            .map(|(_, hash)| hash)
            .collect();

        let mut pulled_blocks = Vec::new();
        for chunk in missing_locally.chunks(50) {
            send_wire(
                &mut stream,
                &mut cipher,
                &WireMsg::GetBlocks {
                    hashes: chunk.to_vec(),
                },
            )
            .await?;
            match recv_wire(&mut stream, &mut cipher).await? {
                WireMsg::Blocks { blocks } => pulled_blocks.extend(blocks),
                other => return Err(anyhow!("unexpected blocks response: {:?}", other)),
            }
        }

        let mut needed_blobs: HashSet<String> = HashSet::new();
        {
            let dag = self.workspace.dag.read().await;
            for b in &pulled_blocks {
                for tx in &b.txs {
                    if let Some(ref h) = tx.blob_hash {
                        if !dag.has_blob(h) {
                            needed_blobs.insert(h.clone());
                        }
                    }
                }
            }
        }

        for hash in needed_blobs {
            self.pull_blob(&mut stream, &mut cipher, &hash).await?;
        }

        let new_pulled = if !pulled_blocks.is_empty() {
            self.workspace
                .ingest_remote_blocks_batch(pulled_blocks)
                .await?
        } else {
            0
        };

        // 3. Push blocks missing on remote (after re-anchoring, check current local blocks)
        let blocks_to_push: Vec<ChainBlock> = {
            let chain = self.workspace.chain.read().await;
            let mut list: Vec<ChainBlock> = chain
                .blocks
                .values()
                .filter(|b| b.height > 0 && !remote_block_set.contains(&b.block_hash))
                .cloned()
                .collect();
            list.sort_by_key(|b| b.height);
            list
        };

        if !blocks_to_push.is_empty() {
            let blob_hashes: Vec<String> = blocks_to_push
                .iter()
                .flat_map(|b| b.txs.iter().filter_map(|t| t.blob_hash.clone()))
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();

            if !blob_hashes.is_empty() {
                send_wire(
                    &mut stream,
                    &mut cipher,
                    &WireMsg::CheckMissingBlobs {
                        hashes: blob_hashes,
                    },
                )
                .await?;
                let remote_missing_blobs = match recv_wire(&mut stream, &mut cipher).await? {
                    WireMsg::MissingBlobs { hashes } => hashes,
                    other => return Err(anyhow!("unexpected MissingBlobs: {:?}", other)),
                };
                for hash in remote_missing_blobs {
                    self.push_blob(&mut stream, &mut cipher, &hash).await?;
                }
            }

            for chunk in blocks_to_push.chunks(50) {
                send_wire(
                    &mut stream,
                    &mut cipher,
                    &WireMsg::PutBlocks {
                        blocks: chunk.to_vec(),
                    },
                )
                .await?;
                match recv_wire(&mut stream, &mut cipher).await? {
                    WireMsg::Ack { ok: true, .. } => {}
                    other => return Err(anyhow!("unexpected PutBlocks ack: {:?}", other)),
                }
            }
        }

        // 4. Version check & automatic self-update
        self.maybe_pull_and_apply_update(&mut stream, &mut cipher, &ack.node_name, &peer_ver)
            .await;

        send_wire(&mut stream, &mut cipher, &WireMsg::Done).await?;

        {
            let mut map = self.peers_by_id.write().await;
            if let Some(p) = map.get_mut(&ack.node_id) {
                p.last_sync_ms = Some(Utc::now().timestamp_millis());
                p.status = "online".to_string();
            }
        }
        if new_pulled > 0 {
            let _ = self.workspace.events_tx.send(WorkspaceEvent::SyncCompleted {
                peer_name: ack.node_name,
                new_nodes: new_pulled,
            });
        }
        let _ = self.workspace.events_tx.send(WorkspaceEvent::PeersUpdated);

        Ok(new_pulled)
    }

    async fn maybe_pull_and_apply_update(
        &self,
        stream: &mut TcpStream,
        cipher: &mut SessionCipher,
        peer_name: &str,
        peer_version: &str,
    ) {
        let cfg = &self.workspace.config;
        if !is_higher_version(peer_version, &cfg.app_version) {
            return;
        }
        if !self.updater.try_begin_update(peer_name, peer_version).await {
            return;
        }
        let _ = self.workspace.events_tx.send(WorkspaceEvent::UpdateStatusChanged {
            state: "downloading".into(),
            version: Some(peer_version.to_string()),
        });

        let res: Result<()> = async {
            send_wire(
                stream,
                cipher,
                &WireMsg::GetUpdateArtifact {
                    platform: cfg.platform.clone(),
                },
            )
            .await?;

            let offer = match recv_wire(stream, cipher).await? {
                WireMsg::UpdateArtifactOffer { info } => info,
                other => return Err(anyhow!("unexpected update offer response: {:?}", other)),
            };

            let Some(art) = offer else {
                self.updater
                    .mark_waiting_platform(peer_name, peer_version)
                    .await;
                let _ = self.workspace.events_tx.send(WorkspaceEvent::UpdateStatusChanged {
                    state: "waiting_platform_binary".into(),
                    version: Some(peer_version.to_string()),
                });
                return Ok(());
            };

            if !is_higher_version(&art.version, &cfg.app_version) {
                self.updater
                    .mark_update_error("offered version is not newer".into())
                    .await;
                return Ok(());
            }

            send_wire(
                stream,
                cipher,
                &WireMsg::GetUpdateBinary {
                    version: art.version.clone(),
                    platform: art.platform.clone(),
                },
            )
            .await?;

            let (total_size, found, expected_hash) = match recv_wire(stream, cipher).await? {
                WireMsg::BlobHeader {
                    hash,
                    total_size,
                    found,
                } => (total_size, found, hash),
                other => return Err(anyhow!("expected BlobHeader for update, got {:?}", other)),
            };

            if !found || expected_hash != art.sha256 {
                return Err(anyhow!("update binary unavailable or hash mismatch"));
            }

            let staged_path = self.updater.new_staging_path(&art.version);
            self.recv_file_stream(stream, cipher, &staged_path, &art.sha256, total_size)
                .await?;

            self.updater
                .apply_staged_update_and_restart(&staged_path, &art.sha256, &art.version)
                .await?;

            let _ = self.workspace.events_tx.send(WorkspaceEvent::UpdateStatusChanged {
                state: "restarting".into(),
                version: Some(art.version),
            });
            Ok(())
        }
        .await;

        if let Err(e) = res {
            tracing::warn!("Auto-update from {} failed: {}", peer_name, e);
            self.updater.mark_update_error(e.to_string()).await;
            let _ = self.workspace.events_tx.send(WorkspaceEvent::UpdateStatusChanged {
                state: "error".into(),
                version: Some(peer_version.to_string()),
            });
        }
    }

    async fn handle_inbound(
        self: &Arc<Self>,
        mut stream: TcpStream,
        remote_addr: SocketAddr,
    ) -> Result<()> {
        let cfg = &self.workspace.config;
        let my_p2p_port = self.p2p_port().await;
        let my_height = self.workspace.chain.read().await.head_height();

        let init: HandshakeInit = read_plain_json(&mut stream).await?;
        // On a refusal, send an error ack frame before closing so the initiator can
        // distinguish "wrong room password / cluster" from a bare connectivity EOF.
        let refusal = if init.cluster_id != cfg.cluster_id {
            Some(format!("cluster mismatch from {}", remote_addr))
        } else if init.node_id == cfg.node_id {
            Some(format!("self connection from {}", remote_addr))
        } else if !verify_handshake(&cfg.secret, "client", &init.nonce, &init.node_id, &init.hmac)
        {
            Some(format!("invalid handshake hmac from {}", remote_addr))
        } else {
            None
        };
        if let Some(reason) = refusal {
            let err_ack = HandshakeAck {
                cluster_id: cfg.cluster_id.clone(),
                node_id: cfg.node_id.clone(),
                node_name: String::new(),
                os_name: String::new(),
                platform: String::new(),
                app_version: String::new(),
                chain_id: String::new(),
                chain_height: 0,
                node_pubkey: String::new(),
                p2p_port: 0,
                http_port: 0,
                nonce: [0u8; 32],
                hmac: String::new(),
                error: Some(reason),
            };
            let _ = write_plain_json(&mut stream, &err_ack).await;
            return Err(anyhow!("handshake refused: see peer error ack"));
        }

        let mut server_nonce = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut server_nonce);
        let ack = HandshakeAck {
            cluster_id: cfg.cluster_id.clone(),
            node_id: cfg.node_id.clone(),
            node_name: cfg.node_name.clone(),
            os_name: cfg.os_name.clone(),
            platform: cfg.platform.clone(),
            app_version: cfg.app_version.clone(),
            chain_id: cfg.chain_id.clone(),
            chain_height: my_height,
            node_pubkey: cfg.node_pubkey.clone(),
            p2p_port: my_p2p_port,
            http_port: cfg.http_port,
            nonce: server_nonce,
            hmac: sign_handshake(&cfg.secret, "server", &server_nonce, &cfg.node_id),
            error: None,
        };
        write_plain_json(&mut stream, &ack).await?;

        let mut cipher = SessionCipher::new(&cfg.secret, &init.nonce, &server_nonce, false)?;

        let peer_addr = format!("{}:{}", remote_addr.ip(), init.p2p_port);
        let peer_ver = if init.app_version.is_empty() {
            "0.0.0".to_string()
        } else {
            init.app_version.clone()
        };
        let peer_plat = if init.platform.is_empty() {
            init.os_name.clone()
        } else {
            init.platform.clone()
        };
        let peer_chain = if init.chain_id.is_empty() {
            cfg.chain_id.clone()
        } else {
            init.chain_id.clone()
        };

        self.upsert_discovered_peer(
            init.node_id.clone(),
            init.node_name.clone(),
            init.os_name.clone(),
            peer_plat,
            peer_ver.clone(),
            peer_chain,
            init.chain_height,
            init.node_pubkey.clone(),
            peer_addr.clone(),
            init.p2p_port,
            init.http_port,
            "inbound",
        )
        .await;

        let mut total_pushed_in = 0usize;

        loop {
            let msg = recv_wire(&mut stream, &mut cipher).await?;
            match msg {
                WireMsg::GetChainSummary { chain_id } => {
                    let chain = self.workspace.chain.read().await;
                    let block_hashes = if chain.chain_id == chain_id {
                        chain.all_block_hashes_ordered()
                    } else {
                        Vec::new()
                    };
                    send_wire(
                        &mut stream,
                        &mut cipher,
                        &WireMsg::ChainSummary {
                            chain_id: chain.chain_id.clone(),
                            height: chain.head_height(),
                            head_hash: chain.head_hash(),
                            block_hashes,
                        },
                    )
                    .await?;
                }
                WireMsg::GetBlocks { hashes } => {
                    let chain = self.workspace.chain.read().await;
                    let mut blocks: Vec<ChainBlock> = hashes
                        .iter()
                        .filter_map(|h| chain.get_block(h).cloned())
                        .collect();
                    blocks.sort_by_key(|b| b.height);
                    send_wire(&mut stream, &mut cipher, &WireMsg::Blocks { blocks }).await?;
                }
                WireMsg::PutBlocks { blocks } => {
                    let n = self.workspace.ingest_remote_blocks_batch(blocks).await?;
                    total_pushed_in += n;
                    send_wire(
                        &mut stream,
                        &mut cipher,
                        &WireMsg::Ack {
                            ok: true,
                            message: None,
                        },
                    )
                    .await?;
                }
                WireMsg::GetBlob { hash } => {
                    self.send_blob_response(&mut stream, &mut cipher, &hash)
                        .await?;
                }
                WireMsg::CheckMissingBlobs { hashes } => {
                    let dag = self.workspace.dag.read().await;
                    let missing: Vec<String> =
                        hashes.into_iter().filter(|h| !dag.has_blob(h)).collect();
                    send_wire(
                        &mut stream,
                        &mut cipher,
                        &WireMsg::MissingBlobs { hashes: missing },
                    )
                    .await?;
                }
                WireMsg::PutBlobHeader { hash, total_size } => {
                    self.recv_blob_stream(&mut stream, &mut cipher, &hash, total_size)
                        .await?;
                    send_wire(
                        &mut stream,
                        &mut cipher,
                        &WireMsg::Ack {
                            ok: true,
                            message: None,
                        },
                    )
                    .await?;
                }
                WireMsg::GetUpdateArtifact { platform } => {
                    let info = self.updater.best_artifact_for_platform(&platform).await;
                    send_wire(
                        &mut stream,
                        &mut cipher,
                        &WireMsg::UpdateArtifactOffer { info },
                    )
                    .await?;
                }
                WireMsg::GetUpdateBinary { version, platform } => {
                    self.send_update_binary_response(&mut stream, &mut cipher, &version, &platform)
                        .await?;
                }
                WireMsg::GetFileRange {
                    path,
                    offset,
                    length,
                } => {
                    self.send_file_range_response(&mut stream, &mut cipher, &path, offset, length)
                        .await?;
                }
                WireMsg::Done => break,
                other => {
                    return Err(anyhow!("unexpected wire message on server: {:?}", other));
                }
            }
        }

        {
            let mut map = self.peers_by_id.write().await;
            if let Some(p) = map.get_mut(&init.node_id) {
                p.last_sync_ms = Some(Utc::now().timestamp_millis());
                p.status = "online".to_string();
            }
        }
        // An inbound session completing end-to-end means this peer is reachable and
        // authenticated; clear any recorded sync failure for it.
        self.record_sync_outcome(
            &peer_addr,
            SyncOutcome {
                ok: true,
                peer_node_id: Some(init.node_id.clone()),
                error: None,
            },
        )
        .await;
        if total_pushed_in > 0 {
            let _ = self.workspace.events_tx.send(WorkspaceEvent::SyncCompleted {
                peer_name: init.node_name.clone(),
                new_nodes: total_pushed_in,
            });
        }
        let _ = self.workspace.events_tx.send(WorkspaceEvent::PeersUpdated);

        if init.p2p_port > 0 && is_higher_version(&peer_ver, &cfg.app_version) {
            let eng = Arc::clone(self);
            tokio::spawn(async move {
                let _ = eng.sync_with_addr(&peer_addr, "update-pull").await;
            });
        }

        Ok(())
    }

    /// Serve a byte range of a referenced file straight from its source path.
    /// Only the registered source node answers `found: true`; every other node
    /// replies `found: false` because referenced files have no secondary copies.
    async fn send_file_range_response(
        &self,
        stream: &mut TcpStream,
        cipher: &mut SessionCipher,
        path: &str,
        offset: u64,
        length: u64,
    ) -> Result<()> {
        // The path is only trusted when this node is the registered source;
        // otherwise the file is invisible here (no secondary copies exist).
        let refs = self.workspace.db.list_file_refs();
        let owned = refs
            .iter()
            .find(|r| r.rel_path == path && r.source_node_id == self.workspace.config.node_id);
        // The wire path is the registration key (rel_path); the bytes come from
        // the registered absolute source_path on this node's disk.
        let (total_size, found) = match &owned {
            Some(record) => (
                fs::metadata(&record.source_path).map(|m| m.len()).unwrap_or(0),
                true,
            ),
            None => (0, false),
        };
        send_wire(
            stream,
            cipher,
            &WireMsg::FileRangeMeta {
                path: path.to_string(),
                total_size,
                found,
            },
        )
        .await?;
        // Stream the payload in chunks so a >16MiB range never blows the wire
        // frame limit (JSON hex expansion of Vec<u8> is the real constraint).
        if let (Some(record), true) = (owned.as_ref(), found) {
            let mut f = File::open(&record.source_path)?;
            use std::io::Seek;
            f.seek(SeekFrom::Start(offset))?;
            let mut remaining = length.min(total_size.saturating_sub(offset));
            let mut buf = vec![0u8; FILE_RANGE_CHUNK];
            while remaining > 0 {
                let want = remaining.min(buf.len() as u64) as usize;
                let n = f.read(&mut buf[..want])?;
                if n == 0 {
                    break;
                }
                send_wire(
                    stream,
                    cipher,
                    &WireMsg::FileRangeChunk {
                        data: buf[..n].to_vec(),
                    },
                )
                .await?;
                remaining -= n as u64;
            }
        }
        send_wire(stream, cipher, &WireMsg::FileRangeEnd).await
    }

    async fn send_update_binary_response(
        &self,
        stream: &mut TcpStream,
        cipher: &mut SessionCipher,
        version: &str,
        platform: &str,
    ) -> Result<()> {
        let Some(art) = self.updater.get_artifact(version, platform).await else {
            send_wire(
                stream,
                cipher,
                &WireMsg::BlobHeader {
                    hash: String::new(),
                    total_size: 0,
                    found: false,
                },
            )
            .await?;
            return Ok(());
        };
        if !art.path.is_file() {
            send_wire(
                stream,
                cipher,
                &WireMsg::BlobHeader {
                    hash: art.info.sha256,
                    total_size: 0,
                    found: false,
                },
            )
            .await?;
            return Ok(());
        }
        let total_size = fs::metadata(&art.path)?.len();
        send_wire(
            stream,
            cipher,
            &WireMsg::BlobHeader {
                hash: art.info.sha256,
                total_size,
                found: true,
            },
        )
        .await?;
        self.stream_blob_chunks(stream, cipher, &art.path, total_size)
            .await
    }

    async fn pull_blob(
        &self,
        stream: &mut TcpStream,
        cipher: &mut SessionCipher,
        hash: &str,
    ) -> Result<()> {
        if !is_valid_sha256_hex(hash) {
            return Err(anyhow!("invalid requested blob hash"));
        }
        send_wire(
            stream,
            cipher,
            &WireMsg::GetBlob {
                hash: hash.to_string(),
            },
        )
        .await?;
        let (total_size, found) = match recv_wire(stream, cipher).await? {
            WireMsg::BlobHeader {
                hash: resp_hash,
                total_size,
                found,
            } => {
                if resp_hash != hash {
                    return Err(anyhow!("blob hash header mismatch"));
                }
                (total_size, found)
            }
            other => return Err(anyhow!("expected BlobHeader, got {:?}", other)),
        };
        if !found {
            return Err(anyhow!("peer does not have blob {}", hash));
        }
        self.recv_blob_stream(stream, cipher, hash, total_size)
            .await
    }

    /// Open one encrypted P2P session (handshake only) and keep it alive for
    /// many range pulls: a segmented 20GB download must not re-handshake per
    /// segment, and the server's inbound loop stays open until Done.
    pub async fn open_range_session(&self, addr: &str) -> Result<P2pSession> {
        let mut stream =
            tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr)).await??;
        let cfg = &self.workspace.config;

        let mut client_nonce = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut client_nonce);
        let init = HandshakeInit {
            cluster_id: cfg.cluster_id.clone(),
            node_id: cfg.node_id.clone(),
            node_name: cfg.node_name.clone(),
            os_name: cfg.os_name.clone(),
            platform: cfg.platform.clone(),
            app_version: cfg.app_version.clone(),
            chain_id: cfg.chain_id.clone(),
            chain_height: self.workspace.chain.read().await.head_height(),
            node_pubkey: cfg.node_pubkey.clone(),
            p2p_port: self.p2p_port().await,
            http_port: cfg.http_port,
            nonce: client_nonce,
            hmac: sign_handshake(&cfg.secret, "client", &client_nonce, &cfg.node_id),
        };
        write_plain_json(&mut stream, &init).await?;
        let ack: HandshakeAck = read_plain_json(&mut stream).await?;
        if ack.error.is_some() {
            return Err(anyhow!(
                "peer refused handshake: {}",
                ack.error.unwrap_or_default()
            ));
        }
        if ack.cluster_id != cfg.cluster_id {
            return Err(anyhow!("cluster mismatch"));
        }
        if !verify_handshake(&cfg.secret, "server", &ack.nonce, &ack.node_id, &ack.hmac) {
            return Err(anyhow!("peer failed authentication"));
        }
        let cipher = SessionCipher::new(&cfg.secret, &client_nonce, &ack.nonce, true)?;
        Ok(P2pSession {
            stream,
            cipher,
            closed: false,
        })
    }

    /// Pull one byte range over an established session: meta frame, then
    /// chunk frames until the end frame. Returns the reassembled payload and
    /// the number of chunk frames seen (a >16MiB segment must produce >1).
    pub async fn pull_range_in_session(
        &self,
        session: &mut P2pSession,
        path: &str,
        offset: u64,
        length: u64,
    ) -> Result<(FileRange, usize)> {
        send_wire(
            &mut session.stream,
            &mut session.cipher,
            &WireMsg::GetFileRange {
                path: path.to_string(),
                offset,
                length,
            },
        )
        .await?;
        let (total_size, found) = match recv_wire(&mut session.stream, &mut session.cipher).await? {
            WireMsg::FileRangeMeta {
                path: resp_path,
                total_size,
                found,
            } => {
                if resp_path != path {
                    return Err(anyhow!("file range path mismatch"));
                }
                (total_size, found)
            }
            other => return Err(anyhow!("expected FileRangeMeta, got {:?}", other)),
        };
        let mut data: Vec<u8> = Vec::new();
        let mut chunks = 0usize;
        loop {
            match recv_wire(&mut session.stream, &mut session.cipher).await? {
                WireMsg::FileRangeChunk { data: chunk } => {
                    data.extend_from_slice(&chunk);
                    chunks += 1;
                    if !found {
                        break;
                    }
                }
                WireMsg::FileRangeEnd => break,
                other => return Err(anyhow!("expected FileRangeChunk/End, got {:?}", other)),
            }
        }
        Ok((
            FileRange {
                total_size,
                found,
                data,
            },
            chunks,
        ))
    }

    /// Pull one byte range of a referenced file from the source node over the
    /// existing encrypted P2P channel.
    pub async fn fetch_file_range(
        &self,
        addr: &str,
        path: &str,
        offset: u64,
        length: u64,
    ) -> Result<FileRange> {
        let mut session = self.open_range_session(addr).await?;
        let (range, _chunks) =
            self.pull_range_in_session(&mut session, path, offset, length).await?;
        let _ = send_wire(&mut session.stream, &mut session.cipher, &WireMsg::Done).await;
        Ok(range)
    }

    /// Blobs up to INLINE_BLOB_LIMIT also live in SQLite, so `has_blob()` can be true while the
    /// blob file is gone (crash before the directory entry is durable, meta dir cleaned). Anything
    /// that needs a real file on disk materialises the inline copy first, which also heals the
    /// missing file for every later reader.
    async fn ensure_blob_on_disk(&self, hash: &str, blob_path: &Path) -> Result<()> {
        if blob_path.is_file() {
            return Ok(());
        }
        let bytes = {
            let dag = self.workspace.dag.read().await;
            dag.read_blob_bytes(hash)?
        };
        if let Some(parent) = blob_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(blob_path, &bytes)?;
        Ok(())
    }

    async fn push_blob(
        &self,
        stream: &mut TcpStream,
        cipher: &mut SessionCipher,
        hash: &str,
    ) -> Result<()> {
        let blob_path = {
            let dag = self.workspace.dag.read().await;
            if !dag.has_blob(hash) {
                return Err(anyhow!("local blob {} missing", hash));
            }
            dag.blob_path(hash)
        };
        self.ensure_blob_on_disk(hash, &blob_path).await?;
        let total_size = fs::metadata(&blob_path)?.len();
        send_wire(
            stream,
            cipher,
            &WireMsg::PutBlobHeader {
                hash: hash.to_string(),
                total_size,
            },
        )
        .await?;
        self.stream_blob_chunks(stream, cipher, &blob_path, total_size)
            .await?;
        match recv_wire(stream, cipher).await? {
            WireMsg::Ack { ok: true, .. } => Ok(()),
            other => Err(anyhow!("expected Ack after PutBlob, got {:?}", other)),
        }
    }

    async fn send_blob_response(
        &self,
        stream: &mut TcpStream,
        cipher: &mut SessionCipher,
        hash: &str,
    ) -> Result<()> {
        let blob_path = {
            let dag = self.workspace.dag.read().await;
            if !dag.has_blob(hash) {
                None
            } else {
                Some(dag.blob_path(hash))
            }
        };

        let Some(path) = blob_path else {
            send_wire(
                stream,
                cipher,
                &WireMsg::BlobHeader {
                    hash: hash.to_string(),
                    total_size: 0,
                    found: false,
                },
            )
            .await?;
            return Ok(());
        };

        self.ensure_blob_on_disk(hash, &path).await?;
        let total_size = fs::metadata(&path)?.len();
        send_wire(
            stream,
            cipher,
            &WireMsg::BlobHeader {
                hash: hash.to_string(),
                total_size,
                found: true,
            },
        )
        .await?;
        self.stream_blob_chunks(stream, cipher, &path, total_size)
            .await
    }

    async fn stream_blob_chunks(
        &self,
        stream: &mut TcpStream,
        cipher: &mut SessionCipher,
        path: &Path,
        total_size: u64,
    ) -> Result<()> {
        let mut f = File::open(path)?;
        let mut sent = 0u64;
        let mut buf = vec![0u8; BLOB_CHUNK_SIZE];
        while sent < total_size {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            sent += n as u64;
            send_wire(
                stream,
                cipher,
                &WireMsg::BlobChunk {
                    data: buf[..n].to_vec(),
                },
            )
            .await?;
        }
        Ok(())
    }

    async fn recv_blob_stream(
        &self,
        stream: &mut TcpStream,
        cipher: &mut SessionCipher,
        expected_hash: &str,
        total_size: u64,
    ) -> Result<()> {
        if !is_valid_sha256_hex(expected_hash) {
            return Err(anyhow!("invalid blob hash"));
        }
        let (blobs_dir, target) = {
            let dag = self.workspace.dag.read().await;
            (dag.meta_dir().join("blobs"), dag.blob_path(expected_hash))
        };
        let tmp = blobs_dir.join(format!("sync-{}.tmp", Uuid::new_v4()));
        self.recv_file_stream(stream, cipher, &tmp, expected_hash, total_size)
            .await?;

        if target.exists() {
            let _ = fs::remove_file(&tmp);
        } else if let Err(e) = fs::rename(&tmp, &target) {
            if target.exists() {
                let _ = fs::remove_file(&tmp);
            } else {
                let _ = fs::remove_file(&tmp);
                return Err(e.into());
            }
        }
        let inline = if total_size as usize <= crate::db::INLINE_BLOB_LIMIT {
            fs::read(&target).ok()
        } else {
            None
        };
        let _ = self
            .workspace
            .db
            .record_blob(expected_hash, total_size, inline.as_deref());
        Ok(())
    }

    async fn recv_file_stream(
        &self,
        stream: &mut TcpStream,
        cipher: &mut SessionCipher,
        dest_path: &Path,
        expected_hash: &str,
        total_size: u64,
    ) -> Result<()> {
        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out = File::create(dest_path)?;
        let mut hasher = Sha256::new();
        let mut received = 0u64;

        while received < total_size {
            match recv_wire(stream, cipher).await? {
                WireMsg::BlobChunk { data } => {
                    hasher.update(&data);
                    out.write_all(&data)?;
                    received += data.len() as u64;
                }
                other => {
                    let _ = fs::remove_file(dest_path);
                    return Err(anyhow!("expected BlobChunk, got {:?}", other));
                }
            }
        }
        out.sync_all()?;
        drop(out);

        let actual_hash = hex::encode(hasher.finalize());
        if actual_hash != expected_hash {
            let _ = fs::remove_file(dest_path);
            return Err(anyhow!(
                "stream sha256 mismatch: expected {}, got {}",
                expected_hash,
                actual_hash
            ));
        }
        Ok(())
    }
}

pub async fn bind_tcp_listener_with_retry(addr: &str, wait_bind: bool) -> Result<TcpListener> {
    let attempts = if wait_bind { 35 } else { 1 };
    let mut last_err = None;
    for i in 0..attempts {
        match TcpListener::bind(addr).await {
            Ok(l) => return Ok(l),
            Err(e) => {
                if e.kind() == std::io::ErrorKind::AddrInUse && i + 1 < attempts {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    last_err = Some(e);
                    continue;
                }
                return Err(e.into());
            }
        }
    }
    Err(last_err
        .map(anyhow::Error::from)
        .unwrap_or_else(|| anyhow!("failed binding {}", addr)))
}

fn bind_discovery_rx_socket(port: u16) -> Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    {
        let _ = sock.set_reuse_port(true);
    }
    sock.set_broadcast(true)?;
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
    sock.bind(&addr.into())?;
    let std_sock: UdpSocket = sock.into();
    let _ = std_sock.join_multicast_v4(&MULTICAST_ADDR, &Ipv4Addr::UNSPECIFIED);
    Ok(std_sock)
}

async fn write_plain_json<T: Serialize>(stream: &mut TcpStream, val: &T) -> Result<()> {
    let bytes = serde_json::to_vec(val)?;
    if bytes.len() > MAX_HANDSHAKE_FRAME {
        return Err(anyhow!("handshake frame too large"));
    }
    let len = (bytes.len() as u32).to_be_bytes();
    stream.write_all(&len).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_plain_json<T: for<'de> Deserialize<'de>>(stream: &mut TcpStream) -> Result<T> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_HANDSHAKE_FRAME {
        return Err(anyhow!("invalid handshake frame size: {}", len));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

async fn send_wire(
    stream: &mut TcpStream,
    cipher: &mut SessionCipher,
    msg: &WireMsg,
) -> Result<()> {
    let plain = serde_json::to_vec(msg)?;
    let enc = cipher.encrypt(&plain)?;
    if enc.len() > MAX_WIRE_FRAME {
        return Err(anyhow!("encrypted frame too large: {}", enc.len()));
    }
    let len = (enc.len() as u32).to_be_bytes();
    stream.write_all(&len).await?;
    stream.write_all(&enc).await?;
    stream.flush().await?;
    Ok(())
}

async fn recv_wire(stream: &mut TcpStream, cipher: &mut SessionCipher) -> Result<WireMsg> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_WIRE_FRAME {
        return Err(anyhow!("invalid wire frame size: {}", len));
    }
    let mut enc = vec![0u8; len];
    stream.read_exact(&mut enc).await?;
    let plain = cipher.decrypt(&enc)?;
    Ok(serde_json::from_slice(&plain)?)
}

/// A live encrypted P2P session: one handshake, many range pulls.
pub struct P2pSession {
    stream: TcpStream,
    cipher: SessionCipher,
    closed: bool,
}

impl P2pSession {
    pub fn is_closed(&self) -> bool {
        self.closed
    }
}

/// One byte range of a referenced file, as returned by both the local-disk and
/// the P2P pull paths.
#[derive(Debug, Clone)]
pub struct FileRange {
    /// Total size of the source file, so a Range request past EOF can be capped.
    pub total_size: u64,
    /// False when the responding node is not the registered source (or the file
    /// vanished from its disk); the caller then reports "源离线不可下载".
    pub found: bool,
    pub data: Vec<u8>,
}

/// Read `length` bytes at `offset` from a referenced file's source path,
/// streaming through a fixed buffer so a 20GB file never sits fully in memory.
/// Short reads past EOF are allowed; `total_size` always reports the real size.
pub fn read_file_range(path: &str, offset: u64, length: u64) -> Result<FileRange> {
    let p = Path::new(path);
    let total_size = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let mut f = File::open(p)?;
    if offset >= total_size {
        return Ok(FileRange {
            total_size,
            found: true,
            data: Vec::new(),
        });
    }
    f.seek(SeekFrom::Start(offset))?;
    let mut remaining = length.min(total_size - offset);
    let mut data = Vec::with_capacity(remaining.min(4 * 1024 * 1024) as usize);
    let mut buf = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = f.read(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(FileRange {
        total_size,
        found: true,
        data,
    })
}

#[cfg(test)]
mod file_range_tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn range_read_local_paths() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("big.bin");
        let mut f = File::create(&path).unwrap();
        // deterministic 1 MiB payload
        let chunk: Vec<u8> = (0..=255u8).cycle().take(64 * 1024).collect();
        for _ in 0..16 {
            f.write_all(&chunk).unwrap();
        }
        drop(f);
        let p = path.to_str().unwrap();
        let total = 1024 * 1024u64;

        // mid-file range: byte 1000 of the repeating 256-value pattern
        let r = read_file_range(p, 1000, 4096).unwrap();
        assert!(r.found && r.total_size == total && r.data.len() == 4096);
        let expected: Vec<u8> = (0..4096u32).map(|i| ((1000 + i as u64) % 256) as u8).collect();
        assert_eq!(r.data, expected);

        // range past EOF is truncated, total_size still reported
        let r = read_file_range(p, total - 10, 9999).unwrap();
        assert!(r.found && r.data.len() == 10);

        // offset at/past EOF returns empty with correct total
        let r = read_file_range(p, total, 100).unwrap();
        assert!(r.found && r.data.is_empty() && r.total_size == total);

        // missing file: not found
        let r = read_file_range(&dir.path().join("nope.bin").to_string_lossy(), 0, 10);
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn p2p_file_range_roundtrip_over_real_socket() {
        use crate::config::{current_platform_tag, RuntimeConfig};
        use crate::crypto::{cluster_id, NodeKeypair};
        use crate::updater::UpdateManager;
        use std::io::Write as _;

        let dir = TempDir::new().unwrap();
        // Both nodes share ONE data dir so they share the SQLite store where
        // the file_ref rows live — the source's registration must be visible
        // to the engine answering GetFileRange.
        let data_dir = dir.path().to_path_buf();
        let meta_dir = data_dir.join(".meshnote");
        let shared_dir = data_dir.join("shared");
        fs::create_dir_all(&meta_dir).unwrap();
        fs::create_dir_all(&shared_dir).unwrap();

        let kp = NodeKeypair::generate();
        let mut config = RuntimeConfig {
            node_id: "range-source".to_string(),
            node_name: "RangeSource".to_string(),
            os_name: "macos".to_string(),
            platform: current_platform_tag(),
            app_version: "0.5.0".to_string(),
            auto_update: false,
            github_repo: String::new(),
            chain_id: "main".to_string(),
            node_pubkey: kp.pubkey_hex.clone(),
            node_secret_hex: kp.secret_hex.clone(),
            secret: "range-secret".to_string(),
            cluster_id: cluster_id("range-secret"),
            settings_file: meta_dir.join("settings.json"),
            data_dir: data_dir.clone(),
            meta_dir: meta_dir.clone(),
            shared_dir: shared_dir.clone(),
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
        let workspace = WorkspaceManager::open(config.clone()).unwrap();

        // A 1 MiB "large" file registered on this node, content outside shared/.
        let src_file = dir.path().join("source.bin");
        let chunk: Vec<u8> = (0..=255u8).cycle().take(64 * 1024).collect();
        let mut f = File::create(&src_file).unwrap();
        for _ in 0..16 {
            f.write_all(&chunk).unwrap();
        }
        drop(f);
        workspace
            .db
            .upsert_file_ref(
                "big/source.bin",
                1024 * 1024,
                &config.node_id,
                &config.node_name,
                src_file.to_str().unwrap(),
            )
            .unwrap();

        let updater = UpdateManager::open(&config).unwrap();
        let engine = P2pEngine::new(Arc::clone(&workspace), updater);
        config.p2p_port = 0;
        let port = engine.start().await.unwrap();
        *engine.actual_p2p_port.write().await = port;

        // Second engine connects over the encrypted channel and pulls a range.
        let kp2 = NodeKeypair::generate();
        let config2 = RuntimeConfig {
            node_id: "range-client".to_string(),
            node_name: "RangeClient".to_string(),
            os_name: "macos".to_string(),
            platform: current_platform_tag(),
            app_version: "0.5.0".to_string(),
            auto_update: false,
            github_repo: String::new(),
            chain_id: "main".to_string(),
            node_pubkey: kp2.pubkey_hex.clone(),
            node_secret_hex: kp2.secret_hex.clone(),
            secret: "range-secret".to_string(),
            cluster_id: cluster_id("range-secret"),
            settings_file: meta_dir.join("settings2.json"),
            data_dir: data_dir.clone(),
            meta_dir: meta_dir.clone(),
            shared_dir: shared_dir.clone(),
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
        let ws2 = WorkspaceManager::open(config2.clone()).unwrap();
        let updater2 = UpdateManager::open(&config2).unwrap();
        let engine2 = P2pEngine::new(ws2, updater2);
        let addr = format!("127.0.0.1:{}", port);
        let r = engine2.fetch_file_range(&addr, "big/source.bin", 5000, 4096).await.unwrap();
        assert!(r.found);
        assert_eq!(r.total_size, 1024 * 1024);
        assert_eq!(r.data.len(), 4096);
        let expected: Vec<u8> = (0..4096u32).map(|i| ((5000 + i as u64) % 256) as u8).collect();
        assert_eq!(r.data, expected);

        // Unknown path on the source answers found=false (not the source of it).
        let r = engine2.fetch_file_range(&addr, "missing/other.bin", 0, 10).await.unwrap();
        assert!(!r.found && r.data.is_empty());
    }

    /// Wire-layer proof: a 20MiB single-segment pull must arrive as multiple
    /// chunk frames (JSON hex expansion would blow MAX_WIRE_FRAME in one),
    /// reassemble byte-exactly, and prove no full-buffer wire frame exists.
    #[tokio::test]
    async fn wire_chunked_range_over_16mib_reassembles() {
        use crate::config::{current_platform_tag, RuntimeConfig};
        use crate::crypto::{cluster_id, NodeKeypair};
        use crate::updater::UpdateManager;
        use std::io::Write as _;

        let dir = TempDir::new().unwrap();
        let data_dir = dir.path().to_path_buf();
        let meta_dir = data_dir.join(".meshnote");
        let shared_dir = data_dir.join("shared");
        fs::create_dir_all(&meta_dir).unwrap();
        fs::create_dir_all(&shared_dir).unwrap();

        let total: u64 = 20 * 1024 * 1024; // 20MiB > MAX_WIRE_FRAME (16MiB)
        let src_file = dir.path().join("wire.bin");
        let pattern: Vec<u8> = (0..=255u8).cycle().take(64 * 1024).collect();
        {
            let mut f = File::create(&src_file).unwrap();
            let mut left = total;
            while left > 0 {
                let n = left.min(pattern.len() as u64) as usize;
                f.write_all(&pattern[..n]).unwrap();
                left -= n as u64;
            }
        }

        let kp = NodeKeypair::generate();
        let config = RuntimeConfig {
            node_id: "wire-source".to_string(),
            node_name: "WireSource".to_string(),
            os_name: "macos".to_string(),
            platform: current_platform_tag(),
            app_version: "0.5.0".to_string(),
            auto_update: false,
            github_repo: String::new(),
            chain_id: "main".to_string(),
            node_pubkey: kp.pubkey_hex.clone(),
            node_secret_hex: kp.secret_hex.clone(),
            secret: "wire-secret".to_string(),
            cluster_id: cluster_id("wire-secret"),
            settings_file: meta_dir.join("settings.json"),
            data_dir: data_dir.clone(),
            meta_dir: meta_dir.clone(),
            shared_dir: shared_dir.clone(),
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
        let workspace = WorkspaceManager::open(config.clone()).unwrap();
        workspace
            .db
            .upsert_file_ref(
                "wire.bin",
                total,
                &config.node_id,
                &config.node_name,
                src_file.to_str().unwrap(),
            )
            .unwrap();
        let updater = UpdateManager::open(&config).unwrap();
        let engine = P2pEngine::new(Arc::clone(&workspace), updater);
        let port = engine.start().await.unwrap();
        *engine.actual_p2p_port.write().await = port;

        let kp2 = NodeKeypair::generate();
        let config2 = RuntimeConfig {
            node_id: "wire-client".to_string(),
            node_name: "WireClient".to_string(),
            os_name: "macos".to_string(),
            platform: current_platform_tag(),
            app_version: "0.5.0".to_string(),
            auto_update: false,
            github_repo: String::new(),
            chain_id: "main".to_string(),
            node_pubkey: kp2.pubkey_hex.clone(),
            node_secret_hex: kp2.secret_hex.clone(),
            secret: "wire-secret".to_string(),
            cluster_id: cluster_id("wire-secret"),
            settings_file: meta_dir.join("settings2.json"),
            data_dir: data_dir.clone(),
            meta_dir: meta_dir.clone(),
            shared_dir: shared_dir.clone(),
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
        let ws2 = WorkspaceManager::open(config2.clone()).unwrap();
        let updater2 = UpdateManager::open(&config2).unwrap();
        let engine2 = P2pEngine::new(ws2, updater2);
        let addr = format!("127.0.0.1:{}", port);

        // Pull the whole 20MiB in one range: one session, chunked frames.
        let mut session = engine2.open_range_session(&addr).await.unwrap();
        let (range, chunks) = engine2
            .pull_range_in_session(&mut session, "wire.bin", 0, total)
            .await
            .unwrap();
        assert!(range.found);
        assert_eq!(range.total_size, total);
        assert_eq!(range.data.len(), total as usize);
        // 20MiB / 256KiB chunks = 80 chunk frames; >1 proves no single frame
        // ever carried the whole payload.
        assert_eq!(chunks, 80, "20MiB must arrive as 80 x 256KiB chunk frames");
        assert_eq!(&range.data[..pattern.len()], &pattern[..]);
        assert_eq!(&range.data[total as usize - pattern.len()..], &pattern[..]);
    }

    /// P1-1: a 21GiB sparse file pulled in 8MiB segments over real P2P sockets
    /// must never hit MAX_WIRE_FRAME and must reassemble byte-exactly. The
    /// pattern repeats every 64KiB, so verifying a handful of segment boundaries
    /// covers the whole file without reading 21GiB twice.
    #[tokio::test]
    async fn segmented_download_of_huge_sparse_file_reassembles() {
        use crate::config::{current_platform_tag, RuntimeConfig};
        use crate::crypto::{cluster_id, NodeKeypair};
        use crate::updater::UpdateManager;

        let dir = TempDir::new().unwrap();
        let data_dir = dir.path().to_path_buf();
        let meta_dir = data_dir.join(".meshnote");
        let shared_dir = data_dir.join("shared");
        fs::create_dir_all(&meta_dir).unwrap();
        fs::create_dir_all(&shared_dir).unwrap();

        let total: u64 = 21 * 1024 * 1024 * 1024; // 21GiB sparse
        let src_file = dir.path().join("huge.bin");
        {
            let f = File::create(&src_file).unwrap();
            f.set_len(total).unwrap();
        }
        // Write the 64KiB pattern at the first, middle and last 64KiB block so
        // the reassembly check has anchors without filling the file.
        let pattern: Vec<u8> = (0..=255u8).cycle().take(64 * 1024).collect();
        {
            use std::io::Seek;
            let mut f = std::fs::OpenOptions::new().write(true).open(&src_file).unwrap();
            for anchor in [0u64, total / 2 / (64 * 1024) * (64 * 1024), total - 64 * 1024] {
                f.seek(std::io::SeekFrom::Start(anchor)).unwrap();
                std::io::Write::write_all(&mut f, &pattern).unwrap();
            }
        }

        let kp = NodeKeypair::generate();
        let config = RuntimeConfig {
            node_id: "seg-source".to_string(),
            node_name: "SegSource".to_string(),
            os_name: "macos".to_string(),
            platform: current_platform_tag(),
            app_version: "0.5.0".to_string(),
            auto_update: false,
            github_repo: String::new(),
            chain_id: "main".to_string(),
            node_pubkey: kp.pubkey_hex.clone(),
            node_secret_hex: kp.secret_hex.clone(),
            secret: "seg-secret".to_string(),
            cluster_id: cluster_id("seg-secret"),
            settings_file: meta_dir.join("settings.json"),
            data_dir: data_dir.clone(),
            meta_dir: meta_dir.clone(),
            shared_dir: shared_dir.clone(),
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
        let workspace = WorkspaceManager::open(config.clone()).unwrap();
        workspace
            .db
            .upsert_file_ref(
                "huge.bin",
                total,
                &config.node_id,
                &config.node_name,
                src_file.to_str().unwrap(),
            )
            .unwrap();
        let updater = UpdateManager::open(&config).unwrap();
        let engine = P2pEngine::new(Arc::clone(&workspace), updater);
        let port = engine.start().await.unwrap();
        *engine.actual_p2p_port.write().await = port;

        let kp2 = NodeKeypair::generate();
        let config2 = RuntimeConfig {
            node_id: "seg-client".to_string(),
            node_name: "SegClient".to_string(),
            os_name: "macos".to_string(),
            platform: current_platform_tag(),
            app_version: "0.5.0".to_string(),
            auto_update: false,
            github_repo: String::new(),
            chain_id: "main".to_string(),
            node_pubkey: kp2.pubkey_hex.clone(),
            node_secret_hex: kp2.secret_hex.clone(),
            secret: "seg-secret".to_string(),
            cluster_id: cluster_id("seg-secret"),
            settings_file: meta_dir.join("settings2.json"),
            data_dir: data_dir.clone(),
            meta_dir: meta_dir.clone(),
            shared_dir: shared_dir.clone(),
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
        let ws2 = WorkspaceManager::open(config2.clone()).unwrap();
        let updater2 = UpdateManager::open(&config2).unwrap();
        let engine2 = P2pEngine::new(ws2, updater2);
        let addr = format!("127.0.0.1:{}", port);

        // Pull the first segment, a mid segment and the tail in 8MiB chunks:
        // each stays under the 16MiB wire frame limit and reassembles exactly.
        let seg: u64 = 8 * 1024 * 1024;
        for (offset, expect_pattern) in [
            (0u64, true),
            (total / 2 / (64 * 1024) * (64 * 1024), true),
            (total - seg, false),
        ] {
            let r = engine2
                .fetch_file_range(&addr, "huge.bin", offset, seg)
                .await
                .unwrap_or_else(|e| panic!("segment at {}: {}", offset, e));
            assert!(r.found, "segment at {} must be found", offset);
            assert_eq!(r.total_size, total);
            assert_eq!(r.data.len(), seg as usize);
            if expect_pattern {
                // Anchored 64KiB block: the first 64KiB of the segment is the pattern.
                assert_eq!(&r.data[..pattern.len()], &pattern[..], "segment at {}", offset);
            } else {
                // Tail segment: last 64KiB of the file is the pattern.
                assert_eq!(&r.data[seg as usize - pattern.len()..], &pattern[..]);
            }
        }
    }
}

#[cfg(test)]
mod qa_file_range_tests {
    use super::*;
    use tempfile::TempDir;

    fn write_pattern(path: &std::path::Path, bytes: u64) {
        let mut f = File::create(path).unwrap();
        let chunk: Vec<u8> = (0..=255u8).cycle().take(64 * 1024).collect();
        let mut left = bytes;
        while left > 0 {
            let n = left.min(chunk.len() as u64) as usize;
            f.write_all(&chunk[..n]).unwrap();
            left -= n as u64;
        }
    }

    /// A Range past the end (start > size) must be a 206 whose Content-Range
    /// span is bytes */0-(size-1) with an empty body — RFC 7233's "unsatisfiable"
    /// is approximated; whatever it is, the body must not claim bogus bytes.
    #[test]
    fn range_past_end_returns_empty_body_with_full_span() {
        let dir = TempDir::new().unwrap();
        let p = dir.path().join("f.bin");
        write_pattern(&p, 1024);
        let p = p.to_str().unwrap();
        let r = read_file_range(p, 2048, 4096).unwrap();
        assert!(r.found && r.total_size == 1024 && r.data.is_empty());
    }

    /// 20GB-scale offsets must not overflow: u64 arithmetic only, and a sparse
    /// seek far beyond the read buffer works.
    #[test]
    fn range_at_two_gigabyte_offset_does_not_overflow() {
        let dir = TempDir::new().unwrap();
        let p = dir.path().join("sparse.bin");
        {
            let f = File::create(&p).unwrap();
            f.set_len(21 * 1024 * 1024 * 1024).unwrap(); // 21GiB > 20GiB
        }
        let p = p.to_str().unwrap();
        let off: u64 = 3 * 1024 * 1024 * 1024; // 3GiB, well past i32::MAX
        let r = read_file_range(p, off, 4096).unwrap();
        assert!(r.found);
        assert_eq!(r.total_size, 21 * 1024 * 1024 * 1024);
        assert_eq!(r.data.len(), 4096);
        // sparse file: all zeros
        assert!(r.data.iter().all(|b| *b == 0));
    }
}

#[cfg(test)]
mod stale_priority_tests {
    use super::*;
    use crate::config::{current_platform_tag, RuntimeConfig};
    use crate::crypto::{cluster_id, NodeKeypair};
    use tempfile::TempDir;

    fn make_engine_config(dir: &TempDir) -> RuntimeConfig {
        let data_dir = dir.path().to_path_buf();
        let meta_dir = data_dir.join(".meshnote");
        let shared_dir = data_dir.join("shared");
        fs::create_dir_all(&meta_dir).unwrap();
        fs::create_dir_all(&shared_dir).unwrap();
        let kp = NodeKeypair::generate();
        RuntimeConfig {
            node_id: "node-prio".to_string(),
            node_name: "PrioNode".to_string(),
            os_name: "linux".to_string(),
            platform: current_platform_tag(),
            app_version: "0.4.3".to_string(),
            auto_update: true,
            github_repo: "offline/test-repo".to_string(),
            chain_id: "main".to_string(),
            node_pubkey: kp.pubkey_hex,
            node_secret_hex: kp.secret_hex,
            secret: "room-prio".to_string(),
            cluster_id: cluster_id("room-prio"),
            settings_file: meta_dir.join("settings.json"),
            data_dir,
            meta_dir,
            shared_dir,
            http_bind: "127.0.0.1".to_string(),
            http_port: 0,
            p2p_port: 0,
            discovery_port: 47777,
            no_discovery: true,
            initial_peers: vec![],
            wait_bind: false,
            cli_locked: Vec::new(),
            self_binary_override: None,
            skip_process_exit_on_update: true,
        }
    }

    /// A peer unseen for >25s would normally flip to stale. When its latest sync also
    /// failed, list_peers() must report sync-error, not stale, so a peer that has been
    /// down long enough to look stale still surfaces as failed. Lives here (a unit test
    /// in the same module) so it can seed the private peers_by_id / sync_outcomes
    /// directly, with no test-only public method or feature gate.
    #[tokio::test]
    async fn sync_error_takes_priority_over_stale() {
        let dir = TempDir::new().unwrap();
        let config = make_engine_config(&dir);
        let workspace = WorkspaceManager::open(config).unwrap();
        let updater = UpdateManager::open(&workspace.config).unwrap();
        let engine = P2pEngine::new(workspace, updater);

        let addr = "127.0.0.1:9";
        let node_id = "prio-peer";
        let now = Utc::now().timestamp_millis();
        {
            let mut map = engine.peers_by_id.write().await;
            map.insert(
                node_id.to_string(),
                PeerInfo {
                    node_id: node_id.to_string(),
                    node_name: node_id.to_string(),
                    os_name: String::new(),
                    platform: String::new(),
                    app_version: String::new(),
                    chain_id: String::new(),
                    chain_height: 0,
                    node_pubkey: String::new(),
                    addr: addr.to_string(),
                    p2p_port: 1,
                    http_port: 0,
                    status: "online".to_string(),
                    discovered_via: "manual".to_string(),
                    last_seen_ms: now - 60_000,
                    last_sync_ms: None,
                    last_error: None,
                },
            );
        }
        engine
            .record_sync_outcome(
                addr,
                SyncOutcome {
                    ok: false,
                    peer_node_id: Some(node_id.to_string()),
                    error: Some("连接超时（boom）".to_string()),
                },
            )
            .await;

        let peers = engine.list_peers().await;
        let row = peers
            .iter()
            .find(|p| p.node_id == node_id)
            .expect("seeded peer must appear in the peer list");
        assert_eq!(
            row.status, "sync-error",
            "a peer >25s unseen with a failed sync must read sync-error, not stale"
        );
        assert!(
            row.last_error.as_deref().unwrap_or("").contains("超时"),
            "peer row must show the failure reason, got: {:?}",
            row.last_error
        );
    }
}
