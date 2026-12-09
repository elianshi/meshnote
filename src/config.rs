use clap::Parser;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Parser, Debug, Clone)]
#[command(
    name = "meshnote",
    version = APP_VERSION,
    about = "Cross-platform LAN P2P shared files & memos with immutable DAG change nodes and LAN auto-update"
)]
pub struct CliArgs {
    /// Display name for this device (defaults to hostname)
    #[arg(long, env = "MESHNOTE_NAME")]
    pub name: Option<String>,

    /// Shared room secret / pairing passphrase for LAN cluster authentication & encryption
    #[arg(long, default_value = "meshnote-lan-default", env = "MESHNOTE_SECRET")]
    pub secret: String,

    /// Override reported application SemVer (defaults to compiled Cargo version)
    #[arg(long, env = "MESHNOTE_VERSION")]
    pub app_version: Option<String>,

    /// Disable automatic LAN self-update when a higher-version peer is detected
    #[arg(long, default_value_t = false, env = "MESHNOTE_NO_AUTO_UPDATE")]
    pub no_auto_update: bool,

    /// Upstream GitHub repository for release history and cross-platform binary downloads
    #[arg(long, default_value = "elianshi/meshnote", env = "MESHNOTE_GITHUB_REPO")]
    pub github_repo: String,

    /// Default sync chain identifier (one complete chain linking memos & shared files)
    #[arg(long, default_value = "main", env = "MESHNOTE_CHAIN")]
    pub chain: String,

    /// Data directory for DAG metadata, blobs, and shared files
    #[arg(long, env = "MESHNOTE_DATA_DIR")]
    pub data_dir: Option<PathBuf>,

    /// Optional custom path for the synced shared files folder (defaults to <data_dir>/shared)
    #[arg(long, env = "MESHNOTE_SHARED_DIR")]
    pub shared_dir: Option<PathBuf>,

    /// HTTP/Web UI bind address (0.0.0.0 allows direct LAN access)
    #[arg(long, default_value = "0.0.0.0", env = "MESHNOTE_HTTP_BIND")]
    pub http_bind: String,

    /// HTTP/Web UI port
    #[arg(long, default_value_t = 8765, env = "MESHNOTE_HTTP_PORT")]
    pub http_port: u16,

    /// P2P TCP listen port (0 = OS-assigned)
    #[arg(long, default_value_t = 47778, env = "MESHNOTE_P2P_PORT")]
    pub p2p_port: u16,

    /// LAN UDP discovery port
    #[arg(long, default_value_t = 47777, env = "MESHNOTE_DISCOVERY_PORT")]
    pub discovery_port: u16,

    /// Disable UDP LAN auto-discovery (use explicit --peer instead)
    #[arg(long, default_value_t = false)]
    pub no_discovery: bool,

    /// Explicit peer addresses to connect to (e.g. --peer 192.168.1.25:47778)
    #[arg(long = "peer")]
    pub peers: Vec<String>,

    /// Internal flag used after self-update restart to wait briefly for old process port release
    #[arg(long, default_value_t = false, hide = true)]
    pub wait_bind: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeConfig {
    pub node_id: String,
    pub node_name: String,
    pub os_name: String,
    pub platform: String,
    pub app_version: String,
    pub auto_update: bool,
    pub github_repo: String,
    pub chain_id: String,
    pub node_pubkey: String,
    #[serde(skip)]
    pub node_secret_hex: String,
    pub secret: String,
    pub cluster_id: String,
    pub data_dir: PathBuf,
    pub meta_dir: PathBuf,
    pub shared_dir: PathBuf,
    pub http_bind: String,
    pub http_port: u16,
    pub p2p_port: u16,
    pub discovery_port: u16,
    pub no_discovery: bool,
    pub initial_peers: Vec<String>,
    pub wait_bind: bool,
    #[serde(skip)]
    pub self_binary_override: Option<PathBuf>,
    #[serde(skip)]
    pub skip_process_exit_on_update: bool,
}

pub fn current_os_tag() -> String {
    if cfg!(target_os = "windows") {
        "windows".to_string()
    } else if cfg!(target_os = "macos") {
        "macos".to_string()
    } else if cfg!(target_os = "linux") {
        "linux".to_string()
    } else {
        std::env::consts::OS.to_string()
    }
}

pub fn current_platform_tag() -> String {
    format!("{}-{}", current_os_tag(), std::env::consts::ARCH)
}

pub fn default_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("mesh-{}", current_os_tag()))
}

pub fn default_data_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        PathBuf::from(home).join(".meshnote-workspace")
    } else {
        PathBuf::from(".meshnote-workspace")
    }
}

pub fn detect_lan_ipv4s() -> Vec<String> {
    let mut ips = Vec::new();
    if let Ok(ifaces) = local_ip_address::list_afinet_netifas() {
        for (name, ip) in ifaces {
            if let std::net::IpAddr::V4(v4) = ip {
                let octets = v4.octets();
                let is_tun_bench = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19);
                let is_veth = name.to_ascii_lowercase().contains("vethernet")
                    || name.to_ascii_lowercase().contains("wsl");
                if !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified() && !is_tun_bench && !is_veth {
                    let s = v4.to_string();
                    if !ips.contains(&s) {
                        ips.push(s);
                    }
                }
            }
        }
    }
    // Prioritize RFC1918 private LAN IPv4s (192.168.x.x, 10.x.x.x, 172.16-31.x.x)
    ips.sort_by_key(|ip| {
        if ip.starts_with("192.168.") {
            0
        } else if ip.starts_with("10.") {
            1
        } else if ip.starts_with("172.") {
            2
        } else {
            3
        }
    });
    ips
}

pub fn load_or_create_node_identity(meta_dir: &Path) -> anyhow::Result<(String, crate::crypto::NodeKeypair)> {
    fs::create_dir_all(meta_dir)?;
    let db = crate::db::SqliteStore::open(meta_dir)?;
    let id = if let Some(existing) = db.get_kv("node_id") {
        let trimmed = existing.trim();
        if !trimmed.is_empty() {
            trimmed.to_string()
        } else {
            Uuid::new_v4().to_string()
        }
    } else {
        let legacy_path = meta_dir.join("node_id");
        let val = if legacy_path.exists() {
            let content = fs::read_to_string(&legacy_path)?;
            let trimmed = content.trim();
            if !trimmed.is_empty() {
                trimmed.to_string()
            } else {
                Uuid::new_v4().to_string()
            }
        } else {
            Uuid::new_v4().to_string()
        };
        db.set_kv("node_id", &val)?;
        val
    };

    let keypair = if let Some(sec_hex) = db.get_kv("ed25519_secret_hex") {
        crate::crypto::NodeKeypair::from_secret_hex(&sec_hex)
            .unwrap_or_else(|_| crate::crypto::NodeKeypair::generate())
    } else {
        let kp = crate::crypto::NodeKeypair::generate();
        db.set_kv("ed25519_secret_hex", &kp.secret_hex)?;
        db.set_kv("ed25519_pubkey_hex", &kp.pubkey_hex)?;
        kp
    };
    if db.get_kv("ed25519_pubkey_hex").as_deref() != Some(keypair.pubkey_hex.as_str()) {
        db.set_kv("ed25519_pubkey_hex", &keypair.pubkey_hex)?;
    }

    Ok((id, keypair))
}

impl RuntimeConfig {
    pub fn from_cli(args: CliArgs) -> anyhow::Result<Self> {
        let data_dir = args.data_dir.unwrap_or_else(default_data_dir);
        let meta_dir = data_dir.join(".meshnote");
        let shared_dir = args.shared_dir.unwrap_or_else(|| data_dir.join("shared"));
        fs::create_dir_all(&meta_dir)?;
        fs::create_dir_all(&shared_dir)?;

        let (node_id, keypair) = load_or_create_node_identity(&meta_dir)?;
        let chain_id = args.chain.trim().to_string();
        let chain_id = if chain_id.is_empty() {
            "main".to_string()
        } else {
            chain_id
        };
        let node_name = args
            .name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(default_hostname);
        let os_name = current_os_tag();
        let platform = current_platform_tag();
        let app_version = args
            .app_version
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| APP_VERSION.to_string());
        let cluster_id = crate::crypto::cluster_id(&args.secret);

        Ok(Self {
            node_id,
            node_name,
            os_name,
            platform,
            app_version,
            auto_update: !args.no_auto_update,
            github_repo: args.github_repo,
            chain_id,
            node_pubkey: keypair.pubkey_hex,
            node_secret_hex: keypair.secret_hex,
            secret: args.secret,
            cluster_id,
            data_dir,
            meta_dir,
            shared_dir,
            http_bind: args.http_bind,
            http_port: args.http_port,
            p2p_port: args.p2p_port,
            discovery_port: args.discovery_port,
            no_discovery: args.no_discovery,
            initial_peers: args.peers,
            wait_bind: args.wait_bind,
            self_binary_override: None,
            skip_process_exit_on_update: false,
        })
    }
}
