use crate::config::RuntimeConfig;
use crate::crypto::sha256_hex;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Vec<String>,
}

impl SemVer {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
        let without_build = trimmed.split('+').next().unwrap_or(trimmed);
        let (core, pre_str) = match without_build.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (without_build, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 {
            return Err(anyhow!("invalid SemVer '{}': expected MAJOR.MINOR.PATCH", raw));
        }
        let major = parts[0]
            .parse::<u64>()
            .with_context(|| format!("invalid major version in '{}'", raw))?;
        let minor = parts[1]
            .parse::<u64>()
            .with_context(|| format!("invalid minor version in '{}'", raw))?;
        let patch = parts[2]
            .parse::<u64>()
            .with_context(|| format!("invalid patch version in '{}'", raw))?;

        let pre = match pre_str {
            Some(p) if !p.is_empty() => p.split('.').map(|s| s.to_string()).collect(),
            Some(_) => return Err(anyhow!("empty prerelease tag in '{}'", raw)),
            None => Vec::new(),
        };

        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => {
                    for (a, b) in self.pre.iter().zip(other.pre.iter()) {
                        let ord = match (a.parse::<u64>(), b.parse::<u64>()) {
                            (Ok(na), Ok(nb)) => na.cmp(&nb),
                            (Ok(_), Err(_)) => Ordering::Less,
                            (Err(_), Ok(_)) => Ordering::Greater,
                            (Err(_), Err(_)) => a.cmp(b),
                        };
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                    self.pre.len().cmp(&other.pre.len())
                }
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub fn is_higher_version(candidate: &str, current: &str) -> bool {
    match (SemVer::parse(candidate), SemVer::parse(current)) {
        (Ok(cand), Ok(cur)) => cand > cur,
        _ => false,
    }
}

pub fn is_valid_platform(platform: &str) -> bool {
    let valid_prefix = platform.starts_with("windows-")
        || platform.starts_with("macos-")
        || platform.starts_with("linux-");
    valid_prefix
        && !platform.is_empty()
        && platform
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn verify_executable_magic(platform: &str, head: &[u8], total_size: u64) -> bool {
    if total_size < 64 || head.len() < 4 {
        return false;
    }
    if platform.starts_with("windows-") {
        head.starts_with(b"MZ")
    } else if platform.starts_with("linux-") {
        head.starts_with(b"\x7fELF")
    } else if platform.starts_with("macos-") {
        let b0 = [head[0], head[1], head[2], head[3]];
        matches!(
            b0,
            [0xFE, 0xED, 0xFA, 0xCE]
                | [0xFE, 0xED, 0xFA, 0xCF]
                | [0xCE, 0xFA, 0xED, 0xFE]
                | [0xCF, 0xFA, 0xED, 0xFE]
                | [0xCA, 0xFE, 0xBA, 0xBE]
                | [0xBE, 0xBA, 0xFE, 0xCA]
        )
    } else {
        true
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateArtifactInfo {
    pub version: String,
    pub platform: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct UpdateArtifact {
    pub info: UpdateArtifactInfo,
    pub path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateStatusView {
    pub current_version: String,
    pub platform: String,
    pub auto_update_enabled: bool,
    pub state: String,
    pub latest_seen_version: Option<String>,
    pub latest_seen_peer: Option<String>,
    pub last_error: Option<String>,
    pub updated_to_version: Option<String>,
    pub available_artifacts: Vec<UpdateArtifactInfo>,
}

struct UpdateStateInner {
    artifacts: HashMap<(String, String), UpdateArtifact>,
    status: UpdateStatusView,
    update_in_progress: bool,
}

pub struct UpdateManager {
    pub config: RuntimeConfig,
    updates_dir: PathBuf,
    staging_dir: PathBuf,
    inner: RwLock<UpdateStateInner>,
}

impl UpdateManager {
    pub fn open(config: &RuntimeConfig) -> Result<Arc<Self>> {
        cleanup_old_executables(config);

        let updates_dir = config.meta_dir.join("updates");
        let staging_dir = config.meta_dir.join("staging");
        fs::create_dir_all(&updates_dir)?;
        fs::create_dir_all(&staging_dir)?;

        let initial_status = UpdateStatusView {
            current_version: config.app_version.clone(),
            platform: config.platform.clone(),
            auto_update_enabled: config.auto_update,
            state: "up_to_date".to_string(),
            latest_seen_version: None,
            latest_seen_peer: None,
            last_error: None,
            updated_to_version: None,
            available_artifacts: Vec::new(),
        };

        let mgr = Arc::new(Self {
            config: config.clone(),
            updates_dir,
            staging_dir,
            inner: RwLock::new(UpdateStateInner {
                artifacts: HashMap::new(),
                status: initial_status,
                update_in_progress: false,
            }),
        });

        mgr.refresh_index_sync()?;
        Ok(mgr)
    }

    pub fn refresh_index_sync(&self) -> Result<()> {
        let mut found: HashMap<(String, String), UpdateArtifact> = HashMap::new();

        // 1. Scan <meta_dir>/updates/<version>/<platform>/*
        self.scan_updates_tree(&self.updates_dir, &mut found);
        // 2. Also scan optional user-friendly <data_dir>/updates/<version>/<platform>/*
        let user_updates = self.config.data_dir.join("updates");
        if user_updates.is_dir() {
            self.scan_updates_tree(&user_updates, &mut found);
        }

        // 3. Index our own running binary under (app_version, platform)
        if let Some(exe_path) = self.target_executable_path() {
            if exe_path.is_file() {
                if let Ok((sha256, size)) = hash_file_streaming_and_size(&exe_path) {
                    let info = UpdateArtifactInfo {
                        version: self.config.app_version.clone(),
                        platform: self.config.platform.clone(),
                        sha256,
                        size,
                    };
                    found.insert(
                        (info.version.clone(), info.platform.clone()),
                        UpdateArtifact {
                            info,
                            path: exe_path,
                        },
                    );
                }
            }
        }

        if let Ok(mut guard) = self.inner.try_write() {
            guard.artifacts = found;
            guard.status.available_artifacts = sorted_artifact_infos(&guard.artifacts);
        }
        Ok(())
    }

    fn scan_updates_tree(
        &self,
        root: &Path,
        out: &mut HashMap<(String, String), UpdateArtifact>,
    ) {
        let Ok(ver_dirs) = fs::read_dir(root) else {
            return;
        };
        for ver_entry in ver_dirs.flatten() {
            let ver_path = ver_entry.path();
            if !ver_path.is_dir() {
                continue;
            }
            let Some(ver_name) = ver_path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if SemVer::parse(ver_name).is_err() {
                continue;
            }
            let Ok(plat_dirs) = fs::read_dir(&ver_path) else {
                continue;
            };
            for plat_entry in plat_dirs.flatten() {
                let plat_path = plat_entry.path();
                if !plat_path.is_dir() {
                    continue;
                }
                let Some(plat_name) = plat_path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if !is_valid_platform(plat_name) {
                    continue;
                }
                let Ok(files) = fs::read_dir(&plat_path) else {
                    continue;
                };
                for f_entry in files.flatten() {
                    let f_path = f_entry.path();
                    if !f_path.is_file() {
                        continue;
                    }
                    if f_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .map(|n| n.ends_with(".tmp"))
                        .unwrap_or(false)
                    {
                        continue;
                    }
                    if let Ok((sha256, size)) = hash_file_streaming_and_size(&f_path) {
                        if verify_file_magic(plat_name, &f_path, size) {
                            let info = UpdateArtifactInfo {
                                version: ver_name.to_string(),
                                platform: plat_name.to_string(),
                                sha256,
                                size,
                            };
                            out.insert(
                                (info.version.clone(), info.platform.clone()),
                                UpdateArtifact {
                                    info,
                                    path: f_path,
                                },
                            );
                            break;
                        }
                    }
                }
            }
        }
    }

    pub fn target_executable_path(&self) -> Option<PathBuf> {
        if let Some(ref custom) = self.config.self_binary_override {
            return Some(custom.clone());
        }
        std::env::current_exe().ok()
    }

    pub async fn status(&self) -> UpdateStatusView {
        self.inner.read().await.status.clone()
    }

    pub async fn list_artifacts(&self) -> Vec<UpdateArtifactInfo> {
        let guard = self.inner.read().await;
        sorted_artifact_infos(&guard.artifacts)
    }

    pub async fn get_artifact(&self, version: &str, platform: &str) -> Option<UpdateArtifact> {
        self.inner
            .read()
            .await
            .artifacts
            .get(&(version.to_string(), platform.to_string()))
            .cloned()
    }

    pub async fn best_artifact_for_platform(&self, platform: &str) -> Option<UpdateArtifactInfo> {
        let guard = self.inner.read().await;
        let mut best: Option<(SemVer, UpdateArtifactInfo)> = None;
        for ((ver, plat), art) in &guard.artifacts {
            if plat != platform {
                continue;
            }
            if let Ok(parsed) = SemVer::parse(ver) {
                if best
                    .as_ref()
                    .map(|(b_ver, _)| &parsed > b_ver)
                    .unwrap_or(true)
                {
                    best = Some((parsed, art.info.clone()));
                }
            }
        }
        best.map(|(_, info)| info)
    }

    pub async fn register_uploaded_artifact(
        &self,
        version: &str,
        platform: &str,
        bytes: &[u8],
    ) -> Result<UpdateArtifactInfo> {
        let parsed = SemVer::parse(version)?;
        let clean_ver = if parsed.pre.is_empty() {
            format!("{}.{}.{}", parsed.major, parsed.minor, parsed.patch)
        } else {
            format!(
                "{}.{}.{}-{}",
                parsed.major,
                parsed.minor,
                parsed.patch,
                parsed.pre.join(".")
            )
        };
        if !is_valid_platform(platform) {
            return Err(anyhow!("invalid platform identifier: {}", platform));
        }
        if !verify_executable_magic(platform, bytes, bytes.len() as u64) {
            return Err(anyhow!(
                "uploaded file does not match executable binary format for {}",
                platform
            ));
        }

        let bin_name = if platform.starts_with("windows-") {
            "meshnote.exe"
        } else {
            "meshnote"
        };
        let target_dir = self.updates_dir.join(&clean_ver).join(platform);
        fs::create_dir_all(&target_dir)?;
        let target_path = target_dir.join(bin_name);
        let tmp_path = target_dir.join(format!("{}.{}.tmp", bin_name, Uuid::new_v4()));
        {
            let mut f = File::create(&tmp_path)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        if target_path.exists() {
            let _ = fs::remove_file(&target_path);
        }
        fs::rename(&tmp_path, &target_path)?;

        let info = UpdateArtifactInfo {
            version: clean_ver.clone(),
            platform: platform.to_string(),
            sha256: sha256_hex(bytes),
            size: bytes.len() as u64,
        };

        let mut guard = self.inner.write().await;
        guard.artifacts.insert(
            (clean_ver, platform.to_string()),
            UpdateArtifact {
                info: info.clone(),
                path: target_path,
            },
        );
        guard.status.available_artifacts = sorted_artifact_infos(&guard.artifacts);
        Ok(info)
    }

    pub async fn try_begin_update(&self, peer_name: &str, peer_version: &str) -> bool {
        let mut guard = self.inner.write().await;
        if is_higher_version(peer_version, &self.config.app_version) {
            let should_record = guard
                .status
                .latest_seen_version
                .as_deref()
                .map(|cur| is_higher_version(peer_version, cur))
                .unwrap_or(true);
            if should_record {
                guard.status.latest_seen_version = Some(peer_version.to_string());
                guard.status.latest_seen_peer = Some(peer_name.to_string());
            }
        } else {
            return false;
        }

        if !self.config.auto_update || guard.update_in_progress {
            return false;
        }
        guard.update_in_progress = true;
        guard.status.state = "downloading".to_string();
        guard.status.last_error = None;
        true
    }

    pub async fn mark_waiting_platform(&self, peer_name: &str, version: &str) {
        let mut guard = self.inner.write().await;
        guard.update_in_progress = false;
        guard.status.state = "waiting_platform_binary".to_string();
        guard.status.latest_seen_version = Some(version.to_string());
        guard.status.latest_seen_peer = Some(peer_name.to_string());
    }

    pub async fn mark_update_error(&self, err: String) {
        let mut guard = self.inner.write().await;
        guard.update_in_progress = false;
        guard.status.state = "error".to_string();
        guard.status.last_error = Some(err);
    }

    pub fn new_staging_path(&self, version: &str) -> PathBuf {
        let ext = if self.config.platform.starts_with("windows-") {
            ".exe"
        } else {
            ""
        };
        self.staging_dir
            .join(format!("meshnote-{}-{}{}", version, Uuid::new_v4(), ext))
    }

    pub async fn apply_staged_update_and_restart(
        &self,
        staged_path: &Path,
        expected_sha256: &str,
        new_version: &str,
    ) -> Result<()> {
        let (actual_sha, size) = hash_file_streaming_and_size(staged_path)?;
        if actual_sha != expected_sha256 {
            let _ = fs::remove_file(staged_path);
            return Err(anyhow!(
                "update SHA-256 mismatch: expected {}, got {}",
                expected_sha256,
                actual_sha
            ));
        }
        if !verify_file_magic(&self.config.platform, staged_path, size) {
            let _ = fs::remove_file(staged_path);
            return Err(anyhow!(
                "staged update binary failed format check for {}",
                self.config.platform
            ));
        }

        {
            let mut guard = self.inner.write().await;
            guard.status.state = "applying".to_string();
        }

        let target_exe = self
            .target_executable_path()
            .ok_or_else(|| anyhow!("cannot resolve current executable path"))?;

        // Also cache a copy of the downloaded binary inside updates/<new_version>/<platform>/
        // so after restart this node immediately serves it to other lagging peers!
        let cache_dir = self
            .updates_dir
            .join(new_version)
            .join(&self.config.platform);
        let _ = fs::create_dir_all(&cache_dir);
        let bin_name = if self.config.platform.starts_with("windows-") {
            "meshnote.exe"
        } else {
            "meshnote"
        };
        let _ = fs::copy(staged_path, cache_dir.join(bin_name));

        replace_executable(&target_exe, staged_path)?;

        {
            let mut guard = self.inner.write().await;
            guard.status.state = "restarting".to_string();
            guard.status.updated_to_version = Some(new_version.to_string());
            guard.update_in_progress = false;
        }

        tracing::info!(
            "Successfully applied self-update {} -> {} ({})",
            self.config.app_version,
            new_version,
            target_exe.display()
        );

        if !self.config.skip_process_exit_on_update {
            let args: Vec<std::ffi::OsString> = std::env::args_os()
                .skip(1)
                .filter(|a| a.to_string_lossy() != "--wait-bind")
                .collect();

            let mut cmd = std::process::Command::new(&target_exe);
            cmd.args(&args);
            cmd.arg("--wait-bind");
            cmd.spawn()
                .with_context(|| format!("failed spawning updated binary {}", target_exe.display()))?;

            tokio::spawn(async {
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                std::process::exit(0);
            });
        }

        Ok(())
    }
}

fn replace_executable(target_exe: &Path, staged_path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(staged_path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(staged_path, perms)?;
    }

    let is_windows_exe = cfg!(windows)
        || target_exe
            .extension()
            .and_then(|s| s.to_str())
            .map(|e| e.eq_ignore_ascii_case("exe"))
            .unwrap_or(false);

    if is_windows_exe && target_exe.exists() {
        let backup = PathBuf::from(format!("{}.old", target_exe.display()));
        if backup.exists() {
            let _ = fs::remove_file(&backup);
        }
        fs::rename(target_exe, &backup)
            .with_context(|| format!("failed renaming running exe {} to .old", target_exe.display()))?;
    }

    if let Some(parent) = target_exe.parent() {
        fs::create_dir_all(parent)?;
    }

    if fs::rename(staged_path, target_exe).is_err() {
        // Fallback across filesystems / drives
        fs::copy(staged_path, target_exe)?;
        let _ = fs::remove_file(staged_path);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(target_exe)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(target_exe, perms)?;
    }

    Ok(())
}

fn cleanup_old_executables(config: &RuntimeConfig) {
    let exe = config
        .self_binary_override
        .clone()
        .or_else(|| std::env::current_exe().ok());
    if let Some(path) = exe {
        let backup = PathBuf::from(format!("{}.old", path.display()));
        if backup.exists() {
            let _ = fs::remove_file(backup);
        }
    }
}

fn verify_file_magic(platform: &str, path: &Path, size: u64) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut head = [0u8; 16];
    let Ok(n) = f.read(&mut head) else {
        return false;
    };
    verify_executable_magic(platform, &head[..n], size)
}

fn hash_file_streaming_and_size(path: &Path) -> Result<(String, u64)> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), total))
}

fn sorted_artifact_infos(
    map: &HashMap<(String, String), UpdateArtifact>,
) -> Vec<UpdateArtifactInfo> {
    let mut list: Vec<UpdateArtifactInfo> = map.values().map(|a| a.info.clone()).collect();
    list.sort_by(|a, b| {
        let va = SemVer::parse(&a.version).ok();
        let vb = SemVer::parse(&b.version).ok();
        vb.cmp(&va).then_with(|| a.platform.cmp(&b.platform))
    });
    list
}
