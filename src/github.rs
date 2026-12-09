use crate::db::SqliteStore;
use crate::updater::{SemVer, UpdateArtifactInfo, UpdateManager};
use anyhow::{anyhow, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::RwLock;

const CACHE_TTL_MS: i64 = 5 * 60 * 1000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GithubAssetInfo {
    pub name: String,
    pub platform: Option<String>,
    pub size: u64,
    pub download_count: u64,
    pub download_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GithubReleaseInfo {
    pub tag_name: String,
    pub version: String,
    pub name: String,
    pub body: String,
    pub prerelease: bool,
    pub published_at: String,
    pub html_url: String,
    pub assets: Vec<GithubAssetInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GithubReleasesSnapshot {
    pub repo: String,
    pub fetched_at_ms: i64,
    pub releases: Vec<GithubReleaseInfo>,
    pub error: Option<String>,
}

#[derive(Deserialize)]
struct RawGhAsset {
    name: String,
    size: u64,
    download_count: u64,
    browser_download_url: String,
}

#[derive(Deserialize)]
struct RawGhRelease {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    prerelease: bool,
    draft: bool,
    #[serde(default)]
    published_at: Option<String>,
    html_url: String,
    #[serde(default)]
    assets: Vec<RawGhAsset>,
}

pub struct GithubReleaseService {
    pub repo: String,
    db: Arc<SqliteStore>,
    app_version: String,
    snapshot: RwLock<Option<GithubReleasesSnapshot>>,
}

impl GithubReleaseService {
    pub fn open(
        db: Arc<SqliteStore>,
        meta_dir: &Path,
        repo: String,
        app_version: String,
    ) -> Arc<Self> {
        let initial = db
            .get_kv("github_releases")
            .and_then(|s| serde_json::from_str::<GithubReleasesSnapshot>(&s).ok())
            .or_else(|| {
                let legacy = meta_dir.join("github_releases.json");
                fs::read(legacy)
                    .ok()
                    .and_then(|b| serde_json::from_slice::<GithubReleasesSnapshot>(&b).ok())
            });

        Arc::new(Self {
            repo,
            db,
            app_version,
            snapshot: RwLock::new(initial),
        })
    }

    pub async fn get_releases(&self, force_refresh: bool) -> GithubReleasesSnapshot {
        let now = Utc::now().timestamp_millis();
        if !force_refresh {
            if let Some(ref snap) = *self.snapshot.read().await {
                if snap.repo == self.repo
                    && snap.error.is_none()
                    && (now - snap.fetched_at_ms) < CACHE_TTL_MS
                {
                    return snap.clone();
                }
            }
        }

        match self.fetch_from_github().await {
            Ok(releases) => {
                let snap = GithubReleasesSnapshot {
                    repo: self.repo.clone(),
                    fetched_at_ms: now,
                    releases,
                    error: None,
                };
                if let Ok(json_str) = serde_json::to_string(&snap) {
                    let _ = self.db.set_kv("github_releases", &json_str);
                }
                *self.snapshot.write().await = Some(snap.clone());
                snap
            }
            Err(err) => {
                let cached = self.snapshot.read().await.clone();
                match cached {
                    Some(mut snap) => {
                        snap.error = Some(format!("Using cached GitHub releases ({})", err));
                        snap
                    }
                    None => GithubReleasesSnapshot {
                        repo: self.repo.clone(),
                        fetched_at_ms: now,
                        releases: Vec::new(),
                        error: Some(err.to_string()),
                    },
                }
            }
        }
    }

    async fn fetch_from_github(&self) -> Result<Vec<GithubReleaseInfo>> {
        if !is_valid_repo_slug(&self.repo) {
            return Err(anyhow!("invalid GitHub repo '{}'", self.repo));
        }
        let url = format!(
            "https://api.github.com/repos/{}/releases?per_page=15",
            self.repo
        );
        let resp = github_get_with_fallback(&url, &self.app_version, true).await?;

        if !resp.status().is_success() {
            return Err(anyhow!("GitHub API HTTP {}", resp.status()));
        }

        let raw: Vec<RawGhRelease> = resp.json().await?;
        let mut out = Vec::new();
        for r in raw {
            if r.draft {
                continue;
            }
            let version = r
                .tag_name
                .trim()
                .strip_prefix('v')
                .unwrap_or(r.tag_name.trim())
                .to_string();
            let assets = r
                .assets
                .into_iter()
                .map(|a| {
                    let platform = infer_platform_from_asset_name(&a.name);
                    GithubAssetInfo {
                        name: a.name,
                        platform,
                        size: a.size,
                        download_count: a.download_count,
                        download_url: a.browser_download_url,
                    }
                })
                .collect();

            out.push(GithubReleaseInfo {
                tag_name: r.tag_name.clone(),
                version,
                name: r.name.filter(|s| !s.is_empty()).unwrap_or(r.tag_name),
                body: r.body.unwrap_or_default(),
                prerelease: r.prerelease,
                published_at: r.published_at.unwrap_or_default(),
                html_url: r.html_url,
                assets,
            });
        }
        Ok(out)
    }

    pub async fn find_best_asset_for_platform(
        &self,
        platform: &str,
    ) -> Option<(String, GithubAssetInfo)> {
        let snap = self.get_releases(false).await;
        let mut best: Option<(SemVer, String, GithubAssetInfo)> = None;

        for rel in snap.releases {
            let Ok(ver) = SemVer::parse(&rel.version) else {
                continue;
            };
            for asset in rel.assets {
                if asset.platform.as_deref() == Some(platform) {
                    if best
                        .as_ref()
                        .map(|(b_ver, _, _)| &ver > b_ver)
                        .unwrap_or(true)
                    {
                        best = Some((ver.clone(), rel.version.clone(), asset));
                    }
                }
            }
        }
        best.map(|(_, ver, asset)| (ver, asset))
    }

    pub async fn cache_asset_to_updater(
        &self,
        updater: &UpdateManager,
        version: &str,
        platform: &str,
        download_url: &str,
    ) -> Result<UpdateArtifactInfo> {
        if !is_allowed_github_download_url(&self.repo, download_url) {
            return Err(anyhow!(
                "URL is not an allowed GitHub release asset for {}",
                self.repo
            ));
        }

        let resp = github_get_with_fallback(download_url, &self.app_version, false).await?;

        if !resp.status().is_success() {
            return Err(anyhow!("GitHub asset download failed: HTTP {}", resp.status()));
        }

        let bytes = resp.bytes().await?;
        updater
            .register_uploaded_artifact(version, platform, &bytes)
            .await
    }
}

async fn github_get_with_fallback(
    url: &str,
    app_version: &str,
    is_api: bool,
) -> Result<reqwest::Response> {
    let timeout = if is_api { 12 } else { 120 };
    let mut last_err = None;
    for use_no_proxy in [false, true, true] {
        let mut builder = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(timeout));
        if use_no_proxy {
            builder = builder.no_proxy();
        }
        let client = builder.build()?;
        let mut req = client
            .get(url)
            .header(reqwest::header::USER_AGENT, format!("meshnote/{}", app_version));
        if is_api {
            req = req.header(reqwest::header::ACCEPT, "application/vnd.github+json");
        }
        match req.send().await {
            Ok(r) => return Ok(r),
            Err(e) => {
                last_err = Some(e);
            }
        }
    }
    Err(last_err
        .map(anyhow::Error::from)
        .unwrap_or_else(|| anyhow!("GitHub request failed")))
}

pub fn infer_platform_from_asset_name(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    for plat in [
        "windows-x86_64",
        "windows-aarch64",
        "macos-aarch64",
        "macos-x86_64",
        "linux-x86_64",
        "linux-aarch64",
    ] {
        if lower.contains(plat) {
            return Some(plat.to_string());
        }
    }
    None
}

pub fn is_valid_repo_slug(repo: &str) -> bool {
    let parts: Vec<&str> = repo.split('/').collect();
    if parts.len() != 2 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    })
}

pub fn is_allowed_github_download_url(repo: &str, url: &str) -> bool {
    let prefix_release = format!("https://github.com/{}/releases/download/", repo);
    url.starts_with(&prefix_release)
        || url.starts_with("https://objects.githubusercontent.com/")
        || url.starts_with("https://release-assets.githubusercontent.com/")
}
