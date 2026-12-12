use crate::chain::{BlockView, ChainBlock, ChainOverview, ChainStore};
use crate::config::RuntimeConfig;
use crate::crypto::{sha256_hex, NodeKeypair};
use crate::dag::{
    safe_memo_filename, AuthorInfo, ChangeAction, ChangeNode, DagStore, DiffResult, FileView,
    ItemDagView, ItemKind, MemoPayload, MemoView,
};
use crate::db::SqliteStore;
use anyhow::{anyhow, Result};
use notify::{Config as NotifyConfig, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, RwLock};
use uuid::Uuid;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkspaceEvent {
    WorkspaceUpdated {
        reason: String,
        item_key: Option<String>,
        conflicted: bool,
    },
    PeersUpdated,
    SyncCompleted {
        peer_name: String,
        new_nodes: usize,
    },
    /// One or more peers failed their last sync; surfaced to the UI so failures are
    /// visible instead of log-only.
    SyncFailed {
        failures: Vec<(String, String)>,
    },
    UpdateStatusChanged {
        state: String,
        version: Option<String>,
    },
}

pub struct WorkspaceManager {
    pub config: RuntimeConfig,
    pub author: AuthorInfo,
    pub keypair: NodeKeypair,
    pub dag: Arc<RwLock<DagStore>>,
    pub chain: Arc<RwLock<ChainStore>>,
    pub db: Arc<SqliteStore>,
    pub events_tx: broadcast::Sender<WorkspaceEvent>,
    /// Trigger channel to wake the P2P sync engine immediately after local block seals
    pub local_commit_tx: broadcast::Sender<String>,
    echo_guard: Arc<Mutex<HashMap<String, (Option<String>, Instant)>>>,
}

impl WorkspaceManager {
    pub fn open(config: RuntimeConfig) -> Result<Arc<Self>> {
        let dag = DagStore::open(&config.meta_dir)?;
        let db = Arc::clone(dag.db());

        // Migrate legacy materialized.json if present
        let legacy_mat = config.meta_dir.join("materialized.json");
        if legacy_mat.is_file() && db.load_materialized().is_empty() {
            if let Ok(raw) = fs::read(&legacy_mat) {
                if let Ok(set) = serde_json::from_slice::<HashSet<String>>(&raw) {
                    let _ = db.replace_materialized_all(&set);
                }
            }
        }

        let author = AuthorInfo {
            node_id: config.node_id.clone(),
            node_name: config.node_name.clone(),
            os_name: config.os_name.clone(),
        };
        let keypair = NodeKeypair::from_secret_hex(&config.node_secret_hex)
            .unwrap_or_else(|_| NodeKeypair::generate());

        let chain = ChainStore::open(&config.chain_id, keypair.clone(), author.clone(), &dag)?;

        let (events_tx, _) = broadcast::channel(256);
        let (local_commit_tx, _) = broadcast::channel(256);

        let mgr = Arc::new(Self {
            config,
            author,
            keypair,
            dag: Arc::new(RwLock::new(dag)),
            chain: Arc::new(RwLock::new(chain)),
            db,
            events_tx,
            local_commit_tx,
            echo_guard: Arc::new(Mutex::new(HashMap::new())),
        });

        Ok(mgr)
    }

    pub fn db(&self) -> &Arc<SqliteStore> {
        &self.db
    }

    pub fn memos_md_dir(&self) -> PathBuf {
        self.config.data_dir.join("memos")
    }

    pub async fn sync_memos_md_dir(&self) -> Result<()> {
        let dir = self.memos_md_dir();
        fs::create_dir_all(&dir)?;

        let memos = self.list_memos().await;
        let mut expected: HashMap<String, Vec<u8>> = HashMap::new();
        for m in memos {
            if m.deleted {
                continue;
            }
            let filename = safe_memo_filename(&m.title, &m.id);
            let payload = MemoPayload {
                id: m.id,
                title: m.title,
                content: m.content,
                tags: m.tags,
                pinned: m.pinned,
            };
            expected.insert(filename, payload.to_markdown_bytes());
        }

        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("md") {
                    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                        if !expected.contains_key(name) {
                            let _ = fs::remove_file(&path);
                        }
                    }
                }
            }
        }

        for (name, bytes) in expected {
            let path = dir.join(name);
            let needs_write = match fs::read(&path) {
                Ok(existing) => existing != bytes,
                Err(_) => true,
            };
            if needs_write {
                fs::write(&path, &bytes)?;
            }
        }
        Ok(())
    }

    pub async fn initialize_and_reconcile(self: &Arc<Self>) -> Result<()> {
        self.reconcile_shared_dir().await?;
        let _ = self.sync_memos_md_dir().await;
        Ok(())
    }

    fn load_materialized(&self) -> HashSet<String> {
        self.db.load_materialized()
    }

    fn save_materialized(&self, set: &HashSet<String>) {
        let _ = self.db.replace_materialized_all(set);
    }

    fn mark_echo_guard(&self, rel_path: &str, expected_hash: Option<String>) {
        if let Ok(mut guard) = self.echo_guard.lock() {
            let now = Instant::now();
            guard.retain(|_, (_, exp)| *exp > now);
            guard.insert(
                rel_path.to_string(),
                (expected_hash, now + Duration::from_secs(3)),
            );
        }
    }

    fn is_echo_suppressed(&self, rel_path: &str, disk_hash: Option<&str>) -> bool {
        if let Ok(mut guard) = self.echo_guard.lock() {
            let now = Instant::now();
            if let Some((expected, exp)) = guard.get(rel_path) {
                if *exp > now && expected.as_deref() == disk_hash {
                    return true;
                }
            }
            guard.retain(|_, (_, exp)| *exp > now);
        }
        false
    }

    pub fn shared_file_abs(&self, rel_path: &str) -> Result<PathBuf> {
        let clean = sanitize_rel_path(rel_path)
            .ok_or_else(|| anyhow!("invalid relative path: {}", rel_path))?;
        let mut full = self.config.shared_dir.clone();
        for seg in clean.split('/') {
            full.push(seg);
        }
        Ok(full)
    }

    pub async fn apply_file_tip_to_disk(&self, rel_path: &str) -> Result<()> {
        let item_key = format!("file:{}", rel_path);
        let (blob_hash_opt, deleted) = {
            let chain = self.chain.read().await;
            let Some(res) = chain.active_blob_for_item(&item_key) else {
                return Ok(());
            };
            res
        };

        let target = self.shared_file_abs(rel_path)?;
        let mut mat = self.load_materialized();

        if deleted {
            self.mark_echo_guard(rel_path, None);
            if target.exists() {
                let _ = fs::remove_file(&target);
                cleanup_empty_parents(&self.config.shared_dir, target.parent());
            }
            mat.remove(rel_path);
            self.save_materialized(&mat);
            return Ok(());
        }

        let Some(blob_hash) = blob_hash_opt else {
            return Ok(());
        };

        if target.is_file() {
            if let Ok(existing_hash) = hash_file_streaming(&target) {
                if existing_hash == blob_hash {
                    mat.insert(rel_path.to_string());
                    self.save_materialized(&mat);
                    return Ok(());
                }
            }
        }

        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }

        let blob_src = {
            let dag = self.dag.read().await;
            dag.blob_path(&blob_hash)
        };

        self.mark_echo_guard(rel_path, Some(blob_hash.clone()));

        let parent = target.parent().unwrap_or(&self.config.shared_dir);
        let tmp = parent.join(format!(".meshnote-tmp-{}", Uuid::new_v4()));
        if blob_src.is_file() {
            fs::copy(&blob_src, &tmp)?;
        } else {
            // Small blobs are also stored inline in SQLite. The blob file can be lost (crash
            // between write and directory fsync, meta dir cleaned) while the authoritative copy is
            // still in the DB — has_blob() counts that inline record as present, so the node loads
            // fine. Requiring the blob file here made such files un-materialisable forever.
            let bytes = {
                let dag = self.dag.read().await;
                dag.read_blob_bytes(&blob_hash)
            }
            .map_err(|e| anyhow!("blob {} missing on disk and not inline: {}", blob_hash, e))?;
            fs::write(&tmp, &bytes)?;
        }
        if let Err(e) = fs::rename(&tmp, &target) {
            let _ = fs::remove_file(&target);
            if let Err(e2) = fs::rename(&tmp, &target) {
                let _ = fs::remove_file(&tmp);
                return Err(anyhow!("failed replacing {}: {} / {}", target.display(), e, e2));
            }
        }

        mat.insert(rel_path.to_string());
        self.save_materialized(&mat);
        Ok(())
    }

    pub async fn reconcile_shared_dir(&self) -> Result<()> {
        let mut disk_files: HashMap<String, PathBuf> = HashMap::new();
        for entry in WalkDir::new(&self.config.shared_dir)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                let name = e.file_name().to_string_lossy();
                name != ".meshnote" && !name.starts_with(".meshnote-tmp-")
            })
        {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue,
            };
            if !entry.file_type().is_file() {
                continue;
            }
            if let Ok(rel) = entry.path().strip_prefix(&self.config.shared_dir) {
                if let Some(clean) = path_to_clean_posix(rel) {
                    disk_files.insert(clean, entry.path().to_path_buf());
                }
            }
        }

        let mut mat = self.load_materialized();
        let mut committed_keys = Vec::new();

        for (rel_path, abs_path) in &disk_files {
            if let Ok((Some(item_key), _)) =
                self.commit_file_from_path_if_changed(rel_path, abs_path).await
            {
                mat.insert(rel_path.clone());
                committed_keys.push(item_key);
            }
        }

        let chain_files = self.list_files().await;
        for fv in chain_files {
            if fv.deleted || disk_files.contains_key(&fv.rel_path) {
                continue;
            }
            if mat.contains(&fv.rel_path) {
                let dag = self.dag.read().await;
                let mut chain = self.chain.write().await;
                let (_blk, node) = chain.commit_item_change(
                    &fv.item_key,
                    ItemKind::File,
                    Some(ChangeAction::Delete),
                    None,
                    0,
                    Some(fv.rel_path.clone()),
                    None,
                    Vec::new(),
                    &dag,
                )?;
                mat.remove(&fv.rel_path);
                committed_keys.push(node.item_key);
            } else {
                drop(mat);
                let _ = self.apply_file_tip_to_disk(&fv.rel_path).await;
                mat = self.load_materialized();
            }
        }

        self.save_materialized(&mat);

        for key in committed_keys {
            let _ = self.local_commit_tx.send(key.clone());
            let _ = self.events_tx.send(WorkspaceEvent::WorkspaceUpdated {
                reason: "reconcile".into(),
                item_key: Some(key),
                conflicted: false,
            });
        }
        Ok(())
    }

    async fn commit_file_from_path_if_changed(
        &self,
        rel_path: &str,
        abs_path: &Path,
    ) -> Result<(Option<String>, u64)> {
        let disk_hash = hash_file_streaming(abs_path)?;
        if self.is_echo_suppressed(rel_path, Some(&disk_hash)) {
            return Ok((None, 0));
        }
        let item_key = format!("file:{}", rel_path);

        let needs_commit = {
            let chain = self.chain.read().await;
            match chain.active_blob_for_item(&item_key) {
                Some((Some(h), false)) => h != disk_hash,
                _ => true,
            }
        };

        if !needs_commit {
            return Ok((None, 0));
        }

        let dag = self.dag.write().await;
        let (blob_hash, size) = dag.write_blob_from_file(abs_path)?;
        let mut chain = self.chain.write().await;
        let (_blk, node) = chain.commit_item_change(
            &item_key,
            ItemKind::File,
            None,
            Some(blob_hash),
            size,
            Some(rel_path.to_string()),
            None,
            Vec::new(),
            &dag,
        )?;
        Ok((Some(node.item_key), size))
    }

    pub async fn handle_watched_paths(&self, paths: Vec<PathBuf>) {
        let mut seen = HashSet::new();
        // macOS FSEvents reports already-resolved paths (/private/var/...), while shared_dir may
        // keep the symlinked form (/var/...). Comparing only against the raw shared_dir made every
        // event fail strip_prefix and get dropped, so live watching (and the initial change commit
        // it drives) was silently dead there; only the 15s fallback scan still worked.
        let shared_canon = self.config.shared_dir.canonicalize().ok();
        for abs in paths {
            let rel = abs
                .strip_prefix(&self.config.shared_dir)
                .ok()
                .or_else(|| shared_canon.as_deref().and_then(|c| abs.strip_prefix(c).ok()));
            let Some(rel) = rel else {
                continue;
            };
            let Some(clean) = path_to_clean_posix(rel) else {
                continue;
            };
            if !seen.insert(clean.clone()) {
                continue;
            }

            if abs.is_file() {
                if let Ok((Some(item_key), _)) =
                    self.commit_file_from_path_if_changed(&clean, &abs).await
                {
                    let mut mat = self.load_materialized();
                    mat.insert(clean.clone());
                    self.save_materialized(&mat);

                    let _ = self.local_commit_tx.send(item_key.clone());
                    let _ = self.events_tx.send(WorkspaceEvent::WorkspaceUpdated {
                        reason: "file_changed".into(),
                        item_key: Some(item_key),
                        conflicted: false,
                    });
                }
            } else if !abs.exists() {
                if self.is_echo_suppressed(&clean, None) {
                    continue;
                }
                let item_key = format!("file:{}", clean);
                let should_delete = {
                    let chain = self.chain.read().await;
                    matches!(chain.active_blob_for_item(&item_key), Some((Some(_), false)))
                };
                if should_delete {
                    let dag = self.dag.read().await;
                    let mut chain = self.chain.write().await;
                    if let Ok((_blk, node)) = chain.commit_item_change(
                        &item_key,
                        ItemKind::File,
                        Some(ChangeAction::Delete),
                        None,
                        0,
                        Some(clean.clone()),
                        None,
                        Vec::new(),
                        &dag,
                    ) {
                        let mut mat = self.load_materialized();
                        mat.remove(&clean);
                        self.save_materialized(&mat);

                        let _ = self.local_commit_tx.send(node.item_key.clone());
                        let _ = self.events_tx.send(WorkspaceEvent::WorkspaceUpdated {
                            reason: "file_deleted".into(),
                            item_key: Some(node.item_key),
                            conflicted: false,
                        });
                    }
                }
            }
        }
    }

    pub fn spawn_file_watcher(self: &Arc<Self>) -> Result<RecommendedWatcher> {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<PathBuf>();
        let shared_root = self.config.shared_dir.clone();

        let mut watcher = RecommendedWatcher::new(
            move |res: Result<Event, notify::Error>| {
                if let Ok(event) = res {
                    match event.kind {
                        EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_) => {
                            for p in event.paths {
                                let _ = tx.send(p);
                            }
                        }
                        _ => {}
                    }
                }
            },
            NotifyConfig::default(),
        )?;

        watcher.watch(&shared_root, RecursiveMode::Recursive)?;

        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let mut pending: Vec<PathBuf> = Vec::new();
            loop {
                if pending.is_empty() {
                    match rx.recv().await {
                        Some(p) => pending.push(p),
                        None => break,
                    }
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
                while let Ok(p) = rx.try_recv() {
                    pending.push(p);
                }
                let batch = std::mem::take(&mut pending);
                mgr.handle_watched_paths(batch).await;
            }
        });

        let mgr_scan = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(15)).await;
                let _ = mgr_scan.reconcile_shared_dir().await;
            }
        });

        Ok(watcher)
    }

    // ---- Memo operations ----

    pub async fn save_memo(
        &self,
        id: Option<String>,
        title: String,
        content: String,
        tags: Vec<String>,
        pinned: bool,
    ) -> Result<(MemoView, ChangeNode)> {
        let memo_id = id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let item_key = format!("memo:{}", memo_id);

        let clean_tags: Vec<String> = tags
            .into_iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();

        let payload = MemoPayload {
            id: memo_id.clone(),
            title: if title.trim().is_empty() {
                "Untitled Memo".to_string()
            } else {
                title.trim().to_string()
            },
            content,
            tags: clean_tags,
            pinned,
        };
        let bytes = payload.to_markdown_bytes();
        let size = bytes.len() as u64;

        let (node, memo_view) = {
            let dag = self.dag.write().await;
            let blob_hash = dag.write_blob_bytes(&bytes)?;
            let mut chain = self.chain.write().await;
            let (_blk, node) = chain.commit_item_change(
                &item_key,
                ItemKind::Memo,
                None,
                Some(blob_hash),
                size,
                Some(payload.title.clone()),
                None,
                Vec::new(),
                &dag,
            )?;
            let view = chain
                .list_memos(&dag)
                .into_iter()
                .find(|m| m.id == memo_id)
                .ok_or_else(|| anyhow!("saved memo missing from chain state"))?;
            (node, view)
        };

        let _ = self.sync_memos_md_dir().await;
        let _ = self.local_commit_tx.send(item_key.clone());
        let _ = self.events_tx.send(WorkspaceEvent::WorkspaceUpdated {
            reason: "memo_saved".into(),
            item_key: Some(item_key),
            conflicted: memo_view.conflicted,
        });
        Ok((memo_view, node))
    }

    pub async fn export_memo_markdown(&self, memo_id: &str) -> Result<(String, Vec<u8>)> {
        let memo = self
            .list_memos()
            .await
            .into_iter()
            .find(|m| m.id == memo_id && !m.deleted)
            .ok_or_else(|| anyhow!("memo not found"))?;
        let filename = safe_memo_filename(&memo.title, &memo.id);
        let payload = MemoPayload {
            id: memo.id,
            title: memo.title,
            content: memo.content,
            tags: memo.tags,
            pinned: memo.pinned,
        };
        Ok((filename, payload.to_markdown_bytes()))
    }

    pub async fn delete_memo(&self, memo_id: &str) -> Result<ChangeNode> {
        let item_key = format!("memo:{}", memo_id);
        let node = {
            let dag = self.dag.read().await;
            let mut chain = self.chain.write().await;
            let title = chain
                .list_memos(&dag)
                .into_iter()
                .find(|m| m.id == memo_id)
                .map(|m| m.title);
            let (_blk, node) = chain.commit_item_change(
                &item_key,
                ItemKind::Memo,
                Some(ChangeAction::Delete),
                None,
                0,
                title,
                None,
                Vec::new(),
                &dag,
            )?;
            node
        };
        let _ = self.sync_memos_md_dir().await;
        let _ = self.local_commit_tx.send(item_key.clone());
        let _ = self.events_tx.send(WorkspaceEvent::WorkspaceUpdated {
            reason: "memo_deleted".into(),
            item_key: Some(item_key),
            conflicted: false,
        });
        Ok(node)
    }

    // ---- File operations via Web UI ----

    pub async fn save_uploaded_file(&self, rel_path: &str, bytes: &[u8]) -> Result<ChangeNode> {
        let clean = sanitize_rel_path(rel_path)
            .ok_or_else(|| anyhow!("invalid file path: {}", rel_path))?;
        let item_key = format!("file:{}", clean);
        let size = bytes.len() as u64;

        let blob_hash = sha256_hex(bytes);
        let node = {
            let dag = self.dag.write().await;
            let written_hash = dag.write_blob_bytes(bytes)?;
            debug_assert_eq!(written_hash, blob_hash);
            let mut chain = self.chain.write().await;
            let (_blk, node) = chain.commit_item_change(
                &item_key,
                ItemKind::File,
                None,
                Some(written_hash),
                size,
                Some(clean.clone()),
                None,
                Vec::new(),
                &dag,
            )?;
            node
        };

        self.apply_file_tip_to_disk(&clean).await?;
        let _ = self.local_commit_tx.send(item_key.clone());
        let _ = self.events_tx.send(WorkspaceEvent::WorkspaceUpdated {
            reason: "file_uploaded".into(),
            item_key: Some(item_key),
            conflicted: false,
        });
        Ok(node)
    }

    pub async fn delete_shared_file(&self, rel_path: &str) -> Result<ChangeNode> {
        let clean = sanitize_rel_path(rel_path)
            .ok_or_else(|| anyhow!("invalid file path: {}", rel_path))?;
        let item_key = format!("file:{}", clean);
        let node = {
            let dag = self.dag.read().await;
            let mut chain = self.chain.write().await;
            let (_blk, node) = chain.commit_item_change(
                &item_key,
                ItemKind::File,
                Some(ChangeAction::Delete),
                None,
                0,
                Some(clean.clone()),
                None,
                Vec::new(),
                &dag,
            )?;
            node
        };

        self.apply_file_tip_to_disk(&clean).await?;
        let _ = self.local_commit_tx.send(item_key.clone());
        let _ = self.events_tx.send(WorkspaceEvent::WorkspaceUpdated {
            reason: "file_deleted".into(),
            item_key: Some(item_key),
            conflicted: false,
        });
        Ok(node)
    }

    // ---- Rollback, Conflict Resolution & Chain Operations ----

    pub async fn rollback_item(
        &self,
        item_key: &str,
        target_node_id: &str,
    ) -> Result<ChangeNode> {
        let node = {
            let dag = self.dag.read().await;
            let mut chain = self.chain.write().await;
            chain.rollback_item(item_key, target_node_id, &dag)?
        };

        if let Some(rel_path) = item_key.strip_prefix("file:") {
            self.apply_file_tip_to_disk(rel_path).await?;
        } else if item_key.starts_with("memo:") {
            let _ = self.sync_memos_md_dir().await;
        }

        let _ = self.local_commit_tx.send(item_key.to_string());
        let _ = self.events_tx.send(WorkspaceEvent::WorkspaceUpdated {
            reason: "rollback".into(),
            item_key: Some(item_key.to_string()),
            conflicted: false,
        });
        Ok(node)
    }

    pub async fn rollback_chain_to_block(&self, target_block_hash: &str) -> Result<ChainBlock> {
        let (block, changed_files) = {
            let dag = self.dag.read().await;
            let mut chain = self.chain.write().await;
            chain.rollback_chain_to_block(target_block_hash, &dag)?
        };

        for rel in changed_files {
            if let Err(e) = self.apply_file_tip_to_disk(&rel).await {
                tracing::warn!("Failed applying file {} during chain rollback: {}", rel, e);
            }
        }
        let _ = self.sync_memos_md_dir().await;

        let _ = self.local_commit_tx.send(block.block_hash.clone());
        let _ = self.events_tx.send(WorkspaceEvent::WorkspaceUpdated {
            reason: "chain_rollback".into(),
            item_key: None,
            conflicted: false,
        });
        Ok(block)
    }

    pub async fn resolve_item_conflict(
        &self,
        item_key: &str,
        chosen_node_id: &str,
        keep_other_as_copy: bool,
    ) -> Result<ChangeNode> {
        if keep_other_as_copy {
            let unchosen_branches: Vec<ChangeNode> = {
                let chain = self.chain.read().await;
                let item_dag = chain
                    .get_item_dag(item_key)
                    .ok_or_else(|| anyhow!("item not found"))?;
                item_dag
                    .branch_tips
                    .into_iter()
                    .filter(|t| t.id != chosen_node_id)
                    .collect()
            };

            for branch in unchosen_branches {
                let Some(ref blob_hash) = branch.blob_hash else {
                    continue;
                };
                let bytes = {
                    let dag = self.dag.read().await;
                    dag.read_blob_bytes(blob_hash)?
                };
                let short = &branch.id[..6.min(branch.id.len())];
                match branch.kind {
                    ItemKind::Memo => {
                        if let Ok(mut payload) = MemoPayload::from_blob_bytes(None, &bytes) {
                            payload.id = Uuid::new_v4().to_string();
                            payload.title = format!(
                                "{} (Branch {} #{})",
                                payload.title, branch.author_name, short
                            );
                            let _ = self
                                .save_memo(
                                    Some(payload.id),
                                    payload.title,
                                    payload.content,
                                    payload.tags,
                                    false,
                                )
                                .await;
                        }
                    }
                    ItemKind::File => {
                        if let Some(orig_rel) = item_key.strip_prefix("file:") {
                            let copy_path = make_conflict_copy_path(
                                orig_rel,
                                &branch.author_name,
                                short,
                            );
                            let _ = self.save_uploaded_file(&copy_path, &bytes).await;
                        }
                    }
                }
            }
        }

        let node = {
            let dag = self.dag.read().await;
            let mut chain = self.chain.write().await;
            chain.resolve_item_conflict(item_key, chosen_node_id, &dag)?
        };

        if let Some(rel_path) = item_key.strip_prefix("file:") {
            self.apply_file_tip_to_disk(rel_path).await?;
        } else if item_key.starts_with("memo:") {
            let _ = self.sync_memos_md_dir().await;
        }

        let _ = self.local_commit_tx.send(item_key.to_string());
        let _ = self.events_tx.send(WorkspaceEvent::WorkspaceUpdated {
            reason: "conflict_resolved".into(),
            item_key: Some(item_key.to_string()),
            conflicted: false,
        });
        Ok(node)
    }

    pub async fn ingest_remote_blocks_batch(&self, blocks: Vec<ChainBlock>) -> Result<usize> {
        let outcome = {
            let dag = self.dag.read().await;
            let mut chain = self.chain.write().await;
            chain.ingest_remote_blocks(blocks, &dag)?
        };

        for rel in outcome.changed_files {
            if let Err(e) = self.apply_file_tip_to_disk(&rel).await {
                tracing::warn!("Failed applying synced file {}: {}", rel, e);
            }
        }

        if outcome.new_blocks > 0 {
            let _ = self.sync_memos_md_dir().await;
            let _ = self.events_tx.send(WorkspaceEvent::WorkspaceUpdated {
                reason: "remote_chain_sync".into(),
                item_key: None,
                conflicted: outcome.any_conflict,
            });
        }
        Ok(outcome.new_blocks)
    }

    // ---- Queries ----

    pub async fn list_memos(&self) -> Vec<MemoView> {
        let dag = self.dag.read().await;
        let chain = self.chain.read().await;
        chain.list_memos(&dag)
    }

    pub async fn list_files(&self) -> Vec<FileView> {
        let dag = self.dag.read().await;
        let chain = self.chain.read().await;
        chain.list_files(&dag)
    }

    pub async fn list_nodes(&self, item_key: Option<&str>, limit: usize) -> Vec<ChangeNode> {
        self.chain.read().await.list_nodes(item_key, limit)
    }

    pub async fn get_item_dag(&self, item_key: &str) -> Option<ItemDagView> {
        self.chain.read().await.get_item_dag(item_key)
    }

    pub async fn get_node_view(&self, tx_hash: &str) -> Option<ChangeNode> {
        self.chain.read().await.get_node_view(tx_hash)
    }

    pub async fn diff_nodes(&self, a: &str, b: &str) -> Result<DiffResult> {
        let dag = self.dag.read().await;
        let chain = self.chain.read().await;
        chain.diff_txs(&dag, a, b)
    }

    pub async fn chain_overview(&self) -> ChainOverview {
        let dag = self.dag.read().await;
        let chain = self.chain.read().await;
        chain.overview(&dag)
    }

    pub async fn list_blocks(&self, limit: usize) -> Vec<BlockView> {
        self.chain.read().await.list_blocks(limit)
    }

    pub async fn get_block(&self, hash: &str) -> Option<BlockView> {
        self.chain
            .read()
            .await
            .list_blocks(0)
            .into_iter()
            .find(|b| b.block_hash == hash)
    }
}

pub fn hash_file_streaming(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn path_to_clean_posix(rel: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os_str) => {
                let s = os_str.to_str()?;
                if s.is_empty() {
                    return None;
                }
                parts.push(s);
            }
            _ => return None,
        }
    }
    if parts.is_empty() {
        return None;
    }
    sanitize_rel_path(&parts.join("/"))
}

pub fn sanitize_rel_path(raw: &str) -> Option<String> {
    let normalized = raw.replace('\\', "/");
    let trimmed = normalized.trim_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg == ".meshnote" {
            return None;
        }
        if seg.starts_with(".meshnote-tmp-") {
            return None;
        }
        if seg
            .chars()
            .any(|c| matches!(c, '\0' | '<' | '>' | ':' | '"' | '|' | '?' | '*') || c.is_control())
        {
            return None;
        }
        let upper = seg.split('.').next().unwrap_or("").to_ascii_uppercase();
        if matches!(
            upper.as_str(),
            "CON" | "PRN" | "AUX" | "NUL"
                | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
                | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
        ) {
            return None;
        }
        out.push(seg);
    }
    Some(out.join("/"))
}

fn make_conflict_copy_path(orig_rel: &str, author: &str, short_id: &str) -> String {
    let safe_author: String = author
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    let p = Path::new(orig_rel);
    let parent = p
        .parent()
        .map(|d| d.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = p.extension().and_then(|s| s.to_str());
    let filename = match ext {
        Some(e) => format!("{}.conflict-{}-{}.{}", stem, safe_author, short_id, e),
        None => format!("{}.conflict-{}-{}", stem, safe_author, short_id),
    };
    if parent.is_empty() {
        filename
    } else {
        format!("{}/{}", parent, filename)
    }
}

fn cleanup_empty_parents(root: &Path, start: Option<&Path>) {
    let mut cur = start.map(|p| p.to_path_buf());
    while let Some(dir) = cur {
        if dir == root || !dir.starts_with(root) {
            break;
        }
        if fs::remove_dir(&dir).is_err() {
            break;
        }
        cur = dir.parent().map(|p| p.to_path_buf());
    }
}
