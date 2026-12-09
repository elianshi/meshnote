use crate::config::RuntimeConfig;
use crate::crypto::sha256_hex;
use crate::dag::{
    AuthorInfo, ChangeAction, ChangeNode, DagStore, DiffResult, FileView, ItemDagView, ItemKind,
    MemoPayload, MemoView,
};
use crate::db::SqliteStore;
use anyhow::{anyhow, Result};
use notify::{Config as NotifyConfig, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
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
    UpdateStatusChanged {
        state: String,
        version: Option<String>,
    },
}

pub struct WorkspaceManager {
    pub config: RuntimeConfig,
    pub author: AuthorInfo,
    pub dag: Arc<RwLock<DagStore>>,
    pub db: Arc<SqliteStore>,
    pub events_tx: broadcast::Sender<WorkspaceEvent>,
    /// Trigger channel to wake the P2P sync engine immediately after local commits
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
        let (events_tx, _) = broadcast::channel(256);
        let (local_commit_tx, _) = broadcast::channel(256);

        let mgr = Arc::new(Self {
            config,
            author,
            dag: Arc::new(RwLock::new(dag)),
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

    pub async fn initialize_and_reconcile(self: &Arc<Self>) -> Result<()> {
        self.reconcile_shared_dir().await?;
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
            let dag = self.dag.read().await;
            let Some(active) = dag.active_node_for_item(&item_key) else {
                return Ok(());
            };
            (active.blob_hash.clone(), active.blob_hash.is_none())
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

        // Skip disk write if already identical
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
        if !blob_src.is_file() {
            return Err(anyhow!("blob {} missing on disk", blob_hash));
        }

        self.mark_echo_guard(rel_path, Some(blob_hash.clone()));

        let parent = target.parent().unwrap_or(&self.config.shared_dir);
        let tmp = parent.join(format!(".meshnote-tmp-{}", Uuid::new_v4()));
        fs::copy(&blob_src, &tmp)?;
        if let Err(e) = fs::rename(&tmp, &target) {
            // Windows may require removing existing target or retry if locked briefly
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

        // 1. Check files currently on disk against DAG
        for (rel_path, abs_path) in &disk_files {
            if let Ok((hash, size)) = self.commit_file_from_path_if_changed(rel_path, abs_path).await {
                mat.insert(rel_path.clone());
                if let Some(node_id) = hash {
                    committed_keys.push(node_id);
                }
                let _ = size;
            }
        }

        // 2. Check DAG active files not on disk
        let dag_files = {
            let dag = self.dag.read().await;
            dag.list_files()
        };
        for fv in dag_files {
            if fv.deleted || disk_files.contains_key(&fv.rel_path) {
                continue;
            }
            if mat.contains(&fv.rel_path) {
                // Previously materialized -> user deleted while offline
                let mut dag = self.dag.write().await;
                let node = dag.commit_local_change(
                    &fv.item_key,
                    ItemKind::File,
                    Some(ChangeAction::Delete),
                    None,
                    0,
                    Some(fv.rel_path.clone()),
                    None,
                    None,
                    &self.author,
                )?;
                mat.remove(&fv.rel_path);
                committed_keys.push(node.item_key);
            } else {
                // Not yet materialized -> restore onto disk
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
            let dag = self.dag.read().await;
            match dag.active_node_for_item(&item_key) {
                Some(active) => {
                    active.blob_hash.as_deref() != Some(disk_hash.as_str())
                }
                None => true,
            }
        };

        if !needs_commit {
            return Ok((None, 0));
        }

        let mut dag = self.dag.write().await;
        let (blob_hash, size) = dag.write_blob_from_file(abs_path)?;
        let node = dag.commit_local_change(
            &item_key,
            ItemKind::File,
            None,
            Some(blob_hash),
            size,
            Some(rel_path.to_string()),
            None,
            None,
            &self.author,
        )?;
        Ok((Some(node.item_key), size))
    }

    pub async fn handle_watched_paths(&self, paths: Vec<PathBuf>) {
        let mut seen = HashSet::new();
        for abs in paths {
            let Ok(rel) = abs.strip_prefix(&self.config.shared_dir) else {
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
                    let dag = self.dag.read().await;
                    dag.active_node_for_item(&item_key)
                        .map(|n| n.blob_hash.is_some())
                        .unwrap_or(false)
                };
                if should_delete {
                    let mut dag = self.dag.write().await;
                    if let Ok(node) = dag.commit_local_change(
                        &item_key,
                        ItemKind::File,
                        Some(ChangeAction::Delete),
                        None,
                        0,
                        Some(clean.clone()),
                        None,
                        None,
                        &self.author,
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
                // Debounce burst file events (e.g. editor atomic save, OS Explorer copy)
                tokio::time::sleep(Duration::from_millis(300)).await;
                while let Ok(p) = rx.try_recv() {
                    pending.push(p);
                }
                let batch = std::mem::take(&mut pending);
                mgr.handle_watched_paths(batch).await;
            }
        });

        // Periodic lightweight fallback scan every 15s for edge cases (nested dir move/rename)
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
        let bytes = serde_json::to_vec(&payload)?;
        let size = bytes.len() as u64;

        let (node, memo_view) = {
            let mut dag = self.dag.write().await;
            let blob_hash = dag.write_blob_bytes(&bytes)?;
            let node = dag.commit_local_change(
                &item_key,
                ItemKind::Memo,
                None,
                Some(blob_hash),
                size,
                Some(payload.title.clone()),
                None,
                None,
                &self.author,
            )?;
            let view = dag
                .list_memos()
                .into_iter()
                .find(|m| m.id == memo_id)
                .ok_or_else(|| anyhow!("saved memo missing from index"))?;
            (node, view)
        };

        let _ = self.local_commit_tx.send(item_key.clone());
        let _ = self.events_tx.send(WorkspaceEvent::WorkspaceUpdated {
            reason: "memo_saved".into(),
            item_key: Some(item_key),
            conflicted: memo_view.conflicted,
        });
        Ok((memo_view, node))
    }

    pub async fn delete_memo(&self, memo_id: &str) -> Result<ChangeNode> {
        let item_key = format!("memo:{}", memo_id);
        let node = {
            let mut dag = self.dag.write().await;
            let title = dag
                .active_node_for_item(&item_key)
                .and_then(|n| n.title.clone());
            dag.commit_local_change(
                &item_key,
                ItemKind::Memo,
                Some(ChangeAction::Delete),
                None,
                0,
                title,
                None,
                None,
                &self.author,
            )?
        };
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
            let mut dag = self.dag.write().await;
            let written_hash = dag.write_blob_bytes(bytes)?;
            debug_assert_eq!(written_hash, blob_hash);
            dag.commit_local_change(
                &item_key,
                ItemKind::File,
                None,
                Some(written_hash),
                size,
                Some(clean.clone()),
                None,
                None,
                &self.author,
            )?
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
            let mut dag = self.dag.write().await;
            dag.commit_local_change(
                &item_key,
                ItemKind::File,
                Some(ChangeAction::Delete),
                None,
                0,
                Some(clean.clone()),
                None,
                None,
                &self.author,
            )?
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

    // ---- Rollback & Conflict Resolution ----

    pub async fn rollback_item(
        &self,
        item_key: &str,
        target_node_id: &str,
    ) -> Result<ChangeNode> {
        let node = {
            let mut dag = self.dag.write().await;
            dag.rollback_to_node(item_key, target_node_id, &self.author)?
        };

        if let Some(rel_path) = item_key.strip_prefix("file:") {
            self.apply_file_tip_to_disk(rel_path).await?;
        }

        let _ = self.local_commit_tx.send(item_key.to_string());
        let _ = self.events_tx.send(WorkspaceEvent::WorkspaceUpdated {
            reason: "rollback".into(),
            item_key: Some(item_key.to_string()),
            conflicted: false,
        });
        Ok(node)
    }

    pub async fn resolve_item_conflict(
        &self,
        item_key: &str,
        chosen_node_id: &str,
        keep_other_as_copy: bool,
    ) -> Result<ChangeNode> {
        if keep_other_as_copy {
            let unchosen_branches: Vec<ChangeNode> = {
                let dag = self.dag.read().await;
                let head = dag
                    .get_item_head(item_key)
                    .ok_or_else(|| anyhow!("item not found"))?;
                head.tips
                    .iter()
                    .filter(|t| *t != chosen_node_id)
                    .filter_map(|t| dag.get_node(t).cloned())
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
                        if let Ok(mut payload) = serde_json::from_slice::<MemoPayload>(&bytes) {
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
            let mut dag = self.dag.write().await;
            dag.resolve_conflict(item_key, chosen_node_id, &self.author)?
        };

        if let Some(rel_path) = item_key.strip_prefix("file:") {
            self.apply_file_tip_to_disk(rel_path).await?;
        }

        let _ = self.local_commit_tx.send(item_key.to_string());
        let _ = self.events_tx.send(WorkspaceEvent::WorkspaceUpdated {
            reason: "conflict_resolved".into(),
            item_key: Some(item_key.to_string()),
            conflicted: false,
        });
        Ok(node)
    }

    pub async fn ingest_remote_nodes_batch(&self, mut nodes: Vec<ChangeNode>) -> Result<usize> {
        // Topological / seq order so parents are ingested before children
        nodes.sort_by(|a, b| {
            a.seq
                .cmp(&b.seq)
                .then_with(|| a.timestamp_ms.cmp(&b.timestamp_ms))
        });

        let mut new_count = 0usize;
        let mut changed_files: HashSet<String> = HashSet::new();
        let mut any_conflict = false;
        let mut last_item: Option<String> = None;

        {
            let mut dag = self.dag.write().await;
            for node in nodes {
                match dag.ingest_remote_node(node) {
                    Ok(outcome) => {
                        if outcome.is_new {
                            new_count += 1;
                            last_item = Some(outcome.item_key.clone());
                            if outcome.conflicted {
                                any_conflict = true;
                            }
                            if outcome.active_tip_changed {
                                if let Some(rel) = outcome.item_key.strip_prefix("file:") {
                                    changed_files.insert(rel.to_string());
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!("Failed ingesting remote node: {}", e);
                    }
                }
            }
        }

        for rel in changed_files {
            if let Err(e) = self.apply_file_tip_to_disk(&rel).await {
                tracing::warn!("Failed applying synced file {}: {}", rel, e);
            }
        }

        if new_count > 0 {
            let _ = self.events_tx.send(WorkspaceEvent::WorkspaceUpdated {
                reason: "remote_sync".into(),
                item_key: last_item,
                conflicted: any_conflict,
            });
        }
        Ok(new_count)
    }

    // ---- Queries ----

    pub async fn list_memos(&self) -> Vec<MemoView> {
        self.dag.read().await.list_memos()
    }

    pub async fn list_files(&self) -> Vec<FileView> {
        self.dag.read().await.list_files()
    }

    pub async fn list_nodes(&self, item_key: Option<&str>, limit: usize) -> Vec<ChangeNode> {
        self.dag.read().await.list_nodes(item_key, limit)
    }

    pub async fn get_item_dag(&self, item_key: &str) -> Option<ItemDagView> {
        self.dag.read().await.get_item_dag(item_key)
    }

    pub async fn diff_nodes(&self, a: &str, b: &str) -> Result<DiffResult> {
        self.dag.read().await.diff_nodes(a, b)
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

use sha2::Digest;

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
