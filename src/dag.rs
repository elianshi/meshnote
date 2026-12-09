use crate::crypto::sha256_hex;
use crate::db::{SqliteStore, INLINE_BLOB_LIMIT};
use anyhow::{anyhow, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use similar::{ChangeTag, TextDiff};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Memo,
    File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeAction {
    Create,
    Update,
    Delete,
    Restore,
    Merge,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorInfo {
    pub node_id: String,
    pub node_name: String,
    pub os_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoPayload {
    pub id: String,
    pub title: String,
    pub content: String,
    pub tags: Vec<String>,
    pub pinned: bool,
}

impl MemoPayload {
    /// Serializes the memo as UTF-8 Markdown with YAML frontmatter.
    pub fn to_markdown_bytes(&self) -> Vec<u8> {
        let id_json = serde_json::to_string(&self.id).unwrap_or_else(|_| "\"\"".into());
        let title_json = serde_json::to_string(&self.title).unwrap_or_else(|_| "\"\"".into());
        let tags_json = serde_json::to_string(&self.tags).unwrap_or_else(|_| "[]".into());
        let mut out = format!(
            "---\nid: {id_json}\ntitle: {title_json}\ntags: {tags_json}\npinned: {}\n---\n\n{}",
            self.pinned, self.content
        );
        if !self.content.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.into_bytes()
    }

    /// Parses either UTF-8 Markdown (with or without YAML frontmatter) or a legacy JSON MemoPayload blob.
    pub fn from_blob_bytes(fallback_id: Option<&str>, bytes: &[u8]) -> anyhow::Result<Self> {
        let trimmed_bytes = bytes
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .map(|i| &bytes[i..])
            .unwrap_or(&[]);
        if trimmed_bytes.starts_with(b"{") {
            if let Ok(mut payload) = serde_json::from_slice::<MemoPayload>(bytes) {
                if payload.id.is_empty() {
                    if let Some(id) = fallback_id {
                        payload.id = id.to_string();
                    }
                }
                return Ok(payload);
            }
        }

        let raw = std::str::from_utf8(bytes)
            .map_err(|e| anyhow::anyhow!("memo blob is not valid UTF-8 markdown: {e}"))?;
        let text = raw.strip_prefix('\u{feff}').unwrap_or(raw);
        let default_id = || {
            fallback_id
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string())
        };

        if let Some((frontmatter, body)) = split_frontmatter(text) {
            let mut id = String::new();
            let mut title = String::new();
            let mut tags: Vec<String> = Vec::new();
            let mut pinned = false;
            let mut in_tags_list = false;

            for line in frontmatter.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if in_tags_list {
                    if let Some(item) = trimmed.strip_prefix("- ") {
                        let parsed = parse_yaml_scalar(item.trim());
                        if !parsed.is_empty() {
                            tags.push(parsed);
                        }
                        continue;
                    }
                    in_tags_list = false;
                }
                let Some((key, val)) = line.split_once(':') else {
                    continue;
                };
                let key = key.trim();
                let val = val.trim();
                match key {
                    "id" => id = parse_yaml_scalar(val),
                    "title" => title = parse_yaml_scalar(val),
                    "pinned" => pinned = matches!(val.to_ascii_lowercase().as_str(), "true" | "yes" | "1"),
                    "tags" => {
                        if val.is_empty() {
                            in_tags_list = true;
                        } else if let Ok(parsed) = serde_json::from_str::<Vec<String>>(val) {
                            tags = parsed.into_iter().filter(|t| !t.trim().is_empty()).collect();
                        } else {
                            let inner = val.trim_start_matches('[').trim_end_matches(']');
                            tags = inner
                                .split(',')
                                .map(|s| parse_yaml_scalar(s.trim()))
                                .filter(|s| !s.is_empty())
                                .collect();
                        }
                    }
                    _ => {}
                }
            }

            if id.is_empty() {
                id = default_id();
            }
            let content = body.trim_end_matches('\n').to_string();
            if title.is_empty() {
                title = infer_markdown_title(&content).unwrap_or_else(|| "未命名备忘录".into());
            }
            return Ok(MemoPayload {
                id,
                title,
                content,
                tags,
                pinned,
            });
        }

        let content = text.trim_end_matches('\n').to_string();
        let title = infer_markdown_title(&content).unwrap_or_else(|| "未命名备忘录".into());
        Ok(MemoPayload {
            id: default_id(),
            title,
            content,
            tags: Vec::new(),
            pinned: false,
        })
    }
}

pub fn safe_memo_filename(title: &str, id: &str) -> String {
    let cleaned: String = title
        .trim()
        .chars()
        .map(|c| match c {
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    let stem: String = if trimmed.is_empty() {
        "memo".to_string()
    } else {
        trimmed.chars().take(64).collect()
    };
    let short_id: String = id.chars().take(8).collect();
    if short_id.is_empty() {
        format!("{stem}.md")
    } else {
        format!("{stem}-{short_id}.md")
    }
}

fn split_frontmatter(text: &str) -> Option<(&str, &str)> {
    let rest = text
        .strip_prefix("---\r\n")
        .or_else(|| text.strip_prefix("---\n"))?;
    let mut offset = 0usize;
    for segment in rest.split_inclusive('\n') {
        let line = segment.trim_end_matches(&['\r', '\n'][..]);
        if line == "---" {
            let fm = &rest[..offset];
            let mut body = &rest[offset + segment.len()..];
            if let Some(stripped) = body.strip_prefix("\r\n") {
                body = stripped;
            } else if let Some(stripped) = body.strip_prefix('\n') {
                body = stripped;
            }
            return Some((fm, body));
        }
        offset += segment.len();
    }
    if rest.trim() == "---" {
        return Some(("", ""));
    }
    None
}

fn parse_yaml_scalar(val: &str) -> String {
    let trimmed = val.trim();
    if trimmed.starts_with('"') && trimmed.ends_with('"') {
        if let Ok(parsed) = serde_json::from_str::<String>(trimmed) {
            return parsed;
        }
    }
    if trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2 {
        return trimmed[1..trimmed.len() - 1].replace("''", "'");
    }
    trimmed.to_string()
}

fn infer_markdown_title(content: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("# ") {
            let t = rest.trim();
            if !t.is_empty() {
                return Some(t.chars().take(120).collect());
            }
        }
        if let Some(rest) = trimmed.strip_prefix("## ") {
            let t = rest.trim();
            if !t.is_empty() {
                return Some(t.chars().take(120).collect());
            }
        }
        break;
    }
    None
}

#[derive(Debug, Clone, Serialize)]
struct CanonicalNodeBody<'a> {
    parents: &'a [String],
    item_key: &'a str,
    kind: ItemKind,
    action: ChangeAction,
    blob_hash: &'a Option<String>,
    size: u64,
    title: &'a Option<String>,
    summary: &'a str,
    author_node_id: &'a str,
    author_name: &'a str,
    author_os: &'a str,
    timestamp_ms: i64,
    seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeNode {
    pub id: String,
    pub parents: Vec<String>,
    pub item_key: String,
    pub kind: ItemKind,
    pub action: ChangeAction,
    pub blob_hash: Option<String>,
    pub size: u64,
    pub title: Option<String>,
    pub summary: String,
    pub author_node_id: String,
    pub author_name: String,
    pub author_os: String,
    pub timestamp_ms: i64,
    pub seq: u64,
}

impl ChangeNode {
    pub fn compute_id(&self) -> Result<String> {
        let body = CanonicalNodeBody {
            parents: &self.parents,
            item_key: &self.item_key,
            kind: self.kind,
            action: self.action,
            blob_hash: &self.blob_hash,
            size: self.size,
            title: &self.title,
            summary: &self.summary,
            author_node_id: &self.author_node_id,
            author_name: &self.author_name,
            author_os: &self.author_os,
            timestamp_ms: self.timestamp_ms,
            seq: self.seq,
        };
        let encoded = serde_json::to_vec(&body)?;
        Ok(sha256_hex(&encoded))
    }

    pub fn verify_id(&self) -> bool {
        self.compute_id()
            .map(|expected| expected == self.id)
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemHeadState {
    pub item_key: String,
    pub kind: ItemKind,
    pub tips: Vec<String>,
    pub active_tip: String,
    pub conflicted: bool,
    pub node_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoView {
    pub id: String,
    pub item_key: String,
    pub title: String,
    pub content: String,
    pub tags: Vec<String>,
    pub pinned: bool,
    pub deleted: bool,
    pub active_tip: String,
    pub tips: Vec<String>,
    pub conflicted: bool,
    pub node_count: usize,
    pub updated_at_ms: i64,
    pub last_author: String,
    pub last_os: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileView {
    pub rel_path: String,
    pub item_key: String,
    pub blob_hash: Option<String>,
    pub size: u64,
    pub deleted: bool,
    pub is_text: bool,
    pub active_tip: String,
    pub tips: Vec<String>,
    pub conflicted: bool,
    pub node_count: usize,
    pub updated_at_ms: i64,
    pub last_author: String,
    pub last_os: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemDagView {
    pub head: ItemHeadState,
    pub nodes: Vec<ChangeNode>,
    pub branch_tips: Vec<ChangeNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffLine {
    pub tag: String, // "equal" | "insert" | "delete"
    pub old_line: Option<usize>,
    pub new_line: Option<usize>,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffResult {
    pub node_a: ChangeNode,
    pub node_b: ChangeNode,
    pub is_text: bool,
    pub lines: Vec<DiffLine>,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub struct IngestOutcome {
    pub is_new: bool,
    pub active_tip_changed: bool,
    pub conflicted: bool,
    pub item_key: String,
}

pub struct DagStore {
    meta_dir: PathBuf,
    blobs_dir: PathBuf,
    db: Arc<SqliteStore>,
    nodes: HashMap<String, ChangeNode>,
    item_nodes: HashMap<String, Vec<String>>,
    item_heads: HashMap<String, ItemHeadState>,
}

impl DagStore {
    pub fn open(meta_dir: &Path) -> Result<Self> {
        let blobs_dir = meta_dir.join("blobs");
        fs::create_dir_all(&blobs_dir)?;
        let db = Arc::new(SqliteStore::open(meta_dir)?);

        let mut store = Self {
            meta_dir: meta_dir.to_path_buf(),
            blobs_dir,
            db,
            nodes: HashMap::new(),
            item_nodes: HashMap::new(),
            item_heads: HashMap::new(),
        };
        store.migrate_legacy_nodes_if_any()?;
        store.reload_from_db()?;
        Ok(store)
    }

    pub fn db(&self) -> &Arc<SqliteStore> {
        &self.db
    }

    fn migrate_legacy_nodes_if_any(&self) -> Result<()> {
        let legacy_nodes_dir = self.meta_dir.join("nodes");
        if !legacy_nodes_dir.is_dir() {
            return Ok(());
        }
        for entry in fs::read_dir(&legacy_nodes_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = fs::read(&path) {
                if let Ok(node) = serde_json::from_slice::<ChangeNode>(&raw) {
                    if node.verify_id() {
                        if let Some(ref h) = node.blob_hash {
                            let bp = self.blob_path(h);
                            if bp.is_file() {
                                let inline = fs::metadata(&bp)
                                    .ok()
                                    .filter(|m| m.len() as usize <= INLINE_BLOB_LIMIT)
                                    .and_then(|_| fs::read(&bp).ok());
                                let _ = self.db.record_blob(h, node.size, inline.as_deref());
                            }
                        }
                        let _ = self.db.insert_change_node(&node);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn reload_from_db(&mut self) -> Result<()> {
        self.nodes.clear();
        self.item_nodes.clear();
        self.item_heads.clear();

        let all = self.db.load_all_nodes()?;
        for node in all {
            if !node.verify_id() {
                tracing::warn!("Skipping corrupted node with mismatched ID: {}", node.id);
                continue;
            }
            if let Some(ref hash) = node.blob_hash {
                if !self.has_blob(hash) {
                    tracing::warn!("Skipping node {} missing blob {}", node.id, hash);
                    continue;
                }
            }
            self.item_nodes
                .entry(node.item_key.clone())
                .or_default()
                .push(node.id.clone());
            self.nodes.insert(node.id.clone(), node);
        }

        let item_keys: Vec<String> = self.item_nodes.keys().cloned().collect();
        for key in item_keys {
            self.recompute_item_head(&key);
            self.sync_projection_for_item(&key);
        }
        Ok(())
    }

    pub fn meta_dir(&self) -> &Path {
        &self.meta_dir
    }

    pub fn blob_path(&self, hash: &str) -> PathBuf {
        self.blobs_dir.join(hash)
    }

    pub fn has_blob(&self, hash: &str) -> bool {
        is_valid_sha256_hex(hash)
            && (self.blob_path(hash).is_file() || self.db.has_blob_record(hash))
    }

    pub fn write_blob_bytes(&self, data: &[u8]) -> Result<String> {
        let hash = sha256_hex(data);
        let target = self.blob_path(&hash);
        if !target.exists() {
            let tmp = self
                .blobs_dir
                .join(format!("{}.{}.tmp", hash, Uuid::new_v4()));
            {
                let mut f = File::create(&tmp)?;
                f.write_all(data)?;
                f.sync_all()?;
            }
            if let Err(e) = fs::rename(&tmp, &target) {
                if target.exists() {
                    let _ = fs::remove_file(&tmp);
                } else {
                    let _ = fs::remove_file(&tmp);
                    return Err(e.into());
                }
            }
        }
        self.db.record_blob(&hash, data.len() as u64, Some(data))?;
        Ok(hash)
    }

    pub fn write_blob_from_file(&self, src_path: &Path) -> Result<(String, u64)> {
        let mut src = File::open(src_path)?;
        let tmp = self
            .blobs_dir
            .join(format!("upload-{}.tmp", Uuid::new_v4()));
        let mut out = File::create(&tmp)?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;

        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])?;
            total += n as u64;
        }
        out.sync_all()?;
        drop(out);

        let hash = hex::encode(hasher.finalize());
        let target = self.blob_path(&hash);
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
        let inline = if total as usize <= INLINE_BLOB_LIMIT {
            fs::read(&target).ok()
        } else {
            None
        };
        self.db.record_blob(&hash, total, inline.as_deref())?;
        Ok((hash, total))
    }

    pub fn read_blob_bytes(&self, hash: &str) -> Result<Vec<u8>> {
        if !is_valid_sha256_hex(hash) {
            return Err(anyhow!("invalid blob hash"));
        }
        if let Some(inline) = self.db.read_inline_blob(hash) {
            return Ok(inline);
        }
        let data = fs::read(self.blob_path(hash))?;
        Ok(data)
    }

    pub fn get_node(&self, id: &str) -> Option<&ChangeNode> {
        self.nodes.get(id)
    }

    pub fn all_node_ids(&self) -> Vec<String> {
        self.nodes.keys().cloned().collect()
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn get_item_head(&self, item_key: &str) -> Option<&ItemHeadState> {
        self.item_heads.get(item_key)
    }

    pub fn all_item_heads(&self) -> Vec<ItemHeadState> {
        let mut heads: Vec<ItemHeadState> = self.item_heads.values().cloned().collect();
        heads.sort_by(|a, b| a.item_key.cmp(&b.item_key));
        heads
    }

    pub fn active_node_for_item(&self, item_key: &str) -> Option<&ChangeNode> {
        let head = self.item_heads.get(item_key)?;
        self.nodes.get(&head.active_tip)
    }

    fn persist_node(&self, node: &ChangeNode) -> Result<()> {
        self.db.insert_change_node(node)
    }

    fn sync_projection_for_item(&self, item_key: &str) {
        let Some(head) = self.item_heads.get(item_key) else {
            return;
        };
        let Some(active) = self.nodes.get(&head.active_tip) else {
            return;
        };
        let fallback_id = head.item_key.strip_prefix("memo:");
        let memo_payload = if head.kind == ItemKind::Memo {
            active
                .blob_hash
                .as_deref()
                .and_then(|h| self.read_blob_bytes(h).ok())
                .and_then(|b| MemoPayload::from_blob_bytes(fallback_id, &b).ok())
        } else {
            None
        };
        let _ = self
            .db
            .upsert_item_projection(head, active, memo_payload.as_ref());
    }

    fn recompute_item_head(&mut self, item_key: &str) -> Option<ItemHeadState> {
        let ids = self.item_nodes.get(item_key)?;
        let mut has_children: HashSet<String> = HashSet::new();
        let mut kind = ItemKind::File;

        for id in ids {
            if let Some(node) = self.nodes.get(id) {
                kind = node.kind;
                for p in &node.parents {
                    has_children.insert(p.clone());
                }
            }
        }

        let mut tips: Vec<String> = ids
            .iter()
            .filter(|id| !has_children.contains(*id))
            .cloned()
            .collect();
        tips.sort();
        tips.dedup();

        // Sort tips deterministically: newest timestamp first, then highest node id.
        tips.sort_by(|a, b| {
            let na = self.nodes.get(a);
            let nb = self.nodes.get(b);
            match (na, nb) {
                (Some(na), Some(nb)) => nb
                    .timestamp_ms
                    .cmp(&na.timestamp_ms)
                    .then_with(|| nb.seq.cmp(&na.seq))
                    .then_with(|| nb.id.cmp(&na.id)),
                _ => b.cmp(a),
            }
        });

        let active_tip = tips.first().cloned().unwrap_or_default();
        let conflicted = tips.len() > 1;
        let head = ItemHeadState {
            item_key: item_key.to_string(),
            kind,
            tips,
            active_tip,
            conflicted,
            node_count: ids.len(),
        };
        self.item_heads.insert(item_key.to_string(), head.clone());
        Some(head)
    }

    fn build_summary(
        &self,
        kind: ItemKind,
        action: ChangeAction,
        prev_blob: Option<&str>,
        new_blob: Option<&str>,
        new_size: u64,
        title: Option<&str>,
    ) -> String {
        match action {
            ChangeAction::Delete => match kind {
                ItemKind::Memo => format!("Deleted memo {}", title.unwrap_or("")).trim().to_string(),
                ItemKind::File => format!("Deleted file {}", title.unwrap_or("")).trim().to_string(),
            },
            ChangeAction::Create => {
                if kind == ItemKind::Memo {
                    format!("Created memo \"{}\"", title.unwrap_or("Untitled"))
                } else {
                    format!("Added file ({})", format_bytes(new_size))
                }
            }
            _ => {
                if let (Some(old_h), Some(new_h)) = (prev_blob, new_blob) {
                    if old_h == new_h {
                        return format!("Updated metadata ({})", format_bytes(new_size));
                    }
                    if let (Ok(old_b), Ok(new_b)) =
                        (self.read_blob_bytes(old_h), self.read_blob_bytes(new_h))
                    {
                        if let (Some(old_txt), Some(new_txt)) = (
                            extract_diffable_text(kind, &old_b),
                            extract_diffable_text(kind, &new_b),
                        ) {
                            let (ins, del) = count_line_changes(&old_txt, &new_txt);
                            return format!("+{} -{} lines", ins, del);
                        }
                    }
                }
                format!("Updated ({})", format_bytes(new_size))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn commit_local_change(
        &mut self,
        item_key: &str,
        kind: ItemKind,
        requested_action: Option<ChangeAction>,
        blob_hash: Option<String>,
        size: u64,
        title: Option<String>,
        custom_summary: Option<String>,
        override_parents: Option<Vec<String>>,
        author: &AuthorInfo,
    ) -> Result<ChangeNode> {
        let existing_head = self.item_heads.get(item_key).cloned();
        let mut parents = override_parents.unwrap_or_else(|| {
            existing_head
                .as_ref()
                .map(|h| h.tips.clone())
                .unwrap_or_default()
        });
        parents.sort();
        parents.dedup();

        let prev_active_node = existing_head
            .as_ref()
            .and_then(|h| self.nodes.get(&h.active_tip));
        let prev_blob = prev_active_node.and_then(|n| n.blob_hash.as_deref());

        let action = requested_action.unwrap_or_else(|| {
            if parents.is_empty() {
                ChangeAction::Create
            } else if blob_hash.is_none() {
                ChangeAction::Delete
            } else if prev_active_node.map(|n| n.blob_hash.is_none()).unwrap_or(false) {
                ChangeAction::Create
            } else {
                ChangeAction::Update
            }
        });

        // Skip redundant no-op commits when there is a single active tip with identical state
        if parents.len() <= 1 && action != ChangeAction::Restore && action != ChangeAction::Merge {
            if let Some(prev) = prev_active_node {
                let same_blob = prev.blob_hash == blob_hash;
                let same_title = prev.title == title;
                if same_blob && same_title && prev.action != ChangeAction::Delete {
                    return Ok(prev.clone());
                }
                if blob_hash.is_none() && prev.blob_hash.is_none() {
                    return Ok(prev.clone());
                }
            }
        }

        let max_parent_seq = parents
            .iter()
            .filter_map(|pid| self.nodes.get(pid))
            .map(|n| n.seq)
            .max()
            .unwrap_or(0);

        let now_ms = Utc::now().timestamp_millis();
        // Ensure monotonic timestamp compared to parents if system clock skewed slightly backward
        let max_parent_ts = parents
            .iter()
            .filter_map(|pid| self.nodes.get(pid))
            .map(|n| n.timestamp_ms)
            .max()
            .unwrap_or(0);
        let timestamp_ms = now_ms.max(max_parent_ts + 1);

        let summary = custom_summary.unwrap_or_else(|| {
            self.build_summary(
                kind,
                action,
                prev_blob,
                blob_hash.as_deref(),
                size,
                title.as_deref(),
            )
        });

        let mut node = ChangeNode {
            id: String::new(),
            parents,
            item_key: item_key.to_string(),
            kind,
            action,
            blob_hash,
            size,
            title,
            summary,
            author_node_id: author.node_id.clone(),
            author_name: author.node_name.clone(),
            author_os: author.os_name.clone(),
            timestamp_ms,
            seq: max_parent_seq + 1,
        };
        node.id = node.compute_id()?;

        self.persist_node(&node)?;
        self.item_nodes
            .entry(node.item_key.clone())
            .or_default()
            .push(node.id.clone());
        let key = node.item_key.clone();
        self.nodes.insert(node.id.clone(), node.clone());
        self.recompute_item_head(&key);
        self.sync_projection_for_item(&key);

        Ok(node)
    }

    pub fn ingest_remote_node(&mut self, node: ChangeNode) -> Result<IngestOutcome> {
        if !node.verify_id() {
            return Err(anyhow!("remote node {} failed hash verification", node.id));
        }
        if let Some(ref hash) = node.blob_hash {
            if !self.has_blob(hash) {
                return Err(anyhow!(
                    "missing blob {} required by node {}",
                    hash,
                    node.id
                ));
            }
        }
        if self.nodes.contains_key(&node.id) {
            let head = self.item_heads.get(&node.item_key);
            return Ok(IngestOutcome {
                is_new: false,
                active_tip_changed: false,
                conflicted: head.map(|h| h.conflicted).unwrap_or(false),
                item_key: node.item_key,
            });
        }

        let prev_active = self
            .item_heads
            .get(&node.item_key)
            .map(|h| h.active_tip.clone());

        self.persist_node(&node)?;
        let item_key = node.item_key.clone();
        self.item_nodes
            .entry(item_key.clone())
            .or_default()
            .push(node.id.clone());
        self.nodes.insert(node.id.clone(), node);

        let new_head = self
            .recompute_item_head(&item_key)
            .ok_or_else(|| anyhow!("failed to recompute head"))?;
        self.sync_projection_for_item(&item_key);

        let active_tip_changed = prev_active.as_deref() != Some(new_head.active_tip.as_str());

        Ok(IngestOutcome {
            is_new: true,
            active_tip_changed,
            conflicted: new_head.conflicted,
            item_key,
        })
    }

    pub fn rollback_to_node(
        &mut self,
        item_key: &str,
        target_node_id: &str,
        author: &AuthorInfo,
    ) -> Result<ChangeNode> {
        let target = self
            .nodes
            .get(target_node_id)
            .ok_or_else(|| anyhow!("target node not found"))?
            .clone();
        if target.item_key != item_key {
            return Err(anyhow!("target node does not belong to {}", item_key));
        }
        let short = &target.id[..8.min(target.id.len())];
        let summary = format!("Restored to node #{} (seq #{})", short, target.seq);
        self.commit_local_change(
            item_key,
            target.kind,
            Some(ChangeAction::Restore),
            target.blob_hash,
            target.size,
            target.title,
            Some(summary),
            None,
            author,
        )
    }

    pub fn resolve_conflict(
        &mut self,
        item_key: &str,
        chosen_node_id: &str,
        author: &AuthorInfo,
    ) -> Result<ChangeNode> {
        let head = self
            .item_heads
            .get(item_key)
            .ok_or_else(|| anyhow!("item not found"))?
            .clone();
        if !head.tips.iter().any(|t| t == chosen_node_id) {
            return Err(anyhow!("chosen node is not one of the current branch tips"));
        }
        let chosen = self
            .nodes
            .get(chosen_node_id)
            .ok_or_else(|| anyhow!("chosen node missing"))?
            .clone();
        let short = &chosen.id[..8.min(chosen.id.len())];
        let summary = format!(
            "Merged {} branches (adopted #{} by {})",
            head.tips.len(),
            short,
            chosen.author_name
        );
        self.commit_local_change(
            item_key,
            chosen.kind,
            Some(ChangeAction::Merge),
            chosen.blob_hash,
            chosen.size,
            chosen.title,
            Some(summary),
            Some(head.tips),
            author,
        )
    }

    pub fn list_memos(&self) -> Vec<MemoView> {
        let mut memos = Vec::new();
        for head in self.item_heads.values() {
            if head.kind != ItemKind::Memo {
                continue;
            }
            let Some(active) = self.nodes.get(&head.active_tip) else {
                continue;
            };
            let id = head
                .item_key
                .strip_prefix("memo:")
                .unwrap_or(&head.item_key)
                .to_string();

            if let Some(ref hash) = active.blob_hash {
                if let Ok(bytes) = self.read_blob_bytes(hash) {
                    if let Ok(payload) = MemoPayload::from_blob_bytes(Some(&id), &bytes) {
                        memos.push(MemoView {
                            id: payload.id,
                            item_key: head.item_key.clone(),
                            title: payload.title,
                            content: payload.content,
                            tags: payload.tags,
                            pinned: payload.pinned,
                            deleted: false,
                            active_tip: head.active_tip.clone(),
                            tips: head.tips.clone(),
                            conflicted: head.conflicted,
                            node_count: head.node_count,
                            updated_at_ms: active.timestamp_ms,
                            last_author: active.author_name.clone(),
                            last_os: active.author_os.clone(),
                        });
                        continue;
                    }
                }
            }

            memos.push(MemoView {
                id,
                item_key: head.item_key.clone(),
                title: active.title.clone().unwrap_or_else(|| "Deleted Memo".into()),
                content: String::new(),
                tags: vec![],
                pinned: false,
                deleted: true,
                active_tip: head.active_tip.clone(),
                tips: head.tips.clone(),
                conflicted: head.conflicted,
                node_count: head.node_count,
                updated_at_ms: active.timestamp_ms,
                last_author: active.author_name.clone(),
                last_os: active.author_os.clone(),
            });
        }

        memos.sort_by(|a, b| {
            b.pinned
                .cmp(&a.pinned)
                .then_with(|| a.deleted.cmp(&b.deleted))
                .then_with(|| b.updated_at_ms.cmp(&a.updated_at_ms))
        });
        memos
    }

    pub fn list_files(&self) -> Vec<FileView> {
        let mut files = Vec::new();
        for head in self.item_heads.values() {
            if head.kind != ItemKind::File {
                continue;
            }
            let Some(active) = self.nodes.get(&head.active_tip) else {
                continue;
            };
            let rel_path = head
                .item_key
                .strip_prefix("file:")
                .unwrap_or(&head.item_key)
                .to_string();
            let deleted = active.blob_hash.is_none();
            let is_text = !deleted
                && active.size <= 2 * 1024 * 1024
                && active
                    .blob_hash
                    .as_deref()
                    .and_then(|h| self.read_blob_bytes(h).ok())
                    .map(|b| std::str::from_utf8(&b).is_ok() && !b.contains(&0))
                    .unwrap_or(false);

            files.push(FileView {
                rel_path,
                item_key: head.item_key.clone(),
                blob_hash: active.blob_hash.clone(),
                size: active.size,
                deleted,
                is_text,
                active_tip: head.active_tip.clone(),
                tips: head.tips.clone(),
                conflicted: head.conflicted,
                node_count: head.node_count,
                updated_at_ms: active.timestamp_ms,
                last_author: active.author_name.clone(),
                last_os: active.author_os.clone(),
            });
        }
        files.sort_by(|a, b| {
            a.deleted
                .cmp(&b.deleted)
                .then_with(|| a.rel_path.cmp(&b.rel_path))
        });
        files
    }

    pub fn list_nodes(&self, item_key_filter: Option<&str>, limit: usize) -> Vec<ChangeNode> {
        let mut list: Vec<ChangeNode> = match item_key_filter {
            Some(key) => self
                .item_nodes
                .get(key)
                .map(|ids| {
                    ids.iter()
                        .filter_map(|id| self.nodes.get(id).cloned())
                        .collect()
                })
                .unwrap_or_default(),
            None => self.nodes.values().cloned().collect(),
        };

        list.sort_by(|a, b| {
            b.timestamp_ms
                .cmp(&a.timestamp_ms)
                .then_with(|| b.seq.cmp(&a.seq))
                .then_with(|| b.id.cmp(&a.id))
        });
        if limit > 0 && list.len() > limit {
            list.truncate(limit);
        }
        list
    }

    pub fn get_item_dag(&self, item_key: &str) -> Option<ItemDagView> {
        let head = self.item_heads.get(item_key)?.clone();
        let mut nodes: Vec<ChangeNode> = self
            .item_nodes
            .get(item_key)?
            .iter()
            .filter_map(|id| self.nodes.get(id).cloned())
            .collect();
        nodes.sort_by(|a, b| {
            b.seq
                .cmp(&a.seq)
                .then_with(|| b.timestamp_ms.cmp(&a.timestamp_ms))
                .then_with(|| b.id.cmp(&a.id))
        });

        let branch_tips = head
            .tips
            .iter()
            .filter_map(|id| self.nodes.get(id).cloned())
            .collect();

        Some(ItemDagView {
            head,
            nodes,
            branch_tips,
        })
    }

    pub fn diff_nodes(&self, node_a_id: &str, node_b_id: &str) -> Result<DiffResult> {
        let node_a = self
            .nodes
            .get(node_a_id)
            .ok_or_else(|| anyhow!("node A not found"))?
            .clone();
        let node_b = self
            .nodes
            .get(node_b_id)
            .ok_or_else(|| anyhow!("node B not found"))?
            .clone();

        let bytes_a = match &node_a.blob_hash {
            Some(h) => self.read_blob_bytes(h).unwrap_or_default(),
            None => Vec::new(),
        };
        let bytes_b = match &node_b.blob_hash {
            Some(h) => self.read_blob_bytes(h).unwrap_or_default(),
            None => Vec::new(),
        };

        let text_a = if node_a.blob_hash.is_none() {
            Some(String::new())
        } else {
            extract_diffable_text(node_a.kind, &bytes_a)
        };
        let text_b = if node_b.blob_hash.is_none() {
            Some(String::new())
        } else {
            extract_diffable_text(node_b.kind, &bytes_b)
        };

        if let (Some(ta), Some(tb)) = (text_a, text_b) {
            let diff = TextDiff::from_lines(&ta, &tb);
            let mut lines = Vec::new();
            let mut ins = 0usize;
            let mut del = 0usize;
            for change in diff.iter_all_changes() {
                let tag = match change.tag() {
                    ChangeTag::Equal => "equal",
                    ChangeTag::Insert => {
                        ins += 1;
                        "insert"
                    }
                    ChangeTag::Delete => {
                        del += 1;
                        "delete"
                    }
                };
                lines.push(DiffLine {
                    tag: tag.to_string(),
                    old_line: change.old_index().map(|i| i + 1),
                    new_line: change.new_index().map(|i| i + 1),
                    text: change.to_string_lossy().trim_end_matches(&['\r', '\n'][..]).to_string(),
                });
            }
            return Ok(DiffResult {
                node_a,
                node_b,
                is_text: true,
                lines,
                summary: format!("+{} -{} lines", ins, del),
            });
        }

        let summary = format!(
            "Binary comparison: {} -> {}",
            format_bytes(node_a.size),
            format_bytes(node_b.size)
        );
        Ok(DiffResult {
            node_a,
            node_b,
            is_text: false,
            lines: Vec::new(),
            summary,
        })
    }
}

fn extract_diffable_text(kind: ItemKind, bytes: &[u8]) -> Option<String> {
    if bytes.len() > 2 * 1024 * 1024 {
        return None;
    }
    match kind {
        ItemKind::Memo => {
            let memo = MemoPayload::from_blob_bytes(None, bytes).ok()?;
            let tags = if memo.tags.is_empty() {
                String::new()
            } else {
                format!("\nTags: {}", memo.tags.join(", "))
            };
            Some(format!("# {}{}\n\n{}", memo.title, tags, memo.content))
        }
        ItemKind::File => {
            if bytes.contains(&0) {
                return None;
            }
            std::str::from_utf8(bytes).ok().map(|s| s.to_string())
        }
    }
}

fn count_line_changes(old: &str, new: &str) -> (usize, usize) {
    let diff = TextDiff::from_lines(old, new);
    let mut ins = 0usize;
    let mut del = 0usize;
    for c in diff.iter_all_changes() {
        match c.tag() {
            ChangeTag::Insert => ins += 1,
            ChangeTag::Delete => del += 1,
            ChangeTag::Equal => {}
        }
    }
    (ins, del)
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
