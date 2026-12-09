use crate::crypto::{sha256_hex, verify_ed25519_hex, NodeKeypair};
use crate::dag::{
    format_bytes, AuthorInfo, ChangeAction, ChangeNode, DagStore, DiffLine, DiffResult, FileView,
    ItemDagView, ItemHeadState, ItemKind, MemoPayload, MemoView,
};
use crate::db::SqliteStore;
use anyhow::{anyhow, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use similar::{ChangeTag, TextDiff};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize)]
struct CanonicalTxBody<'a> {
    chain_id: &'a str,
    item_key: &'a str,
    kind: ItemKind,
    action: ChangeAction,
    base_tx_hash: &'a Option<String>,
    #[serde(default)]
    absorbed_txs: &'a [String],
    blob_hash: &'a Option<String>,
    size: u64,
    title: &'a Option<String>,
    summary: &'a str,
    author_node_id: &'a str,
    author_name: &'a str,
    author_os: &'a str,
    author_pubkey: &'a str,
    timestamp_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainTx {
    pub tx_hash: String,
    pub chain_id: String,
    pub item_key: String,
    pub kind: ItemKind,
    pub action: ChangeAction,
    pub base_tx_hash: Option<String>,
    #[serde(default)]
    pub absorbed_txs: Vec<String>,
    pub blob_hash: Option<String>,
    pub size: u64,
    pub title: Option<String>,
    pub summary: String,
    pub author_node_id: String,
    pub author_name: String,
    pub author_os: String,
    pub author_pubkey: String,
    pub timestamp_ms: i64,
    pub signature: String,
}

impl ChainTx {
    pub fn compute_hash(&self) -> Result<String> {
        let body = CanonicalTxBody {
            chain_id: &self.chain_id,
            item_key: &self.item_key,
            kind: self.kind,
            action: self.action,
            base_tx_hash: &self.base_tx_hash,
            absorbed_txs: &self.absorbed_txs,
            blob_hash: &self.blob_hash,
            size: self.size,
            title: &self.title,
            summary: &self.summary,
            author_node_id: &self.author_node_id,
            author_name: &self.author_name,
            author_os: &self.author_os,
            author_pubkey: &self.author_pubkey,
            timestamp_ms: self.timestamp_ms,
        };
        Ok(sha256_hex(&serde_json::to_vec(&body)?))
    }

    pub fn sign(&mut self, keypair: &NodeKeypair) -> Result<()> {
        self.author_pubkey = keypair.pubkey_hex.clone();
        self.tx_hash = self.compute_hash()?;
        let msg = format!("meshnote-tx-v1|{}", self.tx_hash);
        self.signature = keypair.sign_hex(msg.as_bytes());
        Ok(())
    }

    pub fn verify(&self) -> bool {
        let Ok(expected) = self.compute_hash() else {
            return false;
        };
        if expected != self.tx_hash {
            return false;
        }
        let msg = format!("meshnote-tx-v1|{}", self.tx_hash);
        verify_ed25519_hex(&self.author_pubkey, msg.as_bytes(), &self.signature)
    }
}

#[derive(Debug, Clone, Serialize)]
struct CanonicalBlockHeader<'a> {
    chain_id: &'a str,
    height: u64,
    prev_hash: &'a str,
    timestamp_ms: i64,
    state_root: &'a str,
    tx_root: &'a str,
    proposer_id: &'a str,
    proposer_name: &'a str,
    proposer_os: &'a str,
    proposer_pubkey: &'a str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainBlock {
    pub block_hash: String,
    pub chain_id: String,
    pub height: u64,
    pub prev_hash: String,
    pub timestamp_ms: i64,
    pub state_root: String,
    pub tx_root: String,
    pub txs: Vec<ChainTx>,
    pub proposer_id: String,
    pub proposer_name: String,
    pub proposer_os: String,
    pub proposer_pubkey: String,
    pub signature: String,
}

impl ChainBlock {
    pub fn compute_tx_root(txs: &[ChainTx]) -> String {
        let joined: Vec<&str> = txs.iter().map(|t| t.tx_hash.as_str()).collect();
        sha256_hex(joined.join("|").as_bytes())
    }

    pub fn compute_hash(&self) -> Result<String> {
        let header = CanonicalBlockHeader {
            chain_id: &self.chain_id,
            height: self.height,
            prev_hash: &self.prev_hash,
            timestamp_ms: self.timestamp_ms,
            state_root: &self.state_root,
            tx_root: &self.tx_root,
            proposer_id: &self.proposer_id,
            proposer_name: &self.proposer_name,
            proposer_os: &self.proposer_os,
            proposer_pubkey: &self.proposer_pubkey,
        };
        Ok(sha256_hex(&serde_json::to_vec(&header)?))
    }

    pub fn verify_self(&self) -> bool {
        if self.height == 0 {
            let expected = create_genesis_block(&self.chain_id);
            return self.block_hash == expected.block_hash && self.prev_hash == GENESIS_PREV_HASH;
        }
        if Self::compute_tx_root(&self.txs) != self.tx_root {
            return false;
        }
        for tx in &self.txs {
            if !tx.verify() || tx.chain_id != self.chain_id {
                return false;
            }
        }
        let Ok(expected_hash) = self.compute_hash() else {
            return false;
        };
        if expected_hash != self.block_hash {
            return false;
        }
        let msg = format!("meshnote-block-v1|{}", self.block_hash);
        verify_ed25519_hex(&self.proposer_pubkey, msg.as_bytes(), &self.signature)
    }
}

pub fn create_genesis_block(chain_id: &str) -> ChainBlock {
    let mut b = ChainBlock {
        block_hash: String::new(),
        chain_id: chain_id.to_string(),
        height: 0,
        prev_hash: GENESIS_PREV_HASH.to_string(),
        timestamp_ms: 0,
        state_root: sha256_hex(format!("genesis-empty-state:{}", chain_id).as_bytes()),
        tx_root: ChainBlock::compute_tx_root(&[]),
        txs: Vec::new(),
        proposer_id: "genesis".to_string(),
        proposer_name: "Genesis".to_string(),
        proposer_os: "chain".to_string(),
        proposer_pubkey: "00".repeat(32),
        signature: "00".repeat(64),
    };
    b.block_hash = b.compute_hash().unwrap_or_default();
    b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockView {
    pub block_hash: String,
    pub chain_id: String,
    pub height: u64,
    pub prev_hash: String,
    pub timestamp_ms: i64,
    pub state_root: String,
    pub tx_root: String,
    pub txs: Vec<ChainTx>,
    pub proposer_id: String,
    pub proposer_name: String,
    pub proposer_os: String,
    pub proposer_pubkey: String,
    pub signature: String,
    pub is_canonical: bool,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainOverview {
    pub chain_id: String,
    pub height: u64,
    pub head_block_hash: String,
    pub genesis_hash: String,
    pub state_root: String,
    pub total_blocks: usize,
    pub canonical_blocks: usize,
    pub fork_blocks: usize,
    pub total_txs: usize,
    pub associated_memos: usize,
    pub associated_files: usize,
    pub conflicted_items: usize,
    pub verified_ok: bool,
    pub local_pubkey: String,
    pub chains: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ChainIngestOutcome {
    pub new_blocks: usize,
    pub changed_files: Vec<String>,
    pub any_conflict: bool,
}

#[derive(Debug, Clone)]
struct IndexedItemTx {
    tx: ChainTx,
    block_height: u64,
}

pub struct ChainStore {
    pub chain_id: String,
    pub keypair: NodeKeypair,
    pub author: AuthorInfo,
    pub db: Arc<SqliteStore>,
    pub blocks: HashMap<String, ChainBlock>,
    canonical_path: Vec<String>, // block_hashes from height 0..=head
    canonical_set: HashSet<String>,
    tx_to_block: HashMap<String, (String, u64)>, // tx_hash -> (block_hash, height)
    canonical_txs: HashMap<String, IndexedItemTx>,
    item_txs: HashMap<String, Vec<IndexedItemTx>>,
    item_conflicts: HashMap<String, Vec<ChainTx>>, // unabsorbed fork txs on same item_key
    item_absorbed: HashMap<String, Vec<IndexedItemTx>>, // absorbed fork txs kept for full history
    active_state: BTreeMap<String, Option<String>>, // item_key -> active blob_hash
    reconciling_forks: bool,
}

impl ChainStore {
    pub fn open(
        chain_id: &str,
        keypair: NodeKeypair,
        author: AuthorInfo,
        dag: &DagStore,
    ) -> Result<Self> {
        let db = Arc::clone(dag.db());
        let mut store = Self {
            chain_id: chain_id.to_string(),
            keypair,
            author,
            db,
            blocks: HashMap::new(),
            canonical_path: Vec::new(),
            canonical_set: HashSet::new(),
            tx_to_block: HashMap::new(),
            canonical_txs: HashMap::new(),
            item_txs: HashMap::new(),
            item_conflicts: HashMap::new(),
            item_absorbed: HashMap::new(),
            active_state: BTreeMap::new(),
            reconciling_forks: false,
        };
        store.load_or_init_from_db(dag)?;
        Ok(store)
    }

    fn load_or_init_from_db(&mut self, dag: &DagStore) -> Result<()> {
        let raw_blocks = self.db.load_all_chain_blocks_json()?;
        for raw in raw_blocks {
            if let Ok(b) = serde_json::from_str::<ChainBlock>(&raw) {
                if b.chain_id == self.chain_id && b.verify_self() {
                    self.blocks.insert(b.block_hash.clone(), b);
                }
            }
        }

        let genesis = create_genesis_block(&self.chain_id);
        if !self.blocks.contains_key(&genesis.block_hash) {
            self.persist_block(&genesis, true)?;
            self.blocks.insert(genesis.block_hash.clone(), genesis);
        }

        self.rebuild_canonical_projection(dag)?;

        // Migrate existing v0.3.x DAG items into Block #1 if chain only has Genesis
        if self.head_height() == 0 && self.chain_id == "main" {
            let mut migration_txs = Vec::new();
            for head in dag.all_item_heads() {
                if let Some(active) = dag.active_node_for_item(&head.item_key) {
                    let mut tx = ChainTx {
                        tx_hash: String::new(),
                        chain_id: self.chain_id.clone(),
                        item_key: active.item_key.clone(),
                        kind: active.kind,
                        action: active.action,
                        base_tx_hash: None,
                        absorbed_txs: Vec::new(),
                        blob_hash: active.blob_hash.clone(),
                        size: active.size,
                        title: active.title.clone(),
                        summary: format!("Migrated onto chain ({})", active.summary),
                        author_node_id: self.author.node_id.clone(),
                        author_name: active.author_name.clone(),
                        author_os: active.author_os.clone(),
                        author_pubkey: self.keypair.pubkey_hex.clone(),
                        timestamp_ms: active.timestamp_ms,
                        signature: String::new(),
                    };
                    tx.sign(&self.keypair)?;
                    migration_txs.push(tx);
                }
            }
            if !migration_txs.is_empty() {
                self.seal_new_block(migration_txs, dag)?;
            }
        }

        Ok(())
    }

    pub fn head_height(&self) -> u64 {
        self.canonical_path
            .last()
            .and_then(|h| self.blocks.get(h))
            .map(|b| b.height)
            .unwrap_or(0)
    }

    pub fn head_hash(&self) -> String {
        self.canonical_path
            .last()
            .cloned()
            .unwrap_or_else(|| create_genesis_block(&self.chain_id).block_hash)
    }

    pub fn genesis_hash(&self) -> String {
        create_genesis_block(&self.chain_id).block_hash
    }

    pub fn all_block_hashes_ordered(&self) -> Vec<(u64, String)> {
        let mut list: Vec<(u64, String)> = self
            .blocks
            .values()
            .map(|b| (b.height, b.block_hash.clone()))
            .collect();
        list.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        list
    }

    pub fn get_block(&self, hash: &str) -> Option<&ChainBlock> {
        self.blocks.get(hash)
    }

    fn persist_block(&self, block: &ChainBlock, is_canonical: bool) -> Result<()> {
        let json = serde_json::to_string(block)?;
        self.db.insert_chain_block_json(
            &block.block_hash,
            &block.chain_id,
            block.height,
            &block.prev_hash,
            block.timestamp_ms,
            &block.state_root,
            &block.tx_root,
            &block.proposer_id,
            &block.proposer_name,
            &block.proposer_os,
            &block.proposer_pubkey,
            &block.signature,
            &json,
            is_canonical,
        )
    }

    fn compute_state_root(state: &BTreeMap<String, Option<String>>) -> String {
        let mut buf = String::new();
        for (k, v) in state {
            buf.push_str(k);
            buf.push('=');
            buf.push_str(v.as_deref().unwrap_or("DELETED"));
            buf.push(';');
        }
        sha256_hex(buf.as_bytes())
    }

    pub fn seal_new_block(&mut self, txs: Vec<ChainTx>, dag: &DagStore) -> Result<ChainBlock> {
        let head_hash = self.head_hash();
        let head_block = self
            .blocks
            .get(&head_hash)
            .ok_or_else(|| anyhow!("missing canonical head block"))?;
        let next_height = head_block.height + 1;
        let now_ms = Utc::now().timestamp_millis().max(head_block.timestamp_ms + 1);

        let mut next_state = self.active_state.clone();
        for tx in &txs {
            next_state.insert(tx.item_key.clone(), tx.blob_hash.clone());
        }
        let state_root = Self::compute_state_root(&next_state);
        let tx_root = ChainBlock::compute_tx_root(&txs);

        let mut block = ChainBlock {
            block_hash: String::new(),
            chain_id: self.chain_id.clone(),
            height: next_height,
            prev_hash: head_hash,
            timestamp_ms: now_ms,
            state_root,
            tx_root,
            txs,
            proposer_id: self.author.node_id.clone(),
            proposer_name: self.author.node_name.clone(),
            proposer_os: self.author.os_name.clone(),
            proposer_pubkey: self.keypair.pubkey_hex.clone(),
            signature: String::new(),
        };
        block.block_hash = block.compute_hash()?;
        let msg = format!("meshnote-block-v1|{}", block.block_hash);
        block.signature = self.keypair.sign_hex(msg.as_bytes());

        self.persist_block(&block, true)?;
        self.blocks.insert(block.block_hash.clone(), block.clone());
        self.rebuild_canonical_projection(dag)?;
        Ok(block)
    }

    pub fn commit_item_change(
        &mut self,
        item_key: &str,
        kind: ItemKind,
        requested_action: Option<ChangeAction>,
        blob_hash: Option<String>,
        size: u64,
        title: Option<String>,
        custom_summary: Option<String>,
        absorbed_txs: Vec<String>,
        dag: &DagStore,
    ) -> Result<(ChainBlock, ChangeNode)> {
        let prev_tx = self.item_txs.get(item_key).and_then(|v| v.last());
        let base_tx_hash = prev_tx.map(|t| t.tx.tx_hash.clone());
        let prev_blob = prev_tx.and_then(|t| t.tx.blob_hash.as_deref());

        let action = requested_action.unwrap_or_else(|| {
            if prev_tx.is_none() {
                ChangeAction::Create
            } else if blob_hash.is_none() {
                ChangeAction::Delete
            } else if prev_blob.is_none() {
                ChangeAction::Create
            } else {
                ChangeAction::Update
            }
        });

        // Deduplicate no-op commits when item has no active conflict
        let has_conflict = self.item_conflicts.contains_key(item_key);
        if !has_conflict && action != ChangeAction::Restore && action != ChangeAction::Merge {
            if let Some(prev) = prev_tx {
                let same_blob = prev.tx.blob_hash == blob_hash;
                let same_title = prev.tx.title == title;
                if same_blob && same_title && prev.tx.action != ChangeAction::Delete {
                    return Ok((
                        self.blocks[&self.head_hash()].clone(),
                        self.tx_to_change_node(prev, Some(self.tx_to_seq(item_key, &prev.tx.tx_hash))),
                    ));
                }
                if blob_hash.is_none() && prev.tx.blob_hash.is_none() {
                    return Ok((
                        self.blocks[&self.head_hash()].clone(),
                        self.tx_to_change_node(prev, Some(self.tx_to_seq(item_key, &prev.tx.tx_hash))),
                    ));
                }
            }
        }

        let summary = custom_summary.unwrap_or_else(|| {
            build_tx_summary(dag, kind, action, prev_blob, blob_hash.as_deref(), size, title.as_deref())
        });

        let prev_ts = prev_tx.map(|t| t.tx.timestamp_ms).unwrap_or(0);
        let ts = Utc::now().timestamp_millis().max(prev_ts + 1);

        let mut tx = ChainTx {
            tx_hash: String::new(),
            chain_id: self.chain_id.clone(),
            item_key: item_key.to_string(),
            kind,
            action,
            base_tx_hash,
            absorbed_txs,
            blob_hash,
            size,
            title,
            summary,
            author_node_id: self.author.node_id.clone(),
            author_name: self.author.node_name.clone(),
            author_os: self.author.os_name.clone(),
            author_pubkey: self.keypair.pubkey_hex.clone(),
            timestamp_ms: ts,
            signature: String::new(),
        };
        tx.sign(&self.keypair)?;
        let tx_hash = tx.tx_hash.clone();

        let block = self.seal_new_block(vec![tx], dag)?;
        let indexed = self
            .canonical_txs
            .get(&tx_hash)
            .ok_or_else(|| anyhow!("committed tx missing from projection"))?;
        let seq = self.tx_to_seq(item_key, &tx_hash);
        let node = self.tx_to_change_node(indexed, Some(seq));
        Ok((block, node))
    }

    pub fn ingest_remote_blocks(
        &mut self,
        mut incoming: Vec<ChainBlock>,
        dag: &DagStore,
    ) -> Result<ChainIngestOutcome> {
        incoming.sort_by_key(|b| b.height);
        let prev_state = self.active_state.clone();
        let mut new_blocks = 0usize;

        for block in incoming {
            if block.chain_id != self.chain_id {
                continue;
            }
            if self.blocks.contains_key(&block.block_hash) {
                continue;
            }
            if !block.verify_self() {
                tracing::warn!("Rejected invalid/unverified block {}", block.block_hash);
                continue;
            }
            // Check all referenced blobs exist locally
            let mut missing_blob = false;
            for tx in &block.txs {
                if let Some(ref h) = tx.blob_hash {
                    if !dag.has_blob(h) {
                        missing_blob = true;
                        break;
                    }
                }
            }
            if missing_blob {
                tracing::warn!("Skipping block {} due to missing blob", block.block_hash);
                continue;
            }

            self.persist_block(&block, false)?;
            self.blocks.insert(block.block_hash.clone(), block);
            new_blocks += 1;
        }

        if new_blocks == 0 {
            return Ok(ChainIngestOutcome {
                new_blocks: 0,
                changed_files: Vec::new(),
                any_conflict: !self.item_conflicts.is_empty(),
            });
        }

        self.rebuild_canonical_projection(dag)?;
        self.reconcile_fork_branches(dag)?;

        let mut changed_files = Vec::new();
        let all_keys: HashSet<String> = prev_state
            .keys()
            .chain(self.active_state.keys())
            .cloned()
            .collect();
        for key in all_keys {
            if prev_state.get(&key) != self.active_state.get(&key) {
                if let Some(rel) = key.strip_prefix("file:") {
                    changed_files.push(rel.to_string());
                }
            }
        }

        Ok(ChainIngestOutcome {
            new_blocks,
            changed_files,
            any_conflict: !self.item_conflicts.is_empty(),
        })
    }

    fn rebuild_canonical_projection(&mut self, dag: &DagStore) -> Result<()> {
        let genesis_hash = self.genesis_hash();
        let mut connected_heights: HashMap<String, u64> = HashMap::new();

        // BFS from genesis so only blocks connected to genesis with valid height+1 are candidates
        let mut queue = std::collections::VecDeque::new();
        if self.blocks.contains_key(&genesis_hash) {
            connected_heights.insert(genesis_hash.clone(), 0);
            queue.push_back(genesis_hash.clone());
        }

        let mut children_map: HashMap<String, Vec<String>> = HashMap::new();
        for b in self.blocks.values() {
            if b.height > 0 {
                children_map
                    .entry(b.prev_hash.clone())
                    .or_default()
                    .push(b.block_hash.clone());
            }
        }

        while let Some(cur) = queue.pop_front() {
            let cur_h = connected_heights[&cur];
            if let Some(children) = children_map.get(&cur) {
                for ch in children {
                    if let Some(cb) = self.blocks.get(ch) {
                        if cb.height == cur_h + 1 {
                            connected_heights.insert(ch.clone(), cb.height);
                            queue.push_back(ch.clone());
                        }
                    }
                }
            }
        }

        // Deterministic fork choice: highest height, then earliest timestamp, then lowest block_hash
        let best_head = connected_heights
            .keys()
            .filter_map(|h| self.blocks.get(h))
            .max_by(|a, b| {
                a.height
                    .cmp(&b.height)
                    .then_with(|| b.timestamp_ms.cmp(&a.timestamp_ms))
                    .then_with(|| b.block_hash.cmp(&a.block_hash))
            })
            .map(|b| b.block_hash.clone())
            .unwrap_or_else(|| genesis_hash.clone());

        let mut path = Vec::new();
        let mut cursor = Some(best_head.clone());
        while let Some(bh) = cursor {
            if let Some(b) = self.blocks.get(&bh) {
                path.push(bh.clone());
                if b.height == 0 {
                    break;
                }
                cursor = Some(b.prev_hash.clone());
            } else {
                break;
            }
        }
        path.reverse();

        self.canonical_path = path;
        self.canonical_set = self.canonical_path.iter().cloned().collect();

        self.tx_to_block.clear();
        self.canonical_txs.clear();
        self.item_txs.clear();
        self.active_state.clear();

        let mut absorbed_set: HashSet<String> = HashSet::new();

        for bh in &self.canonical_path {
            let b = &self.blocks[bh];
            for tx in &b.txs {
                self.tx_to_block
                    .insert(tx.tx_hash.clone(), (bh.clone(), b.height));
                for abs in &tx.absorbed_txs {
                    absorbed_set.insert(abs.clone());
                }
                let indexed = IndexedItemTx {
                    tx: tx.clone(),
                    block_height: b.height,
                };
                self.canonical_txs
                    .insert(tx.tx_hash.clone(), indexed.clone());
                self.item_txs
                    .entry(tx.item_key.clone())
                    .or_default()
                    .push(indexed);
                self.active_state
                    .insert(tx.item_key.clone(), tx.blob_hash.clone());
            }
        }

        // Detect unabsorbed fork conflicts and preserve absorbed fork txs on connected non-canonical blocks
        self.item_conflicts.clear();
        self.item_absorbed.clear();
        for bh in connected_heights.keys() {
            if self.canonical_set.contains(bh) {
                continue;
            }
            let b = &self.blocks[bh];
            for tx in &b.txs {
                if self.canonical_txs.contains_key(&tx.tx_hash) {
                    continue;
                }
                if absorbed_set.contains(&tx.tx_hash) {
                    self.item_absorbed
                        .entry(tx.item_key.clone())
                        .or_default()
                        .push(IndexedItemTx {
                            tx: tx.clone(),
                            block_height: b.height,
                        });
                    continue;
                }
                let canon_tip = self.item_txs.get(&tx.item_key).and_then(|v| v.last());
                let is_conflict = match canon_tip {
                    Some(ct) => Some(ct.tx.tx_hash.as_str()) != tx.base_tx_hash.as_deref(),
                    None => false,
                };
                if is_conflict {
                    self.item_conflicts
                        .entry(tx.item_key.clone())
                        .or_default()
                        .push(tx.clone());
                }
            }
        }

        self.sync_db_projections(dag)?;
        Ok(())
    }

    fn reconcile_fork_branches(&mut self, dag: &DagStore) -> Result<()> {
        if self.reconciling_forks {
            return Ok(());
        }
        self.reconciling_forks = true;

        let mut absorbed_set: HashSet<String> = HashSet::new();
        for idx in self.canonical_txs.values() {
            for a in &idx.tx.absorbed_txs {
                absorbed_set.insert(a.clone());
            }
        }

        let mut fork_blocks: Vec<&ChainBlock> = self
            .blocks
            .values()
            .filter(|b| b.height > 0 && !self.canonical_set.contains(&b.block_hash))
            .collect();
        fork_blocks.sort_by(|a, b| a.height.cmp(&b.height).then_with(|| a.timestamp_ms.cmp(&b.timestamp_ms)));

        let mut to_reanchor: Vec<ChainTx> = Vec::new();
        let mut seen_tx_hashes: HashSet<String> = self.canonical_txs.keys().cloned().collect();
        let mut simulated_tips: HashMap<String, Option<String>> = self
            .item_txs
            .iter()
            .map(|(k, v)| (k.clone(), v.last().map(|t| t.tx.tx_hash.clone())))
            .collect();

        for fb in fork_blocks {
            for tx in &fb.txs {
                if seen_tx_hashes.contains(&tx.tx_hash) || absorbed_set.contains(&tx.tx_hash) {
                    continue;
                }
                let current_tip = simulated_tips.get(&tx.item_key).and_then(|o| o.as_deref());
                // Safe to auto-reanchor if canonical chain has NOT diverged on this item_key!
                if current_tip == tx.base_tx_hash.as_deref() {
                    seen_tx_hashes.insert(tx.tx_hash.clone());
                    simulated_tips.insert(tx.item_key.clone(), Some(tx.tx_hash.clone()));
                    to_reanchor.push(tx.clone());
                }
            }
        }

        if !to_reanchor.is_empty() {
            tracing::info!(
                "Re-anchoring {} non-conflicting transactions from fork blocks into canonical chain",
                to_reanchor.len()
            );
            let _ = self.seal_new_block(to_reanchor, dag);
        }

        self.reconciling_forks = false;
        Ok(())
    }

    fn sync_db_projections(&self, dag: &DagStore) -> Result<()> {
        let mut flat_txs: Vec<(usize, &str, u64, &ChangeNode, Option<&str>, &str, &str)> = Vec::new();
        let mut owned_nodes: Vec<(usize, String, u64, ChangeNode, Option<String>, String, String)> =
            Vec::new();

        for bh in &self.canonical_path {
            let b = &self.blocks[bh];
            for (idx, tx) in b.txs.iter().enumerate() {
                let indexed = IndexedItemTx {
                    tx: tx.clone(),
                    block_height: b.height,
                };
                let seq = self.tx_to_seq(&tx.item_key, &tx.tx_hash);
                let node = self.tx_to_change_node(&indexed, Some(seq));
                owned_nodes.push((
                    idx,
                    bh.clone(),
                    b.height,
                    node,
                    tx.base_tx_hash.clone(),
                    tx.author_pubkey.clone(),
                    tx.signature.clone(),
                ));
            }
        }
        for (idx, bh, height, node, base, pk, sig) in &owned_nodes {
            flat_txs.push((
                *idx,
                bh.as_str(),
                *height,
                node,
                base.as_deref(),
                pk.as_str(),
                sig.as_str(),
            ));
        }

        self.db.sync_chain_canonical_state(
            &self.chain_id,
            &format!("Sync Chain ({})", self.chain_id),
            &self.genesis_hash(),
            &self.head_hash(),
            self.head_height(),
            &self.canonical_set,
            &flat_txs,
        )?;

        self.db.clear_item_projections()?;
        for item_key in self.item_txs.keys() {
            let Some(head) = self.build_item_head_state(item_key) else {
                continue;
            };
            let Some(active_idx) = self.item_txs.get(item_key).and_then(|v| v.last()) else {
                continue;
            };
            let seq = self.tx_to_seq(item_key, &active_idx.tx.tx_hash);
            let active_node = self.tx_to_change_node(active_idx, Some(seq));
            let fallback_id = head.item_key.strip_prefix("memo:");
            let memo_payload = if head.kind == ItemKind::Memo {
                active_node
                    .blob_hash
                    .as_deref()
                    .and_then(|h| dag.read_blob_bytes(h).ok())
                    .and_then(|b| MemoPayload::from_blob_bytes(fallback_id, &b).ok())
            } else {
                None
            };
            self.db
                .upsert_item_projection(&head, &active_node, memo_payload.as_ref())?;
        }
        Ok(())
    }

    fn tx_to_seq(&self, item_key: &str, tx_hash: &str) -> u64 {
        if let Some(list) = self.item_txs.get(item_key) {
            if let Some(pos) = list.iter().position(|t| t.tx.tx_hash == tx_hash) {
                return (pos + 1) as u64;
            }
            return (list.len() + 1) as u64;
        }
        1
    }

    fn tx_to_change_node(&self, indexed: &IndexedItemTx, seq_opt: Option<u64>) -> ChangeNode {
        let tx = &indexed.tx;
        let mut parents = Vec::new();
        if let Some(ref b) = tx.base_tx_hash {
            parents.push(b.clone());
        }
        for abs in &tx.absorbed_txs {
            if !parents.contains(abs) {
                parents.push(abs.clone());
            }
        }
        ChangeNode {
            id: tx.tx_hash.clone(),
            parents,
            item_key: tx.item_key.clone(),
            kind: tx.kind,
            action: tx.action,
            blob_hash: tx.blob_hash.clone(),
            size: tx.size,
            title: tx.title.clone(),
            summary: format!("[Block #{}] {}", indexed.block_height, tx.summary),
            author_node_id: tx.author_node_id.clone(),
            author_name: tx.author_name.clone(),
            author_os: tx.author_os.clone(),
            timestamp_ms: tx.timestamp_ms,
            seq: seq_opt.unwrap_or(indexed.block_height.max(1)),
        }
    }

    fn find_any_tx(&self, tx_hash: &str) -> Option<(ChainTx, u64)> {
        if let Some(idx) = self.canonical_txs.get(tx_hash) {
            return Some((idx.tx.clone(), idx.block_height));
        }
        for b in self.blocks.values() {
            for tx in &b.txs {
                if tx.tx_hash == tx_hash {
                    return Some((tx.clone(), b.height));
                }
            }
        }
        None
    }

    fn build_item_head_state(&self, item_key: &str) -> Option<ItemHeadState> {
        let list = self.item_txs.get(item_key)?;
        let active = list.last()?;
        let mut tips = vec![active.tx.tx_hash.clone()];
        let mut fork_cnt = 0usize;
        if let Some(forks) = self.item_conflicts.get(item_key) {
            fork_cnt = forks.len();
            for f in forks {
                tips.push(f.tx_hash.clone());
            }
        }
        let absorbed_cnt = self
            .item_absorbed
            .get(item_key)
            .map(|v| v.len())
            .unwrap_or(0);
        Some(ItemHeadState {
            item_key: item_key.to_string(),
            kind: active.tx.kind,
            tips,
            active_tip: active.tx.tx_hash.clone(),
            conflicted: fork_cnt > 0,
            node_count: list.len() + fork_cnt + absorbed_cnt,
        })
    }

    pub fn active_blob_for_item(&self, item_key: &str) -> Option<(Option<String>, bool)> {
        let active = self.item_txs.get(item_key)?.last()?;
        Some((active.tx.blob_hash.clone(), active.tx.blob_hash.is_none()))
    }

    pub fn list_memos(&self, dag: &DagStore) -> Vec<MemoView> {
        let mut memos = Vec::new();
        for item_key in self.item_txs.keys() {
            let Some(head) = self.build_item_head_state(item_key) else {
                continue;
            };
            if head.kind != ItemKind::Memo {
                continue;
            }
            let Some(active) = self.item_txs.get(item_key).and_then(|v| v.last()) else {
                continue;
            };
            let id = item_key.strip_prefix("memo:").unwrap_or(item_key).to_string();

            if let Some(ref hash) = active.tx.blob_hash {
                if let Ok(bytes) = dag.read_blob_bytes(hash) {
                    if let Ok(payload) = MemoPayload::from_blob_bytes(Some(&id), &bytes) {
                        memos.push(MemoView {
                            id: payload.id,
                            item_key: item_key.clone(),
                            title: payload.title,
                            content: payload.content,
                            tags: payload.tags,
                            pinned: payload.pinned,
                            deleted: false,
                            active_tip: head.active_tip,
                            tips: head.tips,
                            conflicted: head.conflicted,
                            node_count: head.node_count,
                            updated_at_ms: active.tx.timestamp_ms,
                            last_author: active.tx.author_name.clone(),
                            last_os: active.tx.author_os.clone(),
                        });
                        continue;
                    }
                }
            }

            memos.push(MemoView {
                id,
                item_key: item_key.clone(),
                title: active
                    .tx
                    .title
                    .clone()
                    .unwrap_or_else(|| "Deleted Memo".into()),
                content: String::new(),
                tags: vec![],
                pinned: false,
                deleted: true,
                active_tip: head.active_tip,
                tips: head.tips,
                conflicted: head.conflicted,
                node_count: head.node_count,
                updated_at_ms: active.tx.timestamp_ms,
                last_author: active.tx.author_name.clone(),
                last_os: active.tx.author_os.clone(),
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

    pub fn list_files(&self, dag: &DagStore) -> Vec<FileView> {
        let mut files = Vec::new();
        for item_key in self.item_txs.keys() {
            let Some(head) = self.build_item_head_state(item_key) else {
                continue;
            };
            if head.kind != ItemKind::File {
                continue;
            }
            let Some(active) = self.item_txs.get(item_key).and_then(|v| v.last()) else {
                continue;
            };
            let rel_path = item_key.strip_prefix("file:").unwrap_or(item_key).to_string();
            let deleted = active.tx.blob_hash.is_none();
            let is_text = !deleted
                && active.tx.size <= 2 * 1024 * 1024
                && active
                    .tx
                    .blob_hash
                    .as_deref()
                    .and_then(|h| dag.read_blob_bytes(h).ok())
                    .map(|b| std::str::from_utf8(&b).is_ok() && !b.contains(&0))
                    .unwrap_or(false);

            files.push(FileView {
                rel_path,
                item_key: item_key.clone(),
                blob_hash: active.tx.blob_hash.clone(),
                size: active.tx.size,
                deleted,
                is_text,
                active_tip: head.active_tip,
                tips: head.tips,
                conflicted: head.conflicted,
                node_count: head.node_count,
                updated_at_ms: active.tx.timestamp_ms,
                last_author: active.tx.author_name.clone(),
                last_os: active.tx.author_os.clone(),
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
        let mut out = Vec::new();
        let keys: Vec<String> = match item_key_filter {
            Some(k) => vec![k.to_string()],
            None => self.item_txs.keys().cloned().collect(),
        };
        for key in keys {
            if let Some(list) = self.item_txs.get(&key) {
                for (i, idx) in list.iter().enumerate() {
                    out.push(self.tx_to_change_node(idx, Some((i + 1) as u64)));
                }
            }
            if let Some(absorbed) = self.item_absorbed.get(&key) {
                for a in absorbed {
                    out.push(self.tx_to_change_node(a, Some(a.block_height.max(1))));
                }
            }
            if let Some(forks) = self.item_conflicts.get(&key) {
                for f in forks {
                    let h = self
                        .blocks
                        .values()
                        .find(|b| b.txs.iter().any(|t| t.tx_hash == f.tx_hash))
                        .map(|b| b.height)
                        .unwrap_or(0);
                    let idx = IndexedItemTx {
                        tx: f.clone(),
                        block_height: h,
                    };
                    out.push(self.tx_to_change_node(&idx, None));
                }
            }
        }
        out.sort_by(|a, b| {
            b.timestamp_ms
                .cmp(&a.timestamp_ms)
                .then_with(|| b.seq.cmp(&a.seq))
                .then_with(|| b.id.cmp(&a.id))
        });
        if limit > 0 && out.len() > limit {
            out.truncate(limit);
        }
        out
    }

    pub fn get_item_dag(&self, item_key: &str) -> Option<ItemDagView> {
        let head = self.build_item_head_state(item_key)?;
        let mut nodes = self.list_nodes(Some(item_key), 0);
        nodes.sort_by(|a, b| {
            b.seq
                .cmp(&a.seq)
                .then_with(|| b.timestamp_ms.cmp(&a.timestamp_ms))
        });

        let branch_tips = head
            .tips
            .iter()
            .filter_map(|id| nodes.iter().find(|n| &n.id == id).cloned())
            .collect();

        Some(ItemDagView {
            head,
            nodes,
            branch_tips,
        })
    }

    pub fn get_node_view(&self, tx_hash: &str) -> Option<ChangeNode> {
        let (tx, height) = self.find_any_tx(tx_hash)?;
        let seq = self.tx_to_seq(&tx.item_key, &tx.tx_hash);
        Some(self.tx_to_change_node(
            &IndexedItemTx {
                tx,
                block_height: height,
            },
            Some(seq),
        ))
    }

    pub fn diff_txs(&self, dag: &DagStore, a_id: &str, b_id: &str) -> Result<DiffResult> {
        let node_a = self
            .get_node_view(a_id)
            .ok_or_else(|| anyhow!("tx A not found"))?;
        let node_b = self
            .get_node_view(b_id)
            .ok_or_else(|| anyhow!("tx B not found"))?;

        let bytes_a = match &node_a.blob_hash {
            Some(h) => dag.read_blob_bytes(h).unwrap_or_default(),
            None => Vec::new(),
        };
        let bytes_b = match &node_b.blob_hash {
            Some(h) => dag.read_blob_bytes(h).unwrap_or_default(),
            None => Vec::new(),
        };

        let text_a = if node_a.blob_hash.is_none() {
            Some(String::new())
        } else {
            extract_text(node_a.kind, &bytes_a)
        };
        let text_b = if node_b.blob_hash.is_none() {
            Some(String::new())
        } else {
            extract_text(node_b.kind, &bytes_b)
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
                    text: change
                        .to_string_lossy()
                        .trim_end_matches(&['\r', '\n'][..])
                        .to_string(),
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

    pub fn rollback_item(
        &mut self,
        item_key: &str,
        target_tx_hash: &str,
        dag: &DagStore,
    ) -> Result<ChangeNode> {
        let (target_tx, target_height) = self
            .find_any_tx(target_tx_hash)
            .ok_or_else(|| anyhow!("target tx not found"))?;
        if target_tx.item_key != item_key {
            return Err(anyhow!("target tx does not belong to {}", item_key));
        }
        let short = &target_tx.tx_hash[..8.min(target_tx.tx_hash.len())];
        let summary = format!("Restored to tx #{} (Block #{})", short, target_height);
        let (_blk, node) = self.commit_item_change(
            item_key,
            target_tx.kind,
            Some(ChangeAction::Restore),
            target_tx.blob_hash,
            target_tx.size,
            target_tx.title,
            Some(summary),
            Vec::new(),
            dag,
        )?;
        Ok(node)
    }

    pub fn resolve_item_conflict(
        &mut self,
        item_key: &str,
        chosen_tx_hash: &str,
        dag: &DagStore,
    ) -> Result<ChangeNode> {
        let head = self
            .build_item_head_state(item_key)
            .ok_or_else(|| anyhow!("item not found"))?;
        if !head.tips.iter().any(|t| t == chosen_tx_hash) {
            return Err(anyhow!("chosen tx is not one of the current branch tips"));
        }
        let (chosen, _) = self
            .find_any_tx(chosen_tx_hash)
            .ok_or_else(|| anyhow!("chosen tx missing"))?;
        let absorbed: Vec<String> = head
            .tips
            .into_iter()
            .filter(|t| t != &head.active_tip)
            .collect();
        let short = &chosen.tx_hash[..8.min(chosen.tx_hash.len())];
        let summary = format!(
            "Merged fork onto chain (adopted #{} by {})",
            short, chosen.author_name
        );
        let (_blk, node) = self.commit_item_change(
            item_key,
            chosen.kind,
            Some(ChangeAction::Merge),
            chosen.blob_hash,
            chosen.size,
            chosen.title,
            Some(summary),
            absorbed,
            dag,
        )?;
        Ok(node)
    }

    pub fn rollback_chain_to_block(
        &mut self,
        target_block_hash: &str,
        dag: &DagStore,
    ) -> Result<(ChainBlock, Vec<String>)> {
        let pos = self
            .canonical_path
            .iter()
            .position(|h| h == target_block_hash)
            .ok_or_else(|| anyhow!("target block is not on the canonical chain"))?;

        let target_height = self.blocks[target_block_hash].height;
        let mut target_state: BTreeMap<String, Option<ChainTx>> = BTreeMap::new();
        for bh in &self.canonical_path[..=pos] {
            let b = &self.blocks[bh];
            for tx in &b.txs {
                target_state.insert(tx.item_key.clone(), Some(tx.clone()));
            }
        }

        let mut restore_txs = Vec::new();
        let mut changed_files = Vec::new();
        let all_keys: HashSet<String> = self
            .active_state
            .keys()
            .chain(target_state.keys())
            .cloned()
            .collect();

        for key in all_keys {
            let cur_blob = self.active_state.get(&key).cloned().flatten();
            let target_tx_opt = target_state.get(&key).cloned().flatten();
            let target_blob = target_tx_opt.as_ref().and_then(|t| t.blob_hash.clone());
            if cur_blob == target_blob {
                continue;
            }
            let base_tx_hash = self
                .item_txs
                .get(&key)
                .and_then(|v| v.last())
                .map(|t| t.tx.tx_hash.clone());
            let kind = if key.starts_with("memo:") {
                ItemKind::Memo
            } else {
                ItemKind::File
            };
            let (action, size, title) = match target_tx_opt {
                Some(ref t) if t.blob_hash.is_some() => (
                    ChangeAction::Restore,
                    t.size,
                    t.title.clone(),
                ),
                _ => (ChangeAction::Delete, 0, key.strip_prefix("file:").map(str::to_string)),
            };
            let mut tx = ChainTx {
                tx_hash: String::new(),
                chain_id: self.chain_id.clone(),
                item_key: key.clone(),
                kind,
                action,
                base_tx_hash,
                absorbed_txs: Vec::new(),
                blob_hash: target_blob,
                size,
                title,
                summary: format!("Chain rollback to Block #{}", target_height),
                author_node_id: self.author.node_id.clone(),
                author_name: self.author.node_name.clone(),
                author_os: self.author.os_name.clone(),
                author_pubkey: self.keypair.pubkey_hex.clone(),
                timestamp_ms: Utc::now().timestamp_millis(),
                signature: String::new(),
            };
            tx.sign(&self.keypair)?;
            restore_txs.push(tx);
            if let Some(rel) = key.strip_prefix("file:") {
                changed_files.push(rel.to_string());
            }
        }

        if restore_txs.is_empty() {
            return Err(anyhow!("workspace state already matches Block #{}", target_height));
        }

        let block = self.seal_new_block(restore_txs, dag)?;
        Ok((block, changed_files))
    }

    pub fn list_blocks(&self, limit: usize) -> Vec<BlockView> {
        let mut list: Vec<BlockView> = self
            .blocks
            .values()
            .map(|b| BlockView {
                block_hash: b.block_hash.clone(),
                chain_id: b.chain_id.clone(),
                height: b.height,
                prev_hash: b.prev_hash.clone(),
                timestamp_ms: b.timestamp_ms,
                state_root: b.state_root.clone(),
                tx_root: b.tx_root.clone(),
                txs: b.txs.clone(),
                proposer_id: b.proposer_id.clone(),
                proposer_name: b.proposer_name.clone(),
                proposer_os: b.proposer_os.clone(),
                proposer_pubkey: b.proposer_pubkey.clone(),
                signature: b.signature.clone(),
                is_canonical: self.canonical_set.contains(&b.block_hash),
                verified: b.verify_self(),
            })
            .collect();
        list.sort_by(|a, b| {
            b.height
                .cmp(&a.height)
                .then_with(|| b.is_canonical.cmp(&a.is_canonical))
                .then_with(|| b.timestamp_ms.cmp(&a.timestamp_ms))
        });
        if limit > 0 && list.len() > limit {
            list.truncate(limit);
        }
        list
    }

    pub fn verify_full_chain(&self) -> bool {
        if self.canonical_path.is_empty() {
            return false;
        }
        let mut state: BTreeMap<String, Option<String>> = BTreeMap::new();
        for (idx, bh) in self.canonical_path.iter().enumerate() {
            let Some(b) = self.blocks.get(bh) else {
                return false;
            };
            if !b.verify_self() || b.height != idx as u64 {
                return false;
            }
            if idx == 0 {
                if b.prev_hash != GENESIS_PREV_HASH {
                    return false;
                }
            } else {
                if b.prev_hash != self.canonical_path[idx - 1] {
                    return false;
                }
                for tx in &b.txs {
                    state.insert(tx.item_key.clone(), tx.blob_hash.clone());
                }
                if Self::compute_state_root(&state) != b.state_root {
                    return false;
                }
            }
        }
        true
    }

    pub fn overview(&self, dag: &DagStore) -> ChainOverview {
        let head_hash = self.head_hash();
        let head = self.blocks.get(&head_hash);
        let memos_cnt = self
            .list_memos(dag)
            .into_iter()
            .filter(|m| !m.deleted)
            .count();
        let files_cnt = self
            .list_files(dag)
            .into_iter()
            .filter(|f| !f.deleted)
            .count();
        let total_blocks = self.blocks.len();
        let canonical_blocks = self.canonical_path.len();
        let mut chains: Vec<String> = self
            .db
            .list_sync_chains()
            .into_iter()
            .map(|c| c.0)
            .collect();
        if !chains.contains(&self.chain_id) {
            chains.insert(0, self.chain_id.clone());
        }
        ChainOverview {
            chain_id: self.chain_id.clone(),
            height: head.map(|b| b.height).unwrap_or(0),
            head_block_hash: head_hash,
            genesis_hash: self.genesis_hash(),
            state_root: head.map(|b| b.state_root.clone()).unwrap_or_default(),
            total_blocks,
            canonical_blocks,
            fork_blocks: total_blocks.saturating_sub(canonical_blocks),
            total_txs: self.canonical_txs.len(),
            associated_memos: memos_cnt,
            associated_files: files_cnt,
            conflicted_items: self.item_conflicts.len(),
            verified_ok: self.verify_full_chain(),
            local_pubkey: self.keypair.pubkey_hex.clone(),
            chains,
        }
    }
}

fn build_tx_summary(
    dag: &DagStore,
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
                    (dag.read_blob_bytes(old_h), dag.read_blob_bytes(new_h))
                {
                    if let (Some(old_txt), Some(new_txt)) =
                        (extract_text(kind, &old_b), extract_text(kind, &new_b))
                    {
                        let diff = TextDiff::from_lines(&old_txt, &new_txt);
                        let mut ins = 0usize;
                        let mut del = 0usize;
                        for c in diff.iter_all_changes() {
                            match c.tag() {
                                ChangeTag::Insert => ins += 1,
                                ChangeTag::Delete => del += 1,
                                ChangeTag::Equal => {}
                            }
                        }
                        return format!("+{} -{} lines", ins, del);
                    }
                }
            }
            format!("Updated ({})", format_bytes(new_size))
        }
    }
}

fn extract_text(kind: ItemKind, bytes: &[u8]) -> Option<String> {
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
