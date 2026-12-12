use crate::dag::{ChangeAction, ChangeNode, ItemHeadState, ItemKind, MemoPayload};
use anyhow::Result;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const INLINE_BLOB_LIMIT: usize = 512 * 1024;

pub struct SqliteStore {
    db_path: PathBuf,
    conn: Mutex<Connection>,
}

impl SqliteStore {
    pub fn open(meta_dir: &Path) -> Result<Self> {
        fs::create_dir_all(meta_dir)?;
        let db_path = meta_dir.join("meshnote.db");
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;",
        )?;

        let store = Self {
            db_path,
            conn: Mutex::new(conn),
        };
        store.init_schema()?;
        Ok(store)
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn db_size_bytes(&self) -> u64 {
        fs::metadata(&self.db_path).map(|m| m.len()).unwrap_or(0)
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS kv_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS change_nodes (
                id TEXT PRIMARY KEY,
                item_key TEXT NOT NULL,
                kind TEXT NOT NULL,
                action TEXT NOT NULL,
                blob_hash TEXT,
                size INTEGER NOT NULL,
                title TEXT,
                summary TEXT NOT NULL,
                author_node_id TEXT NOT NULL,
                author_name TEXT NOT NULL,
                author_os TEXT NOT NULL,
                timestamp_ms INTEGER NOT NULL,
                seq INTEGER NOT NULL,
                parents_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_change_nodes_item
                ON change_nodes(item_key, seq, timestamp_ms);
            CREATE INDEX IF NOT EXISTS idx_change_nodes_ts
                ON change_nodes(timestamp_ms DESC);

            CREATE TABLE IF NOT EXISTS node_parents (
                node_id TEXT NOT NULL,
                parent_id TEXT NOT NULL,
                PRIMARY KEY (node_id, parent_id)
            );

            CREATE TABLE IF NOT EXISTS memos_current (
                id TEXT PRIMARY KEY,
                item_key TEXT NOT NULL UNIQUE,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                tags_json TEXT NOT NULL,
                pinned INTEGER NOT NULL DEFAULT 0,
                deleted INTEGER NOT NULL DEFAULT 0,
                active_tip TEXT NOT NULL,
                tips_json TEXT NOT NULL,
                conflicted INTEGER NOT NULL DEFAULT 0,
                node_count INTEGER NOT NULL DEFAULT 0,
                updated_at_ms INTEGER NOT NULL,
                last_author TEXT NOT NULL,
                last_os TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS files_current (
                rel_path TEXT PRIMARY KEY,
                item_key TEXT NOT NULL UNIQUE,
                blob_hash TEXT,
                size INTEGER NOT NULL DEFAULT 0,
                deleted INTEGER NOT NULL DEFAULT 0,
                active_tip TEXT NOT NULL,
                tips_json TEXT NOT NULL,
                conflicted INTEGER NOT NULL DEFAULT 0,
                node_count INTEGER NOT NULL DEFAULT 0,
                updated_at_ms INTEGER NOT NULL,
                last_author TEXT NOT NULL,
                last_os TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS materialized_disk (
                rel_path TEXT PRIMARY KEY,
                synced_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS blob_objects (
                hash TEXT PRIMARY KEY,
                size INTEGER NOT NULL,
                inline_data BLOB,
                created_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS peers_known (
                node_id TEXT PRIMARY KEY,
                node_name TEXT NOT NULL,
                os_name TEXT NOT NULL,
                platform TEXT NOT NULL,
                app_version TEXT NOT NULL,
                addr TEXT NOT NULL,
                p2p_port INTEGER NOT NULL,
                http_port INTEGER NOT NULL,
                last_seen_ms INTEGER NOT NULL,
                last_sync_ms INTEGER
            );

            CREATE TABLE IF NOT EXISTS sync_chains (
                chain_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                genesis_hash TEXT NOT NULL,
                head_hash TEXT NOT NULL,
                height INTEGER NOT NULL DEFAULT 0,
                created_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS chain_blocks (
                block_hash TEXT PRIMARY KEY,
                chain_id TEXT NOT NULL,
                height INTEGER NOT NULL,
                prev_hash TEXT NOT NULL,
                timestamp_ms INTEGER NOT NULL,
                state_root TEXT NOT NULL,
                tx_root TEXT NOT NULL,
                proposer_id TEXT NOT NULL,
                proposer_name TEXT NOT NULL,
                proposer_os TEXT NOT NULL,
                proposer_pubkey TEXT NOT NULL,
                signature TEXT NOT NULL,
                block_json TEXT NOT NULL,
                is_canonical INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_chain_blocks_chain_height
                ON chain_blocks(chain_id, height DESC, is_canonical DESC);

            CREATE TABLE IF NOT EXISTS chain_txs (
                tx_hash TEXT NOT NULL,
                chain_id TEXT NOT NULL,
                block_hash TEXT NOT NULL,
                block_height INTEGER NOT NULL,
                tx_index INTEGER NOT NULL,
                item_key TEXT NOT NULL,
                kind TEXT NOT NULL,
                action TEXT NOT NULL,
                base_tx_hash TEXT,
                blob_hash TEXT,
                size INTEGER NOT NULL,
                title TEXT,
                summary TEXT NOT NULL,
                author_node_id TEXT NOT NULL,
                author_name TEXT NOT NULL,
                author_os TEXT NOT NULL,
                author_pubkey TEXT NOT NULL,
                timestamp_ms INTEGER NOT NULL,
                signature TEXT NOT NULL,
                is_canonical INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (tx_hash, block_hash)
            );
            CREATE INDEX IF NOT EXISTS idx_chain_txs_item
                ON chain_txs(chain_id, item_key, block_height DESC);",
        )?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS vault_meta (
                salt TEXT PRIMARY KEY,
                verifier TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS totp_entries (
                id TEXT PRIMARY KEY,
                issuer TEXT,
                account TEXT,
                password_enc TEXT,
                secret_enc TEXT NOT NULL,
                digits INTEGER NOT NULL DEFAULT 6,
                period INTEGER NOT NULL DEFAULT 30,
                algorithm TEXT NOT NULL DEFAULT 'SHA1',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );",
        )?;

        Ok(())
    }

    pub fn insert_chain_block_json(
        &self,
        block_hash: &str,
        chain_id: &str,
        height: u64,
        prev_hash: &str,
        timestamp_ms: i64,
        state_root: &str,
        tx_root: &str,
        proposer_id: &str,
        proposer_name: &str,
        proposer_os: &str,
        proposer_pubkey: &str,
        signature: &str,
        block_json: &str,
        is_canonical: bool,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO chain_blocks (
                block_hash, chain_id, height, prev_hash, timestamp_ms, state_root, tx_root,
                proposer_id, proposer_name, proposer_os, proposer_pubkey, signature, block_json, is_canonical
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                block_hash,
                chain_id,
                height as i64,
                prev_hash,
                timestamp_ms,
                state_root,
                tx_root,
                proposer_id,
                proposer_name,
                proposer_os,
                proposer_pubkey,
                signature,
                block_json,
                is_canonical as i64
            ],
        )?;
        Ok(())
    }

    pub fn load_all_chain_blocks_json(&self) -> Result<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT block_json FROM chain_blocks ORDER BY height ASC, timestamp_ms ASC",
        )?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn sync_chain_canonical_state(
        &self,
        chain_id: &str,
        title: &str,
        genesis_hash: &str,
        head_hash: &str,
        height: u64,
        canonical_hashes: &HashSet<String>,
        canonical_txs: &[(usize, &str, u64, &ChangeNode, Option<&str>, &str, &str)],
    ) -> Result<()> {
        let now = Utc::now().timestamp_millis();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO sync_chains (chain_id, title, genesis_hash, head_hash, height, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(chain_id) DO UPDATE SET
                head_hash = excluded.head_hash,
                height = excluded.height",
            params![chain_id, title, genesis_hash, head_hash, height as i64, now],
        )?;
        tx.execute(
            "UPDATE chain_blocks SET is_canonical = 0 WHERE chain_id = ?1",
            params![chain_id],
        )?;
        for bh in canonical_hashes {
            tx.execute(
                "UPDATE chain_blocks SET is_canonical = 1 WHERE block_hash = ?1",
                params![bh],
            )?;
        }
        tx.execute(
            "DELETE FROM chain_txs WHERE chain_id = ?1",
            params![chain_id],
        )?;
        for (idx, bhash, bheight, node, base_tx, pubkey, sig) in canonical_txs {
            tx.execute(
                "INSERT OR REPLACE INTO chain_txs (
                    tx_hash, chain_id, block_hash, block_height, tx_index, item_key, kind, action,
                    base_tx_hash, blob_hash, size, title, summary, author_node_id, author_name,
                    author_os, author_pubkey, timestamp_ms, signature, is_canonical
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, 1)",
                params![
                    node.id,
                    chain_id,
                    bhash,
                    *bheight as i64,
                    *idx as i64,
                    node.item_key,
                    kind_to_str(node.kind),
                    action_to_str(node.action),
                    base_tx,
                    node.blob_hash,
                    node.size as i64,
                    node.title,
                    node.summary,
                    node.author_node_id,
                    node.author_name,
                    node.author_os,
                    pubkey,
                    node.timestamp_ms,
                    sig
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_sync_chains(&self) -> Vec<(String, String, String, String, u64)> {
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT chain_id, title, genesis_hash, head_hash, height FROM sync_chains ORDER BY created_at_ms ASC",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                let h: i64 = r.get(4)?;
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, h.max(0) as u64))
            }) {
                for row in rows.flatten() {
                    out.push(row);
                }
            }
        }
        out
    }

    pub fn clear_item_projections(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch("DELETE FROM memos_current; DELETE FROM files_current;")?;
        Ok(())
    }

    pub fn get_kv(&self, key: &str) -> Option<String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT value FROM kv_meta WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()
        .ok()
        .flatten()
    }

    pub fn set_kv(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO kv_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn record_blob(&self, hash: &str, size: u64, inline_data: Option<&[u8]>) -> Result<()> {
        let now = Utc::now().timestamp_millis();
        let data_opt = inline_data.filter(|b| b.len() <= INLINE_BLOB_LIMIT);
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO blob_objects (hash, size, inline_data, created_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(hash) DO UPDATE SET
               inline_data = COALESCE(blob_objects.inline_data, excluded.inline_data)",
            params![hash, size as i64, data_opt, now],
        )?;
        Ok(())
    }

    pub fn read_inline_blob(&self, hash: &str) -> Option<Vec<u8>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT inline_data FROM blob_objects WHERE hash = ?1",
            params![hash],
            |row| row.get::<_, Option<Vec<u8>>>(0),
        )
        .optional()
        .ok()
        .flatten()
        .flatten()
    }

    pub fn has_blob_record(&self, hash: &str) -> bool {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT 1 FROM blob_objects WHERE hash = ?1 AND inline_data IS NOT NULL",
            params![hash],
            |_| Ok(()),
        )
        .optional()
        .ok()
        .flatten()
        .is_some()
    }

    pub fn insert_change_node(&self, node: &ChangeNode) -> Result<()> {
        let parents_json = serde_json::to_string(&node.parents)?;
        let kind_str = kind_to_str(node.kind);
        let action_str = action_to_str(node.action);

        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT OR IGNORE INTO change_nodes (
                id, item_key, kind, action, blob_hash, size, title, summary,
                author_node_id, author_name, author_os, timestamp_ms, seq, parents_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                node.id,
                node.item_key,
                kind_str,
                action_str,
                node.blob_hash,
                node.size as i64,
                node.title,
                node.summary,
                node.author_node_id,
                node.author_name,
                node.author_os,
                node.timestamp_ms,
                node.seq as i64,
                parents_json
            ],
        )?;
        for parent in &node.parents {
            tx.execute(
                "INSERT OR IGNORE INTO node_parents (node_id, parent_id) VALUES (?1, ?2)",
                params![node.id, parent],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn load_all_nodes(&self) -> Result<Vec<ChangeNode>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, item_key, kind, action, blob_hash, size, title, summary,
                    author_node_id, author_name, author_os, timestamp_ms, seq, parents_json
             FROM change_nodes
             ORDER BY seq ASC, timestamp_ms ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let kind_str: String = row.get(2)?;
            let action_str: String = row.get(3)?;
            let parents_json: String = row.get(13)?;
            let parents: Vec<String> = serde_json::from_str(&parents_json).unwrap_or_default();
            let size_i64: i64 = row.get(5)?;
            let seq_i64: i64 = row.get(12)?;

            Ok(ChangeNode {
                id: row.get(0)?,
                item_key: row.get(1)?,
                kind: str_to_kind(&kind_str),
                action: str_to_action(&action_str),
                blob_hash: row.get(4)?,
                size: size_i64.max(0) as u64,
                title: row.get(6)?,
                summary: row.get(7)?,
                author_node_id: row.get(8)?,
                author_name: row.get(9)?,
                author_os: row.get(10)?,
                timestamp_ms: row.get(11)?,
                seq: seq_i64.max(0) as u64,
                parents,
            })
        })?;

        let mut nodes = Vec::new();
        for r in rows {
            nodes.push(r?);
        }
        Ok(nodes)
    }

    pub fn upsert_item_projection(
        &self,
        head: &ItemHeadState,
        active_node: &ChangeNode,
        memo_payload: Option<&MemoPayload>,
    ) -> Result<()> {
        let tips_json = serde_json::to_string(&head.tips)?;
        let conn = self.conn.lock().unwrap();

        match head.kind {
            ItemKind::Memo => {
                let id = head
                    .item_key
                    .strip_prefix("memo:")
                    .unwrap_or(&head.item_key);
                let deleted = active_node.blob_hash.is_none();
                let (title, content, tags_json, pinned) = match memo_payload {
                    Some(m) => (
                        m.title.as_str(),
                        m.content.as_str(),
                        serde_json::to_string(&m.tags)?,
                        m.pinned,
                    ),
                    None => (
                        active_node.title.as_deref().unwrap_or("Deleted Memo"),
                        "",
                        "[]".to_string(),
                        false,
                    ),
                };
                conn.execute(
                    "INSERT INTO memos_current (
                        id, item_key, title, content, tags_json, pinned, deleted,
                        active_tip, tips_json, conflicted, node_count, updated_at_ms, last_author, last_os
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                     ON CONFLICT(id) DO UPDATE SET
                        title = excluded.title,
                        content = excluded.content,
                        tags_json = excluded.tags_json,
                        pinned = excluded.pinned,
                        deleted = excluded.deleted,
                        active_tip = excluded.active_tip,
                        tips_json = excluded.tips_json,
                        conflicted = excluded.conflicted,
                        node_count = excluded.node_count,
                        updated_at_ms = excluded.updated_at_ms,
                        last_author = excluded.last_author,
                        last_os = excluded.last_os",
                    params![
                        id,
                        head.item_key,
                        title,
                        content,
                        tags_json,
                        pinned as i64,
                        deleted as i64,
                        head.active_tip,
                        tips_json,
                        head.conflicted as i64,
                        head.node_count as i64,
                        active_node.timestamp_ms,
                        active_node.author_name,
                        active_node.author_os
                    ],
                )?;
            }
            ItemKind::File => {
                let rel_path = head
                    .item_key
                    .strip_prefix("file:")
                    .unwrap_or(&head.item_key);
                let deleted = active_node.blob_hash.is_none();
                conn.execute(
                    "INSERT INTO files_current (
                        rel_path, item_key, blob_hash, size, deleted,
                        active_tip, tips_json, conflicted, node_count, updated_at_ms, last_author, last_os
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                     ON CONFLICT(rel_path) DO UPDATE SET
                        blob_hash = excluded.blob_hash,
                        size = excluded.size,
                        deleted = excluded.deleted,
                        active_tip = excluded.active_tip,
                        tips_json = excluded.tips_json,
                        conflicted = excluded.conflicted,
                        node_count = excluded.node_count,
                        updated_at_ms = excluded.updated_at_ms,
                        last_author = excluded.last_author,
                        last_os = excluded.last_os",
                    params![
                        rel_path,
                        head.item_key,
                        active_node.blob_hash,
                        active_node.size as i64,
                        deleted as i64,
                        head.active_tip,
                        tips_json,
                        head.conflicted as i64,
                        head.node_count as i64,
                        active_node.timestamp_ms,
                        active_node.author_name,
                        active_node.author_os
                    ],
                )?;
            }
        }
        Ok(())
    }

    pub fn load_materialized(&self) -> HashSet<String> {
        let conn = self.conn.lock().unwrap();
        let mut set = HashSet::new();
        if let Ok(mut stmt) = conn.prepare("SELECT rel_path FROM materialized_disk") {
            if let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) {
                for r in rows.flatten() {
                    set.insert(r);
                }
            }
        }
        set
    }

    pub fn set_materialized(&self, rel_path: &str, present: bool) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        if present {
            let now = Utc::now().timestamp_millis();
            conn.execute(
                "INSERT INTO materialized_disk (rel_path, synced_at_ms) VALUES (?1, ?2)
                 ON CONFLICT(rel_path) DO UPDATE SET synced_at_ms = excluded.synced_at_ms",
                params![rel_path, now],
            )?;
        } else {
            conn.execute(
                "DELETE FROM materialized_disk WHERE rel_path = ?1",
                params![rel_path],
            )?;
        }
        Ok(())
    }

    pub fn replace_materialized_all(&self, paths: &HashSet<String>) -> Result<()> {
        let now = Utc::now().timestamp_millis();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM materialized_disk", [])?;
        for p in paths {
            tx.execute(
                "INSERT INTO materialized_disk (rel_path, synced_at_ms) VALUES (?1, ?2)",
                params![p, now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_peer_record(
        &self,
        node_id: &str,
        node_name: &str,
        os_name: &str,
        platform: &str,
        app_version: &str,
        addr: &str,
        p2p_port: u16,
        http_port: u16,
        last_seen_ms: i64,
        last_sync_ms: Option<i64>,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO peers_known (
                node_id, node_name, os_name, platform, app_version, addr,
                p2p_port, http_port, last_seen_ms, last_sync_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(node_id) DO UPDATE SET
                node_name = excluded.node_name,
                os_name = excluded.os_name,
                platform = excluded.platform,
                app_version = excluded.app_version,
                addr = excluded.addr,
                p2p_port = excluded.p2p_port,
                http_port = excluded.http_port,
                last_seen_ms = excluded.last_seen_ms,
                last_sync_ms = COALESCE(excluded.last_sync_ms, peers_known.last_sync_ms)",
            params![
                node_id,
                node_name,
                os_name,
                platform,
                app_version,
                addr,
                p2p_port as i64,
                http_port as i64,
                last_seen_ms,
                last_sync_ms
            ],
        )?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Vault & TOTP entry CRUD
    // -----------------------------------------------------------------------

    pub fn vault_meta_exists(&self) -> bool {
        let conn = self.conn.lock().unwrap();
        conn.query_row("SELECT COUNT(*) FROM vault_meta", [], |r| r.get::<_, i64>(0))
            .unwrap_or(0) > 0
    }

    pub fn vault_meta_get(&self) -> Option<(String, String, String)> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT salt, verifier, created_at FROM vault_meta LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).ok()
    }

    pub fn vault_meta_set(&self, salt: &str, verifier: &str) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO vault_meta (salt, verifier, created_at) VALUES (?1, ?2, ?3)",
            params![salt, verifier, now],
        )?;
        Ok(())
    }

    pub fn totp_list(&self) -> Result<Vec<TotpEntryRow>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, issuer, account, password_enc, secret_enc, digits, period, algorithm, created_at, updated_at \
             FROM totp_entries ORDER BY created_at ASC"
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(TotpEntryRow {
                id: row.get(0)?,
                issuer: row.get(1)?,
                account: row.get(2)?,
                password_enc: row.get(3)?,
                secret_enc: row.get(4)?,
                digits: row.get(5)?,
                period: row.get(6)?,
                algorithm: row.get(7)?,
                created_at: row.get(8)?,
                updated_at: row.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows { out.push(r?); }
        Ok(out)
    }

    pub fn totp_get(&self, id: &str) -> Result<Option<TotpEntryRow>> {
        let conn = self.conn.lock().unwrap();
        let result = conn.query_row(
            "SELECT id, issuer, account, password_enc, secret_enc, digits, period, algorithm, created_at, updated_at \
             FROM totp_entries WHERE id = ?1",
            params![id],
            |row| {
                Ok(TotpEntryRow {
                    id: row.get(0)?,
                    issuer: row.get(1)?,
                    account: row.get(2)?,
                    password_enc: row.get(3)?,
                    secret_enc: row.get(4)?,
                    digits: row.get(5)?,
                    period: row.get(6)?,
                    algorithm: row.get(7)?,
                    created_at: row.get(8)?,
                    updated_at: row.get(9)?,
                })
            },
        );
        Ok(result.ok())
    }

    pub fn totp_insert(&self, row: &TotpEntryRow) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO totp_entries (id, issuer, account, password_enc, secret_enc, digits, period, algorithm, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![row.id, row.issuer, row.account, row.password_enc, row.secret_enc, row.digits, row.period, row.algorithm, row.created_at, row.updated_at],
        )?;
        Ok(())
    }

    pub fn totp_update(&self, row: &TotpEntryRow) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let changed = conn.execute(
            "UPDATE totp_entries SET issuer=?2, account=?3, password_enc=?4, secret_enc=?5, digits=?6, period=?7, algorithm=?8, updated_at=?9 WHERE id=?1",
            params![row.id, row.issuer, row.account, row.password_enc, row.secret_enc, row.digits, row.period, row.algorithm, row.updated_at],
        )?;
        Ok(changed > 0)
    }

    pub fn totp_delete(&self, id: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let changed = conn.execute("DELETE FROM totp_entries WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }
}

// ---------------------------------------------------------------------------
// Vault & TOTP entry data
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct TotpEntryRow {
    pub id: String,
    pub issuer: Option<String>,
    pub account: Option<String>,
    pub password_enc: Option<String>,
    pub secret_enc: String,
    pub digits: i64,
    pub period: i64,
    pub algorithm: String,
    pub created_at: String,
    pub updated_at: String,
}

fn kind_to_str(k: ItemKind) -> &'static str {
    match k {
        ItemKind::Memo => "memo",
        ItemKind::File => "file",
    }
}

fn str_to_kind(s: &str) -> ItemKind {
    match s {
        "memo" => ItemKind::Memo,
        _ => ItemKind::File,
    }
}

fn action_to_str(a: ChangeAction) -> &'static str {
    match a {
        ChangeAction::Create => "create",
        ChangeAction::Update => "update",
        ChangeAction::Delete => "delete",
        ChangeAction::Restore => "restore",
        ChangeAction::Merge => "merge",
    }
}

fn str_to_action(s: &str) -> ChangeAction {
    match s {
        "create" => ChangeAction::Create,
        "update" => ChangeAction::Update,
        "delete" => ChangeAction::Delete,
        "restore" => ChangeAction::Restore,
        "merge" => ChangeAction::Merge,
        _ => ChangeAction::Update,
    }
}
