use meshnote::chain::{create_genesis_block, ChainBlock, ChainTx};
use meshnote::config::{current_os_tag, current_platform_tag, RuntimeConfig};
use meshnote::crypto::{cluster_id, sign_beacon, verify_beacon, NodeKeypair, SessionCipher};
use meshnote::dag::{AuthorInfo, DagStore, ItemKind, MemoPayload};
use meshnote::github::{infer_platform_from_asset_name, is_allowed_github_download_url};
use meshnote::start_node;
use meshnote::updater::{is_higher_version, verify_executable_magic, SemVer};
use meshnote::workspace::sanitize_rel_path;
use serde_json::Value;
use std::fs;
use std::time::Duration;
use tempfile::TempDir;

fn make_test_config(
    dir: &TempDir,
    node_id: &str,
    node_name: &str,
    os_name: &str,
    secret: &str,
    initial_peers: Vec<String>,
) -> RuntimeConfig {
    let data_dir = dir.path().to_path_buf();
    let meta_dir = data_dir.join(".meshnote");
    let shared_dir = data_dir.join("shared");
    fs::create_dir_all(&meta_dir).unwrap();
    fs::create_dir_all(&shared_dir).unwrap();

    let kp = NodeKeypair::generate();

    RuntimeConfig {
        node_id: node_id.to_string(),
        node_name: node_name.to_string(),
        os_name: os_name.to_string(),
        platform: current_platform_tag(),
        app_version: "0.4.0".to_string(),
        auto_update: true,
        github_repo: "offline/test-repo".to_string(),
        chain_id: "main".to_string(),
        node_pubkey: kp.pubkey_hex,
        node_secret_hex: kp.secret_hex,
        secret: secret.to_string(),
        cluster_id: cluster_id(secret),
        settings_file: meta_dir.join("settings.json"),
        data_dir,
        meta_dir,
        shared_dir,
        http_bind: "127.0.0.1".to_string(),
        http_port: 0,
        p2p_port: 0,
        discovery_port: 47777,
        no_discovery: true,
        initial_peers,
        wait_bind: false,
        cli_locked: Vec::new(),
        self_binary_override: None,
        skip_process_exit_on_update: true,
    }
}

fn make_dummy_binary(platform: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = if platform.starts_with("windows-") {
        b"MZ\x90\x00".to_vec()
    } else if platform.starts_with("linux-") {
        b"\x7fELF".to_vec()
    } else {
        vec![0xCF, 0xFA, 0xED, 0xFE]
    };
    out.extend_from_slice(payload);
    while out.len() < 128 {
        out.push(0);
    }
    out
}

#[test]
fn test_crypto_beacon_and_aead_session() {
    let secret = "lan-secret-123";
    let cid = cluster_id(secret);
    let now = 1_700_000_000_000i64;
    let sig = sign_beacon(secret, &cid, "node-a", 47778, now);
    assert!(verify_beacon(secret, &cid, "node-a", 47778, now, &sig, now + 1000));
    assert!(!verify_beacon("wrong", &cid, "node-a", 47778, now, &sig, now + 1000));
    assert!(!verify_beacon(secret, &cid, "node-a", 47778, now, &sig, now + 300_000));

    let c_nonce = [7u8; 32];
    let s_nonce = [9u8; 32];
    let mut client = SessionCipher::new(secret, &c_nonce, &s_nonce, true).unwrap();
    let mut server = SessionCipher::new(secret, &c_nonce, &s_nonce, false).unwrap();

    let msg = b"hello cross-platform LAN mesh";
    let ct = client.encrypt(msg).unwrap();
    assert_ne!(ct, msg);
    let pt = server.decrypt(&ct).unwrap();
    assert_eq!(pt, msg);

    let reply = b"ack from server";
    let ct2 = server.encrypt(reply).unwrap();
    let pt2 = client.decrypt(&ct2).unwrap();
    assert_eq!(pt2, reply);
}

#[test]
fn test_path_sanitization() {
    assert_eq!(sanitize_rel_path("docs/readme.md"), Some("docs/readme.md".into()));
    assert_eq!(sanitize_rel_path(r"\notes\win\a.txt"), Some("notes/win/a.txt".into()));
    assert_eq!(sanitize_rel_path("../etc/passwd"), None);
    assert_eq!(sanitize_rel_path(".meshnote/secret"), None);
    assert_eq!(sanitize_rel_path("folder/CON.txt"), None);
    assert_eq!(sanitize_rel_path("bad:name.txt"), None);
}

#[test]
fn test_dag_history_diff_rollback_and_fork_merge() {
    let tmp = TempDir::new().unwrap();
    let mut dag = DagStore::open(&tmp.path().join(".meshnote")).unwrap();

    let win_author = AuthorInfo {
        node_id: "win-1".into(),
        node_name: "WinPC".into(),
        os_name: "windows".into(),
    };
    let mac_author = AuthorInfo {
        node_id: "mac-1".into(),
        node_name: "MacBook".into(),
        os_name: "macos".into(),
    };

    let item_key = "memo:m1";
    let p1 = serde_json::to_vec(&MemoPayload {
        id: "m1".into(),
        title: "Plan".into(),
        content: "line1\nline2".into(),
        tags: vec!["dev".into()],
        pinned: false,
    })
    .unwrap();
    let h1 = dag.write_blob_bytes(&p1).unwrap();
    let n1 = dag
        .commit_local_change(
            item_key,
            ItemKind::Memo,
            None,
            Some(h1),
            p1.len() as u64,
            Some("Plan".into()),
            None,
            None,
            &win_author,
        )
        .unwrap();

    // Concurrent branch A (Windows) and branch B (macOS) from n1
    let p2_win = serde_json::to_vec(&MemoPayload {
        id: "m1".into(),
        title: "Plan".into(),
        content: "line1\nline2\nwin edit".into(),
        tags: vec!["dev".into()],
        pinned: false,
    })
    .unwrap();
    let h2_win = dag.write_blob_bytes(&p2_win).unwrap();
    let n2_win = dag
        .commit_local_change(
            item_key,
            ItemKind::Memo,
            None,
            Some(h2_win),
            p2_win.len() as u64,
            Some("Plan".into()),
            None,
            Some(vec![n1.id.clone()]),
            &win_author,
        )
        .unwrap();

    let p2_mac = serde_json::to_vec(&MemoPayload {
        id: "m1".into(),
        title: "Plan".into(),
        content: "line1\nline2\nmac edit".into(),
        tags: vec!["dev".into()],
        pinned: false,
    })
    .unwrap();
    let h2_mac = dag.write_blob_bytes(&p2_mac).unwrap();
    let n2_mac = dag
        .commit_local_change(
            item_key,
            ItemKind::Memo,
            None,
            Some(h2_mac),
            p2_mac.len() as u64,
            Some("Plan".into()),
            None,
            Some(vec![n1.id.clone()]),
            &mac_author,
        )
        .unwrap();

    let view = dag.get_item_dag(item_key).unwrap();
    assert!(view.head.conflicted);
    assert_eq!(view.head.tips.len(), 2);
    assert_eq!(view.nodes.len(), 3);

    let diff = dag.diff_nodes(&n2_win.id, &n2_mac.id).unwrap();
    assert!(diff.is_text);
    assert!(diff.lines.iter().any(|l| l.tag == "insert" && l.text.contains("mac edit")));
    assert!(diff.lines.iter().any(|l| l.tag == "delete" && l.text.contains("win edit")));

    // Resolve fork -> creates Merge node with 2 parents
    let merge = dag
        .resolve_conflict(item_key, &n2_mac.id, &mac_author)
        .unwrap();
    assert_eq!(merge.parents.len(), 2);
    let view_after = dag.get_item_dag(item_key).unwrap();
    assert!(!view_after.head.conflicted);
    assert_eq!(view_after.nodes.len(), 4);

    // Rollback to n1 -> creates Restore node (5 total nodes, n1..merge preserved)
    let restore = dag.rollback_to_node(item_key, &n1.id, &win_author).unwrap();
    assert_eq!(restore.seq, merge.seq + 1);
    let memos = dag.list_memos();
    assert_eq!(memos[0].content, "line1\nline2");
    assert_eq!(memos[0].node_count, 5);
}

#[tokio::test]
async fn test_multinode_sync_rollback_watcher_and_auth() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let dir_c = TempDir::new().unwrap();

    let cfg_a = make_test_config(&dir_a, "node-win", "WinDevice", "windows", "room-xyz", vec![]);
    let node_a = start_node(cfg_a).await.unwrap();
    let addr_a_p2p = format!("127.0.0.1:{}", node_a.p2p_port);

    let cfg_b = make_test_config(
        &dir_b,
        "node-mac",
        "MacDevice",
        "macos",
        "room-xyz",
        vec![addr_a_p2p.clone()],
    );
    let node_b = start_node(cfg_b).await.unwrap();

    // Intruder node with wrong secret
    let cfg_c = make_test_config(&dir_c, "node-bad", "BadNode", "linux", "wrong-secret", vec![]);
    let node_c = start_node(cfg_c).await.unwrap();

    let client = reqwest::Client::new();
    let base_a = format!("http://127.0.0.1:{}", node_a.http_port);
    let base_b = format!("http://127.0.0.1:{}", node_b.http_port);

    // 1. Wrong secret peer must fail authentication
    let bad_sync = node_c.p2p.sync_with_addr(&addr_a_p2p, "manual").await;
    assert!(bad_sync.is_err());

    // 2. Create and update memo on Node A via HTTP
    let created: Value = client
        .post(format!("{}/api/memos", base_a))
        .json(&serde_json::json!({
            "title": "LAN Meeting",
            "content": "v1 content",
            "tags": ["sync"],
            "pinned": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let memo_id = created["memo"]["id"].as_str().unwrap().to_string();
    let n1_id = created["node"]["id"].as_str().unwrap().to_string();

    let updated: Value = client
        .put(format!("{}/api/memos/{}", base_a, memo_id))
        .json(&serde_json::json!({
            "title": "LAN Meeting",
            "content": "v2 updated content",
            "tags": ["sync", "v2"],
            "pinned": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let n2_id = updated["node"]["id"].as_str().unwrap().to_string();
    assert_ne!(n1_id, n2_id);

    // Wait briefly for Node A -> Node B sync
    let mut synced_ok = false;
    for _ in 0..30 {
        let memos_b: Vec<Value> = client
            .get(format!("{}/api/memos", base_b))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if let Some(m) = memos_b.first() {
            if m["content"] == "v2 updated content" && m["node_count"] == 2 {
                synced_ok = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(synced_ok, "Node B should sync memo v2 and preserve v1 node");

    // 3. Rollback on Node B to v1 -> Node A syncs rollback while keeping all 3 nodes
    let _rb: Value = client
        .post(format!("{}/api/items/rollback", base_b))
        .json(&serde_json::json!({
            "item_key": format!("memo:{}", memo_id),
            "target_node_id": n1_id
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let mut rollback_synced = false;
    for _ in 0..30 {
        let memos_a: Vec<Value> = client
            .get(format!("{}/api/memos", base_a))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if let Some(m) = memos_a.first() {
            if m["content"] == "v1 content" && m["node_count"] == 3 {
                rollback_synced = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(rollback_synced, "Node A should sync rollback from Node B");

    // 4. Local file drop on Node A's shared dir -> watched & synced to Node B's shared dir
    let drop_dir = dir_a.path().join("shared").join("docs");
    fs::create_dir_all(&drop_dir).unwrap();
    fs::write(drop_dir.join("hello.txt"), b"from windows watcher").unwrap();

    let target_b = dir_b.path().join("shared").join("docs").join("hello.txt");
    let mut file_synced = false;
    for _ in 0..40 {
        if target_b.is_file() {
            if fs::read(&target_b).unwrap_or_default() == b"from windows watcher" {
                file_synced = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(file_synced, "Watcher file on Node A should sync to Node B disk");

    // 5. Intruder Node C must still have 0 memos and 0 files
    assert!(node_c.workspace.list_memos().await.is_empty());
    assert!(node_c.workspace.list_files().await.is_empty());
}

#[tokio::test]
async fn test_concurrent_edit_conflict_and_keep_both_resolution() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();

    let cfg_a = make_test_config(&dir_a, "node-a", "LinuxBox", "linux", "room-fork", vec![]);
    let cfg_b = make_test_config(&dir_b, "node-b", "WinBox", "windows", "room-fork", vec![]);

    let node_a = start_node(cfg_a).await.unwrap();
    let node_b = start_node(cfg_b).await.unwrap();
    let addr_a = format!("127.0.0.1:{}", node_a.p2p_port);

    // Create shared baseline file on A and sync to B
    let _n1 = node_a
        .workspace
        .save_uploaded_file("plan.md", b"base version\n")
        .await
        .unwrap();
    node_b.p2p.sync_with_addr(&addr_a, "manual").await.unwrap();

    // Update concurrently while disconnected
    let n2_a = node_a
        .workspace
        .save_uploaded_file("plan.md", b"base version\nlinux change\n")
        .await
        .unwrap();
    let n2_b = node_b
        .workspace
        .save_uploaded_file("plan.md", b"base version\nwindows change\n")
        .await
        .unwrap();
    assert_ne!(n2_a.id, n2_b.id);

    // Now connect & sync -> both should detect fork conflict with 2 tips
    node_b.p2p.sync_with_addr(&addr_a, "manual").await.unwrap();

    let dag_a = node_a.workspace.get_item_dag("file:plan.md").await.unwrap();
    let dag_b = node_b.workspace.get_item_dag("file:plan.md").await.unwrap();
    assert!(dag_a.head.conflicted);
    assert!(dag_b.head.conflicted);
    assert_eq!(dag_a.head.tips.len(), 2);
    assert_eq!(dag_b.head.tips.len(), 2);
    assert_eq!(dag_a.nodes.len(), 3);
    assert_eq!(dag_b.nodes.len(), 3);

    // Resolve on B choosing A's tip and keeping B's branch as a conflict copy
    node_b
        .workspace
        .resolve_item_conflict("file:plan.md", &n2_a.id, true)
        .await
        .unwrap();

    node_a.p2p.sync_with_addr(&format!("127.0.0.1:{}", node_b.p2p_port), "manual").await.unwrap();

    let files_a = node_a.workspace.list_files().await;
    let plan_a = files_a.iter().find(|f| f.rel_path == "plan.md").unwrap();
    assert!(!plan_a.conflicted);
    assert_eq!(plan_a.node_count, 4);
    assert!(
        files_a.iter().any(|f| f.rel_path.starts_with("plan.conflict-WinBox-")),
        "Expected conflict branch copy file to be preserved on disk and synced"
    );
    assert_eq!(
        fs::read(dir_a.path().join("shared").join("plan.md")).unwrap(),
        b"base version\nlinux change\n"
    );
}

#[tokio::test]
async fn test_http_multipart_upload_diff_and_node_content() {
    let dir_a = TempDir::new().unwrap();
    let cfg_a = make_test_config(&dir_a, "node-http", "HttpNode", "linux", "room-http", vec![]);
    let node_a = start_node(cfg_a).await.unwrap();
    let base = format!("http://127.0.0.1:{}", node_a.http_port);
    let client = reqwest::Client::new();

    // Verify embedded UI serves HTML
    let html = client.get(format!("{}/", base)).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("MeshNote"));

    // Multipart upload into subfolder
    let form1 = reqwest::multipart::Form::new()
        .text("folder", "notes/2026")
        .part(
            "file",
            reqwest::multipart::Part::bytes(b"alpha\nbeta\n".to_vec()).file_name("spec.md"),
        );
    let r1: Value = client
        .post(format!("{}/api/files/upload", base))
        .multipart(form1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let node1_id = r1["nodes"][0]["id"].as_str().unwrap().to_string();

    // Update via inline text file API
    let r2: Value = client
        .put(format!("{}/api/files/text", base))
        .json(&serde_json::json!({
            "path": "notes/2026/spec.md",
            "content": "alpha\ngamma\n"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let node2_id = r2["node"]["id"].as_str().unwrap().to_string();

    // Check line-by-line diff endpoint
    let diff: Value = client
        .get(format!("{}/api/diff?a={}&b={}", base, node1_id, node2_id))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(diff["is_text"], true);
    assert_eq!(diff["summary"], "+1 -1 lines");

    // Check historical node content inspection endpoint
    let snap: Value = client
        .get(format!("{}/api/nodes/{}/content", base, node1_id))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap["text"], "alpha\nbeta\n");

    // Check download endpoint returns latest content
    let dl = client
        .get(format!("{}/api/files/download?path=notes/2026/spec.md", base))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(dl, "alpha\ngamma\n");

    // Verify SQLite3 meshnote.db exists and stores chain_blocks, chain_txs, and files_current
    let db_path = dir_a.path().join(".meshnote").join("meshnote.db");
    assert!(db_path.is_file());
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let node_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM chain_txs", [], |r| r.get(0))
        .unwrap();
    let block_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM chain_blocks WHERE is_canonical = 1", [], |r| r.get(0))
        .unwrap();
    let file_cnt: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM files_current WHERE rel_path = 'notes/2026/spec.md'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let info_json: Value = client
        .get(format!("{}/api/info", base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(node_cnt >= 2);
    assert!(block_cnt >= 3); // Genesis #0 + Upload #1 + Edit #2
    assert_eq!(file_cnt, 1);
    assert!(info_json["db_size_bytes"].as_u64().unwrap() > 0);
}

#[test]
fn test_semver_comparison_and_binary_magic() {
    assert!(is_higher_version("0.2.0", "0.1.9"));
    assert!(is_higher_version("v0.2.0", "0.2.0-rc.1"));
    assert!(is_higher_version("1.0.0", "0.99.99"));
    assert!(!is_higher_version("0.2.0", "0.2.0"));
    assert!(!is_higher_version("0.1.9", "0.2.0"));
    assert!(SemVer::parse("0.2.0-beta.2").unwrap() > SemVer::parse("0.2.0-beta.1").unwrap());

    assert!(verify_executable_magic("windows-x86_64", b"MZ\x90\x00", 128));
    assert!(!verify_executable_magic("windows-x86_64", b"\x7fELF", 128));
    assert!(verify_executable_magic("linux-x86_64", b"\x7fELF", 128));
    assert!(verify_executable_magic("macos-aarch64", &[0xCF, 0xFA, 0xED, 0xFE], 128));
    assert!(!verify_executable_magic("windows-x86_64", b"MZ", 10));

    assert_eq!(
        infer_platform_from_asset_name("meshnote-macos-aarch64"),
        Some("macos-aarch64".to_string())
    );
    assert_eq!(
        infer_platform_from_asset_name("meshnote-windows-x86_64.exe"),
        Some("windows-x86_64".to_string())
    );
    assert!(is_allowed_github_download_url(
        "elianshi/meshnote",
        "https://github.com/elianshi/meshnote/releases/download/v0.2.0/meshnote-linux-x86_64"
    ));
    assert!(!is_allowed_github_download_url(
        "elianshi/meshnote",
        "https://evil.example.com/payload.exe"
    ));
}

#[tokio::test]
async fn test_lan_auto_update_when_peer_has_higher_version() {
    let dir_high = TempDir::new().unwrap();
    let dir_low = TempDir::new().unwrap();
    let plat = current_platform_tag();
    let os = current_os_tag();

    let bin_high_path = dir_high.path().join(if os == "windows" { "meshnote.exe" } else { "meshnote" });
    let bin_low_path = dir_low.path().join(if os == "windows" { "meshnote.exe" } else { "meshnote" });
    let high_bytes = make_dummy_binary(&plat, b"MESHNOTE-BINARY-V0.3.0");
    let low_bytes = make_dummy_binary(&plat, b"MESHNOTE-BINARY-V0.1.0");
    fs::write(&bin_high_path, &high_bytes).unwrap();
    fs::write(&bin_low_path, &low_bytes).unwrap();

    let mut cfg_high = make_test_config(&dir_high, "node-high", "HighNode", &os, "room-upd", vec![]);
    cfg_high.app_version = "0.3.0".to_string();
    cfg_high.self_binary_override = Some(bin_high_path.clone());

    let mut cfg_low = make_test_config(&dir_low, "node-low", "LowNode", &os, "room-upd", vec![]);
    cfg_low.app_version = "0.1.0".to_string();
    cfg_low.self_binary_override = Some(bin_low_path.clone());

    let node_high = start_node(cfg_high).await.unwrap();
    let node_low = start_node(cfg_low).await.unwrap();

    // Even when the high-version node initiates the connection to the low-version node,
    // the low-version node detects the higher version and automatically pulls + applies the update!
    let low_addr = format!("127.0.0.1:{}", node_low.p2p_port);
    node_high.p2p.sync_with_addr(&low_addr, "manual").await.unwrap();

    let mut updated = false;
    for _ in 0..40 {
        let st = node_low.updater.status().await;
        if st.state == "restarting" && st.updated_to_version.as_deref() == Some("0.3.0") {
            updated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(updated, "Low-version node should auto-update to 0.3.0");
    assert_eq!(fs::read(&bin_low_path).unwrap(), high_bytes);

    // Verify HTTP endpoint can also upload a cross-platform update bundle (e.g. linux-x86_64)
    let client = reqwest::Client::new();
    let base_high = format!("http://127.0.0.1:{}", node_high.http_port);
    let linux_bin = make_dummy_binary("linux-x86_64", b"LINUX-ELF-0.3.0");
    let form = reqwest::multipart::Form::new()
        .text("version", "0.3.0")
        .text("platform", "linux-x86_64")
        .part(
            "file",
            reqwest::multipart::Part::bytes(linux_bin).file_name("meshnote"),
        );
    let up_res: Value = client
        .post(format!("{}/api/updates/upload", base_high))
        .multipart(form)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(up_res["ok"], true);
    assert_eq!(up_res["artifact"]["platform"], "linux-x86_64");
    assert_eq!(up_res["artifact"]["version"], "0.3.0");

    // Verify one-click install endpoints (/install.sh, /install.ps1, /install.cmd, /api/install/download)
    let sh = client
        .get(format!("{}/install.sh", base_high))
        .header("Host", "192.168.1.50:8765")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(sh.contains("192.168.1.50"));
    assert!(sh.contains("--secret 'room-upd'"));
    assert!(sh.contains("api/install/download?platform=$PLATFORM"));

    let sh_dl = client
        .get(format!("{}/install.sh?download=1", base_high))
        .send()
        .await
        .unwrap();
    assert_eq!(sh_dl.status(), 200);

    let ps1 = client
        .get(format!("{}/install.ps1", base_high))
        .header("Host", "192.168.1.50:8765")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(ps1.contains("192.168.1.50"));
    assert!(ps1.contains("'room-upd'"));

    let cmd = client
        .get(format!("{}/install.cmd", base_high))
        .header("Host", "192.168.1.50:8765")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(cmd.contains("http://192.168.1.50:8765/install.ps1"));

    let dl_bin = client
        .get(format!("{}/api/install/download?platform={}", base_high, plat))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(dl_bin.as_ref(), high_bytes.as_slice());

    // Verify one-click deploy endpoints (/deploy/windows, /deploy/linux, /deploy/macos.zip)
    let dep_win = client.get(format!("{}/deploy/windows", base_high)).send().await.unwrap();
    assert_eq!(dep_win.status(), 200);
    let dep_linux = client.get(format!("{}/deploy/linux", base_high)).send().await.unwrap();
    assert_eq!(dep_linux.status(), 200);
    let dep_mac = client
        .get(format!("{}/deploy/macos.zip", base_high))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert!(dep_mac.starts_with(b"PK\x03\x04"));
}

#[tokio::test]
async fn test_public_chain_signatures_fork_reanchor_and_chain_rollback() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();

    let cfg_a = make_test_config(&dir_a, "chain-a", "LinuxNode", "linux", "chain-room", vec![]);
    let cfg_b = make_test_config(&dir_b, "chain-b", "MacNode", "macos", "chain-room", vec![]);

    let node_a = start_node(cfg_a).await.unwrap();
    let node_b = start_node(cfg_b).await.unwrap();
    let addr_a = format!("127.0.0.1:{}", node_a.p2p_port);

    // 1. Node A creates Block #1 (Memo 1) and syncs to B
    node_a
        .workspace
        .save_memo(None, "Chain Memo".into(), "genesis state".into(), vec![], false)
        .await
        .unwrap();
    node_b.p2p.sync_with_addr(&addr_a, "manual").await.unwrap();

    let ov_a1 = node_a.workspace.chain_overview().await;
    let ov_b1 = node_b.workspace.chain_overview().await;
    assert_eq!(ov_a1.height, 1);
    assert_eq!(ov_b1.height, 1);
    assert_eq!(ov_a1.head_block_hash, ov_b1.head_block_hash);
    assert!(ov_a1.verified_ok);

    // 2. Concurrent fork: Node A adds file_a.txt at height #2, Node B adds memo_b at height #2
    node_a
        .workspace
        .save_uploaded_file("file_a.txt", b"from node a")
        .await
        .unwrap();
    node_b
        .workspace
        .save_memo(None, "Branch Memo B".into(), "from node b".into(), vec![], false)
        .await
        .unwrap();

    // Sync -> non-conflicting fork tx must auto-reanchor onto canonical chain with zero data loss!
    node_b.p2p.sync_with_addr(&addr_a, "manual").await.unwrap();
    node_a
        .p2p
        .sync_with_addr(&format!("127.0.0.1:{}", node_b.p2p_port), "manual")
        .await
        .unwrap();

    let ov_a2 = node_a.workspace.chain_overview().await;
    let ov_b2 = node_b.workspace.chain_overview().await;
    assert!(ov_a2.verified_ok);
    assert!(ov_b2.verified_ok);
    assert_eq!(ov_a2.state_root, ov_b2.state_root);
    assert_eq!(ov_a2.head_block_hash, ov_b2.head_block_hash);
    assert_eq!(ov_a2.associated_memos, 2);
    assert_eq!(ov_a2.associated_files, 1);
    assert!(dir_b.path().join("shared").join("file_a.txt").is_file());

    // 3. Tamper rejection: altering a block breaks verify_self()
    let blocks = node_a.workspace.list_blocks(10).await;
    let mut head_blk = ChainBlock {
        block_hash: blocks[0].block_hash.clone(),
        chain_id: blocks[0].chain_id.clone(),
        height: blocks[0].height,
        prev_hash: blocks[0].prev_hash.clone(),
        timestamp_ms: blocks[0].timestamp_ms,
        state_root: blocks[0].state_root.clone(),
        tx_root: blocks[0].tx_root.clone(),
        txs: blocks[0].txs.clone(),
        proposer_id: blocks[0].proposer_id.clone(),
        proposer_name: blocks[0].proposer_name.clone(),
        proposer_os: blocks[0].proposer_os.clone(),
        proposer_pubkey: blocks[0].proposer_pubkey.clone(),
        signature: blocks[0].signature.clone(),
    };
    assert!(head_blk.verify_self());
    head_blk.timestamp_ms += 1;
    assert!(!head_blk.verify_self());

    // 4. Whole-chain rollback back to Block #1 removes file_a.txt & Branch Memo B in active state while keeping history
    let block_1_hash = blocks.iter().find(|b| b.height == 1).unwrap().block_hash.clone();
    let client = reqwest::Client::new();
    let base_a = format!("http://127.0.0.1:{}", node_a.http_port);
    let rb_res: Value = client
        .post(format!("{}/api/chain/rollback", base_a))
        .json(&serde_json::json!({ "target_block_hash": block_1_hash }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rb_res["ok"], true);
    let ov_after = node_a.workspace.chain_overview().await;
    assert_eq!(ov_after.associated_memos, 1);
    assert_eq!(ov_after.associated_files, 0);
    assert!(!dir_a.path().join("shared").join("file_a.txt").exists());
    assert!(ov_after.verified_ok);

    // Silence unused imports if any
    let _g = create_genesis_block("main");
    let _: Option<ChainTx> = None;
}

#[tokio::test]
async fn test_markdown_memo_storage_mirror_and_import_export() {
    use meshnote::dag::{safe_memo_filename, MemoPayload};

    let sample = MemoPayload {
        id: "memo-md-01".into(),
        title: "周会纪要: v0.4.1".into(),
        content: "# 待办\n\n- [ ] 测试 Markdown\n\n| 列A | 列B |\n| --- | --- |\n| 1 | 2 |".into(),
        tags: vec!["会议".into(), "markdown".into()],
        pinned: true,
    };
    let md_bytes = sample.to_markdown_bytes();
    let md_str = std::str::from_utf8(&md_bytes).unwrap();
    assert!(md_str.starts_with("---\nid: \"memo-md-01\""));
    let parsed_md = MemoPayload::from_blob_bytes(None, &md_bytes).unwrap();
    assert_eq!(parsed_md, sample);

    // Backward compatibility with legacy JSON blob
    let legacy_json = serde_json::to_vec(&sample).unwrap();
    let parsed_legacy = MemoPayload::from_blob_bytes(None, &legacy_json).unwrap();
    assert_eq!(parsed_legacy, sample);

    // Plain Markdown without frontmatter infers title from first # Heading
    let plain = b"# External Spec\n\nHello **MeshNote**\n";
    let parsed_plain = MemoPayload::from_blob_bytes(Some("ext-1"), plain).unwrap();
    assert_eq!(parsed_plain.id, "ext-1");
    assert_eq!(parsed_plain.title, "External Spec");
    assert!(parsed_plain.content.contains("Hello **MeshNote**"));

    let dir_a = TempDir::new().unwrap();
    let cfg_a = make_test_config(&dir_a, "node-md", "MdNode", "linux", "room-md", vec![]);
    let node_a = start_node(cfg_a).await.unwrap();
    let base = format!("http://127.0.0.1:{}", node_a.http_port);
    let client = reqwest::Client::new();

    // Save memo and confirm blob is UTF-8 Markdown + <data_dir>/memos/*.md mirror exists (not in shared_dir)
    let (memo, _node) = node_a
        .workspace
        .save_memo(
            Some("memo-live-1".into()),
            "架构设计".into(),
            "正文内容\n\n- [x] 已完成".into(),
            vec!["设计".into()],
            true,
        )
        .await
        .unwrap();
    let mirror_name = safe_memo_filename(&memo.title, &memo.id);
    let mirror_path = dir_a.path().join("memos").join(&mirror_name);
    assert!(mirror_path.is_file(), "Expected Markdown mirror at {:?}", mirror_path);
    assert!(
        !dir_a.path().join("shared").join(&mirror_name).exists(),
        "Memo mirror must stay outside shared_dir to prevent duplicate file tx"
    );
    let mirror_txt = fs::read_to_string(&mirror_path).unwrap();
    assert!(mirror_txt.contains("title: \"架构设计\""));
    assert!(mirror_txt.contains("正文内容"));

    // Verify chain blob on disk is Markdown frontmatter rather than JSON
    let head = node_a.workspace.list_blocks(5).await;
    let memo_blob_hash = head
        .iter()
        .flat_map(|b| b.txs.iter())
        .find(|t| t.item_key == "memo:memo-live-1")
        .unwrap()
        .blob_hash
        .clone()
        .unwrap();
    let blob_raw = node_a
        .workspace
        .dag
        .read()
        .await
        .read_blob_bytes(&memo_blob_hash)
        .unwrap();
    assert!(blob_raw.starts_with(b"---\n"));

    // Export memo via GET /api/memos/:id/export
    let export_resp = client
        .get(format!("{}/api/memos/memo-live-1/export", base))
        .send()
        .await
        .unwrap();
    assert_eq!(export_resp.status(), 200);
    assert!(export_resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("text/markdown"));
    let exported_body = export_resp.text().await.unwrap();
    assert_eq!(exported_body, mirror_txt);

    // Import an external .md file via multipart POST /api/memos/import
    let form = reqwest::multipart::Form::new().part(
        "files",
        reqwest::multipart::Part::bytes(b"Body without frontmatter\n\n- item 1\n".to_vec())
            .file_name("Imported Checklist.md"),
    );
    let imp_res: Value = client
        .post(format!("{}/api/memos/import", base))
        .multipart(form)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(imp_res["ok"], true);
    assert_eq!(imp_res["count"], 1);
    assert_eq!(imp_res["memos"][0]["title"], "Imported Checklist");

    // Deleting original memo removes its .md mirror file cleanly
    node_a.workspace.delete_memo("memo-live-1").await.unwrap();
    assert!(!mirror_path.exists());
}

#[tokio::test]
async fn test_macos_one_click_deploy_zip_and_install_scripts() {
    let dir_a = TempDir::new().unwrap();
    let cfg_a = make_test_config(&dir_a, "node-deploy", "DeployNode", "windows", "room-dep", vec![]);
    let node_a = start_node(cfg_a).await.unwrap();
    let base = format!("http://127.0.0.1:{}", node_a.http_port);
    let client = reqwest::Client::new();

    // Verify /deploy/macos.zip returns valid ZIP with MeshNote-Deploy.command and --wait-bind
    let zip_resp = client
        .get(format!("{}/deploy/macos.zip", base))
        .header("Host", format!("192.168.110.23:{}", node_a.http_port))
        .send()
        .await
        .unwrap();
    assert_eq!(zip_resp.status(), 200);
    assert_eq!(
        zip_resp
            .headers()
            .get("access-control-allow-private-network")
            .unwrap()
            .to_str()
            .unwrap(),
        "true"
    );
    let zip_bytes = zip_resp.bytes().await.unwrap();
    assert!(zip_bytes.starts_with(b"PK\x03\x04"));
    let zip_str = String::from_utf8_lossy(&zip_bytes);
    assert!(zip_str.contains("MeshNote-Deploy.command"));
    assert!(zip_str.contains("--wait-bind"));
    assert!(zip_str.contains("codesign"));
    assert!(zip_str.contains("http://192.168.110.23:"));

    // Verify UI embeds fixed macOS download action in oneClickDeployForVisitor
    let html = client.get(format!("{}/", base)).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("triggerHiddenDownload('/deploy/macos.zip')"));
    assert!(html.contains("fallbackCopyText"));
}

#[tokio::test]
async fn test_inline_blob_materialization_when_file_missing() {
    // Regression: small blobs (<= INLINE_BLOB_LIMIT) are stored inline in SQLite as
    // well as on disk. If the blob file is lost (crash between write and fsync, meta
    // dir cleaned) but the inline DB record survives, the shared file must still be
    // materialisable from the inline copy instead of being permanently un-restorable.
    let dir = TempDir::new().unwrap();
    let cfg = make_test_config(&dir, "node-inline", "InlineNode", "linux", "room-inline", vec![]);
    let node = start_node(cfg).await.unwrap();

    let content = b"inline blob regression payload".to_vec();
    assert!(content.len() <= meshnote::db::INLINE_BLOB_LIMIT);
    node.workspace
        .save_uploaded_file("inline-missing.txt", &content)
        .await
        .unwrap();

    let shared_file = dir.path().join("shared").join("inline-missing.txt");
    assert!(shared_file.is_file());
    assert_eq!(fs::read(&shared_file).unwrap(), content);

    // Locate the blob hash the chain references, then remove the blob file from disk
    // while keeping the inline SQLite record intact.
    let files = node.workspace.list_files().await;
    let fv = files.iter().find(|f| f.rel_path == "inline-missing.txt").unwrap();
    let blob_hash = fv.blob_hash.clone().expect("file tx must carry a blob hash");
    let blob_file = node.workspace.dag.read().await.blob_path(&blob_hash);
    assert!(blob_file.is_file(), "blob file should exist before removal");
    fs::remove_file(&blob_file).unwrap();

    // Remove the materialised shared copy too, then re-apply the tip.
    fs::remove_file(&shared_file).unwrap();
    node.workspace
        .apply_file_tip_to_disk("inline-missing.txt")
        .await
        .unwrap();

    // The authoritative inline copy in SQLite must restore the file byte-for-byte.
    assert!(
        shared_file.is_file(),
        "shared file must be re-materialised from the inline blob"
    );
    assert_eq!(fs::read(&shared_file).unwrap(), content);
}

#[cfg(unix)]
#[tokio::test]
async fn test_watcher_path_canonicalize_fallback() {
    // Regression: macOS FSEvents (and symlinked shared dirs generally) report
    // already-resolved paths (/private/var/...) while config.shared_dir keeps the
    // symlinked form (/var/...). Without the canonicalize fallback every event fails
    // strip_prefix and is silently dropped, so live watching never commits anything.
    use std::os::unix::fs::symlink;

    // Build a structure where the symlinked shared_dir path and the resolved path
    // differ in more than a prefix swap: config.shared_dir points at
    // <link_root>/shared-link (a symlink), while the real data lives under
    // <real_root>/deep/shared. The resolved event path shares no prefix with the
    // configured path, so only the canonicalize fallback can match it.
    let real_root = TempDir::new().unwrap();
    let link_root = TempDir::new().unwrap();
    let real_shared = real_root.path().join("deep").join("shared");
    fs::create_dir_all(&real_shared).unwrap();
    let link_shared = link_root.path().join("shared-link");
    symlink(&real_shared, &link_shared).unwrap();

    let mut cfg = make_test_config(
        &real_root,
        "node-canon",
        "CanonNode",
        "linux",
        "room-canon",
        vec![],
    );
    // Point shared_dir at the symlinked path, like a user who symlinked their folder.
    // Keep it empty at startup so initialize_and_reconcile cannot pre-commit the
    // file and mask a broken watcher path.
    cfg.shared_dir = link_shared.clone();
    let configured_shared = cfg.shared_dir.clone();
    let node = start_node(cfg).await.unwrap();

    let rel = "canon-fallback.txt";
    let raw_path = real_shared.join(rel);

    // Sanity: the configured path and the resolved path must not share a prefix,
    // otherwise the fallback branch would never be exercised and this test would
    // silently pass even if the fallback were removed.
    assert!(
        !raw_path.starts_with(&configured_shared),
        "test setup broken: resolved path must not strip against the configured shared_dir"
    );
    assert!(
        node.workspace.list_files().await.is_empty(),
        "shared dir must start empty so the watcher commit is the only source"
    );

    // Write the file only now, after startup. Feed the watcher the *resolved*
    // path form (what macOS FSEvents reports: /private/var/... rather than the
    // /var/... form TempDir hands out), which only the canonicalize fallback can
    // match against the symlinked shared_dir.
    fs::write(&raw_path, b"symlink watcher regression").unwrap();
    let resolved_path = fs::canonicalize(&raw_path).unwrap();
    node.workspace.handle_watched_paths(vec![resolved_path.clone()]).await;

    let files = node.workspace.list_files().await;
    let committed = files.iter().any(|f| f.rel_path == rel && !f.deleted);
    assert!(
        committed,
        "watcher event with canonicalized path must commit the file despite shared_dir being a symlink"
    );
}

#[tokio::test]
async fn test_sync_timeout_releases_lock_and_records_failure() {
    // Regression: sync_with_addr takes a per-address lock at entry and removes it at
    // exit. Before the session timeout existed, a peer that accepted the TCP
    // connection but never completed the handshake would hang read_plain_json's
    // read_exact forever: the lock entry leaked, every later sync of that address
    // returned Ok(0) immediately, and the address was permanently excluded from
    // auto-sync. The timeout must bound the session, release the lock, and record
    // the failure through the same path as any other sync error.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // Accept connections and hold them open without ever writing: the peer hangs
    // on read_exact instead of getting an immediate RST (which would surface as a
    // connection error rather than the timeout we are testing).
    tokio::spawn(async move {
        let mut held: Vec<tokio::net::TcpStream> = Vec::new();
        while let Ok((stream, _peer)) = listener.accept().await {
            held.push(stream);
        }
    });

    // Keep the session budget short so the test finishes fast; the production
    // default (60s) is unchanged.
    unsafe { std::env::set_var("MESHNOTE_SYNC_TIMEOUT_SECS", "2") };

    let dir = TempDir::new().unwrap();
    let cfg = make_test_config(&dir, "node-timeout", "TimeoutNode", "linux", "room-timeout", vec![]);
    let node = start_node(cfg).await.unwrap();

    let peer_addr = format!("127.0.0.1:{}", addr.port());
    let started = std::time::Instant::now();
    let res = node.p2p.sync_with_addr(&peer_addr, "manual").await;
    let elapsed = started.elapsed();

    assert!(res.is_err(), "sync against a silent peer must fail, got {:?}", res);
    let err_msg = format!("{:#}", res.unwrap_err());
    assert!(
        err_msg.contains("timed out"),
        "error must be a timeout, got: {}",
        err_msg
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "timeout must fire within the session budget, took {:?}",
        elapsed
    );

    // The lock must have been released: a second call must actually attempt the
    // connection again (and fail again), not short-circuit to Ok(0).
    let res2 = node.p2p.sync_with_addr(&peer_addr, "manual").await;
    assert!(
        res2.is_err(),
        "second sync must re-attempt and fail again, not return Ok(0) from a leaked lock"
    );

    // The failure must be recorded for the UI, not only in logs. The addr-keyed
    // outcome only surfaces in list_peers when the address is a known manual peer,
    // so register it the same way the UI does. This also re-runs the sync (still
    // under the short timeout) and refreshes the recorded failure.
    node.p2p.add_manual_peer(peer_addr.clone()).await.ok();
    unsafe { std::env::remove_var("MESHNOTE_SYNC_TIMEOUT_SECS") };
    let peers = node.p2p.list_peers().await;
    let row = peers.iter().find(|p| p.addr == peer_addr);
    assert!(row.is_some(), "failed manual addr must appear in the peer list");
    let row = row.unwrap();
    assert_eq!(row.status, "sync-error");
    assert!(
        row.last_error.as_deref().unwrap_or("").contains("超时"),
        "peer row must show the timeout reason, got: {:?}",
        row.last_error
    );
}
