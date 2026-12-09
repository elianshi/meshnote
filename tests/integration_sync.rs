use meshnote::config::{current_os_tag, current_platform_tag, RuntimeConfig};
use meshnote::crypto::{cluster_id, sign_beacon, verify_beacon, SessionCipher};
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

    RuntimeConfig {
        node_id: node_id.to_string(),
        node_name: node_name.to_string(),
        os_name: os_name.to_string(),
        platform: current_platform_tag(),
        app_version: "0.2.0".to_string(),
        auto_update: true,
        github_repo: "elianshi/meshnote".to_string(),
        secret: secret.to_string(),
        cluster_id: cluster_id(secret),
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

    // Verify SQLite3 meshnote.db exists and stores change_nodes, files_current, and blob_objects
    let db_path = dir_a.path().join(".meshnote").join("meshnote.db");
    assert!(db_path.is_file());
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let node_cnt: i64 = conn
        .query_row("SELECT COUNT(*) FROM change_nodes", [], |r| r.get(0))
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
