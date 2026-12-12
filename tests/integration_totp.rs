use meshnote::config::{current_platform_tag, RuntimeConfig};
use meshnote::crypto::{cluster_id, NodeKeypair};
use meshnote::start_node;
use meshnote::totp::{self, TotpAlgorithm};
use serde_json::Value;
use std::fs;
use tempfile::TempDir;

fn make_test_config(
    dir: &TempDir,
    node_id: &str,
    secret: &str,
) -> RuntimeConfig {
    let data_dir = dir.path().to_path_buf();
    let meta_dir = data_dir.join(".meshnote");
    let shared_dir = data_dir.join("shared");
    fs::create_dir_all(&meta_dir).unwrap();
    fs::create_dir_all(&shared_dir).unwrap();
    let kp = NodeKeypair::generate();
    RuntimeConfig {
        node_id: node_id.to_string(),
        node_name: "TestNode".to_string(),
        os_name: current_platform_tag(),
        platform: current_platform_tag(),
        app_version: "0.4.3".to_string(),
        auto_update: false,
        github_repo: "offline/test".to_string(),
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
        initial_peers: vec![],
        wait_bind: false,
        cli_locked: Vec::new(),
        self_binary_override: None,
        skip_process_exit_on_update: true,
    }
}

// ---- TOTP core tests ----

#[test]
fn test_totp_rfc6238_sha1_6digit() {
    let secret = b"12345678901234567890";
    // 6-digit codes derived from RFC 6238 test vectors
    let vectors = [
        (59u64, "287082"),
        (1111111109, "081804"),
        (1111111111, "050471"),
        (1234567890, "005924"),
        (2000000000, "279037"),
    ];
    for (ts, expected) in &vectors {
        let code = totp::totp_generate(secret, *ts, 30, 6, TotpAlgorithm::Sha1).unwrap();
        assert_eq!(&code, expected, "T={}", ts);
    }
}

#[test]
fn test_base32_decode_edge_cases() {
    assert!(totp::base32_decode("").unwrap().is_empty());
    assert!(totp::base32_decode("0189!!!!").is_err());
    assert!(totp::base32_decode("abcdefg!").is_err());
    // lowercase and spaces
    let r = totp::base32_decode("jbswy3dp").unwrap();
    assert!(!r.is_empty());
}

#[test]
fn test_otpauth_uri_parse() {
    let uri = "otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30&algorithm=SHA1";
    let p = totp::parse_otpauth_uri(uri).unwrap();
    assert_eq!(p.label, "alice@example.com");
    assert_eq!(p.issuer.as_deref(), Some("GitHub"));
    assert_eq!(p.secret, "JBSWY3DPEHPK3PXP");
    assert_eq!(p.digits, Some(6));
    assert_eq!(p.period, Some(30));
    assert_eq!(p.algorithm, Some(TotpAlgorithm::Sha1));
}

#[test]
fn test_otpauth_uri_encoded_label() {
    let uri = "otpauth://totp/My%20Corp:admin@corp.com?secret=JBSWY3DPEHPK3PXP";
    let p = totp::parse_otpauth_uri(uri).unwrap();
    assert_eq!(p.label, "admin@corp.com");
    assert_eq!(p.issuer.as_deref(), Some("My Corp"));
}

#[test]
fn test_otpauth_uri_invalid() {
    assert!(totp::parse_otpauth_uri("http://example.com").is_err());
    assert!(totp::parse_otpauth_uri("otpauth://totp/test?issuer=X").is_err()); // no secret
}

// ---- Period boundary test ----

#[test]
fn test_period_boundary_code_stability() {
    let secret = b"12345678901234567890";
    // T=29 and T=30 should be in different periods
    let _code_29 = totp::totp_generate(secret, 29, 30, 6, TotpAlgorithm::Sha1).unwrap();
    let _code_30 = totp::totp_generate(secret, 30, 30, 6, TotpAlgorithm::Sha1).unwrap();
    // T=0 and T=29 should be in the same period (counter=0)
    let code_0 = totp::totp_generate(secret, 0, 30, 6, TotpAlgorithm::Sha1).unwrap();
    let code_29b = totp::totp_generate(secret, 29, 30, 6, TotpAlgorithm::Sha1).unwrap();
    assert_eq!(code_0, code_29b, "Same period should give same code");
    // T=30 and T=59 should be in period 1
    let code_30b = totp::totp_generate(secret, 30, 30, 6, TotpAlgorithm::Sha1).unwrap();
    let code_59 = totp::totp_generate(secret, 59, 30, 6, TotpAlgorithm::Sha1).unwrap();
    assert_eq!(code_30b, code_59, "Same period should give same code");
    // Period remaining checks
    assert_eq!(totp::totp_period_remaining(0, 30), 30);
    assert_eq!(totp::totp_period_remaining(29, 30), 1);
    assert_eq!(totp::totp_period_remaining(30, 30), 30);
}

// ---- Encrypt/decrypt tests ----

#[test]
fn test_encrypt_decrypt_roundtrip() {
    let key = [42u8; 32];
    let encoded = totp::encrypt_string(&key, "test-secret").unwrap();
    assert_ne!(encoded, totp::b64_encode(b"test-secret"));
    let decoded = totp::decrypt_string(&key, &encoded).unwrap();
    assert_eq!(decoded, "test-secret");
}

#[test]
fn test_tampered_ciphertext_rejected() {
    let key = [1u8; 32];
    let encoded = totp::encrypt_string(&key, "test").unwrap();
    let mut bytes = totp::b64_decode(&encoded).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    let tampered = totp::b64_encode(&bytes);
    assert!(totp::decrypt_string(&key, &tampered).is_err());
}

#[test]
fn test_wrong_key_rejected() {
    let key1 = [1u8; 32];
    let key2 = [2u8; 32];
    let encoded = totp::encrypt_string(&key1, "data").unwrap();
    assert!(totp::decrypt_string(&key2, &encoded).is_err());
}

// ---- Vault key derivation ----

#[test]
fn test_argon2_derivation_deterministic() {
    let salt = b"test-salt-32-bytes-long-for-test!!";
    let key1 = totp::derive_vault_key("my-password", salt).unwrap();
    let key2 = totp::derive_vault_key("my-password", salt).unwrap();
    assert_eq!(key1, key2);
    let key3 = totp::derive_vault_key("wrong-password", salt).unwrap();
    assert_ne!(key1, key3);
}

// ---- API integration tests ----

#[tokio::test]
async fn test_totp_vault_lifecycle_and_crud() {
    let dir = TempDir::new().unwrap();
    let cfg = make_test_config(&dir, "node-totp", "room-test");
    let node = start_node(cfg).await.unwrap();
    let base = format!("http://127.0.0.1:{}", node.http_port);
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();

    // 1. Vault not configured yet
    let status: Value = client
        .get(format!("{}/api/totp/vault/status", base))
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(status["configured"], false);
    assert_eq!(status["unlocked"], false);

    // 2. Accessing entries without vault -> 401
    let resp = client.get(format!("{}/api/totp/entries", base)).send().await.unwrap();
    assert_eq!(resp.status(), 401);

    // 3. Setup vault
    let resp: Value = client
        .post(format!("{}/api/totp/vault/setup", base))
        .json(&serde_json::json!({ "passphrase": "my-vault-pass" }))
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(resp["ok"], true);

    // 4. Status now shows configured + unlocked
    let status: Value = client
        .get(format!("{}/api/totp/vault/status", base))
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(status["configured"], true);
    assert_eq!(status["unlocked"], true);

    // 5. Setup again -> 409
    let resp = client
        .post(format!("{}/api/totp/vault/setup", base))
        .json(&serde_json::json!({ "passphrase": "another" }))
        .send().await.unwrap();
    assert_eq!(resp.status(), 409);

    // 6. Lock
    client.post(format!("{}/api/totp/vault/lock", base)).send().await.unwrap();
    let resp = client.get(format!("{}/api/totp/entries", base)).send().await.unwrap();
    assert_eq!(resp.status(), 401);

    // 7. Unlock with wrong password -> 401
    let resp = client
        .post(format!("{}/api/totp/vault/unlock", base))
        .json(&serde_json::json!({ "passphrase": "wrong" }))
        .send().await.unwrap();
    assert_eq!(resp.status(), 401);

    // 8. Unlock with correct password
    let resp: Value = client
        .post(format!("{}/api/totp/vault/unlock", base))
        .json(&serde_json::json!({ "passphrase": "my-vault-pass" }))
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(resp["ok"], true);

    // 9. Create entry with secret
    let create_resp: Value = client
        .post(format!("{}/api/totp/entries", base))
        .json(&serde_json::json!({
            "issuer": "GitHub", "account": "alice@example.com",
            "secret": "JBSWY3DPEHPK3PXP", "password": "gh-token-xyz"
        }))
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(create_resp["ok"], true);
    let entry_id = create_resp["entry"]["id"].as_str().unwrap().to_string();

    // Verify secret not in plaintext in list
    let list: Value = client.get(format!("{}/api/totp/entries", base)).send().await.unwrap().json().await.unwrap();
    let entries = list["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    let entry_str = serde_json::to_string(&list).unwrap();
    assert!(!entry_str.contains("JBSWY3DPEHPK3PXP"), "Full secret must not appear in list");
    assert!(!entry_str.contains("gh-token-xyz"), "Full password must not appear in list");

    // 10. Get code
    let code_resp: Value = client
        .get(format!("{}/api/totp/entries/{}/code", base, entry_id))
        .send().await.unwrap().json().await.unwrap();
    let code = code_resp["code"].as_str().unwrap();
    assert_eq!(code.len(), 6);
    assert!(code.chars().all(|c| c.is_ascii_digit()));
    let remaining = code_resp["period_remaining"].as_u64().unwrap();
    assert!((1..=30).contains(&remaining));
    assert_eq!(code_resp["period"], 30);

    // 11. Create from otpauth URI
    let create2: Value = client
        .post(format!("{}/api/totp/entries", base))
        .json(&serde_json::json!({
            "otpauth_uri": "otpauth://totp/Google:bob@gmail.com?secret=GEZDGNBVGY3TQOJQ&issuer=Google"
        }))
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(create2["ok"], true);
    let entry2_id = create2["entry"]["id"].as_str().unwrap();

    // 12. Update entry
    let update_resp: Value = client
        .put(format!("{}/api/totp/entries/{}", base, entry2_id))
        .json(&serde_json::json!({ "account": "bob-updated@gmail.com" }))
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(update_resp["ok"], true);

    // 13. Delete entry
    let del_resp: Value = client
        .delete(format!("{}/api/totp/entries/{}", base, entry_id))
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(del_resp["ok"], true);

    // 14. Verify deletion
    let list: Value = client.get(format!("{}/api/totp/entries", base)).send().await.unwrap().json().await.unwrap();
    assert_eq!(list["entries"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn test_totp_invalid_inputs_return_400() {
    let dir = TempDir::new().unwrap();
    let cfg = make_test_config(&dir, "node-totp-bad", "room-bad");
    let node = start_node(cfg).await.unwrap();
    let base = format!("http://127.0.0.1:{}", node.http_port);
    let client = reqwest::Client::builder().cookie_store(true).build().unwrap();

    // Setup vault first
    client
        .post(format!("{}/api/totp/vault/setup", base))
        .json(&serde_json::json!({ "passphrase": "test-pass" }))
        .send()
        .await
        .unwrap();

    // Invalid base32 secret
    let resp = client
        .post(format!("{}/api/totp/entries", base))
        .json(&serde_json::json!({
            "issuer": "X",
            "secret": "0000!!!!"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    // No secret or URI
    let resp = client
        .post(format!("{}/api/totp/entries", base))
        .json(&serde_json::json!({ "issuer": "X" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    // Invalid otpauth URI
    let resp = client
        .post(format!("{}/api/totp/entries", base))
        .json(&serde_json::json!({
            "otpauth_uri": "not-a-valid-uri"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
}

#[tokio::test]
async fn test_totp_secrets_not_in_sqlite_plaintext() {
    let dir = TempDir::new().unwrap();
    let cfg = make_test_config(&dir, "node-totp-db", "room-db");
    let node = start_node(cfg).await.unwrap();
    let base = format!("http://127.0.0.1:{}", node.http_port);
    let client = reqwest::Client::builder().cookie_store(true).build().unwrap();

    // Setup and create entry
    client
        .post(format!("{}/api/totp/vault/setup", base))
        .json(&serde_json::json!({ "passphrase": "db-test-pass" }))
        .send()
        .await
        .unwrap();

    let unique_secret = "JBSWY3DPEHPK3PXP";
    let unique_password = "super-secret-pw-12345";
    client
        .post(format!("{}/api/totp/entries", base))
        .json(&serde_json::json!({
            "issuer": "TestDB",
            "account": "dbuser",
            "secret": unique_secret,
            "password": unique_password
        }))
        .send()
        .await
        .unwrap();

    // Read the SQLite database file and check for plaintext
    let db_path = dir.path().join(".meshnote").join("meshnote.db");
    let db_bytes = fs::read(&db_path).unwrap();
    let db_str = String::from_utf8_lossy(&db_bytes);
    assert!(
        !db_str.contains(unique_secret),
        "SQLite file must not contain plaintext TOTP secret"
    );
    assert!(
        !db_str.contains(unique_password),
        "SQLite file must not contain plaintext password"
    );
}

#[tokio::test]
async fn test_totp_error_responses_no_secret_leak() {
    let dir = TempDir::new().unwrap();
    let cfg = make_test_config(&dir, "node-totp-leak", "room-leak");
    let node = start_node(cfg).await.unwrap();
    let base = format!("http://127.0.0.1:{}", node.http_port);
    let client = reqwest::Client::builder().cookie_store(true).build().unwrap();

    client
        .post(format!("{}/api/totp/vault/setup", base))
        .json(&serde_json::json!({ "passphrase": "leak-test-pass" }))
        .send()
        .await
        .unwrap();

    // Send invalid secret - error must not echo the secret
    let resp = client
        .post(format!("{}/api/totp/entries", base))
        .json(&serde_json::json!({
            "issuer": "X",
            "secret": "MY-SECRET-HERE"
        }))
        .send()
        .await
        .unwrap();
    let body = resp.text().await.unwrap();
    assert!(
        !body.contains("MY-SECRET-HERE"),
        "Error response must not contain submitted secret"
    );
}

// ---- Security: session isolation tests ----

#[tokio::test]
async fn test_totp_session_isolation() {
    let dir = TempDir::new().unwrap();
    let cfg = make_test_config(&dir, "node-iso", "room-iso");
    let node = start_node(cfg).await.unwrap();
    let base = format!("http://127.0.0.1:{}", node.http_port);

    // Client A: setup + unlock
    let client_a = reqwest::Client::builder().cookie_store(true).build().unwrap();
    client_a
        .post(format!("{}/api/totp/vault/setup", base))
        .json(&serde_json::json!({ "passphrase": "session-test" }))
        .send().await.unwrap();

    // Create an entry via A
    let create: Value = client_a
        .post(format!("{}/api/totp/entries", base))
        .json(&serde_json::json!({ "issuer": "X", "secret": "JBSWY3DPEHPK3PXP" }))
        .send().await.unwrap().json().await.unwrap();
    let entry_id = create["entry"]["id"].as_str().unwrap();

    // Client B: fresh client without cookies
    let client_b = reqwest::Client::builder().cookie_store(true).build().unwrap();

    // B tries to access entries -> should get 401 (no session cookie)
    let resp = client_b.get(format!("{}/api/totp/entries", base)).send().await.unwrap();
    assert_eq!(resp.status(), 401, "Client B without cookie must get 401");

    // B tries to get code -> should get 401
    let resp = client_b
        .get(format!("{}/api/totp/entries/{}/code", base, entry_id))
        .send().await.unwrap();
    assert_eq!(resp.status(), 401, "Client B must not access code without session");

    // B locks vault -> should only affect B's (non-existent) session, not A's
    let resp = client_b.post(format!("{}/api/totp/vault/lock", base)).send().await.unwrap();
    // This will succeed (200) but should NOT affect A's session
    assert_eq!(resp.status(), 200);

    // A should still be able to access entries
    let resp = client_a.get(format!("{}/api/totp/entries", base)).send().await.unwrap();
    assert_eq!(resp.status(), 200, "Client A session must survive B's lock attempt");

    // A should still be able to get code
    let resp = client_a
        .get(format!("{}/api/totp/entries/{}/code", base, entry_id))
        .send().await.unwrap();
    assert_eq!(resp.status(), 200, "Client A code access must survive B's lock");
}

#[tokio::test]
async fn test_totp_per_ip_backoff() {
    let dir = TempDir::new().unwrap();
    let cfg = make_test_config(&dir, "node-backoff", "room-backoff");
    let node = start_node(cfg).await.unwrap();
    let base = format!("http://127.0.0.1:{}", node.http_port);

    // Setup vault
    let client = reqwest::Client::builder().cookie_store(true).build().unwrap();
    client
        .post(format!("{}/api/totp/vault/setup", base))
        .json(&serde_json::json!({ "passphrase": "backoff-test" }))
        .send().await.unwrap();

    // Lock so we need to unlock
    client.post(format!("{}/api/totp/vault/lock", base)).send().await.unwrap();

    // Try wrong password UNLOCK_MAX_FAILURES times -> should eventually get 429
    let mut got_429 = false;
    for i in 0..10 {
        let resp = client
            .post(format!("{}/api/totp/vault/unlock", base))
            .json(&serde_json::json!({ "passphrase": format!("wrong{}", i) }))
            .send().await.unwrap();
        if resp.status() == 429 {
            got_429 = true;
            break;
        }
    }
    assert!(got_429, "Should get 429 after repeated failures from same IP");
}

#[tokio::test]
async fn test_totp_memo_filtering() {
    // Verify that __totp__ memos don't appear in the regular memo list
    let dir = TempDir::new().unwrap();
    let cfg = make_test_config(&dir, "node-filter", "room-filter");
    let node = start_node(cfg).await.unwrap();
    let base = format!("http://127.0.0.1:{}", node.http_port);
    let client = reqwest::Client::builder().cookie_store(true).build().unwrap();

    // Setup vault and create entry (which creates a __totp__ memo)
    client
        .post(format!("{}/api/totp/vault/setup", base))
        .json(&serde_json::json!({ "passphrase": "filter-test" }))
        .send().await.unwrap();
    client
        .post(format!("{}/api/totp/entries", base))
        .json(&serde_json::json!({ "issuer": "Filter", "secret": "JBSWY3DPEHPK3PXP" }))
        .send().await.unwrap();

    // Check memo list doesn't include __totp__ entries
    let memos: Vec<Value> = client.get(format!("{}/api/memos", base)).send().await.unwrap().json().await.unwrap();
    for memo in &memos {
        let id = memo["id"].as_str().unwrap_or("");
        assert!(
            !id.starts_with("__totp__:"),
            "TOTP memo leaked into regular memo list: {}",
            id
        );
    }
}

#[tokio::test]
async fn test_totp_otpauth_uri_error_no_secret_leak() {
    let dir = TempDir::new().unwrap();
    let cfg = make_test_config(&dir, "node-uri-leak", "room-uri-leak");
    let node = start_node(cfg).await.unwrap();
    let base = format!("http://127.0.0.1:{}", node.http_port);
    let client = reqwest::Client::builder().cookie_store(true).build().unwrap();

    client
        .post(format!("{}/api/totp/vault/setup", base))
        .json(&serde_json::json!({ "passphrase": "uri-leak-test" }))
        .send().await.unwrap();

    // Construct an otpauth URI with embedded secret that will fail (invalid base32)
    let secret_in_uri = "SUPERSECRETPART";
    let resp = client
        .post(format!("{}/api/totp/entries", base))
        .json(&serde_json::json!({
            "otpauth_uri": format!("otpauth://totp/test?secret={}", secret_in_uri)
        }))
        .send().await.unwrap();
    let body = resp.text().await.unwrap();
    assert!(
        !body.contains(secret_in_uri),
        "Error response must not contain the secret from otpauth URI, got: {}",
        body
    );
}
