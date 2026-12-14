//! Minimal MCP (Model Context Protocol) server over stdio.
//!
//! Implements just enough of the protocol — JSON-RPC 2.0 with the `initialize`
//! handshake plus `tools/list` and `tools/call` — to let external MCP clients
//! (Claude Desktop, Codex, other agents) drive MeshNote without a framework.
//! Protocol baseline: MCP spec 2025-03-26 / 2025-06-18. Messages are one JSON
//! object per line on stdin/stdout; logs go to stderr only.

use crate::workspace::WorkspaceManager;
use anyhow::Result;
use serde_json::{json, Map, Value};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// One of the two error classes `handle_message` distinguishes:
/// - `InvalidParams` → JSON-RPC error -32602 (unknown tool, missing/bad arg)
/// - `NotFound`      → the tool itself failed on business data; the client
///                     reads `result.isError: true` instead of a protocol error
enum CallError {
    InvalidParams(String),
    /// Unknown JSON-RPC method — stays a protocol error (-32601), per the
    /// existing `unknown_method_returns_jsonrpc_error` test and QA's P1-2.
    UnknownMethod(String),
    NotFound(String),
}

pub const PROTOCOL_VERSION: &str = "2025-06-18";
pub const SERVER_NAME: &str = "meshnote";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// One MCP tool declaration: name, Chinese-friendly description, JSON Schema.
struct ToolDef {
    name: &'static str,
    description: &'static str,
    input_schema: Value,
}

fn tools() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "list_memos",
            description: "列出全部备忘录（含已删除标记）",
            input_schema: json!({"type": "object", "properties": {}, "required": []}),
        },
        ToolDef {
            name: "get_memo",
            description: "按 id 获取单条备忘录详情",
            input_schema: json!({
                "type": "object",
                "properties": {"id": {"type": "string", "description": "备忘录 id"}},
                "required": ["id"]
            }),
        },
        ToolDef {
            name: "create_memo",
            description: "新建一条备忘录",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "标题"},
                    "markdown": {"type": "string", "description": "Markdown 正文"}
                },
                "required": ["title", "markdown"]
            }),
        },
        ToolDef {
            name: "update_memo",
            description: "按 id 更新备忘录标题与正文",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "备忘录 id"},
                    "title": {"type": "string", "description": "新标题"},
                    "markdown": {"type": "string", "description": "新 Markdown 正文"}
                },
                "required": ["id", "title", "markdown"]
            }),
        },
        ToolDef {
            name: "delete_memo",
            description: "按 id 删除备忘录（软删除，写入链）",
            input_schema: json!({
                "type": "object",
                "properties": {"id": {"type": "string", "description": "备忘录 id"}},
                "required": ["id"]
            }),
        },
        ToolDef {
            name: "list_files",
            description: "列出共享文件目录中的全部文件",
            input_schema: json!({"type": "object", "properties": {}, "required": []}),
        },
        ToolDef {
            name: "download_file",
            description: "按相对路径下载（读取）一个共享文件的文本内容",
            input_schema: json!({
                "type": "object",
                "properties": {"key": {"type": "string", "description": "文件相对路径，如 notes/a.txt"}},
                "required": ["key"]
            }),
        },
        ToolDef {
            name: "upload_file",
            description: "上传（覆盖写入）一个文本文件到共享目录",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "文件相对路径，如 notes/a.txt"},
                    "content": {"type": "string", "description": "文本内容（第一版仅支持文本）"}
                },
                "required": ["name", "content"]
            }),
        },
        ToolDef {
            name: "chain_overview",
            description: "链/DAG 概览：高度、区块数、冲突数、是否验证通过等",
            input_schema: json!({"type": "object", "properties": {}, "required": []}),
        },
        ToolDef {
            name: "list_peers",
            description: "对端节点与同步状态（MCP 进程不跑 P2P，见工具描述）",
            input_schema: json!({"type": "object", "properties": {}, "required": []}),
        },
    ]
}

/// Run the MCP server loop until stdin reaches EOF, using the given workspace.
pub async fn serve_stdio(
    workspace: Arc<WorkspaceManager>,
    stdin: impl tokio::io::AsyncRead + Unpin,
    stdout: impl tokio::io::AsyncWrite + Unpin,
) -> Result<()> {
    // The web mode does this inside start_node; MCP mode must do it too, or a
    // shared/ dir that already has files stays invisible to list_files and
    // download_file (nothing committed them into the DAG/chain yet).
    workspace.initialize_and_reconcile().await?;
    let mut reader = BufReader::new(stdin);
    let mut writer = stdout;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(request) => handle_message(&workspace, request).await,
            Err(e) => Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {"code": -32700, "message": format!("parse error: {}", e)}
            })),
        };
        let Some(response) = response else {
            continue; // notifications get no response
        };
        let mut out = serde_json::to_string(&response)?;
        out.push('\n');
        writer.write_all(out.as_bytes()).await?;
        writer.flush().await?;
    }
    Ok(())
}

/// Handle one decoded JSON-RPC message. Returns `None` for notifications.
pub async fn handle_message(
    workspace: &Arc<WorkspaceManager>,
    msg: Value,
) -> Option<Value> {
    let id = msg.get("id").cloned().unwrap_or(Value::Null);
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or(Value::Object(Map::new()));
    let result = match method {
        "initialize" => Ok::<Option<Value>, CallError>(Some(json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION}
        }))),
        "ping" => Ok(Some(json!({}))),
        "notifications/initialized" | "initialized" => Ok(None),
        "tools/list" => Ok(Some(json!({"tools": tools_json()}))),
        "tools/call" => call_tool(workspace, &params).await.map(Some),
        "" => Err(CallError::InvalidParams("missing method".to_string())),
        other => Err(CallError::UnknownMethod(format!("unknown method: {}", other))),
    };

    let value = match result {
        Ok(Some(result)) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Ok(None) => return None,
        Err(CallError::InvalidParams(message)) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": -32602, "message": message}
        }),
        Err(CallError::UnknownMethod(message)) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": -32601, "message": message}
        }),
        Err(CallError::NotFound(message)) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "content": [
                    {"type": "text", "text": message}
                ],
                "isError": true
            }
        }),
    };
    Some(value)
}

fn tools_json() -> Vec<Value> {
    tools()
        .into_iter()
        .map(|t| {
            json!({
                "name": t.name,
                "description": t.description,
                "inputSchema": t.input_schema,
            })
        })
        .collect()
}

fn require_str<'a>(params: &'a Value, key: &str) -> std::result::Result<&'a str, CallError> {
    params
        .get("arguments")
        .and_then(|args| args.get(key))
        .and_then(Value::as_str)
        .ok_or_else(|| CallError::InvalidParams(format!("missing or non-string argument: {}", key)))
}

impl From<anyhow::Error> for CallError {
    fn from(e: anyhow::Error) -> Self {
        CallError::InvalidParams(e.to_string())
    }
}

impl From<serde_json::Error> for CallError {
    fn from(e: serde_json::Error) -> Self {
        CallError::InvalidParams(e.to_string())
    }
}

async fn call_tool(workspace: &Arc<WorkspaceManager>, params: &Value) -> Result<Value, CallError> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| CallError::InvalidParams("missing tool name".to_string()))?;

    let text = match name {
        "list_memos" => {
            let memos = workspace.list_memos().await;
            serde_json::to_string_pretty(&memos)?
        }
        "get_memo" => {
            let id = require_str(params, "id")?;
            let memo = workspace
                .list_memos()
                .await
                .into_iter()
                .find(|m| m.id == id);
            match memo {
                Some(m) => serde_json::to_string_pretty(&m)?,
                None => serde_json::to_string_pretty(&json!({
                    "id": id, "found": false
                }))?,
            }
        }
        "create_memo" => {
            let title = require_str(params, "title")?.to_string();
            let markdown = require_str(params, "markdown")?.to_string();
            let (memo, _node) = workspace
                .save_memo(None, title, markdown, Vec::new(), false)
                .await?;
            serde_json::to_string_pretty(&memo)?
        }
        "update_memo" => {
            let id = require_str(params, "id")?.to_string();
            let title = require_str(params, "title")?.to_string();
            let markdown = require_str(params, "markdown")?.to_string();
            let existing = workspace
                .list_memos()
                .await
                .into_iter()
                .find(|m| m.id == id)
                .ok_or_else(|| CallError::NotFound(format!("memo not found: {}", id)))?;
            let (memo, _node) = workspace
                .save_memo(
                    Some(id),
                    title,
                    markdown,
                    existing.tags.clone(),
                    existing.pinned,
                )
                .await?;
            serde_json::to_string_pretty(&memo)?
        }
        "delete_memo" => {
            let id = require_str(params, "id")?.to_string();
            let node = workspace.delete_memo(&id).await?;
            serde_json::to_string_pretty(&json!({
                "id": id,
                "deleted": true,
                "tip_node": node.id
            }))?
        }
        "list_files" => {
            let files = workspace.list_files().await;
            serde_json::to_string_pretty(&files)?
        }
        "download_file" => {
            let key = require_str(params, "key")?.to_string();
            let active = {
                let chain = workspace.chain.read().await;
                chain.active_blob_for_item(&format!("file:{}", key))
            };
            match active {
                Some((Some(hash), false)) => {
                    let bytes = {
                        let dag = workspace.dag.read().await;
                        dag.read_blob_bytes(&hash)
                            .map_err(|e| CallError::InvalidParams(format!("read blob failed: {}", e)))?
                    };
                    let content = String::from_utf8_lossy(&bytes).into_owned();
                    serde_json::to_string_pretty(&json!({
                        "key": key, "hash": hash, "content": content
                    }))?
                }
                _ => {
                    return Ok(json!({
                        "content": [
                            {"type": "text", "text": format!("file not found: {}", key)}
                        ],
                        "isError": true
                    }));
                }
            }
        }
        "upload_file" => {
            let name = require_str(params, "name")?.to_string();
            let content = require_str(params, "content")?.to_string();
            let node = workspace
                .save_uploaded_file(&name, content.as_bytes())
                .await
                .map_err(|e| CallError::InvalidParams(e.to_string()))?;
            serde_json::to_string_pretty(&json!({
                "name": name,
                "saved": true,
                "blob_hash": node.blob_hash,
                "size": node.size
            }))?
        }
        "chain_overview" => {
            let overview = workspace.chain_overview().await;
            serde_json::to_string_pretty(&overview)?
        }
        "list_peers" => {
            // MCP 子命令进程不启动 P2P 引擎，P2pEngine::list_peers() 无从调用；
            // 这里返回 config.initial_peers 里显式配置的对端，并标注未连接，
            // 而不是给一个假的连接状态。
            let peers: Vec<Value> = workspace
                .config
                .initial_peers
                .iter()
                .map(|addr| {
                    json!({
                        "addr": addr,
                        "connected": false,
                        "status": "configured (MCP mode, P2P engine not running)"
                    })
                })
                .collect();
            serde_json::to_string_pretty(&json!({
                "p2p_running": false,
                "peers": peers
            }))?
        }
        other => return Err(CallError::InvalidParams(format!("unknown tool: {}", other))),
    };

    Ok(json!({
        "content": [{"type": "text", "text": text}],
        "isError": false
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{current_platform_tag, RuntimeConfig};
    use crate::crypto::{cluster_id, NodeKeypair};
    use std::fs;
    use tempfile::TempDir;

    fn make_test_config(dir: &TempDir) -> RuntimeConfig {
        let data_dir = dir.path().to_path_buf();
        let meta_dir = data_dir.join(".meshnote");
        let shared_dir = data_dir.join("shared");
        fs::create_dir_all(&meta_dir).unwrap();
        fs::create_dir_all(&shared_dir).unwrap();
        let kp = NodeKeypair::generate();
        RuntimeConfig {
            node_id: "mcp-test-node".to_string(),
            node_name: "mcp-test".to_string(),
            os_name: "macos".to_string(),
            platform: current_platform_tag(),
            app_version: "0.4.3".to_string(),
            auto_update: false,
            github_repo: "offline/test-repo".to_string(),
            chain_id: "main".to_string(),
            node_pubkey: kp.pubkey_hex,
            node_secret_hex: kp.secret_hex,
            secret: "mcp-test-secret".to_string(),
            cluster_id: cluster_id("mcp-test-secret"),
            settings_file: meta_dir.join("settings.json"),
            data_dir,
            meta_dir,
            shared_dir,
            http_bind: "127.0.0.1".to_string(),
            http_port: 0,
            p2p_port: 0,
            discovery_port: 0,
            no_discovery: true,
            initial_peers: vec!["192.168.1.50:47778".to_string()],
            wait_bind: false,
            cli_locked: Vec::new(),
            self_binary_override: None,
            skip_process_exit_on_update: true,
        }
    }

    async fn test_workspace(dir: &TempDir) -> Arc<WorkspaceManager> {
        let config = make_test_config(dir);
        let ws = WorkspaceManager::open(config).unwrap();
        ws.initialize_and_reconcile().await.unwrap();
        ws
    }

    #[tokio::test]
    async fn initialize_handshake_returns_protocol_and_server_info() {
        let dir = TempDir::new().unwrap();
        let ws = test_workspace(&dir).await;
        let resp = handle_message(
            &ws,
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        )
        .await
        .expect("initialize must respond");
        let result = resp.get("result").expect("result field");
        assert_eq!(result["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(result["serverInfo"]["name"], SERVER_NAME);
        assert_eq!(result["serverInfo"]["version"], SERVER_VERSION);
        assert_eq!(resp["id"], json!(1));
    }

    #[tokio::test]
    async fn tools_list_returns_full_first_version_toolset() {
        let dir = TempDir::new().unwrap();
        let ws = test_workspace(&dir).await;
        let resp = handle_message(
            &ws,
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
        )
        .await
        .expect("tools/list must respond");
        let tools = resp["result"]["tools"].as_array().expect("tools array");
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            vec![
                "list_memos",
                "get_memo",
                "create_memo",
                "update_memo",
                "delete_memo",
                "list_files",
                "download_file",
                "upload_file",
                "chain_overview",
                "list_peers",
            ]
        );
        for tool in tools {
            assert!(tool["inputSchema"]["type"] == "object");
            assert!(tool["description"].is_string());
        }
    }

    #[tokio::test]
    async fn create_memo_then_list_memos_sees_it() {
        let dir = TempDir::new().unwrap();
        let ws = test_workspace(&dir).await;
        let created = handle_message(
            &ws,
            json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "create_memo", "arguments": {"title": "冒烟测试", "markdown": "# Hello MCP"}}
            }),
        )
        .await
        .expect("create_memo must respond");
        let text = created["result"]["content"][0]["text"].as_str().unwrap();
        let memo: Value = serde_json::from_str(text).unwrap();
        assert_eq!(memo["title"], "冒烟测试");
        assert_eq!(memo["content"], "# Hello MCP");

        let listed = handle_message(
            &ws,
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "list_memos"}}),
        )
        .await
        .expect("list_memos must respond");
        let text = listed["result"]["content"][0]["text"].as_str().unwrap();
        let memos: Vec<Value> = serde_json::from_str(text).unwrap();
        assert_eq!(memos.len(), 1);
        assert_eq!(memos[0]["title"], "冒烟测试");
        assert_eq!(memos[0]["id"], memo["id"]);
    }

    #[tokio::test]
    async fn unknown_method_returns_jsonrpc_error() {
        let dir = TempDir::new().unwrap();
        let ws = test_workspace(&dir).await;
        let resp = handle_message(
            &ws,
            json!({"jsonrpc": "2.0", "id": 5, "method": "bogus/method"}),
        )
        .await
        .expect("error response must exist");
        assert_eq!(resp["error"]["code"], json!(-32601));
    }

    #[tokio::test]
    async fn unknown_tool_returns_invalid_params() {
        let dir = TempDir::new().unwrap();
        let ws = test_workspace(&dir).await;
        let resp = handle_message(
            &ws,
            json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                   "params": {"name": "no_such_tool"}}),
        )
        .await
        .expect("error response must exist");
        assert_eq!(resp["error"]["code"], json!(-32602));
        assert!(resp["error"]["message"]
            .as_str()
            .unwrap()
            .contains("unknown tool"));
    }

    #[tokio::test]
    async fn missing_tool_argument_returns_invalid_params() {
        let dir = TempDir::new().unwrap();
        let ws = test_workspace(&dir).await;
        let resp = handle_message(
            &ws,
            json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                   "params": {"name": "get_memo", "arguments": {}}}),
        )
        .await
        .expect("error response must exist");
        assert_eq!(resp["error"]["code"], json!(-32602));
        assert!(resp["error"]["message"]
            .as_str()
            .unwrap()
            .contains("id"));
    }

    #[tokio::test]
    async fn update_missing_memo_returns_is_error_result() {
        let dir = TempDir::new().unwrap();
        let ws = test_workspace(&dir).await;
        let resp = handle_message(
            &ws,
            json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call",
                   "params": {"name": "update_memo",
                       "arguments": {"id": "nope", "title": "t", "markdown": "m"}}}),
        )
        .await
        .expect("result response must exist");
        assert!(resp["error"].is_null(), "business failure must not be a JSON-RPC error: {}", resp);
        assert_eq!(resp["result"]["isError"], json!(true));
        assert!(resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("memo not found"));
    }

    /// main.rs already runs initialize_and_reconcile before serve_stdio; the
    /// double run must not create a second commit for unchanged files.
    #[tokio::test]
    async fn double_reconcile_does_not_duplicate_chain_commits() {
        let dir = TempDir::new().unwrap();
        let ws = WorkspaceManager::open(make_test_config(&dir)).unwrap();
        fs::create_dir_all(dir.path().join("shared").join("notes")).unwrap();
        fs::write(dir.path().join("shared").join("notes").join("a.txt"), "disk edit\n").unwrap();
        let chain_node_count = || async {
            let chain = ws.chain.read().await;
            chain.active_blob_for_item("file:notes/a.txt").unwrap().1
        };

        let input = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"list_files\"}}\n";
        let mut out1: Vec<u8> = Vec::new();
        {
            let ws1 = Arc::clone(&ws);
            serve_stdio(ws1, input.as_bytes(), &mut out1).await.unwrap();
        }
        let deleted_after_first = chain_node_count().await;
        let mut out2: Vec<u8> = Vec::new();
        {
            let ws2 = Arc::clone(&ws);
            serve_stdio(ws2, input.as_bytes(), &mut out2).await.unwrap();
        }
        let deleted_after_second = chain_node_count().await;
        assert_eq!(
            deleted_after_first, deleted_after_second,
            "second serve_stdio (second reconcile) must be a no-op for an unchanged file"
        );
        let first_line = out2
            .split(|b| *b == b'\n')
            .find(|l| !l.is_empty())
            .expect("one response line");
        let resp2: Value = serde_json::from_slice(first_line).unwrap();
        let text2 = resp2["result"]["content"][0]["text"].as_str().unwrap();
        let files2: Vec<Value> = serde_json::from_str(text2).unwrap();
        assert_eq!(files2.len(), 1, "file must still be visible: {:?}", out2);
    }

    #[tokio::test]
    async fn stdio_roundtrip_initialize_and_tools_call() {
        let dir = TempDir::new().unwrap();
        let ws = test_workspace(&dir).await;
        let input = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"chain_overview\"}}\n";
        let mut out: Vec<u8> = Vec::new();
        serve_stdio(ws, input.as_bytes(), &mut out).await.unwrap();
        let responses: Vec<Value> = out
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_slice(l).unwrap())
            .collect();
        // notification must not produce a response; exactly two responses
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0]["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(responses[1]["id"], json!(2));
        assert_eq!(responses[1]["result"]["isError"], json!(false));
    }

    /// Files edited on disk while no node was running are only visible after
    /// `initialize_and_reconcile`. MCP mode must run it inside `serve_stdio`
    /// (the test drives that loop, since the test has no stdin/stdout pipes),
    /// so a plain `open` plus one message still sees pre-existing shared files.
    #[tokio::test]
    async fn list_files_and_download_see_disk_files_without_reconcile() {
        let dir = TempDir::new().unwrap();
        let ws = WorkspaceManager::open(make_test_config(&dir)).unwrap();
        fs::create_dir_all(dir.path().join("shared").join("notes")).unwrap();
        fs::write(dir.path().join("shared").join("notes").join("a.txt"), "disk edit\n").unwrap();

        let input = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"list_files\"}}}}\n\
             {{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"download_file\",\"arguments\":{{\"key\":\"notes/a.txt\"}}}}}}\n"
        );
        let mut out: Vec<u8> = Vec::new();
        serve_stdio(ws, input.as_bytes(), &mut out).await.unwrap();
        let responses: Vec<Value> = out
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_slice(l).unwrap())
            .collect();
        assert_eq!(responses.len(), 2);

        let listed = &responses[0];
        let text = listed["result"]["content"][0]["text"].as_str().unwrap();
        let files: Vec<Value> = serde_json::from_str(text).unwrap();
        assert!(
            files.iter().any(|f| f["rel_path"] == "notes/a.txt" || f["path"] == "notes/a.txt" || f["name"] == "a.txt"),
            "disk file missing from list_files: {}",
            text
        );

        let downloaded = &responses[1];
        assert_eq!(
            downloaded["result"]["isError"],
            json!(false),
            "download_file failed on a file that exists on disk: {}",
            downloaded
        );
    }
}
