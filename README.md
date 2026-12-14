# MeshNote

跨平台（**Windows / macOS / Linux**）局域网点对点共享文件与备忘录系统，内置类 Git 的**不可变内容寻址变更节点链（DAG）**。

## 核心特性

1. **零中心服务器 · 局域网 P2P 互联 & 本地 SQLite3 存储**
   - 所有备忘录、文件索引、不可变变更节点（DAG）、对端设备与 GitHub 缓存均存储在本地内嵌 **SQLite3** 数据库（`<data_dir>/.meshnote/meshnote.db`，WAL 模式），无需外部数据库服务。
   - UDP 局域网广播/组播自动发现（默认端口 `47777`），同时支持 `--peer IP:Port` 或 Web UI 手动添加跨网段节点。
   - 基于房间口令（`--secret`）的 HMAC-SHA256 双向挑战握手 + HKDF + ChaCha20-Poly1305 全程加密传输。
2. **公有同步链架构（单条完整链关联备忘录与共享文件）**
   - 整条工作区采用统一不可篡改区块主链（`Genesis Block #0 → Block #1 → ...`），所有备忘录与共享文件的增删改合并均作为 **Ed25519 签名交易**打包进区块并计算全量 `state_root`。
   - 多节点离线并发分叉时自动确定主链，并将旁支上的非冲突交易自动重锚回主链确保零丢失；同文件/备忘录并发冲突则保留双分支供对比合并。
   - 支持按区块高度查看关联资产变更，并支持一键将整条同步链回滚到任意历史区块高度。
3. **版本号管理与局域网自动更新**
   - 每个节点携带 SemVer 版本号（默认读取 `Cargo.toml` 的 `version`，支持 `--app-version` 覆盖）与平台标识（如 `windows-x86_64`、`macos-aarch64`、`linux-x86_64`）。
   - 当局域网内发现更高版本的节点时，低版本节点会通过已鉴权、ChaCha20-Poly1305 加密的 P2P 通道自动拉取对应平台的二进制文件，校验 SHA-256 与可执行文件头后原子替换自身并重启接管服务（可用 `--no-auto-update` 关闭）。
   - 支持在 Web UI 的「局域网节点 → 版本控制与局域网自动更新分发」中上传其他平台（Win/Mac/Linux）的高版本安装包，向混合系统局域网分发。

4. **单一可执行文件 + 本地 Web UI**
   - 内嵌零外部依赖 Web 管理界面（备忘录 Markdown 编辑/预览、拖拽上传/在线编辑共享文件、DAG 变更节点图与 Diff 对比、局域网节点状态）。
   - 同时监听本地共享文件夹（`<data_dir>/shared`），直接在系统文件管理器（Explorer / Finder / Linux 文件管理器）增删改文件也会自动生成变更节点并同步。

## 快速获取与局域网一键安装

无需安装 Rust 环境，直接从 GitHub Releases 下载对应系统单文件，或在局域网内由一台已启动的设备提供一键安装页面：

- **GitHub Releases 下载**：https://github.com/elianshi/meshnote/releases
- **局域网浏览器一键安装**：同局域网设备访问已启动节点的 `http://<节点局域网IP>:8765`，在「**📲 一键安装与同步**」页签中点击对应系统的安装按钮或下载脚本，即可自动拉取对应系统版本并携带口令直接入群同步。

```bash
# macOS / Linux 局域网一行命令安装并入群同步
curl -fsSL http://<节点局域网IP>:8765/install.sh | bash
```

```powershell
# Windows PowerShell 局域网一行命令安装并入群同步（也可在网页点击下载 meshnote-join.cmd）
irm http://<节点局域网IP>:8765/install.ps1 | iex
```

## 快速构建与运行

### 编译二进制

```bash
cargo build --release
```

编译产物位于 `target/release/meshnote`（Windows 为 `target\release\meshnote.exe`）。

### 跨平台启动示例

同一局域网下的 Windows、macOS、Linux 设备使用相同的 `--secret` 启动即可自动互联同步：

**Linux / macOS:**
```bash
./meshnote --name my-mac --secret my-lan-room --http-port 8765 --p2p-port 47778
```

**Windows (PowerShell):**
```powershell
.\meshnote.exe --name my-win --secret my-lan-room --http-port 8765 --p2p-port 47778
```

启动后在浏览器打开 `http://127.0.0.1:8765`。

### 常用命令行参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--name` | 主机名 | 设备显示名称 |
| `--secret` | `meshnote-lan-default` | 房间密钥（用于节点发现鉴权与传输加密） |
| `--data-dir` | `~/.meshnote-workspace` | DAG 元数据、Blob 仓库与共享文件根目录 |
| `--shared-dir` | `<data-dir>/shared` | 自定义本地同步共享文件夹路径 |
| `--http-bind` | `0.0.0.0` | Web UI 监听地址（默认允许局域网直接访问；设为 `127.0.0.1` 可限制仅本机访问） |
| `--http-port` | `8765` | Web UI 端口 |
| `--p2p-port` | `47778` | P2P TCP 加密同步监听端口 |
| `--discovery-port` | `47777` | LAN UDP 自动发现端口 |
| `--no-discovery` | `false` | 禁用 UDP 广播，仅使用手动 `--peer` |
| `--peer` | 无 | 手动指定对端 `IP:Port`（可多次传入） |

## MCP server

`meshnote --mcp` 以 stdio 方式运行一个最小 MCP（Model Context Protocol，JSON-RPC 2.0）server，复用同一个 data dir（`--data-dir`），不启动 P2P 与 Web UI，stdin 读命令、stdout 回结果、EOF 退出。适合 Claude Desktop、Codex 等外部 MCP 客户端直接拉起。

第一版工具集：`list_memos` / `get_memo` / `create_memo` / `update_memo` / `delete_memo`、`list_files` / `download_file` / `upload_file`（文本）、`chain_overview`、`list_peers`（MCP 模式下 P2P 未运行，返回 `--peer` 配置的本地对端并标注未连接）。

手工冒烟：

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' | meshnote --mcp
```

Claude Desktop 配置示例（`claude_desktop_config.json`）：

```json
{
  "mcpServers": {
    "meshnote": {
      "command": "/path/to/meshnote",
      "args": ["--mcp", "--data-dir", "/Users/you/.meshnote-workspace"]
    }
  }
}
```

## 测试

```bash
cargo test
```

## Changelog

### v0.6.0 (2026-12-14)

- **引用式大文件（最高 20GB）**：`引用本机文件` 只登记元数据（名称/大小/源节点/源路径），内容留在源节点磁盘；非本机登记的引用文件在源离线时从列表隐藏。
- **Range 流式下载**：`GET /api/files/stream` 支持 `Range`/断点续传（206 + Content-Range + Accept-Ranges，含后缀形式 `bytes=-N`）；本机源经 tokio-util 流式输出，全文件不进内存；跨节点经 P2P 加密通道按 offset 拉段，wire 协议改为 Meta + 256KiB Chunk 分帧，突破单帧 16MiB 限制；UI 下载按 8MiB 分段 fetch。
- 登记弹窗显式「源文件绝对路径」输入（Chrome 79+ 移除了 `File.path`）；删除引用文件只删登记行，不动源文件。

### v0.5.0 (2026-12-14)

- **MCP server**：新增 `meshnote --mcp`，以 stdio（JSON-RPC 2.0）运行最小 MCP server，复用 `--data-dir`，不启动 P2P 与 Web UI。第一版工具集：备忘录增删改查（`list_memos` / `get_memo` / `create_memo` / `update_memo` / `delete_memo`）、共享文件（`list_files` / `download_file` / `upload_file`）、`chain_overview` 与 `list_peers`。
- 启动时执行 `initialize_and_reconcile`，shared/ 目录中 Web UI 之外落盘的文件对 MCP 工具立即可见。
- JSON-RPC 错误码规范：未知工具/参数错误返回 `-32602`，未知方法返回 `-32601`，业务失败（如 memo/file 未找到）统一走 `result.isError: true`。

### v0.4.3 (2026-12-12)

- 同步失败在 Web UI 可见（不再只写日志）；失败同步主导 staleness 判定。
- 节点设置页（Web UI 可编辑）；修复 macOS 文件监听、inline blob 物化与同步超时；Sprint 2 回归测试。
