# MeshNote

跨平台（**Windows / macOS / Linux**）局域网点对点共享文件与备忘录系统，内置类 Git 的**不可变内容寻址变更节点链（DAG）**。

## 核心特性

1. **零中心服务器 · 局域网 P2P 互联 & 本地 SQLite3 存储**
   - 所有备忘录、文件索引、不可变变更节点（DAG）、对端设备与 GitHub 缓存均存储在本地内嵌 **SQLite3** 数据库（`<data_dir>/.meshnote/meshnote.db`，WAL 模式），无需外部数据库服务。
   - UDP 局域网广播/组播自动发现（默认端口 `47777`），同时支持 `--peer IP:Port` 或 Web UI 手动添加跨网段节点。
   - 基于房间口令（`--secret`）的 HMAC-SHA256 双向挑战握手 + HKDF + ChaCha20-Poly1305 全程加密传输。
2. **默认自动同步 · 本地更新保留完整变更节点**
   - 每次创建、修改、删除备忘录或共享文件，都会生成一个带父节点哈希、设备名、平台标识（`windows`/`macos`/`linux`）、时间戳和行级差异摘要的不可变 `ChangeNode`。
   - 正常更新自动快进同步（Fast-Forward）并保留所有历史节点；
   - 多端离线/并发修改同一文件或备忘录时，自动保留 **分叉节点（Multi-tip Fork）**，支持在 Web UI 中查看 DAG 分支图、任意两节点行级 Diff、一键回滚到任一历史节点，或合并分支（可选将未选中分支保存为独立副本）。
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

## 测试

```bash
cargo test
```
