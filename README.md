<p align="center">
  <img src="src-tauri/icons/icon.png" alt="WeChatMate" width="96" height="96" />
</p>

<h1 align="center">WeChatMate（微信搭子）</h1>

<p align="center">
  <strong>本地只读直连微信 4.x · 自动捕获群聊与私聊提问，结合本地项目生成有据可查的回复草稿</strong>
</p>

<p align="center">
  面向 Windows 与 macOS 的本地桌面工具。<br />
  <strong>免 Hook 外挂 · 免第三方协议机器人 · 纯原生 Rust 只读解密 SQLCipher 4 + WAL</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-07c160?style=flat-square" alt="MIT 许可证" /></a>
  <img src="https://img.shields.io/badge/微信%204.x-SQLCipher%204%20%2B%20WAL-07c160?style=flat-square" alt="微信 4.x SQLCipher 4 + WAL" />
  <img src="https://img.shields.io/badge/全链路-严格只读%20%C2%B7%20人工在环-6366f1?style=flat-square" alt="全链路严格只读与人工在环" />
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS-4b5563?style=flat-square" alt="Windows 与 macOS" />
  <img src="https://img.shields.io/badge/Tauri%20v2-Rust%20%2B%20React-24c8db?style=flat-square" alt="Tauri v2" />
</p>

---

在日常研发、技术支持与项目交付中，客户、测试或同事经常在微信群或私聊里追问报错原因、字段口径、需求可行性或查询 SQL。

**WeChatMate（微信搭子）** 内置纯原生 Rust **微信 4.x 本地数据库解密引擎**，只读监听本机微信消息：先由轻量模型去噪、识别待办并自动归并同会话追问，再结合聊天前文或只读检索你本地**项目工作空间内的代码、文档、SQL、配置与 Git 历史**，输出带 `文件:行号` 依据的定位结论与口语化回复草稿，供你核对后一键复制发送。

> 全链路严格**只读**且**人工在环**：绝不写回微信原库、绝不修改本地项目文件或切换分支、绝不自动发送微信消息。

## 工作流程

```mermaid
flowchart LR
    A["本机微信 4.x 消息 (群聊 / 私聊 / 引用 / 附图)"] --> B["本地只读解密 (SQLCipher 4 + WAL + .dat)"]
    B --> C["任务识别 (滤寒暄 · 并追问 · 撤回同步 · 附前文)"]
    C --> D["任务分析 (纯上下文 / 只读检索代码·文档·SQL·Git)"]
    D --> E["人工审阅与导出 (核对依据 · 复制回复 · 导出 MD)"]
```

## 核心能力

### 微信 4.x 本地只读接入

- **原生加密库与图片解密**：自动发现 `xwechat_files/<wxid>/db_storage` 下的联系人、会话与消息分片库（`contact.db`、`session.db`、`message_N.db`、`message_resource.db`），完整实现 SQLCipher 4（AES-256-CBC + HMAC-SHA512）页解密、WAL 事务日志校验重放、WCDB Zstd 压缩解压及 `.dat` 附图解密。
- **一键本机密钥采集与加密保管**：
  - **Windows**：直接扫描运行中的微信进程内存（兼容 4.1+ `com.Tencent.WCDB.Config.Cipher` XOR 掩码与传统格式），无需退出微信即可完成采集。
  - **macOS**：内置编译的只读密钥提取 dylib，退出微信后自动以临时重签名副本短暂启动提取并退出，无需关闭 SIP。
  - 采集到的数据库密钥与模型 API Key 统一存入 `SecretVault`（AES-256-GCM + Windows DPAPI / macOS `0600`），**绝不以明文 JSON 落盘**，并基于每库 page-1 salt 自动检测密钥是否失效。
- **完整消息语义还原与降噪**：准确识别群聊 `@我`（`<atuserlist>`）、引用回复（`<refermsg>`）、消息撤回（`<revokemsg><newmsgid>` 自动同步忽略）、企业微信外部联系人/群（`@openim` / `@im.chatroom`）以及附图预览与多模态传图；自动过滤微信系统号、公众号与营销通知。

### 灵活的会话监听策略

- **开箱即用 & 白名单可控**：默认自动识别所有群聊 `@我` 与单聊提问；也可在「会话」页开启「仅监听已关联会话」进入白名单模式，仅监听已启用的指定会话。
- **群聊按需全消息触发**：单个群聊支持切换为「全部消息」触发，自动跳过明确 `@他人` 的消息以及无需新建任务的短确认回执（活跃任务发起人的短回执会静默归并到原任务）。
- **批量关联与专属提示词**：支持在未配置模型前提前同步微信会话目录，通过支持拼音与昵称检索的会话选择器批量关联 0 个或多个本地项目，并可为会话配置专属提示词。

### 两阶段 AI 引擎与只读工作空间检索

- **多服务商模型配置池 & 双阶段拆分**：内置 DeepSeek、智谱 GLM、阿里云百炼（Qwen）、火山方舟（豆包）、Google Gemini、OpenAI、Ollama 及自定义 OpenAI 兼容网关，API Key 按服务商独立加密保管。支持为「任务识别」与「任务分析」分别指定不同模型，也可关闭分析模型，作为纯粹的微信待办捕获工具使用。
- **追问归并与零项目可用**：自动过滤「收到 / 好的 / 谢谢」等纯寒暄，将同一会话的连续追问、引用回复与我方发起前文自动归并到任务时间线，并在依赖前文时附带近 30 分钟会话前文供分析；未绑定本地项目时可直接基于对话上下文分析，或按需调用 `expand_projects` 展开项目库。
- **跨工作空间只读工具箱**：内置 `list_dir`、`read_file`、`search_code`、`search_sql` 及只读 `git` 工具（`git_branches` / `git_show` / `git_grep` / `git_log` / `git_diff`），全程展示 Tool Trace 与引用依据。

### 任务管理与导出复盘

- **按日分组与快速导出**：任务列表按自然日分组，支持按日期范围筛选（今天 / 昨天 / 近 7 天 / 自定义区间），日分组头部支持一键复制当日任务，单条、批量或当前筛选列表均可一键复制或保存为 `.md` 文件。
- **用量明细与诊断审计**：按任务展示累计 Token 用量（含输入 / 输出 / 缓存 / 推理明细及分析中实时累计）；可选开启本地诊断审计，批量勾选近期会话导出脱敏复盘 Markdown。

## 快速开始

### 环境要求

- Node.js ≥ 22.12、Rust 1.90+（edition 2024）
- macOS 构建需已安装 Xcode Command Line Tools（用于编译内置 `wechat_key_dumper.dylib`）
- 本机已安装并登录 **微信 4.x 桌面端**

### 本地运行与构建

```sh
npm install
npm run dev         # 启动 Tauri v2 桌面端 + Vite 热更新
```

- macOS 也可直接双击根目录的 [`启动WeChatMate.command`](启动WeChatMate.command) 一键检查环境并启动桌面端
- 仅在浏览器用内存 Mock 数据预览界面：`npm run dev:web`
- 产出可执行文件（跳过安装包）：`npm run build:exe`
- 完整构建打包：`npm run build`（当前 [`tauri.conf.json`](src-tauri/tauri.conf.json) 默认打包目标为 Windows `nsis` 安装包）

### 首次使用

1. **采集微信数据库密钥**：打开「AI 引擎与设置 → 微信数据源」，确认自动发现的微信账号目录，点击「采集微信密钥」（macOS 需先彻底退出微信再点击，等待微信短暂启动完成登录后即可自动捕获）。
2. **配置模型服务**：在「AI 引擎与设置 → 模型服务」添加服务商或本地 Ollama / 内网兼容网关，测试连通性并分配「任务识别 / 任务分析」模型。
3. **添加项目与会话（可选）**：如需让 AI 只读检索本地代码或文档，可在「项目」添加本地目录；如需按群/联系人指定项目、开启群聊全消息触发或启用白名单，可在「会话」中配置。
4. **审阅、复制与导出**：收到命中消息后，在「任务」页核对定位结论、工具调用轨迹与可选 SQL 卡片，一键复制建议回复后手动粘贴到微信发送，或按需导出为 Markdown。

## 安全与隐私

- **独立数据目录**：应用数据默认保存在本机独立目录（`app.wechatmate.desktop`，可通过环境变量 `WECHATMATE_DATA_DIR` 覆盖）。
- **零明文残余**：每轮同步在独立临时目录解密只读快照，结束及启动时自动清理；数据库密钥与所有服务商 API Key 均经 `SecretVault` 加密持久化，且内存释放时自动 `zeroize` 清零。
- **只读沙箱**：微信库与项目工作空间均为严格只读，校验路径规范化防止目录穿越与符号链接越权，屏蔽 `.env`、`.git`、`.secrets/` 等点文件与隐藏目录访问，不具备自动发送微信消息的能力。

## 工程结构与开发

| 路径 | 职责 |
| --- | --- |
| `src/` | React 任务、项目、会话页面，设置弹窗、会话选择器与 Mock 预览 |
| `shared/` | 前端类型契约（`api.ts`）与 RPC 方法白名单（`methods.ts`） |
| `src-tauri/` | Tauri v2 窗口壳、系统托盘、`wechatmate_rpc`、后台轮询与分析 Worker |
| `core/src/sources/wechat/` | 微信 4.x 账号发现、SQLCipher 4 + WAL 解密、密钥库、跨平台内存采集、`.dat` 图片解码与 `ChatSource` 实现 |
| `core/tools/key-dumper/` | macOS 微信密钥提取器 C 源码（构建期由 `core/build.rs` 自动编译嵌入） |
| `core/src/inference/`、`pipeline/` | 两阶段任务识别与分析、只读工作空间工具箱、归并/转向/人工接管流水线 |
| `core/tests/`、`core/examples/` | 合成 SQLCipher 4 加密微信库端到端测试（`e2e.rs`）、契约测试与本机诊断 CLI（`scan.rs`） |

```sh
npm run typecheck                                              # TypeScript 类型检查
npm run format:check                                           # Prettier 格式检查
cargo test --workspace                                         # Rust 单测、契约测试与合成加密库 E2E 测试
cargo run -p wechat-mate-core --example scan                   # 本机微信库只读诊断
cargo run -p wechat-mate-core --example scan -- --capture-keys # 命令行采集本机微信密钥
```

## 许可证

基于 [MIT 许可证](LICENSE) 开源。
