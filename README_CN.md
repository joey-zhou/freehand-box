<div align="center">

# freehand-box

**面向 [`microsoft/FreeHand`](https://github.com/microsoft/FreeHand) 的跨平台 `<5MB` 纯 Rust 安全沙盒运行时**  
*目录白名单隔离 · 高危命令红框审批 · 实时费用硬熔断 · 原生 Windows ConPTY（告别 WSL2）*

[English](./README.md) | [简体中文](./README_CN.md) | [架构设计](./docs/ARCHITECTURE.md)

[![Crates.io](https://img.shields.io/crates/v/freehand-box.svg)](https://crates.io/crates/freehand-box)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.82%2B-orange.svg?logo=rust)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/OS-Windows%20%7C%20macOS%20%7C%20Linux-0078D4.svg)](#快速开始)
[![Binary](https://img.shields.io/badge/Release%20Binary-%3C5MB%20Static-brightgreen.svg)](#总体架构)
[![Status](https://img.shields.io/badge/Status-v0.7.0%20就绪-brightgreen.svg)](#路线图)

<br/>

<img src="./docs/assets/demo-windows-split.gif" alt="freehand-box 与上游 FreeHand 原生 Windows 11 分屏对比：2.44ms ConPTY 秒启、红框沙盒拦截与 $0.05 硬预算熔断" width="920"/>

</div>

---

## 为什么需要 `freehand-box`？

[`microsoft/FreeHand`](https://github.com/microsoft/FreeHand) 用实验验证了前沿编程智能体的“苦涩教训”：把冗杂的固定工作流剥离到只剩**单个 Shell 工具、约 200 词提示词、模型自管上下文与实时上下文/费用/耗时仪表盘**，在准确率、成本和速度上全面超越重型框架。

但在真实开发机上直接运行上游 Python 版 `freehand-ai` 时，存在三大生产级痛点：

| 对比维度 | 上游 `microsoft/FreeHand`（Python） | `freehand-box`（Rust 安全沙盒运行时） |
| :--- | :--- | :--- |
| **执行安全与沙盒** | 官方 README 明确警示：**无任何沙盒**，模型直接以当前用户权限裸奔执行且不询问 | **默认开启工作区白名单沙盒**（拦截 `..`、跨盘符与符号链接/Junction 逃逸）+ 针对删库/敏感凭据（`.env`/`~/.ssh`/`~/.aws`/浏览器凭据库）/隐藏 Unicode（`U+E0000`）的**内联红框审批闸门** |
| **成本与预算控制** | 仅被动展示 Token/费用仪表盘 | **实时紧凑 HUD + `--max-cost` 美元硬预算熔断器**，每次模型请求前强制校验，触顶即停并输出账单与续跑提示 |
| **Windows 与分发体验** | 依赖 Python 3.10+ 与 Unix PTY，Windows 需折腾 WSL | **单一 `<5MB` 静态 Rust 二进制**（`<10ms` 诊断就绪、零 Python、**原生 Windows 10/11 ConPTY 零 WSL2**，同时支持 macOS/Linux） |
| **外部安全护栏生态** | 独立封闭循环 | **标准 Pre-Exec 安全钩子 SPI**——支持 `--hook-preset hookwall` 或 `--hook-preset shield-onnx-bi` 一行串联 [`hookwall`](https://github.com/joey-zhou/hookwall) / 本地纯 CPU ONNX 防注入模型，默认 Fail-Closed |
| **多模型与本地网关** | 核心 API Key 服务商 | 统一支持 OpenAI / Anthropic / Gemini / OpenRouter / **本地 Ollama & LM Studio** 与企业兼容网关（`ureq` + `rustls`，零 `tokio`/OpenSSL） |

> **独立社区项目声明**：`freehand-box` 是受 FreeHand 论文与 [`microsoft/FreeHand`](https://github.com/microsoft/FreeHand) 启发的独立社区 Rust 实现（与 Microsoft / Microsoft Research 官方无隶属关系）。本项目保留极简 FreeHand 循环哲学，专注补齐跨平台安全沙盒、费用硬熔断与原生 Windows ConPTY 支持。

---

## 总体架构

```mermaid
flowchart LR
    User["开发者终端\n（Windows / macOS / Linux）"] --> Harness["FreeHand 极简主循环\n（约 200 词 Prompt + manage_context 修剪）"]
    Harness --> Meter["实时上下文 / 费用 / 耗时 HUD\n+ 美元硬预算熔断器"]
    Meter --> Provider["模型适配层\n（OpenAI / Anthropic / Gemini / OpenRouter / Ollama）"]
    Harness -->|待执行命令| Guard["安全沙盒与策略闸门\n（目录白名单 + 敏感路径/高危命令/隐藏 Unicode）"]
    Guard -.->|可选 Pre-Exec SPI| ExtHook["外部安全护栏\n（hookwall / shield-onnx-bi，默认 Fail-Closed）"]
    Guard -->|命中高危| Prompt["终端内联红框审批\n（[Y] 单次放行 / [N] 拒绝 / [E] 修改重检）"]
    Guard -->|校验通过| PTY["原生 PTY 执行引擎\n（Windows ConPTY / Unix PTY）"]
    PTY -->|清洗截断输出回传| Harness
```

详细目录白名单策略、ConPTY/Unix PTY 抽象、纳美元费用熔断状态机与外部钩子 JSON 协议请参阅 [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md)。

---

## 核心特性

- **跨平台默认安全沙盒（`--policy`、`--workspace`）**
  - 对命令涉及的全部路径执行内核级规范化，拦截 `..` 穿越、`cd ..`、跨盘符/UNC 路径以及符号链接/NTFS Junction 逃逸（含指向工作区外的未创建文件与损坏符号链接）。
  - 默认拦截 `.env`/`.env.*`（放行 `.env.example` 示例模板）、`~/.ssh`、`~/.aws`、`~/.kube/config`、私钥证书及浏览器凭据库。
  - 拦截高危破坏与外泄命令（`rm -rf`、`Remove-Item -Recurse -Force`、`rmdir /s /q`、`git push --force`、`curl | sh`、`irm | iex`、`powershell -EncodedCommand`、`curl -d @...`）与隐藏 Unicode 隐写（`U+E0000..U+E007F`、Bidi 控制符、零宽字符），在当前终端内联弹出红色审批框（`[Y]` 单次放行 / `[N]` 默认拒绝 / `[E]` 编辑后二次重检）。
- **实时费用与 Token 硬熔断（`--max-cost`）**
  - 内部采用 `u128` 纳美元精确记账，内置 OpenAI、Anthropic、Gemini、OpenRouter 及本地零费用 Ollama/LM Studio 定价表。
  - 每次模型调用前强制校验剩余额度，超额即停并输出账单汇总与断点续跑提示。
- **原生 Windows ConPTY + 零 Python 单二进制**
  - 自动探测 PowerShell 7（`pwsh`）、Windows PowerShell、Git Bash（显式排除 WSL `System32\bash.exe`）、`cmd`、`zsh`、`bash`、`sh`。
  - 内置单命令超时强杀、ANSI/OSC 控制码清洗与 UTF-8 安全字节截断。
- **原汁原味 FreeHand 极简主循环（`freehand-box run`）**
  - 约 200 词极简系统提示词、单一 `shell` 工具与模型自管上下文修剪（`manage_context`），同时支持单次任务与交互式多轮 REPL。
- **一行串联外部安全钩子 SPI（`--hook-preset`）**
  - 支持 `--hook-preset hookwall`（JSON `stdin`/`stdout`）与 `--hook-preset shield-onnx-bi`（严格限制 `127.0.0.1:18090/scan` 回环 HTTP，配合 [`zzq980308/shield-onnx-bi`](https://huggingface.co/zzq980308/shield-onnx-bi)），亦可自定义 `--hook-cmd` / `--hook-url`；钩子不可达、超时或响应异常一律 Fail-Closed 拒绝执行。
- **三端 OS 级内核沙盒加固与 JSONL 离线复盘（`--os-sandbox`、`replay`）**
  - 支持 `--os-sandbox auto|strict|off`：**Windows Job Object**（`KILL_ON_JOB_CLOSE` 原子回收子孙进程树）、**Linux Landlock LSM**（仅工作区与 `/tmp` 可写、系统目录只读）与 **macOS Seatbelt**（`/usr/bin/sandbox-exec`：仅工作区/临时目录可写并阻断 SSH/AWS/钥匙串/浏览器凭据读取），全仓维持 `#![forbid(unsafe_code)]`。
  - 每次 `run` / `acp` 会话自动将完整轨迹追加落盘至 `.freehand-box/sessions/<id>.jsonl`（支持 `--audit-log` / `--no-audit`），可通过 `freehand-box replay list` 与 `freehand-box replay --only-blocked` 离线复盘审计。
- **标准 Agent Client Protocol 接入与无人值守运行（`freehand-box acp`）**
  - 通过 stdio 传输 ACP v1 JSON-RPC 2.0（`stdout` 严格只输出 ACP 协议消息，诊断日志全走 `stderr`），原生支持 `initialize`、`session/new`、`session/load`（重启恢复会话与历史回放）、同会话多轮 `session/prompt`、`session/update`（`agent_message_chunk`、可选 `--stream` Chat Completions 与 Anthropic Messages 流式 SSE 正文、仅转发公开摘要的 `agent_thought_chunk`、`tool_call`/`tool_call_update` 与 `usage_update` 上下文/费用上报）、实时 `session/cancel`、`session/set_config_option`（切模型与按模型能力开放的 `thought_level`）及交互式 `session/request_permission`。
  - 完整复用现有沙盒、`--max-cost` 硬熔断、无人值守 `--non-interactive`、`--extra-read-root` / `extra_read_roots`（只读放行、禁止写入）以及显式白名单授权的 stdio MCP 服务（`--allow-mcp <NAME=CMD>` / `[[mcp_allowlist]]`，默认 Fail-Closed 且纳入 Windows Job Object / Unix 进程组生命周期管理，取消或退出时 0 孤儿残留）。
- **传输与凭据安全加固（`v0.6.0`）**
  - 配置自定义 `--base-url` / `[provider].base_url` 时严禁静默回落读取 `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / `GEMINI_API_KEY` / `OPENROUTER_API_KEY`，未显式指定 `--api-key-env` 时直接 Fail-Closed 报错。
  - HTTP 客户端显式禁用 3xx 自动重定向（`max_redirects(0)`），防止 SSRF 与凭据泄漏。
- **安全文件检查点、原子 `/undo` 与断点续跑 `resume`（`v0.7.0`，对齐 `FreeHand v0.2.2` File Undo & Resume）**
  - 每次执行写/改文件工具前，自动在 `.freehand-box/checkpoints/`（已在 `.gitignore` 中忽略）捕获轻量内容寻址快照（纯 Rust SHA-256、单文件 `10 MiB` 上限、单轮 `100 MiB` 捕获预算、单会话最多保留 `100` 个检查点）。
  - `freehand-box undo [--session <ID>] [--steps <N>] [--dry-run]`（及交互命令 `/undo [--dry-run] [STEPS]`）严格区分「本轮新建文件（回滚删除）」与「本轮前已存在文件（回滚恢复原字节，绝不误删 `.env` 等既有文件；超限跳过文件亦绝不误删）」，并强制校验工作区边界、拒绝符号链接与校验对象哈希。
  - 每步工具调用执行前先原子落盘调用记录，执行后立刻落盘结果至 `.freehand-box/sessions/<id>.session.json`；支持 `freehand-box sessions` 查看历史状态，以及 `freehand-box resume <session-id>` 直接沿用已完成工具结果续跑中断、报错或超预算会话，不重复消耗 Token。

---

## 快速开始

所有依赖均来自公开 crates.io，单仓完全自包含、`git clone` 后即可直接构建测试。

### 一行安装

```bash
# macOS / Linux（x86_64 & ARM64，强制 SHA-256 校验）
curl -fsSL https://raw.githubusercontent.com/joey-zhou/freehand-box/main/install.sh | sh

# Windows PowerShell（x64 & ARM64，强制 SHA-256 校验）
irm https://raw.githubusercontent.com/joey-zhou/freehand-box/main/install.ps1 | iex

# Windows 通过 Scoop 安装
scoop install https://raw.githubusercontent.com/joey-zhou/freehand-box/main/bucket/freehand-box.json

# 或直接通过 Cargo 从 crates.io 安装（需 Rust 1.82+）
cargo install freehand-box
```

6 平台预编译压缩包与 `SHA256SUMS.txt` 同步发布在 [GitHub Releases](https://github.com/joey-zhou/freehand-box/releases/latest)，`winget`（`packaging/winget/`）与 Homebrew（`packaging/homebrew/`）清单亦已内置。

### 使用示例

```bash
# 1. 诊断原生 ConPTY/PTY、OS 内核沙盒能力、本机 Shell、策略与模型鉴权状态
freehand-box doctor --probe-pty

# 2. 对危险命令做沙盒干跑验证
freehand-box policy test "cat ../.env"
freehand-box policy test "Remove-Item -Recurse -Force ./src"

# 3. 通过沙盒 + 红框审批 + OS 内核隔离 + 原生 PTY 执行单条命令
freehand-box exec --os-sandbox strict -- "cargo test --lib"

# 4. 启动带工作区沙盒、美元硬熔断、实时流式输出与自动 JSONL 审计的 FreeHand 会话
freehand-box run --stream --workspace . --max-cost 0.50 --model claude-sonnet-4-5 "修复失败的单元测试"

# 自定义 OpenAI 兼容网关（必须显式指定 --api-key-env，默认 Fail-Closed）：
freehand-box run --stream --base-url https://gateway.example/v1 --api-key-env MY_GATEWAY_KEY --model gpt-4.1 "总结本次改动"

# 零费用本地 Ollama 模型：
freehand-box run --workspace . --provider ollama --model ollama/qwen2.5-coder "总结这个仓库的结构"

# 一行串联外部 Fail-Closed 安全护栏：
freehand-box run --workspace . --max-cost 0.50 --hook-preset hookwall "重构解析器"
freehand-box run --workspace . --max-cost 0.50 --hook-preset shield-onnx-bi "重构解析器"

# 5. 查看已保存会话并断点续跑中断/报错/超预算任务（沿用已完成工具结果）
freehand-box sessions
freehand-box resume <session-id> --max-cost 1.00

# 6. 预览或原子回滚文件检查点（严格保护 .env 等既有文件不被误删）
freehand-box undo --dry-run
freehand-box undo --steps 1

# 7. 离线复盘会话 JSONL 审计日志
freehand-box replay list
freehand-box replay --only-blocked

# 8. 通过标准 ACP v1（stdio）接入编辑器、IDE 或自动化客户端
freehand-box acp --max-cost 0.50
# 在支持 SSE 的 Chat Completions 或 Anthropic Messages 端点上启用逐段输出：
freehand-box acp --stream --provider openai --model gpt-4.1
# 无人值守模式 + 工作区外只读授权目录：
freehand-box acp --non-interactive --extra-read-root /path/to/docs --max-cost 0.50
```

### IDE ACP 一键配置（可直接复制）

#### Zed（`settings.json`）

```json
{
  "agent_servers": {
    "freehand-box": {
      "type": "custom",
      "command": "freehand-box",
      "args": ["acp", "--stream", "--max-cost", "0.50"]
    }
  }
}
```

#### VS Code（ACP Client 扩展 `formulahendry.vscode-acp`，`.vscode/settings.json` 或用户 `settings.json`）

```json
{
  "agent_servers": {
    "freehand-box": {
      "command": "freehand-box",
      "args": ["acp", "--stream", "--max-cost", "0.50"]
    }
  }
}
```

#### JetBrains（macOS/Linux：`~/.jetbrains/acp.json`，Windows：`%USERPROFILE%\.jetbrains\acp.json`）

JetBrains GUI 进程继承的 `PATH` 较精简，请填写 `freehand-box` 的绝对路径。

```json
{
  "agent_servers": {
    "freehand-box": {
      "command": "/absolute/path/to/freehand-box",
      "args": ["acp", "--stream", "--max-cost", "0.50"]
    }
  }
}
```

### `.freehand-box.toml` 策略示例

放在工作区根目录（或通过 `--policy <file>` 指定）；语法损坏或拼错字段名均 Fail-Closed 拒绝启动。

```toml
max_cost_usd = 1.00
model = "claude-sonnet-4-5"
command_timeout_secs = 60
max_output_bytes = 32768
max_turns = 40
approval_mode = "interactive" # CI 环境可设为 "deny_all"
extra_secret_patterns = ["vault.json"]
extra_blocked_commands = ["terraform destroy"]

[provider]
preset = "anthropic" # openai | anthropic | gemini | openrouter | ollama | lmstudio | openai_compatible
api_timeout_secs = 120
max_tokens = 4096

[hook]
type = "preset"
name = "shield-onnx-bi" # 或 "hookwall"
timeout_ms = 5000
```

### 构建要求

- **Rust 1.82+**（`cargo` / `rustc`）
- 原生支持 **Windows 10/11（PowerShell / cmd / Git Bash）**、**macOS** 与 **Linux**

---

## 路线图

- [x] **M0 — 仓库骨架与架构规范**：`#![forbid(unsafe_code)]` Rust CLI 骨架、`<5MB` 发布优化配置与安全沙盒/PTY 架构设计。
- [x] **M1 — 原生 ConPTY/PTY + 工作区沙盒 + 费用硬熔断**：跨平台原生 PTY 执行层、目录白名单与符号链接拦截、红框 `[Y]/[N]/[E]` 审批闸门、纳美元硬熔断与实时 HUD。
- [x] **M2 — FreeHand 极简循环、多模型适配、Hook SPI 与发布流水线**：约 200 词主循环与 `manage_context` 上下文修剪、`ureq` + `rustls` 多服务商适配、一行 `hookwall`/`shield-onnx-bi` 预设及 GitHub Actions 跨平台 CI/Release。
- [x] **M3 — 三端内核级加固、审计回放与全渠道分发**：Windows Job Object（`KILL_ON_JOB_CLOSE`）、Linux Landlock LSM 与 macOS Seatbelt（`sandbox-exec`）三端内核隔离（`--os-sandbox`）、JSONL 会话审计日志与 `freehand-box replay` 离线复盘、`install.sh` / `install.ps1` 一键脚本、crates.io 及 `winget` / `scoop` / Homebrew 清单。
- [x] **M4 — 标准 ACP v1（stdio）接入与 Windows 静态 CRT 零 DLL 依赖**：新增 `freehand-box acp`（`initialize` / `session/new` / 多轮 `session/prompt` / `session/update` / 实时 `session/cancel` / `session/request_permission`），强化 `--non-interactive` + `extra_read_roots` 写重定向拦截，并为 Windows x64/ARM64 开启静态 CRT（`+crt-static`）彻底摆脱 `vcruntime140.dll` 外部依赖。
- [x] **M5 — ACP 完整交互能力与白名单 stdio MCP（`v0.5.0`）**：支持 `acp --stream` SSE 流式正文、公开推理摘要 `agent_thought_chunk`、`usage_update` 上下文/费用上报、`configOptions` + `session/set_config_option`（客户端切模型与按模型开放的 `thought_level`）、`session/load` 重启恢复与历史回放，以及默认 Fail-Closed 的白名单 stdio MCP 服务接入（`--allow-mcp` / `[[mcp_allowlist]]`）。
- [x] **M6 — 传输安全加固、`run --stream` 与 MCP 进程树回收（`v0.6.0`）**：自定义 `base_url` 必须显式指定 `--api-key-env`（严禁回落默认密钥变量），显式禁用 HTTP 3xx 自动重定向（`max_redirects(0)`），新增 `run --stream` 实时流式输出（Chat Completions & Anthropic Messages SSE）与 Ctrl+C 安全中断清理，白名单 stdio MCP 纳入 Windows Job Object / Unix 进程组生命周期管理，并补充 Zed / VS Code / JetBrains 一键 ACP 配置段。
- [x] **M7 — 安全文件回滚 `/undo` 与断点续跑 `resume`（`v0.7.0`，对齐 `FreeHand v0.2.2`）**：新增内容寻址文件检查点（纯 Rust SHA-256、`10 MiB`/文件、`100 MiB`/轮、单会话 `100` 个上限）与 `undo` / `/undo`（含 `--dry-run` 预览，新建文件删除、`.env` 等既有文件恢复原内容），新增工具步级持久化 `sessions` + `resume <session-id>` 断点续跑（网络报错 / Ctrl+C / 预算熔断后不重跑已完成调用），并修复慢速 Windows CI 上 MCP 进程树测试偶发超时。

---

## Rust AI Agent 安全生态

| 项目 | 定位与覆盖面 | 共同架构基因 |
| :--- | :--- | :--- |
| **[`freehand-box`](https://github.com/joey-zhou/freehand-box)** | **FreeHand 安全沙盒运行时**（原生 Windows ConPTY、工作区白名单、Job Object / Landlock、`--max-cost` 硬熔断、JSONL 复盘） | `<5MB` `#![forbid(unsafe_code)]` Rust 单二进制 + Fail-Closed SPI |
| **[`hookwall`](https://github.com/joey-zhou/hookwall)** | **PC 端 AI 编程代理实时防火墙**（Claude Code / Cursor / Codex / OpenCode；`<1ms` 隐形 `U+E0000` 解码、ChainDrop、幻觉包） | 支持通过 `--hook-preset hookwall` 一行串联 |
| **[`scrcpy-shield`](https://github.com/joey-zhou/scrcpy-shield)** | **Android 端 AI 控屏安全护栏**（`scrcpy` 60fps WebCodecs HUD、MCP 无障碍树、黑屏保险箱） | 共享 [`zzq980308/shield-onnx-bi`](https://huggingface.co/zzq980308/shield-onnx-bi)（`127.0.0.1:18090/scan`）本机回环协议 |

---

## 参与贡献

欢迎提交 Issue 与 Pull Request。请保持发布二进制精简（`<5MB`）、根 crate 维持 `#![forbid(unsafe_code)]`、所有依赖完全来自公开 crates.io，并坚守零 Python 跨平台可移植性。

## 开源许可

本项目采用 [Apache License 2.0](./LICENSE) 开源许可协议。Copyright 2026 JoeyZhou.
