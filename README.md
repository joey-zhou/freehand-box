<div align="center">

# freehand-box

**Cross-Platform `<5MB` Pure Rust Sandboxed Runtime for [`microsoft/FreeHand`](https://github.com/microsoft/FreeHand)**  
*Workspace Allowlist · Interactive High-Risk Command Approval · Live Cost Hard Circuit Breaker · Native Windows ConPTY (Zero WSL2)*

[English](./README.md) | [简体中文](./README_CN.md) | [Architecture](./docs/ARCHITECTURE.md)

[![Crates.io](https://img.shields.io/crates/v/freehand-box.svg)](https://crates.io/crates/freehand-box)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.82%2B-orange.svg?logo=rust)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/OS-Windows%20%7C%20macOS%20%7C%20Linux-0078D4.svg)](#quick-start)
[![Binary](https://img.shields.io/badge/Release%20Binary-%3C5MB%20Static-brightgreen.svg)](#architecture-overview)
[![Status](https://img.shields.io/badge/Status-v0.7.0%20Ready-brightgreen.svg)](#roadmap)

<br/>

<img src="./docs/assets/demo-windows-split.gif" alt="freehand-box vs upstream FreeHand on native Windows 11: 2.44ms ConPTY startup, red-border sandbox block, and $0.05 hard budget halt" width="920"/>

</div>

---

## Why `freehand-box`?

[`microsoft/FreeHand`](https://github.com/microsoft/FreeHand) proved the *bitter lesson* for frontier coding agents: stripping rigid workflows down to **one shell tool, a ~200-word prompt, model-managed context, and a live context/cost/time meter** outperforms complex harnesses on accuracy, cost, and speed.

However, adopting upstream `freehand-ai` on real developer machines exposes three production blockers:

| Dimension | Upstream `microsoft/FreeHand` (Python) | `freehand-box` (Rust Sandboxed Runtime) |
| :--- | :--- | :--- |
| **Execution Safety & Sandbox** | Explicitly warns *"Freehand has no sandbox: the model's commands run with your permissions and nothing asks first"* | **Safe-by-default workspace allowlist** (blocks `..`, cross-drive, symlink/junction escapes) + **inline red-border approval gate** for destructive commands, secret paths (`.env`, `~/.ssh`, `~/.aws`, browser stores), and hidden Unicode (`U+E0000`) injection |
| **Budget Governance** | Passive context/cost/time display meter only | **Live Compact Context/Cost/Time HUD + Hard USD Circuit Breaker (`--max-cost`)** enforced before every model request |
| **Windows & Distribution** | Python 3.10+ & Unix PTY; requires WSL on Windows | **Single `<5MB` native Rust binary** (`<10ms` doctor ready, zero Python, **native Windows 10/11 ConPTY without WSL2**, plus macOS & Linux PTY) |
| **Security Hook Ecosystem** | Standalone prompt loop | **Pluggable Pre-Exec Security Hook SPI** — one-flag chaining to [`hookwall`](https://github.com/joey-zhou/hookwall) (`--hook-preset hookwall`) or local CPU ONNX classifiers such as [`shield-onnx-bi`](https://huggingface.co/zzq980308/shield-onnx-bi) (`--hook-preset shield-onnx-bi`), Fail-Closed by default |
| **Model & Gateway Flexibility** | Core API-key providers | Unified OpenAI / Anthropic / Gemini / OpenRouter / **Local Ollama & LM Studio** & custom OpenAI-compatible gateways (`ureq` + `rustls`, zero `tokio`/OpenSSL) |

> **Independent Community Project Notice**: `freehand-box` is an independent community Rust implementation inspired by the FreeHand paper and [`microsoft/FreeHand`](https://github.com/microsoft/FreeHand) (not affiliated with Microsoft or Microsoft Research). It preserves the minimalist FreeHand agent loop while adding cross-platform sandboxing, hard cost limits, and native Windows ConPTY support.

---

## Architecture Overview

```mermaid
flowchart LR
    User["Developer Terminal\n(Windows / macOS / Linux)"] --> Harness["FreeHand Minimalist Loop\n(~200-word prompt + manage_context pruning)"]
    Harness --> Meter["Live Context / Cost / Time HUD\n+ Hard USD Circuit Breaker"]
    Meter --> Provider["Model Provider Layer\n(OpenAI / Anthropic / Gemini / OpenRouter / Ollama)"]
    Harness -->|Proposed Shell Command| Guard["Sandbox & Policy Gate\n(Workspace Allowlist + Secret/Destructive/Unicode Rules)"]
    Guard -.->|Optional Pre-Exec SPI| ExtHook["External Guard Hook\n(hookwall / shield-onnx-bi, Fail-Closed)"]
    Guard -->|High-Risk Hit| Prompt["Inline Red-Border Approval\n([Y] Allow Once / [N] Deny / [E] Edit)"]
    Guard -->|Allowed| PTY["Native PTY Engine\n(Windows ConPTY / Unix PTY)"]
    PTY -->|Sanitized Bounded Output| Harness
```

See [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) for the workspace path-jail rules, ConPTY/Unix PTY abstraction, nano-USD cost-meter state machine, and external hook JSON protocol.

---

## Features

- **Cross-Platform Safe-by-Default Sandbox (`--policy`, `--workspace`)**
  - Canonicalizes every target path against the workspace root to block `..` traversal, `cd ..`, cross-drive/UNC access, and symlink/NTFS junction escapes (including uncreated files under escaped links and broken symlinks).
  - Denies unapproved access to `.env`/`.env.*` (while allowing `.env.example`), `~/.ssh`, `~/.aws`, `~/.kube/config`, private keys (`.pem`/`.key`), and browser credential stores.
  - Intercepts destructive commands (`rm -rf`, `Remove-Item -Recurse -Force`, `rmdir /s /q`, `git push --force`, `curl | sh`, `irm | iex`, `powershell -EncodedCommand`, `curl -d @...`) and invisible Unicode smuggling (`U+E0000..U+E007F`, Bidi overrides, zero-width chars) with an inline terminal red-border approval box (`[Y]` Allow Once / `[N]` Deny / `[E]` Edit & Re-check).
- **Hard USD Circuit Breaker & Live HUD (`--max-cost`)**
  - Exact integer nano-USD accounting across OpenAI, Anthropic, Gemini, OpenRouter, and zero-cost local Ollama/LM Studio models.
  - Enforced before every model call; halts cleanly with a structured bill summary and resume hint when the cap is reached.
- **Native Windows ConPTY & Unix PTY**
  - Auto-detects PowerShell 7 (`pwsh`), Windows PowerShell, Git Bash (explicitly excluding WSL `System32\bash.exe`), `cmd`, `zsh`, `bash`, and `sh`.
  - Enforces per-command timeout kills, ANSI/OSC sanitization, and UTF-8 safe byte truncation.
- **Faithful FreeHand Minimalist Loop (`freehand-box run`)**
  - ~200-word system prompt, single `shell` tool, and model-managed context pruning/compaction (`manage_context`) in both single-shot and interactive REPL modes.
- **One-Line External Security Hook SPI (`--hook-preset`)**
  - Chain `--hook-preset hookwall` (JSON `stdin`/`stdout`) or `--hook-preset shield-onnx-bi` (strictly loopback `127.0.0.1:18090/scan` HTTP paired with [`zzq980308/shield-onnx-bi`](https://huggingface.co/zzq980308/shield-onnx-bi)), or custom `--hook-cmd` / `--hook-url`. Fail-Closed whenever an enabled hook is unreachable, times out, or returns malformed JSON.
- **OS Kernel Isolation & Offline JSONL Audit Replay (`--os-sandbox`, `replay`)**
  - OS-level kernel hardening across all three platforms (`--os-sandbox auto|strict|off`): **Windows Job Object** (`KILL_ON_JOB_CLOSE` atomic process-tree cleanup), **Linux Landlock LSM** (workspace RW / system RO confinement), and **macOS Seatbelt** (`/usr/bin/sandbox-exec`: workspace RW + credential/keychain read deny), while keeping `#![forbid(unsafe_code)]` across the entire crate.
  - Every `run` / `acp` session records structured JSONL events under `.freehand-box/sessions/<id>.jsonl` (or `--audit-log <path>`), inspectable offline via `freehand-box replay list` and `freehand-box replay --only-blocked`.
- **Standard Agent Client Protocol (`freehand-box acp`) for IDEs & Unattended Automation**
  - Speaks ACP v1 JSON-RPC 2.0 over stdio (`stdout` strictly reserved for ACP messages, diagnostics on `stderr`): supports `initialize`, `session/new`, `session/load` (persistent session resume & history replay), multi-turn `session/prompt`, real-time `session/update` (`agent_message_chunk`, opt-in `--stream` Chat Completions & Anthropic Messages SSE deltas, public-only `agent_thought_chunk`, `tool_call`/`tool_call_update`, and `usage_update` with context & USD cost), live `session/cancel`, `session/set_config_option` (`model` + model-gated `thought_level`), and interactive `session/request_permission`.
  - Honors `--non-interactive`, `--extra-read-root` / `extra_read_roots` (read-only allowed, writes denied and reported cleanly without waiting for terminal input), explicit Fail-Closed stdio MCP allowlisting (`--allow-mcp <NAME=CMD>` / `[[mcp_allowlist]]`) with OS process-tree cleanup (Windows Job Object / Unix process group, zero orphan grandchildren on cancel or exit), `--max-cost`, and OS kernel isolation.
- **Transport & Credential Hardening (`v0.6.0`)**
  - Custom `--base-url` / `[provider].base_url` endpoints never silently fall back to `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / `GEMINI_API_KEY` / `OPENROUTER_API_KEY`; explicit `--api-key-env` is required (Fail-Closed).
  - HTTP clients explicitly disable automatic 3xx redirects (`max_redirects(0)`) to prevent SSRF and credential leakage.
- **Safe File Checkpoints, Atomic `/undo` & Durable `resume` (`v0.7.0`, aligned with `FreeHand v0.2.2` File Undo & Resume)**
  - Before executing shell or MCP tools, captures lightweight content-addressed workspace snapshots under `.freehand-box/checkpoints/` (git-ignored; pure-Rust SHA-256, `10 MiB` per-file limit, `100 MiB` per-turn capture budget, `100` checkpoints max per session).
  - `freehand-box undo [--session <ID>] [--steps <N>] [--dry-run]` (and interactive `/undo [--dry-run] [STEPS]`) strictly separates newly created files (deleted on rollback) from pre-existing files such as `.env` (restored to exact original bytes; oversized/budget-skipped existing files are never deleted), with symlink refusal and SHA-256 integrity checks.
  - Persists every tool call before execution and every tool result immediately after execution to `.freehand-box/sessions/<id>.session.json`. List saved runs with `freehand-box sessions` and continue interrupted, failed, or budget-halted runs via `freehand-box resume <session-id>` without re-running completed tool calls or wasting tokens.

---

## Quick Start

All dependencies resolve strictly from public crates.io—100% self-contained after `git clone`.

### 1-Line Install

```bash
# macOS / Linux (x86_64 & ARM64, fail-closed SHA-256 verified)
curl -fsSL https://raw.githubusercontent.com/joey-zhou/freehand-box/main/install.sh | sh

# Windows PowerShell (x64 & ARM64, fail-closed SHA-256 verified)
irm https://raw.githubusercontent.com/joey-zhou/freehand-box/main/install.ps1 | iex

# Windows via Scoop
scoop install https://raw.githubusercontent.com/joey-zhou/freehand-box/main/bucket/freehand-box.json

# Or install from crates.io via Cargo (Rust 1.82+)
cargo install freehand-box
```

Prebuilt archives + `SHA256SUMS.txt` are also published on [GitHub Releases](https://github.com/joey-zhou/freehand-box/releases/latest), alongside `winget` (`packaging/winget/`) and Homebrew (`packaging/homebrew/`) manifests.

### Usage

```bash
# 1. Verify native ConPTY/PTY, OS kernel sandbox, detected shells, policy & provider auth
freehand-box doctor --probe-pty

# 2. Dry-run sandbox rules on risky commands
freehand-box policy test "cat ../.env"
freehand-box policy test "Remove-Item -Recurse -Force ./src"

# 3. Execute a command through sandbox + approval gate + OS kernel isolation + native PTY
freehand-box exec --os-sandbox strict -- "cargo test --lib"

# 4. Run a sandboxed FreeHand session with hard USD cap, real-time streaming & JSONL audit trail
freehand-box run --stream --workspace . --max-cost 0.50 --model claude-sonnet-4-5 "Fix the failing unit test"

# Custom OpenAI-compatible gateway (explicit --api-key-env is required, fail-closed):
freehand-box run --stream --base-url https://gateway.example/v1 --api-key-env MY_GATEWAY_KEY --model gpt-4.1 "Summarize changes"

# Zero-cost local Ollama model:
freehand-box run --workspace . --provider ollama --model ollama/qwen2.5-coder "Summarize this repo"

# Chain an external Fail-Closed security hook in one flag:
freehand-box run --workspace . --max-cost 0.50 --hook-preset hookwall "Refactor parser"
freehand-box run --workspace . --max-cost 0.50 --hook-preset shield-onnx-bi "Refactor parser"

# 5. Inspect saved sessions and resume an interrupted / failed / budget-halted run
freehand-box sessions
freehand-box resume <session-id> --max-cost 1.00

# 6. Preview or atomically roll back file checkpoints (preserves pre-existing files like .env)
freehand-box undo --dry-run
freehand-box undo --steps 1

# 7. Replay recorded JSONL session audit trails offline
freehand-box replay list
freehand-box replay --only-blocked

# 8. Connect from an editor, IDE, or automation client via ACP v1 over stdio
freehand-box acp --max-cost 0.50
# Opt in to incremental replies on Chat Completions or Anthropic Messages SSE endpoints:
freehand-box acp --stream --provider openai --model gpt-4.1
# Unattended ACP mode with an approved read-only directory outside workspace:
freehand-box acp --non-interactive --extra-read-root /path/to/docs --max-cost 0.50
```

### IDE ACP Setup (Copy & Paste)

#### Zed (`settings.json`)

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

#### VS Code (ACP Client extension `formulahendry.vscode-acp`, `.vscode/settings.json` or User `settings.json`)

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

#### JetBrains (`~/.jetbrains/acp.json` on macOS/Linux, `%USERPROFILE%\.jetbrains\acp.json` on Windows)

Use the absolute path to `freehand-box` because JetBrains GUI processes inherit a restricted `PATH`.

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

### Example `.freehand-box.toml` Policy

Place `.freehand-box.toml` in your workspace root (or pass `--policy <file>`). Unknown fields or syntax errors fail closed.

```toml
max_cost_usd = 1.00
model = "claude-sonnet-4-5"
command_timeout_secs = 60
max_output_bytes = 32768
max_turns = 40
approval_mode = "interactive" # or "deny_all" for CI
extra_secret_patterns = ["vault.json"]
extra_blocked_commands = ["terraform destroy"]

[provider]
preset = "anthropic" # openai | anthropic | gemini | openrouter | ollama | lmstudio | openai_compatible
api_timeout_secs = 120
max_tokens = 4096

[hook]
type = "preset"
name = "shield-onnx-bi" # or "hookwall"
timeout_ms = 5000
```

### Build Requirements

- **Rust 1.82+** (`cargo` / `rustc`)
- Works natively on **Windows 10/11 (PowerShell / cmd / Git Bash)**, **macOS**, and **Linux**

---

## Roadmap

- [x] **M0 — Repository Scaffold & Architecture**: `#![forbid(unsafe_code)]` Rust CLI skeleton, `<5MB` release profile, and sandbox/PTY architecture spec.
- [x] **M1 — Native ConPTY/PTY + Workspace Sandbox + Hard Budget Breaker**: Cross-platform shell runner (Windows ConPTY & Unix PTY), canonical workspace allowlist, red-border `[Y]/[N]/[E]` approval gate, and live Context/Cost/Time HUD with `--max-cost` nano-USD circuit breaker.
- [x] **M2 — FreeHand Loop, Multi-Provider Clients, Hook SPI & Release CI**: ~200-word FreeHand loop with model-managed context pruning, `ureq` + `rustls` clients (OpenAI/Anthropic/Gemini/OpenRouter/Ollama/LM Studio), one-line `hookwall`/`shield-onnx-bi` presets, and cross-platform GitHub Actions CI/Release workflows.
- [x] **M3 — 3-OS Kernel Isolation, Audit Replay & Package Distribution**: Windows Job Object (`KILL_ON_JOB_CLOSE`), Linux Landlock LSM, and macOS Seatbelt (`sandbox-exec`) kernel hardening (`--os-sandbox`), structured JSONL session audit trails with offline `freehand-box replay`, 1-line `install.sh` / `install.ps1`, crates.io, and `winget` / `scoop` / Homebrew manifests.
- [x] **M4 — Standard ACP v1 over stdio & Self-Contained Static Windows CRT**: `freehand-box acp` (`initialize`, `session/new`, multi-turn `session/prompt`, `session/update`, live `session/cancel`, `session/request_permission`), unattended `--non-interactive` + `extra_read_roots` write-redirection enforcement, and static MSVC CRT (`+crt-static`) for zero-DLL Windows x64/ARM64 portability.
- [x] **M5 — Full ACP Client UX & Fail-Closed Stdio MCP (`v0.5.0`)**: Opt-in `acp --stream` SSE deltas, public-only `agent_thought_chunk`, `usage_update` context/cost reporting, `configOptions` + `session/set_config_option` (`model` & model-gated `thought_level`), persistent `session/load` resume/replay, and explicit allowlisted stdio MCP servers (`--allow-mcp` / `[[mcp_allowlist]]`).
- [x] **M6 — Transport Hardening, `run --stream` & MCP Process-Tree Cleanup (`v0.6.0`)**: Fail-Closed custom `base_url` requiring explicit `--api-key-env` (zero default key fallback), disabled 3xx HTTP redirects (`max_redirects(0)`), real-time `run --stream` (Chat Completions & Anthropic Messages SSE) with Ctrl+C safe cleanup, Windows Job Object / Unix process-group confinement for allowlisted stdio MCP servers, and ready-to-copy Zed / VS Code / JetBrains ACP snippets.
- [x] **M7 — Safe File Undo & Durable Session Resume (`v0.7.0`, aligned with `FreeHand v0.2.2`)**: Content-addressed workspace checkpoints (`10 MiB`/file, `100 MiB`/turn, `100` max/session, pure-Rust SHA-256) with `undo`/`/undo` + `--dry-run` (deletes newly created files, restores pre-existing files such as `.env` without accidental deletion), tool-step durable `sessions` + `resume <session-id>` continuation across network errors / Ctrl+C / budget halts, and Windows CI MCP process-tree test hardening.

---

## Ecosystem: Rust AI Agent Security Suite

| Project | Focus | Shared Philosophy |
| :--- | :--- | :--- |
| **[`freehand-box`](https://github.com/joey-zhou/freehand-box)** | **Sandboxed FreeHand Runtime** (Native Windows ConPTY, workspace jail, Job Object / Landlock, `--max-cost` hard breaker, JSONL replay) | `<5MB` `#![forbid(unsafe_code)]` Rust binary + Fail-Closed SPI |
| **[`hookwall`](https://github.com/joey-zhou/hookwall)** | **Desktop AI Coding Agent Firewall** (Claude Code / Cursor / Codex / OpenCode; `<1ms` `U+E0000` decode, ChainDrop, Slopsquatting) | Chainable in one flag via `--hook-preset hookwall` |
| **[`scrcpy-shield`](https://github.com/joey-zhou/scrcpy-shield)** | **Android AI Agent Guardrail** (`scrcpy` 60fps WebCodecs HUD, MCP UI tree, Protected App Vault) | Shared loopback [`zzq980308/shield-onnx-bi`](https://huggingface.co/zzq980308/shield-onnx-bi) (`127.0.0.1:18090/scan`) contract |

---

## Contributing

Issues and pull requests are welcome. Please keep the release binary under `<5MB`, maintain `#![forbid(unsafe_code)]` in the root crate, keep all dependencies self-contained on public crates.io, and preserve zero-Python portability.

## License

Licensed under the [Apache License 2.0](./LICENSE). Copyright 2026 JoeyZhou.
