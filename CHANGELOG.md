# Changelog

All notable changes to `freehand-box` are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [0.7.0] - 2027-01-01

Aligned with upstream `microsoft/FreeHand v0.2.1 / v0.2.2` **File Undo & Resume** capabilities while hardening rollback safety and cross-platform CI stability.

### Added
- **Safe File Checkpoints & Atomic `/undo`** (`src/checkpoint/mod.rs`):
  - Captures lightweight content-addressed pre-execution snapshots under `.freehand-box/checkpoints/` (git-ignored) before shell/MCP tool calls using pure-Rust FIPS 180-4 SHA-256 (zero new dependencies, `#![forbid(unsafe_code)]` preserved).
  - Enforces `10 MiB` per-file capture limit, `100 MiB` per-turn capture budget, and `100` checkpoints max per session with unreferenced blob garbage collection.
  - Strictly distinguishes newly created files (removed on undo) from pre-existing files such as `.env` (restored to exact original bytes; skipped/oversized pre-existing files are never deleted).
  - Verifies workspace boundaries, refuses symlinks, and checks blob SHA-256 digests before applying any rollback (Fail-Closed).
  - Added CLI `freehand-box undo [--session <ID>] [--steps <N>] [--dry-run]` and interactive REPL `/undo [--dry-run] [STEPS]`.
- **Durable Session Persistence, `sessions` & `resume`** (`src/session/mod.rs`, `src/harness/mod.rs`):
  - Atomically persists `.freehand-box/sessions/<session-id>.session.json` on user prompt, model turn, before every tool call (`pending_tool_call`), and immediately after every tool result.
  - Added `freehand-box sessions [--json]` and `freehand-box resume <session-id> [PROMPT] [--stream]` to continue interrupted, failed, or budget-halted runs using already-completed tool results without re-spending tokens.
  - Reconciles dangling unpaired tool calls safely after hard interruptions while keeping prior `--max-cost` caps unless explicitly overridden.
  - Unified session IDs across audit JSONL logs (`.freehand-box/sessions/<id>.jsonl`), resumable session snapshots, and file checkpoints.

### Fixed
- **Windows CI MCP Process-Tree Test Stability** (`src/mcp/mod.rs`):
  - Replaced `ConvertFrom-Json` / `ConvertTo-Json` module autoloading in the Windows mock MCP script with zero-overhead regex/string handling, atomic PID temp-file renames, and CI-safe timeouts to eliminate intermittent `MCP initialize timed out after 10000ms` failures on slow runners.

## [0.6.0] - 2026-12-24

### Added
- Real-time `freehand-box run --stream` SSE output for Chat Completions and Anthropic Messages with safe Ctrl+C cleanup.
- Copy-paste ACP setup snippets for Zed, VS Code, and JetBrains.

### Security & Fixed
- Custom `base_url` / `[provider].base_url` endpoints now fail closed without explicit `--api-key-env` (never falling back to default provider API key env vars).
- Disabled automatic HTTP 3xx redirects (`max_redirects(0)`) to prevent SSRF and credential leakage.
- Added Windows Job Object / Unix process-group lifecycle confinement for allowlisted stdio MCP servers.
- Updated HuggingFace `shield-onnx-bi` model references to `zzq980308/shield-onnx-bi`.

## [0.5.0] - 2026-12-23

### Added
- ACP `session/load` persistent session resume and history replay with workspace consistency checks.
- ACP `configOptions` / `session/set_config_option` (`model` switching preserving history/cost, model-gated `thought_level`).
- ACP `usage_update` (distinguishing context occupancy vs request tokens) and public-only `agent_thought_chunk`.
- Fail-Closed allowlisted stdio MCP client (`--allow-mcp <NAME=CMD>` / `[[mcp_allowlist]]`).
- Opt-in `acp --stream` SSE delta forwarding.

## [0.4.0] - 2026-12-22

### Added
- Standard ACP v1 JSON-RPC 2.0 over stdio (`freehand-box acp`), `--non-interactive`, and `--extra-read-root` read-only enforcement.
- Static MSVC CRT (`+crt-static`) for zero-DLL Windows x64/ARM64 portability.

## [0.3.0] - 2026-12-20

### Added
- macOS Seatbelt (`/usr/bin/sandbox-exec`) kernel isolation and SHA-256-verified `install.sh` / `install.ps1` installers.

## [0.2.0] - 2026-12-19

### Added
- Windows Job Object (`KILL_ON_JOB_CLOSE`) and Linux Landlock LSM kernel isolation (`--os-sandbox`).
- Structured JSONL session audit trails and offline `freehand-box replay`.
- Scoop, winget, and Homebrew packaging manifests.
