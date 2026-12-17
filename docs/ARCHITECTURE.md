# Architecture Design — `freehand-box`

## 1. Core Design Philosophy

`freehand-box` delivers a **safe-by-default, `<5MB` native Rust runtime** for the minimalist FreeHand agent harness across Windows, macOS, and Linux.

Key architectural principles:
1. **Security Sandbox & Cost Governance First**: While FreeHand's minimalist single-shell loop maximizes frontier model intelligence, running unsandboxed shell commands on a developer workstation is unsafe. `freehand-box` puts deterministic workspace boundaries, interactive high-risk command approval, and hard USD budget cutoffs on the hot path before any OS command executes.
2. **Native Windows ConPTY Without WSL2**: Instead of depending on Python `pty`/`fcntl` (Unix-only), shell execution abstracts cleanly over native Windows ConPTY (`CreatePseudoConsole` via minimal audited bindings) and POSIX PTY, auto-detecting PowerShell 7 / Windows PowerShell / Git Bash / zsh / bash.
3. **Sub-5MB Footprint & Sub-10ms Cold Start**: Avoid heavyweight async runtimes (`tokio`), OpenSSL dynamic linking, or bloated UI stacks. Keep the core binary lean, self-contained, and statically distributable via `cargo install`, `winget`, and GitHub Releases.
4. **100% Self-Contained Build**: All dependencies come solely from public crates.io—any contributor can `git clone` and run `cargo test` immediately.

---

## 2. Layered Module Topology

| Module | Path | Responsibilities |
| :--- | :--- | :--- |
| **CLI & Config** | `src/main.rs`, `src/config.rs` | Subcommand dispatch (`run`, `policy`, `doctor`), TOML policy loading, environment/provider resolution |
| **Sandbox Policy Gate** | `src/sandbox/` | Canonicalized workspace path allowlist (prevents `..` & symlink escapes), sensitive secret-path denylist (`.env`, `~/.ssh`, `~/.aws`), destructive shell AST/regex rules, interactive terminal approval prompt |
| **External Hook SPI** | `src/hook/` | Optional JSON pre-exec contract (`stdin`/`stdout` subprocess or `127.0.0.1` HTTP) for chaining `hookwall` or local CPU ONNX injection filters (`shield-onnx-bi`), Fail-Closed by default |
| **Budget & Context Meter** | `src/meter/` | Exact token accounting per provider pricing table, context-window fill gauge, elapsed wall-clock timer, atomic hard USD circuit breaker (`--max-cost`) |
| **Native PTY Runner** | `src/pty/` | Cross-platform shell execution (Windows ConPTY + Unix PTY), per-command timeout watchdog, output truncation & ANSI sanitization for clean model context |
| **FreeHand Loop & Providers** | `src/harness/`, `src/provider/` | Faithful ~200-word FreeHand runtime prompt, model-managed context compaction/pruning, streaming HTTP clients for OpenAI, Anthropic, Gemini, OpenRouter, and local Ollama |

---

## 3. Command Execution & Safety Data Flow

1. **Budget Pre-Check**: Before calling the frontier model, `meter` verifies remaining session USD budget and context window headroom. Exceeding `--max-cost` halts cleanly with a structured summary and resumable checkpoint.
2. **Model Proposal**: The model emits a single shell command (or context-management edit) under the minimalist FreeHand prompt.
3. **Deterministic Sandbox Inspection**: `sandbox` canonicalizes referenced paths against the allowed workspace root, scans for hidden Unicode smuggling and destructive/exfiltration patterns, and optionally invokes the configured external `hook` SPI (`hookwall` / ONNX).
4. **Interactive Red-Border Approval**: Any rule hit or out-of-workspace access pauses execution and presents the exact command, target paths, and risk reason. Execution proceeds only on explicit user confirmation (`[Y] Allow Once`, `[N] Deny`, `[E] Edit`).
5. **Bounded PTY Execution**: Approved commands execute inside the native Windows ConPTY or Unix PTY with hard timeouts and output byte caps, returning clean exit codes and truncated stdout/stderr back to the model loop.

---

## 4. Safety & Performance Budgets

- **Binary Size**: `<5 MB` stripped release executable (`lto = true`, `opt-level = "z"`, `panic = "abort"`).
- **Cold Start**: `<10 ms` from invocation to prompt/doctor readiness.
- **Unsafe Discipline**: Core crate enforces `#![forbid(unsafe_code)]`; any future direct OS PTY FFI must remain isolated inside a dedicated, minimal, unit-tested platform module (or audited crate).
- **Fail-Closed Default**: Policy parse errors or unreachable configured external guard hooks block execution rather than silently bypassing protection.
