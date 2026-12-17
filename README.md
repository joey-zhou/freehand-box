<div align="center">

# freehand-box

**Cross-Platform `<5MB` Zero-Dependency Rust Sandboxed Runtime for [`microsoft/FreeHand`](https://github.com/microsoft/FreeHand)**  
*Workspace Allowlist · Interactive High-Risk Command Approval · Live Cost Hard Circuit Breaker · Native Windows ConPTY (Zero WSL2)*

[English](./README.md) | [简体中文](./README_CN.md) | [Architecture](./docs/ARCHITECTURE.md)

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.82%2B-orange.svg?logo=rust)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/OS-Windows%20%7C%20macOS%20%7C%20Linux-0078D4.svg)](#quick-start)
[![Binary](https://img.shields.io/badge/Release%20Binary-%3C5MB%20Static-brightgreen.svg)](#architecture-overview)
[![Status](https://img.shields.io/badge/Status-Active%20Development-yellow.svg)](#roadmap)

</div>

---

## Why `freehand-box`?

[`microsoft/FreeHand`](https://github.com/microsoft/FreeHand) proved the *bitter lesson* for frontier coding agents: stripping rigid workflows down to **one shell tool, a ~200-word prompt, model-managed context, and a live context/cost/time meter** outperforms complex harnesses on accuracy, cost, and speed.

However, adopting upstream `freehand-ai` on real developer machines exposes three production blockers:

| Dimension | Upstream `microsoft/FreeHand` (Python) | `freehand-box` (Rust Sandboxed Runtime) |
| :--- | :--- | :--- |
| **Execution Safety & Sandbox** | Explicitly warns *"Freehand has no sandbox: the model's commands run with your permissions and nothing asks first"* | **Safe-by-default workspace allowlist** + **interactive red-border approval gate** for destructive shell commands, secret paths (`.env`, `~/.ssh`), and untrusted egress |
| **Budget Governance** | Passive context/cost/time display meter only | **Live TUI Context/Cost/Time HUD + Hard USD/Token Circuit Breaker** that halts runaway loops before burning your API balance |
| **Windows & Distribution** | Python 3.10+ & Unix PTY; requires WSL on Windows | **Single `<5MB` native Rust binary** (`<10ms` cold start, zero Python, **native Windows 10/11 ConPTY without WSL2**, plus macOS & Linux PTY) |
| **Security Hook Ecosystem** | Standalone prompt loop | **Pluggable Pre-Exec Security Hook SPI** — optionally chain external firewalls like [`hookwall`](https://github.com/joey-zhou/hookwall) or local CPU ONNX prompt-injection filters |
| **Model & Gateway Flexibility** | Core API-key providers | Unified OpenAI / Anthropic / Gemini / OpenRouter / **Local Ollama & LM Studio** & custom enterprise gateway presets |

> **Independent Community Project Notice**: `freehand-box` is an independent community Rust implementation inspired by the FreeHand paper and [`microsoft/FreeHand`](https://github.com/microsoft/FreeHand) (not affiliated with Microsoft or Microsoft Research). It preserves the minimalist FreeHand agent loop while adding cross-platform sandboxing, hard cost limits, and native Windows support.

---

## Architecture Overview

```mermaid
flowchart LR
    User["Developer Terminal\n(Windows / macOS / Linux)"] --> Harness["FreeHand Minimalist Loop\n(~200-word prompt + Model-Managed Context)"]
    Harness --> Meter["Live Context / Cost / Time HUD\n+ Hard USD Circuit Breaker"]
    Meter --> Provider["Model Provider Layer\n(OpenAI / Anthropic / Gemini / Ollama)"]
    Harness -->|Proposed Shell Command| Guard["Sandbox & Policy Gate\n(Workspace Allowlist + Secret/Destructive Rules)"]
    Guard -.->|Optional Pre-Exec SPI| ExtHook["External Guard Hook\n(e.g. hookwall / Local ONNX)"]
    Guard -->|High-Risk Hit| Prompt["Interactive Red-Border Approval\n([Y] Allow Once / [N] Deny / [E] Edit)"]
    Guard -->|Allowed| PTY["Native PTY Engine\n(Windows ConPTY / Unix PTY)"]
    PTY -->|Bounded Output| Harness
```

See [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) for the workspace path-jail rules, ConPTY/Unix PTY abstraction, cost-meter state machine, and external hook protocol.

---

## Planned Features

- **Cross-Platform Safe-by-Default Sandbox (`--policy`)**
  - Confines file writes and deletions strictly inside the configured workspace root; blocks reads/exfiltration of `.env`, `~/.ssh`, `~/.aws`, and credential stores unless explicitly approved.
  - Intercepts destructive commands (`rm -rf`, `git push --force`, `Remove-Item -Recurse -Force`, piped `curl | sh`) with an instant 1-key interactive approval box.
- **Hard Token & Cost Circuit Breaker (`--max-cost`)**
  - Real-time terminal HUD showing context fill %, elapsed time, and exact session USD spend—automatically pausing execution if a single session or turn exceeds your configured dollar cap.
- **Native Windows ConPTY + Zero-Python Single Binary**
  - Ships as a single statically linked `<5MB` executable for Windows x64/ARM64, macOS, and Linux—no Python virtualenv, no WSL2 required, `<10ms` startup.
- **Faithful FreeHand Minimalist Loop**
  - Keeps the exact single-shell, ~200-word runtime prompt, and model-managed context pruning philosophy—zero bloated multi-agent orchestration overhead.
- **External Security Hook SPI**
  - Optional pre-execution JSON hook over `stdin`/`stdout` or local loopback HTTP to connect dedicated guardrails such as `hookwall` or local CPU ONNX classifiers (`shield-onnx-bi`).

---

## Quick Start

> **Note**: This repository is currently at the initial scaffold stage (`v0.1.0`). All dependencies resolve strictly from public crates.io—100% self-contained after `git clone`. Core ConPTY, sandbox policy engine, and model loop modules are under active implementation per the [Roadmap](#roadmap).

```bash
# 1. Clone and verify the zero-dependency Rust scaffold
git clone https://github.com/joey-zhou/freehand-box.git
cd freehand-box
cargo test

# 2. Build the size-optimized static release binary (<5MB target)
cargo build --release
./target/release/freehand-box doctor

# 3. Run a sandboxed session (available once Milestone 1 lands)
freehand-box run --workspace . --max-cost 2.00 "Fix the failing unit test"
```

### Build Requirements

- **Rust 1.82+** (`cargo` / `rustc`)
- Works natively on **Windows 10/11 (PowerShell / cmd / Git Bash)**, **macOS**, and **Linux**

---

## Roadmap

- [x] **M0 — Repository Scaffold & Architecture**: Zero-dependency `#![forbid(unsafe_code)]` Rust CLI skeleton, `<5MB` release profile, and sandbox/PTY architecture spec.
- [ ] **M1 — Native ConPTY/PTY + Workspace Sandbox + Hard Budget Breaker**: Cross-platform shell runner (Windows ConPTY & Unix PTY), path allowlist, destructive command red-border approval prompt, and live Context/Cost/Time HUD.
- [ ] **M2 — FreeHand Loop, Multi-Provider Auth & External Hook SPI**: Full ~200-word FreeHand context loop, OpenAI/Anthropic/Gemini/Ollama adapters, and pluggable `hookwall`/ONNX pre-exec hook integration.
- [ ] **M3 — Distribution & Audit Replay**: Prebuilt Windows/macOS/Linux GitHub Releases, `cargo install` & `winget` manifests, and deterministic session audit logs.

---

## Contributing

Issues and pull requests are welcome. Please keep the release binary lean (`<5MB`), default to `#![forbid(unsafe_code)]` outside minimal audited OS PTY bindings, and preserve zero-Python portability.

## License

Licensed under the [Apache License 2.0](./LICENSE). Copyright 2026 JoeyZhou.
