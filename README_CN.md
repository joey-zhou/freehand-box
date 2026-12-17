<div align="center">

# freehand-box

**面向 [`microsoft/FreeHand`](https://github.com/microsoft/FreeHand) 的跨平台 `<5MB` 纯 Rust 零依赖安全沙盒运行时**  
*目录白名单隔离 · 高危命令红框审批 · 实时费用硬熔断 · 原生 Windows ConPTY（告别 WSL2）*

[English](./README.md) | [简体中文](./README_CN.md) | [架构设计](./docs/ARCHITECTURE.md)

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.82%2B-orange.svg?logo=rust)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/OS-Windows%20%7C%20macOS%20%7C%20Linux-0078D4.svg)](#快速开始)
[![Binary](https://img.shields.io/badge/Release%20Binary-%3C5MB%20Static-brightgreen.svg)](#总体架构)
[![Status](https://img.shields.io/badge/Status-开发中-yellow.svg)](#路线图)

</div>

---

## 为什么需要 `freehand-box`？

[`microsoft/FreeHand`](https://github.com/microsoft/FreeHand) 用实验验证了前沿编程智能体的“苦涩教训”：把冗杂的固定工作流剥离到只剩**单个 Shell 工具、约 200 词提示词、模型自管上下文与实时上下文/费用/耗时仪表盘**，在准确率、成本和速度上全面超越重型框架。

但在真实开发机上直接运行上游 Python 版 `freehand-ai` 时，存在三大生产级痛点：

| 对比维度 | 上游 `microsoft/FreeHand`（Python） | `freehand-box`（Rust 安全沙盒运行时） |
| :--- | :--- | :--- |
| **执行安全与沙盒** | 官方 README 明确警示：**无任何沙盒**，模型直接以当前用户权限裸奔执行且不询问 | **默认开启工作区白名单沙盒** + 针对删库/敏感凭据（`.env`/`~/.ssh`）/危险外联的**交互式红框审批闸门** |
| **成本与预算控制** | 仅被动展示 Token/费用仪表盘 | **实时 TUI 仪表盘 + 美元/Token 硬预算熔断器**，模型陷入死循环烧钱前自动刹车暂停 |
| **Windows 与分发体验** | 依赖 Python 3.10+ 与 Unix PTY，Windows 需折腾 WSL | **单一 `<5MB` 静态 Rust 二进制**（`<10ms` 冷启动、零 Python、**原生 Windows 10/11 ConPTY 零 WSL2**，同时支持 macOS/Linux） |
| **外部安全护栏生态** | 独立封闭循环 | **标准 Pre-Exec 安全钩子 SPI**——可选串联 [`hookwall`](https://github.com/joey-zhou/hookwall) 防火墙或纯 CPU ONNX 防注入模型 |
| **多模型与本地网关** | 核心 API Key 服务商 | 统一支持 OpenAI / Anthropic / Gemini / OpenRouter / **本地 Ollama & LM Studio** 与企业代理网关 |

> **独立社区项目声明**：`freehand-box` 是受 FreeHand 论文与 [`microsoft/FreeHand`](https://github.com/microsoft/FreeHand) 启发的独立社区 Rust 实现（与 Microsoft / Microsoft Research 官方无隶属关系）。本项目保留极简 FreeHand 循环哲学，专注补齐跨平台安全沙盒、费用硬熔断与原生 Windows 支持。

---

## 总体架构

```mermaid
flowchart LR
    User["开发者终端\n（Windows / macOS / Linux）"] --> Harness["FreeHand 极简主循环\n（约 200 词 Prompt + 模型自管上下文）"]
    Harness --> Meter["实时上下文 / 费用 / 耗时 HUD\n+ 美元硬预算熔断器"]
    Meter --> Provider["模型适配层\n（OpenAI / Anthropic / Gemini / Ollama）"]
    Harness -->|待执行命令| Guard["安全沙盒与策略闸门\n（目录白名单 + 敏感路径/高危命令规则）"]
    Guard -.->|可选 Pre-Exec SPI| ExtHook["外部安全护栏\n（如 hookwall / 本地 ONNX）"]
    Guard -->|命中高危| Prompt["终端红框交互审批\n（[Y] 单次放行 / [N] 拒绝 / [E] 修改）"]
    Guard -->|校验通过| PTY["原生 PTY 执行引擎\n（Windows ConPTY / Unix PTY）"]
    PTY -->|截断输出回传| Harness
```

详细目录白名单策略、ConPTY/Unix PTY 抽象、费用熔断状态机与外部钩子协议请参阅 [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md)。

---

## 规划特性

- **跨平台默认安全沙盒（`--policy`）**
  - 将文件写入与删除严格限制在指定工作区根目录内；拦截对 `.env`、`~/.ssh`、`~/.aws` 等敏感凭据目录的未授权读取或外传。
  - 遇到高危破坏命令（`rm -rf`、`git push --force`、`Remove-Item -Recurse -Force`、`curl | sh` 等）即时弹出红色审批确认框，单键放行或拒绝。
- **实时费用与 Token 硬熔断（`--max-cost`）**
  - 终端底部实时滚动上下文占用百分比、耗时与累计花费，一旦触及单次任务或单轮费用上限立刻硬停，彻底杜绝失控 Agent 烧穿账单。
- **原生 Windows ConPTY + 零 Python 单二进制**
  - 发布 `<5MB` 静态单文件（支持 Windows x64/ARM64、macOS、Linux），免配 Python 虚拟环境、免装 WSL2，冷启动 `<10ms`。
- **原汁原味 FreeHand 极简主循环**
  - 完整保留单 Shell 工具、约 200 词极简系统提示词与模型自管上下文修剪能力，不强加笨重预设流程。
- **可插拔外部安全钩子 SPI**
  - 支持在命令执行前通过标准 JSON `stdin`/`stdout` 或本地回环 HTTP 接入 `hookwall` 防火墙或本地纯 CPU ONNX 安全分类器（`shield-onnx-bi`）。

---

## 快速开始

> **说明**：当前仓库处于初始化骨架阶段（`v0.1.0`），所有依赖均来自公开 crates.io，单仓完全自包含、`git clone` 后可直接构建测试。核心 ConPTY、沙盒策略引擎与模型循环正按[路线图](#路线图)逐步落地。

```bash
# 1. 克隆并运行零依赖 Rust 骨架自检
git clone https://github.com/joey-zhou/freehand-box.git
cd freehand-box
cargo test

# 2. 构建体积优化静态可执行文件（目标 <5MB）
cargo build --release
./target/release/freehand-box doctor

# 3. 启动带沙盒与费用上限的会话（Milestone 1 完成后可用）
freehand-box run --workspace . --max-cost 2.00 "修复失败的单元测试"
```

### 构建要求

- **Rust 1.82+**（`cargo` / `rustc`）
- 原生支持 **Windows 10/11（PowerShell / cmd / Git Bash）**、**macOS** 与 **Linux**

---

## 路线图

- [x] **M0 — 仓库骨架与架构规范**：零依赖 `#![forbid(unsafe_code)]` Rust CLI 占位、`<5MB` 发布优化配置与安全沙盒/PTY 架构设计。
- [ ] **M1 — 原生 ConPTY/PTY + 工作区沙盒 + 费用硬熔断**：跨平台终端执行层、目录白名单、高危命令红框审批交互与实时上下文/费用/耗时 HUD。
- [ ] **M2 — FreeHand 极简循环、多模型适配与外部 Hook SPI**：完整 200 词上下文自管循环、OpenAI/Anthropic/Gemini/Ollama 接入及 `hookwall`/ONNX 联动。
- [ ] **M3 — 跨平台分发与审计回放**：Windows/macOS/Linux 预编译 Release、`cargo install` 与 `winget` 包发布、结构化会话审计回放。

---

## 参与贡献

欢迎提交 Issue 与 Pull Request。请保持发布二进制精简（`<5MB`）、除受审的最小系统 PTY 封装外默认维持零 `unsafe`、并坚守零 Python 跨平台可移植性。

## 开源许可

本项目采用 [Apache License 2.0](./LICENSE) 开源许可协议。Copyright 2026 JoeyZhou.
