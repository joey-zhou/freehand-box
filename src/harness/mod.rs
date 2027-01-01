//! 忠实复刻 FreeHand 极简主循环：~200 词提示词 + 单一 `shell` 工具 + 模型自管上下文修剪。
//!
//! 每次模型请求前强制执行 `--max-cost` 硬熔断校验；每条 `shell` 命令执行前必须通过
//! 工作区沙盒 + 外部安全钩子 SPI + 红框审批闸门，严禁绕过。

use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::audit::{preview_output, AuditEvent, AuditWriter};
use crate::checkpoint::CheckpointStore;
use crate::isolation::OsSandboxMode;
use crate::mcp::{McpToolHost, NoopMcpHost};
use crate::meter::{BudgetExceeded, BudgetMeter, MeterSnapshot, TokenUsage};
use crate::provider::{
    estimate_request_tokens, ChatEvent, ChatRequest, Message, MessageRole, ModelProvider,
    ProviderError, ReasoningEffort, ToolCall, ToolSpec,
};
use crate::pty::{ExecRequest, PtyError, ShellRunner};
use crate::sandbox::approval::ApprovalGate;
use crate::sandbox::{AuthorizationOutcome, SandboxEngine};

const CONTEXT_PRESSURE_HINT_PERCENT: f64 = 75.0;
const DEFAULT_KEEP_RECENT_TOOL_OUTPUTS: usize = 4;

/// 构建约 200 词的极简 FreeHand 系统提示词（单 Shell 工具 + 沙盒边界告知 + 模型自管上下文修剪）。
pub fn build_system_prompt(
    workspace: &Path,
    shell_label: &str,
    os_name: &str,
    max_cost_usd: Option<f64>,
) -> String {
    let budget_line = match max_cost_usd {
        Some(cap) => format!("Session hard budget cap: ${cap:.2} USD."),
        None => {
            "Session budget cap: unset (keep commands concise and token-efficient).".to_string()
        }
    };

    format!(
        "You are a minimalist coding agent operating through a single sandboxed `shell` tool.\n\
         Environment: OS={os_name}, shell={shell_label}, workspace={}.\n\
         {budget_line}\n\n\
         Working rules:\n\
         1. Use `shell` to inspect files, edit code, run tests, and verify outcomes. Prefer targeted, non-interactive commands and avoid dumping large files.\n\
         2. Commands are enforced by a fail-closed workspace sandbox. Out-of-workspace paths, secret files (.env, ~/.ssh, ~/.aws, credentials), destructive commands, or external hook flags require explicit user approval or are denied. If a tool call returns `[SANDBOX DENIED]`, respect the boundary immediately and never attempt to bypass it.\n\
         3. Manage your own context proactively: when history grows large or context fill exceeds 75%, call `manage_context` to prune stale tool outputs or compact older turns into a concise checkpoint summary.\n\
         4. Verify your edits by running relevant checks before concluding.\n\
         5. When the task is complete, stop calling tools and give a concise, factual final answer grounded in observed output.",
        workspace.display()
    )
}

/// 返回 FreeHand 主循环注册的工具定义（单一执行工具 `shell` + 自管上下文工具 `manage_context`）。
pub fn freehand_tools() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: "shell".to_string(),
            description: "Execute a single shell command inside the sandboxed workspace and return its exit code and sanitized output.".to_string(),
            parameters_schema: json!({
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "Shell command to execute in the workspace."
                    }
                },
                "required": ["command"]
            }),
        },
        ToolSpec {
            name: "manage_context".to_string(),
            description: "Prune verbose older tool outputs or compact older turns into a short checkpoint summary to keep context usage low.".to_string(),
            parameters_schema: json!({
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["prune_outputs", "compact"],
                        "description": "Use `prune_outputs` to drop old bulky tool output bodies, or `compact` to fold older turns into `summary`."
                    },
                    "keep_recent": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Number of recent tool outputs or turns to keep verbatim (default: 4)."
                    },
                    "summary": {
                        "type": "string",
                        "description": "Concise factual checkpoint summary when `action` is `compact`."
                    }
                },
                "required": ["action"]
            }),
        },
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    Completed,
    MaxTurnsReached,
    Cancelled,
}

/// 持久化会话生命周期状态（供 `sessions` / `resume` 追踪中断与超预算原因）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Running,
    Completed,
    Interrupted,
    BudgetHalted,
    Error,
    MaxTurnsReached,
}

impl SessionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Interrupted => "interrupted",
            Self::BudgetHalted => "budget_halted",
            Self::Error => "error",
            Self::MaxTurnsReached => "max_turns_reached",
        }
    }
}

/// 主循环断点持久化回调：每步工具调用前后与轮次变更时即时落盘，支持无损续跑。
pub trait SessionPersistence {
    fn on_state_changed(
        &mut self,
        harness: &HarnessSnapshot,
        meter: &MeterSnapshot,
        pending_tool_call: Option<&ToolCall>,
        status: SessionStatus,
        last_error: Option<&str>,
    );
}

/// 单轮调用后的上下文占用与费用快照（区分上下文占用与单次请求 Token，并标注真实上报或估算来源）。
#[derive(Debug, Clone, PartialEq)]
pub struct TurnUsageSnapshot {
    pub context_used: usize,
    pub context_size: usize,
    pub context_estimated: bool,
    pub request_usage: TokenUsage,
    pub request_usage_reported: bool,
    pub turn_cost_usd: f64,
    pub total_cost_usd: f64,
    pub max_cost_usd: Option<f64>,
    pub cumulative_input_tokens: u64,
    pub cumulative_cached_input_tokens: u64,
    pub cumulative_output_tokens: u64,
}

/// 主循环进度观察者（供 ACP `session/update` 等上层协议实时订阅文本、摘要、用量和工具生命周期）。
pub trait HarnessObserver {
    fn on_assistant_text(&mut self, _text: &str) {}
    fn on_thought_summary(&mut self, _text: &str) {}
    fn on_usage_update(&mut self, _usage: &TurnUsageSnapshot) {}
    fn on_tool_start(&mut self, _call_id: &str, _tool_name: &str, _raw_input: &Value) {}
    fn on_tool_in_progress(&mut self, _call_id: &str) {}
    fn on_tool_finished(
        &mut self,
        _call_id: &str,
        _tool_name: &str,
        _succeeded: bool,
        _output: &str,
        _raw_output: &Value,
    ) {
    }
}

/// 可持久化的主循环会话状态快照（供 ACP `session/load` 恢复历史与推理强度）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessSnapshot {
    pub messages: Vec<Message>,
    pub reasoning_effort: ReasoningEffort,
    pub tool_executions: usize,
    pub sandbox_denials: usize,
    pub context_prunes: usize,
}

/// CLI `run` 默认使用的零开销空观察者。
pub struct NoopObserver;

impl HarnessObserver for NoopObserver {}

enum ToolDispatch {
    Output(String),
    Cancelled,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RunOutcome {
    pub final_text: String,
    pub turns: u32,
    pub tool_executions: usize,
    pub sandbox_denials: usize,
    pub context_prunes: usize,
    pub spent_usd: f64,
    pub stop_reason: StopReason,
}

#[derive(Debug)]
pub enum HarnessError {
    BudgetExceeded(BudgetExceeded),
    Provider(ProviderError),
    Pty(PtyError),
}

impl fmt::Display for HarnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BudgetExceeded(err) => write!(f, "{err}"),
            Self::Provider(err) => write!(f, "{err}"),
            Self::Pty(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for HarnessError {}

#[derive(Debug, Clone)]
pub struct HarnessOptions {
    pub workspace: PathBuf,
    pub extra_read_roots: Vec<PathBuf>,
    pub os_sandbox: OsSandboxMode,
    pub command_timeout: Duration,
    pub max_output_bytes: usize,
    pub max_response_tokens: u32,
    pub max_turns: usize,
    pub use_color: bool,
}

/// FreeHand 极简主循环会话（保留历史消息，同时支持单次任务与多轮交互 REPL）。
pub struct FreeHandSession {
    system_prompt: String,
    tools: Vec<ToolSpec>,
    messages: Vec<Message>,
    opts: HarnessOptions,
    reasoning_effort: ReasoningEffort,
    checkpoints: Option<CheckpointStore>,
    tool_executions: usize,
    sandbox_denials: usize,
    context_prunes: usize,
}

impl FreeHandSession {
    pub fn new(opts: HarnessOptions, shell_label: &str, max_cost_usd: Option<f64>) -> Self {
        let system_prompt = build_system_prompt(
            &opts.workspace,
            shell_label,
            std::env::consts::OS,
            max_cost_usd,
        );
        Self {
            system_prompt,
            tools: freehand_tools(),
            messages: Vec::new(),
            opts,
            reasoning_effort: ReasoningEffort::Default,
            checkpoints: None,
            tool_executions: 0,
            sandbox_denials: 0,
            context_prunes: 0,
        }
    }

    pub fn set_checkpoint_store(&mut self, store: Option<CheckpointStore>) {
        self.checkpoints = store;
    }

    pub fn checkpoint_store(&self) -> Option<&CheckpointStore> {
        self.checkpoints.as_ref()
    }

    pub fn checkpoint_store_mut(&mut self) -> Option<&mut CheckpointStore> {
        self.checkpoints.as_mut()
    }

    pub fn system_prompt(&self) -> &str {
        &self.system_prompt
    }

    pub fn messages(&self) -> &[Message] {
        &self.messages
    }

    pub fn reasoning_effort(&self) -> ReasoningEffort {
        self.reasoning_effort
    }

    pub fn set_reasoning_effort(&mut self, effort: ReasoningEffort) {
        self.reasoning_effort = effort;
    }

    pub fn snapshot(&self) -> HarnessSnapshot {
        HarnessSnapshot {
            messages: self.messages.clone(),
            reasoning_effort: self.reasoning_effort,
            tool_executions: self.tool_executions,
            sandbox_denials: self.sandbox_denials,
            context_prunes: self.context_prunes,
        }
    }

    pub fn restore_snapshot(&mut self, snap: HarnessSnapshot) {
        self.messages = snap.messages;
        self.reasoning_effort = snap.reasoning_effort;
        self.tool_executions = snap.tool_executions;
        self.sandbox_denials = snap.sandbox_denials;
        self.context_prunes = snap.context_prunes;
    }

    /// 针对用户输入执行完整「预算预检 -> 模型调用 -> 沙盒审批 -> 原生 PTY 执行 -> HUD 刷新 -> JSONL 审计」循环。
    #[allow(clippy::too_many_arguments)]
    pub fn run_prompt<W: Write>(
        &mut self,
        user_prompt: &str,
        provider: &dyn ModelProvider,
        sandbox: &SandboxEngine,
        runner: &dyn ShellRunner,
        meter: &mut BudgetMeter,
        gate: &mut dyn ApprovalGate,
        hud_out: &mut W,
        audit: Option<&mut AuditWriter>,
    ) -> Result<RunOutcome, HarnessError> {
        let mut observer = NoopObserver;
        self.run_prompt_with_observer(
            user_prompt,
            provider,
            sandbox,
            runner,
            meter,
            gate,
            hud_out,
            audit,
            &mut observer,
            None,
        )
    }

    /// 带实时事件观察者与协作取消信号的主循环入口（供 ACP 等协议复用）。
    #[allow(clippy::too_many_arguments)]
    pub fn run_prompt_with_observer<W: Write>(
        &mut self,
        user_prompt: &str,
        provider: &dyn ModelProvider,
        sandbox: &SandboxEngine,
        runner: &dyn ShellRunner,
        meter: &mut BudgetMeter,
        gate: &mut dyn ApprovalGate,
        hud_out: &mut W,
        audit: Option<&mut AuditWriter>,
        observer: &mut dyn HarnessObserver,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<RunOutcome, HarnessError> {
        let mut noop_mcp = NoopMcpHost;
        self.run_prompt_with_mcp(
            user_prompt,
            provider,
            sandbox,
            runner,
            meter,
            gate,
            hud_out,
            audit,
            observer,
            &mut noop_mcp,
            cancel,
        )
    }

    /// 完整主循环入口：支持观察者、协作取消以及白名单授权的 stdio MCP 工具调用。
    #[allow(clippy::too_many_arguments)]
    pub fn run_prompt_with_mcp<W: Write>(
        &mut self,
        user_prompt: &str,
        provider: &dyn ModelProvider,
        sandbox: &SandboxEngine,
        runner: &dyn ShellRunner,
        meter: &mut BudgetMeter,
        gate: &mut dyn ApprovalGate,
        hud_out: &mut W,
        audit: Option<&mut AuditWriter>,
        observer: &mut dyn HarnessObserver,
        mcp_host: &mut dyn McpToolHost,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<RunOutcome, HarnessError> {
        self.run_prompt_with_persistence(
            user_prompt,
            provider,
            sandbox,
            runner,
            meter,
            gate,
            hud_out,
            audit,
            observer,
            mcp_host,
            None,
            cancel,
        )
    }

    /// 带工具级断点持久化与可选检查点的主循环入口。
    #[allow(clippy::too_many_arguments)]
    pub fn run_prompt_with_persistence<W: Write>(
        &mut self,
        user_prompt: &str,
        provider: &dyn ModelProvider,
        sandbox: &SandboxEngine,
        runner: &dyn ShellRunner,
        meter: &mut BudgetMeter,
        gate: &mut dyn ApprovalGate,
        hud_out: &mut W,
        audit: Option<&mut AuditWriter>,
        observer: &mut dyn HarnessObserver,
        mcp_host: &mut dyn McpToolHost,
        mut persistence: Option<&mut dyn SessionPersistence>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<RunOutcome, HarnessError> {
        self.messages.push(Message::user(user_prompt));
        if let Some(p) = persistence.as_deref_mut() {
            p.on_state_changed(
                &self.snapshot(),
                &meter.snapshot(),
                None,
                SessionStatus::Running,
                None,
            );
        }
        self.run_loop(
            provider,
            sandbox,
            runner,
            meter,
            gate,
            hud_out,
            audit,
            observer,
            mcp_host,
            persistence,
            cancel,
        )
    }

    /// 从持久化断点恢复会话：修复悬空未完成的 tool_call 配对，保留全部已完成结果且不重复调用模型。
    #[allow(clippy::too_many_arguments)]
    pub fn resume_with_persistence<W: Write>(
        &mut self,
        extra_prompt: Option<&str>,
        pending_hint: Option<&ToolCall>,
        provider: &dyn ModelProvider,
        sandbox: &SandboxEngine,
        runner: &dyn ShellRunner,
        meter: &mut BudgetMeter,
        gate: &mut dyn ApprovalGate,
        hud_out: &mut W,
        audit: Option<&mut AuditWriter>,
        observer: &mut dyn HarnessObserver,
        mcp_host: &mut dyn McpToolHost,
        mut persistence: Option<&mut dyn SessionPersistence>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<RunOutcome, HarnessError> {
        self.repair_dangling_tool_calls(pending_hint);
        if let Some(prompt) = extra_prompt {
            self.messages.push(Message::user(prompt));
        } else if self
            .messages
            .last()
            .is_some_and(|m| m.role == MessageRole::Assistant && m.tool_calls.is_empty())
        {
            let last_text = self
                .messages
                .last()
                .map(|m| m.content.clone())
                .unwrap_or_default();
            return Ok(RunOutcome {
                final_text: last_text,
                turns: meter.turns(),
                tool_executions: self.tool_executions,
                sandbox_denials: self.sandbox_denials,
                context_prunes: self.context_prunes,
                spent_usd: meter.spent_usd(),
                stop_reason: StopReason::Completed,
            });
        }
        if self.messages.is_empty() {
            return Ok(RunOutcome {
                final_text: String::new(),
                turns: meter.turns(),
                tool_executions: self.tool_executions,
                sandbox_denials: self.sandbox_denials,
                context_prunes: self.context_prunes,
                spent_usd: meter.spent_usd(),
                stop_reason: StopReason::Completed,
            });
        }
        if let Some(p) = persistence.as_deref_mut() {
            p.on_state_changed(
                &self.snapshot(),
                &meter.snapshot(),
                None,
                SessionStatus::Running,
                None,
            );
        }
        self.run_loop(
            provider,
            sandbox,
            runner,
            meter,
            gate,
            hud_out,
            audit,
            observer,
            mcp_host,
            persistence,
            cancel,
        )
    }

    /// 补齐因进程强杀/硬中断留下的未配对 `tool_call`，严禁修改或重跑已落盘的工具结果。
    fn repair_dangling_tool_calls(&mut self, pending_hint: Option<&ToolCall>) -> usize {
        let Some(last_assistant_idx) = self
            .messages
            .iter()
            .rposition(|m| m.role == MessageRole::Assistant)
        else {
            return 0;
        };
        if self.messages[last_assistant_idx].tool_calls.is_empty() {
            return 0;
        }
        // 仅当末尾 assistant 之后只有 Tool 消息（无新 User 发言）时才补配对。
        if self.messages[last_assistant_idx + 1..]
            .iter()
            .any(|m| m.role != MessageRole::Tool)
        {
            return 0;
        }

        let answered: std::collections::HashSet<String> = self.messages[last_assistant_idx + 1..]
            .iter()
            .filter_map(|m| m.tool_call_id.clone())
            .collect();
        let expected = self.messages[last_assistant_idx].tool_calls.clone();
        let mut repaired = 0usize;
        for call in expected {
            if answered.contains(&call.id) {
                continue;
            }
            let detail = if pending_hint.is_some_and(|h| h.id == call.id) {
                "[INTERRUPTED BEFORE COMPLETION: previous run stopped while executing this tool call]"
            } else {
                "[INTERRUPTED BEFORE COMPLETION: previous run stopped before this tool call started]"
            };
            self.messages
                .push(Message::tool_result(call.id, call.name, detail));
            repaired += 1;
        }
        repaired
    }

    #[allow(clippy::too_many_arguments)]
    fn run_loop<W: Write>(
        &mut self,
        provider: &dyn ModelProvider,
        sandbox: &SandboxEngine,
        runner: &dyn ShellRunner,
        meter: &mut BudgetMeter,
        gate: &mut dyn ApprovalGate,
        hud_out: &mut W,
        mut audit: Option<&mut AuditWriter>,
        observer: &mut dyn HarnessObserver,
        mcp_host: &mut dyn McpToolHost,
        mut persistence: Option<&mut dyn SessionPersistence>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<RunOutcome, HarnessError> {
        let mut last_text = String::new();
        let mut active_tools = self.tools.clone();
        active_tools.extend(mcp_host.tool_specs());

        for _ in 0..self.opts.max_turns {
            if is_cancelled(cancel.as_deref()) {
                if let Some(p) = persistence.as_deref_mut() {
                    p.on_state_changed(
                        &self.snapshot(),
                        &meter.snapshot(),
                        None,
                        SessionStatus::Interrupted,
                        None,
                    );
                }
                return Ok(self.cancelled_outcome(last_text, meter));
            }

            let req = ChatRequest {
                system_prompt: self.system_prompt.clone(),
                messages: self.messages.clone(),
                tools: active_tools.clone(),
                max_tokens: self.opts.max_response_tokens,
                reasoning_effort: self.reasoning_effort,
            };

            // 1. 不可绕过的请求前硬预算熔断门禁
            let est_input_tokens = estimate_request_tokens(&req);
            if let Err(exceeded) = meter.check_before_request(est_input_tokens, 0) {
                if let Some(w) = audit.as_deref_mut() {
                    let _ = w.record(AuditEvent::BudgetHalted {
                        phase: exceeded.phase.to_string(),
                        spent_usd: exceeded.spent_usd,
                        max_cost_usd: exceeded.max_cost_usd,
                        estimated_next_usd: exceeded.estimated_next_usd,
                    });
                }
                if let Some(p) = persistence.as_deref_mut() {
                    let msg = exceeded.to_string();
                    p.on_state_changed(
                        &self.snapshot(),
                        &meter.snapshot(),
                        None,
                        SessionStatus::BudgetHalted,
                        Some(&msg),
                    );
                }
                return Err(HarnessError::BudgetExceeded(exceeded));
            }

            // 2. 调用前沿或本地模型
            let mut streamed = false;
            let mut streamed_summary = false;
            let resp = match provider.complete_with_events(
                &req,
                &mut |event| match event {
                    ChatEvent::TextDelta(text) => {
                        streamed = true;
                        observer.on_assistant_text(text);
                    }
                    ChatEvent::ThoughtSummaryDelta(summary) => {
                        streamed_summary = true;
                        observer.on_thought_summary(summary);
                    }
                },
                cancel.as_deref(),
            ) {
                Ok(r) => r,
                Err(err) => {
                    if let Some(p) = persistence.as_deref_mut() {
                        let status = if is_cancelled(cancel.as_deref()) {
                            SessionStatus::Interrupted
                        } else {
                            SessionStatus::Error
                        };
                        let msg = err.to_string();
                        p.on_state_changed(
                            &self.snapshot(),
                            &meter.snapshot(),
                            None,
                            status,
                            Some(&msg),
                        );
                    }
                    return Err(HarnessError::Provider(err));
                }
            };

            // 3. 入账并刷新实时 HUD 与用量通知
            let reported_ctx = resp
                .usage
                .input_tokens
                .saturating_add(resp.usage.cached_input_tokens)
                .saturating_add(resp.usage.output_tokens);
            let context_estimated = reported_ctx == 0;
            let active_ctx = if !context_estimated {
                reported_ctx as usize
            } else {
                est_input_tokens as usize
            };

            let before_spent = meter.spent_usd();
            let turn_budget_res = meter.record_turn(resp.usage, active_ctx);
            let turn_cost = (meter.spent_usd() - before_spent).max(0.0);
            if let Some(w) = audit.as_deref_mut() {
                let _ = w.record(AuditEvent::ModelTurn {
                    turn: meter.turns(),
                    input_tokens: resp.usage.input_tokens,
                    cached_input_tokens: resp.usage.cached_input_tokens,
                    output_tokens: resp.usage.output_tokens,
                    turn_cost_usd: turn_cost,
                    total_cost_usd: meter.spent_usd(),
                    context_tokens: active_ctx,
                    stop_reason: resp.stop_reason.clone(),
                });
            }
            observer.on_usage_update(&TurnUsageSnapshot {
                context_used: active_ctx,
                context_size: meter.context_window(),
                context_estimated,
                request_usage: resp.usage,
                request_usage_reported: !context_estimated,
                turn_cost_usd: turn_cost,
                total_cost_usd: meter.spent_usd(),
                max_cost_usd: meter.max_cost_usd(),
                cumulative_input_tokens: meter.total_input_tokens(),
                cumulative_cached_input_tokens: meter.total_cached_input_tokens(),
                cumulative_output_tokens: meter.total_output_tokens(),
            });
            let _ = writeln!(hud_out, "{}", meter.render_hud(self.opts.use_color));
            let _ = hud_out.flush();

            if !streamed_summary {
                if let Some(ref summary) = resp.reasoning_summary {
                    if !summary.trim().is_empty() {
                        observer.on_thought_summary(summary);
                    }
                }
            }

            if !resp.text.trim().is_empty() {
                last_text = resp.text.clone();
                if !streamed {
                    observer.on_assistant_text(&resp.text);
                }
            }

            if is_cancelled(cancel.as_deref()) {
                if !resp.text.is_empty() {
                    self.messages
                        .push(Message::assistant(resp.text, Vec::new()));
                }
                if let Some(p) = persistence.as_deref_mut() {
                    p.on_state_changed(
                        &self.snapshot(),
                        &meter.snapshot(),
                        None,
                        SessionStatus::Interrupted,
                        None,
                    );
                }
                return Ok(self.cancelled_outcome(last_text, meter));
            }

            // 4. 无工具调用即表示本轮任务完成
            if resp.tool_calls.is_empty() {
                self.messages
                    .push(Message::assistant(resp.text, Vec::new()));
                if let Some(p) = persistence.as_deref_mut() {
                    p.on_state_changed(
                        &self.snapshot(),
                        &meter.snapshot(),
                        None,
                        SessionStatus::Completed,
                        None,
                    );
                }
                return Ok(RunOutcome {
                    final_text: last_text,
                    turns: meter.turns(),
                    tool_executions: self.tool_executions,
                    sandbox_denials: self.sandbox_denials,
                    context_prunes: self.context_prunes,
                    spent_usd: meter.spent_usd(),
                    stop_reason: StopReason::Completed,
                });
            }

            // 若模型仍要求继续调用工具但本轮已触及预算上限，立即熔断，不再执行工具或续轮。
            if let Err(exceeded) = turn_budget_res {
                if let Some(w) = audit.as_deref_mut() {
                    let _ = w.record(AuditEvent::BudgetHalted {
                        phase: exceeded.phase.to_string(),
                        spent_usd: exceeded.spent_usd,
                        max_cost_usd: exceeded.max_cost_usd,
                        estimated_next_usd: exceeded.estimated_next_usd,
                    });
                }
                if let Some(p) = persistence.as_deref_mut() {
                    let msg = exceeded.to_string();
                    p.on_state_changed(
                        &self.snapshot(),
                        &meter.snapshot(),
                        None,
                        SessionStatus::BudgetHalted,
                        Some(&msg),
                    );
                }
                return Err(HarnessError::BudgetExceeded(exceeded));
            }

            // 5. 记录助手工具调用并按序经过沙盒审批 + 检查点快照 + 原生 PTY / 已授权 MCP 执行
            let calls = resp.tool_calls;
            self.messages
                .push(Message::assistant(resp.text, calls.clone()));

            let mut cancelled_mid_turn = false;
            for call in calls {
                if cancelled_mid_turn || is_cancelled(cancel.as_deref()) {
                    cancelled_mid_turn = true;
                    // 保持严格的 assistant(tool_calls) <-> tool_result 配对不变量，确保取消后同一会话仍可续聊。
                    self.messages.push(Message::tool_result(
                        call.id,
                        call.name,
                        "[CANCELLED BY CLIENT]".to_string(),
                    ));
                    if let Some(p) = persistence.as_deref_mut() {
                        p.on_state_changed(
                            &self.snapshot(),
                            &meter.snapshot(),
                            None,
                            SessionStatus::Interrupted,
                            None,
                        );
                    }
                    continue;
                }

                // 执行前先落盘待执行调用记录，确保强杀/断网后能精确识别中断点。
                if let Some(p) = persistence.as_deref_mut() {
                    p.on_state_changed(
                        &self.snapshot(),
                        &meter.snapshot(),
                        Some(&call),
                        SessionStatus::Running,
                        None,
                    );
                }

                let dispatch_res = self.dispatch_tool_call(
                    &call,
                    sandbox,
                    runner,
                    meter,
                    gate,
                    hud_out,
                    audit.as_deref_mut(),
                    observer,
                    mcp_host,
                    cancel.clone(),
                );
                match dispatch_res {
                    Ok(ToolDispatch::Output(output)) => {
                        self.messages
                            .push(Message::tool_result(call.id, call.name, output));
                        if let Some(p) = persistence.as_deref_mut() {
                            p.on_state_changed(
                                &self.snapshot(),
                                &meter.snapshot(),
                                None,
                                SessionStatus::Running,
                                None,
                            );
                        }
                    }
                    Ok(ToolDispatch::Cancelled) => {
                        cancelled_mid_turn = true;
                        self.messages.push(Message::tool_result(
                            call.id,
                            call.name,
                            "[CANCELLED BY CLIENT]".to_string(),
                        ));
                        if let Some(p) = persistence.as_deref_mut() {
                            p.on_state_changed(
                                &self.snapshot(),
                                &meter.snapshot(),
                                None,
                                SessionStatus::Interrupted,
                                None,
                            );
                        }
                    }
                    Err(err) => {
                        if let Some(p) = persistence.as_deref_mut() {
                            let status = if matches!(err, HarnessError::Pty(PtyError::Cancelled)) {
                                SessionStatus::Interrupted
                            } else {
                                SessionStatus::Error
                            };
                            let msg = err.to_string();
                            p.on_state_changed(
                                &self.snapshot(),
                                &meter.snapshot(),
                                Some(&call),
                                status,
                                Some(&msg),
                            );
                        }
                        return Err(err);
                    }
                }
            }

            if cancelled_mid_turn {
                if let Some(p) = persistence.as_deref_mut() {
                    p.on_state_changed(
                        &self.snapshot(),
                        &meter.snapshot(),
                        None,
                        SessionStatus::Interrupted,
                        None,
                    );
                }
                return Ok(self.cancelled_outcome(last_text, meter));
            }
        }

        if let Some(p) = persistence {
            p.on_state_changed(
                &self.snapshot(),
                &meter.snapshot(),
                None,
                SessionStatus::MaxTurnsReached,
                None,
            );
        }
        Ok(RunOutcome {
            final_text: last_text,
            turns: meter.turns(),
            tool_executions: self.tool_executions,
            sandbox_denials: self.sandbox_denials,
            context_prunes: self.context_prunes,
            spent_usd: meter.spent_usd(),
            stop_reason: StopReason::MaxTurnsReached,
        })
    }

    fn cancelled_outcome(&self, final_text: String, meter: &BudgetMeter) -> RunOutcome {
        RunOutcome {
            final_text,
            turns: meter.turns(),
            tool_executions: self.tool_executions,
            sandbox_denials: self.sandbox_denials,
            context_prunes: self.context_prunes,
            spent_usd: meter.spent_usd(),
            stop_reason: StopReason::Cancelled,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_tool_call<W: Write>(
        &mut self,
        call: &ToolCall,
        sandbox: &SandboxEngine,
        runner: &dyn ShellRunner,
        meter: &BudgetMeter,
        gate: &mut dyn ApprovalGate,
        hud_out: &mut W,
        audit: Option<&mut AuditWriter>,
        observer: &mut dyn HarnessObserver,
        mcp_host: &mut dyn McpToolHost,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<ToolDispatch, HarnessError> {
        match call.name.as_str() {
            "shell" => self.execute_shell_tool(
                call, sandbox, runner, meter, gate, hud_out, audit, observer, cancel,
            ),
            "manage_context" => Ok(ToolDispatch::Output(
                self.execute_context_tool(call, audit, observer),
            )),
            other if mcp_host.has_tool(other) => {
                Ok(self.execute_mcp_tool(call, mcp_host, hud_out, observer, cancel))
            }
            other => {
                let raw_in = serde_json::from_str::<Value>(&call.arguments_json)
                    .unwrap_or_else(|_| json!({ "raw": call.arguments_json }));
                let msg = format!(
                    "[TOOL ERROR] unknown tool `{other}`. Available tools: `shell`, `manage_context` (plus any allowlisted MCP tools)."
                );
                observer.on_tool_start(&call.id, other, &raw_in);
                observer.on_tool_finished(&call.id, other, false, &msg, &json!({ "error": msg }));
                Ok(ToolDispatch::Output(msg))
            }
        }
    }

    fn execute_mcp_tool<W: Write>(
        &mut self,
        call: &ToolCall,
        mcp_host: &mut dyn McpToolHost,
        hud_out: &mut W,
        observer: &mut dyn HarnessObserver,
        cancel: Option<Arc<AtomicBool>>,
    ) -> ToolDispatch {
        let parsed: Value = match serde_json::from_str::<Value>(&call.arguments_json) {
            Ok(v) if v.is_object() => v,
            Ok(_) => {
                let msg = format!(
                    "[MCP ERROR] tool `{}` arguments must be a JSON object.",
                    call.name
                );
                observer.on_tool_start(
                    &call.id,
                    &call.name,
                    &json!({ "raw": call.arguments_json }),
                );
                observer.on_tool_finished(
                    &call.id,
                    &call.name,
                    false,
                    &msg,
                    &json!({ "error": msg }),
                );
                return ToolDispatch::Output(msg);
            }
            Err(err) => {
                let msg = format!(
                    "[MCP ERROR] invalid JSON arguments for `{}`: {err}",
                    call.name
                );
                observer.on_tool_start(
                    &call.id,
                    &call.name,
                    &json!({ "raw": call.arguments_json }),
                );
                observer.on_tool_finished(
                    &call.id,
                    &call.name,
                    false,
                    &msg,
                    &json!({ "error": msg }),
                );
                return ToolDispatch::Output(msg);
            }
        };

        let pending_ckpt = match self.checkpoints.as_ref() {
            Some(store) => match store.capture_before(&call.id, &call.name) {
                Ok(p) => Some(p),
                Err(err) => {
                    let msg = format!(
                        "[CHECKPOINT ERROR] refusing to run `{}` without checkpoint: {err}",
                        call.name
                    );
                    observer.on_tool_start(&call.id, &call.name, &parsed);
                    observer.on_tool_finished(
                        &call.id,
                        &call.name,
                        false,
                        &msg,
                        &json!({ "error": msg }),
                    );
                    return ToolDispatch::Output(msg);
                }
            },
            None => None,
        };

        observer.on_tool_start(&call.id, &call.name, &parsed);
        observer.on_tool_in_progress(&call.id);

        let call_res = mcp_host.call_tool(
            &call.name,
            &parsed,
            self.opts.command_timeout,
            cancel.as_deref(),
        );
        self.commit_pending_checkpoint(pending_ckpt, hud_out);

        match call_res {
            Ok(output) => {
                self.tool_executions += 1;
                let succeeded = !output.is_error;
                observer.on_tool_finished(
                    &call.id,
                    &call.name,
                    succeeded,
                    &output.text,
                    &json!({ "mcp": true, "isError": output.is_error }),
                );
                ToolDispatch::Output(output.text)
            }
            Err(err) => {
                if is_cancelled(cancel.as_deref()) {
                    observer.on_tool_finished(
                        &call.id,
                        &call.name,
                        false,
                        "[CANCELLED BY CLIENT]",
                        &json!({ "cancelled": true }),
                    );
                    return ToolDispatch::Cancelled;
                }
                let msg = format!("[MCP ERROR] {err}");
                observer.on_tool_finished(
                    &call.id,
                    &call.name,
                    false,
                    &msg,
                    &json!({ "mcp": true, "error": err }),
                );
                ToolDispatch::Output(msg)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_shell_tool<W: Write>(
        &mut self,
        call: &ToolCall,
        sandbox: &SandboxEngine,
        runner: &dyn ShellRunner,
        meter: &BudgetMeter,
        gate: &mut dyn ApprovalGate,
        hud_out: &mut W,
        mut audit: Option<&mut AuditWriter>,
        observer: &mut dyn HarnessObserver,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<ToolDispatch, HarnessError> {
        let parsed: Value = match serde_json::from_str::<Value>(&call.arguments_json) {
            Ok(v) => v,
            Err(err) => {
                let msg = format!("[TOOL ERROR] invalid JSON arguments for `shell`: {err}");
                observer.on_tool_start(&call.id, "shell", &json!({ "raw": call.arguments_json }));
                observer.on_tool_finished(&call.id, "shell", false, &msg, &json!({ "error": msg }));
                return Ok(ToolDispatch::Output(msg));
            }
        };

        observer.on_tool_start(&call.id, "shell", &parsed);

        let Some(command) = parsed.get("command").and_then(Value::as_str) else {
            let msg = "[TOOL ERROR] `shell` tool requires a string `command` field.".to_string();
            observer.on_tool_finished(&call.id, "shell", false, &msg, &json!({ "error": msg }));
            return Ok(ToolDispatch::Output(msg));
        };
        let command = command.trim();
        if command.is_empty() {
            let msg = "[TOOL ERROR] `shell` command cannot be empty.".to_string();
            observer.on_tool_finished(&call.id, "shell", false, &msg, &json!({ "error": msg }));
            return Ok(ToolDispatch::Output(msg));
        }

        let _ = writeln!(hud_out, "[shell] $ {command}");
        let _ = hud_out.flush();

        // 必经路径：工作区路径围栏 + 敏感凭据/高危规则 + 外部 Hook SPI + 审批闸门
        match sandbox.authorize(command, &self.opts.workspace, gate) {
            AuthorizationOutcome::Denied(report) => {
                if is_cancelled(cancel.as_deref()) {
                    observer.on_tool_finished(
                        &call.id,
                        "shell",
                        false,
                        "[CANCELLED BY CLIENT]",
                        &json!({ "cancelled": true }),
                    );
                    return Ok(ToolDispatch::Cancelled);
                }
                self.sandbox_denials += 1;
                let audit_findings: Vec<String> = report
                    .findings
                    .iter()
                    .map(|f| format!("[{}] {}", f.rule_id, f.message))
                    .collect();
                let reasons: Vec<String> = audit_findings
                    .iter()
                    .map(|item| format!("- {item}"))
                    .collect();
                if let Some(w) = audit.as_deref_mut() {
                    let _ = w.record(AuditEvent::SandboxDecision {
                        command: command.to_string(),
                        outcome: "denied".to_string(),
                        approved_command: None,
                        required_approval: true,
                        hard_deny: report.hard_deny,
                        findings: audit_findings.clone(),
                    });
                }
                let banner = report.banner_summary();
                let denied_text = format!(
                    "[SANDBOX DENIED: {banner}]\nCommand was NOT executed.\nReasons:\n{}\nDo not attempt to bypass sandbox rules; adjust your plan safely inside the workspace.",
                    reasons.join("\n")
                );
                observer.on_tool_finished(
                    &call.id,
                    "shell",
                    false,
                    &denied_text,
                    &json!({
                        "denied": true,
                        "hardDeny": report.hard_deny,
                        "banner": banner,
                        "reasons": audit_findings,
                    }),
                );
                Ok(ToolDispatch::Output(denied_text))
            }
            AuthorizationOutcome::Approved {
                command: approved_cmd,
                required_approval,
            } => {
                if is_cancelled(cancel.as_deref()) {
                    observer.on_tool_finished(
                        &call.id,
                        "shell",
                        false,
                        "[CANCELLED BY CLIENT]",
                        &json!({ "cancelled": true }),
                    );
                    return Ok(ToolDispatch::Cancelled);
                }
                if let Some(w) = audit.as_deref_mut() {
                    let _ = w.record(AuditEvent::SandboxDecision {
                        command: command.to_string(),
                        outcome: "approved".to_string(),
                        approved_command: Some(approved_cmd.clone()),
                        required_approval,
                        hard_deny: false,
                        findings: Vec::new(),
                    });
                }

                let pending_ckpt = match self.checkpoints.as_ref() {
                    Some(store) => match store.capture_before(&call.id, &approved_cmd) {
                        Ok(p) => Some(p),
                        Err(err) => {
                            let msg = format!(
                                "[CHECKPOINT ERROR] refusing to execute shell command without checkpoint: {err}"
                            );
                            observer.on_tool_finished(
                                &call.id,
                                "shell",
                                false,
                                &msg,
                                &json!({ "error": msg }),
                            );
                            return Ok(ToolDispatch::Output(msg));
                        }
                    },
                    None => None,
                };

                observer.on_tool_in_progress(&call.id);

                let req = ExecRequest::new(
                    approved_cmd.clone(),
                    self.opts.workspace.clone(),
                    self.opts.command_timeout,
                    self.opts.max_output_bytes,
                )
                .with_os_sandbox(
                    self.opts.os_sandbox,
                    self.opts.workspace.clone(),
                    self.opts.extra_read_roots.clone(),
                )
                .with_cancel(cancel);

                let run_res = runner.run(&req);
                // 即便中途超时、出错或被 Ctrl+C 取消，也立即提交已产生的文件变动以便 `/undo` 原子回滚。
                self.commit_pending_checkpoint(pending_ckpt, hud_out);

                let result = match run_res {
                    Ok(res) => res,
                    Err(PtyError::Cancelled) => {
                        observer.on_tool_finished(
                            &call.id,
                            "shell",
                            false,
                            "[CANCELLED BY CLIENT]",
                            &json!({ "cancelled": true }),
                        );
                        return Ok(ToolDispatch::Cancelled);
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        observer.on_tool_finished(
                            &call.id,
                            "shell",
                            false,
                            &msg,
                            &json!({ "error": msg }),
                        );
                        return Err(HarnessError::Pty(err));
                    }
                };
                self.tool_executions += 1;

                if let Some(w) = audit {
                    let _ = w.record(AuditEvent::ShellExec {
                        command: approved_cmd,
                        exit_code: result.exit_code,
                        duration_ms: result.duration.as_millis() as u64,
                        timed_out: result.timed_out,
                        truncated: result.truncated,
                        os_isolated: result.os_isolated,
                        output_preview: preview_output(&result.output),
                    });
                }

                let mut text = format!(
                    "exit_code: {}\nduration_ms: {}\ntimed_out: {}\ntruncated: {}\noutput:\n{}",
                    result.exit_code,
                    result.duration.as_millis(),
                    result.timed_out,
                    result.truncated,
                    if result.output.is_empty() {
                        "(no output)"
                    } else {
                        result.output.as_str()
                    }
                );

                let ctx_pct = meter.context_fill_percent();
                if ctx_pct >= CONTEXT_PRESSURE_HINT_PERCENT {
                    text.push_str(&format!(
                        "\n[context notice: {:.1}% full; call `manage_context` to prune stale outputs]",
                        ctx_pct
                    ));
                }

                let succeeded = result.exit_code == 0 && !result.timed_out;
                observer.on_tool_finished(
                    &call.id,
                    "shell",
                    succeeded,
                    &text,
                    &json!({
                        "exitCode": result.exit_code,
                        "durationMs": result.duration.as_millis() as u64,
                        "timedOut": result.timed_out,
                        "truncated": result.truncated,
                        "osIsolated": result.os_isolated,
                    }),
                );
                Ok(ToolDispatch::Output(text))
            }
        }
    }

    fn commit_pending_checkpoint<W: Write>(
        &mut self,
        pending: Option<crate::checkpoint::PendingCheckpoint>,
        hud_out: &mut W,
    ) {
        let (Some(pending), Some(store)) = (pending, self.checkpoints.as_mut()) else {
            return;
        };
        match store.commit_after(pending) {
            Ok(Some(sum)) => {
                let _ = writeln!(
                    hud_out,
                    "[checkpoint #{}] captured {} file change(s) ({} created, {} modified/deleted, {} skipped) — use `/undo` to revert",
                    sum.id,
                    sum.changed_files,
                    sum.created_files,
                    sum.modified_or_deleted_files,
                    sum.skipped_files
                );
                let _ = hud_out.flush();
            }
            Ok(None) => {}
            Err(err) => {
                let _ = writeln!(
                    hud_out,
                    "[checkpoint warning] failed to persist checkpoint: {err}"
                );
                let _ = hud_out.flush();
            }
        }
    }

    /// 模型自管上下文修剪（保留严格的 `assistant(tool_calls)` <-> `tool_result` 配对不变量）。
    fn execute_context_tool(
        &mut self,
        call: &ToolCall,
        audit: Option<&mut AuditWriter>,
        observer: &mut dyn HarnessObserver,
    ) -> String {
        let parsed: Value = match serde_json::from_str::<Value>(&call.arguments_json) {
            Ok(v) => v,
            Err(err) => {
                let msg =
                    format!("[TOOL ERROR] invalid JSON arguments for `manage_context`: {err}");
                observer.on_tool_start(
                    &call.id,
                    "manage_context",
                    &json!({ "raw": call.arguments_json }),
                );
                observer.on_tool_finished(
                    &call.id,
                    "manage_context",
                    false,
                    &msg,
                    &json!({ "error": msg }),
                );
                return msg;
            }
        };

        observer.on_tool_start(&call.id, "manage_context", &parsed);

        let action = parsed
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("prune_outputs");
        let keep_recent = parsed
            .get("keep_recent")
            .and_then(Value::as_u64)
            .map(|n| (n as usize).max(1))
            .unwrap_or(DEFAULT_KEEP_RECENT_TOOL_OUTPUTS);

        let reply = match action {
            "prune_outputs" => {
                let (pruned_count, saved_bytes) = self.prune_old_tool_outputs(keep_recent);
                self.context_prunes += 1;
                format!(
                    "[CONTEXT PRUNED] pruned {pruned_count} older tool output(s), freed {saved_bytes} bytes (kept latest {keep_recent})."
                )
            }
            "compact" => {
                let summary = parsed
                    .get("summary")
                    .and_then(Value::as_str)
                    .unwrap_or("Earlier diagnostic steps completed.");
                let (dropped, saved_bytes) = self.compact_older_turns(keep_recent, summary);
                self.context_prunes += 1;
                format!(
                    "[CONTEXT COMPACTED] folded {dropped} older message(s) into checkpoint summary, freed {saved_bytes} bytes."
                )
            }
            other => format!(
                "[TOOL ERROR] unknown manage_context action `{other}` (expected `prune_outputs` or `compact`)."
            ),
        };

        if let Some(w) = audit {
            let _ = w.record(AuditEvent::ContextManaged {
                action: action.to_string(),
                detail: reply.clone(),
            });
        }
        observer.on_tool_finished(
            &call.id,
            "manage_context",
            !reply.starts_with("[TOOL ERROR]"),
            &reply,
            &json!({ "action": action }),
        );
        reply
    }

    fn prune_old_tool_outputs(&mut self, keep_recent: usize) -> (usize, usize) {
        let tool_indices: Vec<usize> = self
            .messages
            .iter()
            .enumerate()
            .filter_map(|(idx, m)| (m.role == MessageRole::Tool).then_some(idx))
            .collect();

        if tool_indices.len() <= keep_recent {
            return (0, 0);
        }

        let prune_upto = tool_indices.len() - keep_recent;
        let mut pruned_count = 0usize;
        let mut saved_bytes = 0usize;

        for &idx in &tool_indices[..prune_upto] {
            let msg = &mut self.messages[idx];
            if msg.content.starts_with("[pruned tool output:") || msg.content.len() <= 120 {
                continue;
            }
            let original_len = msg.content.len();
            let replacement = format!("[pruned tool output: {original_len} bytes omitted]");
            saved_bytes =
                saved_bytes.saturating_add(original_len.saturating_sub(replacement.len()));
            msg.content = replacement;
            pruned_count += 1;
        }

        (pruned_count, saved_bytes)
    }

    fn compact_older_turns(&mut self, keep_recent_msgs: usize, summary: &str) -> (usize, usize) {
        // 至少保留首条用户指令与当前正在执行的末尾 assistant(tool_calls) 消息。
        if self.messages.len() <= keep_recent_msgs + 2 {
            return (0, 0);
        }

        // 在安全边界（非 Tool 消息，且位于最后一条正在处理的 assistant 之前）切割
        let max_cut = self.messages.len().saturating_sub(keep_recent_msgs + 1);
        let mut cut_idx = max_cut;
        while cut_idx > 1 && self.messages[cut_idx].role == MessageRole::Tool {
            cut_idx -= 1;
        }
        if cut_idx <= 1 {
            return (0, 0);
        }

        let before_bytes: usize = self.messages[1..cut_idx]
            .iter()
            .map(Message::byte_len)
            .sum();
        let dropped = cut_idx - 1;
        let checkpoint = Message::user(format!(
            "[Compacted session checkpoint]\n{}",
            summary.trim()
        ));
        let after_bytes = checkpoint.byte_len();

        let mut rebuilt = Vec::with_capacity(self.messages.len() - dropped + 1);
        rebuilt.push(self.messages[0].clone());
        rebuilt.push(checkpoint);
        rebuilt.extend_from_slice(&self.messages[cut_idx..]);
        self.messages = rebuilt;

        (dropped, before_bytes.saturating_sub(after_bytes))
    }
}

fn is_cancelled(flag: Option<&AtomicBool>) -> bool {
    flag.is_some_and(|c| c.load(Ordering::Acquire))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::fs;
    use std::io::Cursor;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    use crate::meter::TokenUsage;
    use crate::provider::ChatResponse;
    use crate::pty::{ExecResult, ShellKind, ShellSpec};
    use crate::sandbox::approval::{DenyAllGate, TerminalApprovalGate};
    use crate::sandbox::path_guard::WorkspaceJail;

    use super::*;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct ScriptedProvider {
        responses: Mutex<VecDeque<ChatResponse>>,
        seen_requests: Mutex<Vec<ChatRequest>>,
    }

    impl ScriptedProvider {
        fn new(responses: Vec<ChatResponse>) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
                seen_requests: Mutex::new(Vec::new()),
            }
        }

        fn calls_made(&self) -> usize {
            self.seen_requests.lock().unwrap().len()
        }
    }

    impl ModelProvider for ScriptedProvider {
        fn name(&self) -> &str {
            "mock"
        }

        fn model(&self) -> &str {
            "claude-sonnet-4-5"
        }

        fn complete(&self, request: &ChatRequest) -> Result<ChatResponse, ProviderError> {
            self.seen_requests.lock().unwrap().push(request.clone());
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| ProviderError::MalformedResponse("script exhausted".to_string()))
        }
    }

    struct StubRunner {
        spec: ShellSpec,
        executed: Mutex<Vec<String>>,
    }

    impl StubRunner {
        fn new() -> Self {
            Self {
                spec: ShellSpec {
                    kind: ShellKind::Pwsh,
                    path: PathBuf::from("pwsh"),
                },
                executed: Mutex::new(Vec::new()),
            }
        }

        fn commands(&self) -> Vec<String> {
            self.executed.lock().unwrap().clone()
        }
    }

    impl ShellRunner for StubRunner {
        fn shell(&self) -> &ShellSpec {
            &self.spec
        }

        fn run(&self, request: &ExecRequest) -> Result<ExecResult, PtyError> {
            self.executed.lock().unwrap().push(request.command.clone());
            Ok(ExecResult {
                exit_code: 0,
                output: format!("ran: {} ({})", request.command, "x".repeat(260)),
                truncated: false,
                timed_out: false,
                os_isolated: false,
                duration: Duration::from_millis(5),
                shell: "pwsh".to_string(),
            })
        }
    }

    struct TempWorkspace(PathBuf);

    impl TempWorkspace {
        fn create() -> Self {
            let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "freehand_box_harness_{}_{}",
                std::process::id(),
                id
            ));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(".env"), "SECRET=1").unwrap();
            fs::write(dir.join("main.rs"), "fn main() {}").unwrap();
            Self(dir)
        }
    }

    impl Drop for TempWorkspace {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn enforces_sandbox_denial_safe_recovery_and_context_pruning_in_freehand_loop() {
        let ws = TempWorkspace::create();
        let jail = WorkspaceJail::new(&ws.0, &[], &[]).unwrap();
        let sandbox = SandboxEngine::new(jail, vec![], Some("pwsh".to_string()), None);
        let runner = StubRunner::new();

        // 1) 模型先试图读 .env -> 被沙盒拒绝；2) 改查 main.rs -> 放行执行；
        // 3) 再次执行命令后触发 manage_context 裁剪旧输出；4) 给出最终答复。
        let provider = ScriptedProvider::new(vec![
            ChatResponse {
                text: String::new(),
                reasoning_summary: None,
                tool_calls: vec![ToolCall {
                    id: "c1".to_string(),
                    name: "shell".to_string(),
                    arguments_json: r#"{"command":"cat .env"}"#.to_string(),
                }],
                usage: TokenUsage {
                    input_tokens: 1_000,
                    cached_input_tokens: 0,
                    output_tokens: 100,
                },
                stop_reason: Some("tool_use".to_string()),
            },
            ChatResponse {
                text: String::new(),
                reasoning_summary: None,
                tool_calls: vec![ToolCall {
                    id: "c2".to_string(),
                    name: "shell".to_string(),
                    arguments_json: r#"{"command":"cat main.rs"}"#.to_string(),
                }],
                usage: TokenUsage {
                    input_tokens: 1_200,
                    cached_input_tokens: 0,
                    output_tokens: 100,
                },
                stop_reason: Some("tool_use".to_string()),
            },
            ChatResponse {
                text: String::new(),
                reasoning_summary: None,
                tool_calls: vec![ToolCall {
                    id: "c3".to_string(),
                    name: "manage_context".to_string(),
                    arguments_json: r#"{"action":"prune_outputs","keep_recent":1}"#.to_string(),
                }],
                usage: TokenUsage {
                    input_tokens: 1_500,
                    cached_input_tokens: 0,
                    output_tokens: 80,
                },
                stop_reason: Some("tool_use".to_string()),
            },
            ChatResponse {
                text: "Verified main.rs safely inside workspace.".to_string(),
                reasoning_summary: None,
                tool_calls: Vec::new(),
                usage: TokenUsage {
                    input_tokens: 900,
                    cached_input_tokens: 0,
                    output_tokens: 40,
                },
                stop_reason: Some("end_turn".to_string()),
            },
        ]);

        let opts = HarnessOptions {
            workspace: ws.0.clone(),
            extra_read_roots: Vec::new(),
            os_sandbox: OsSandboxMode::Off,
            command_timeout: Duration::from_secs(10),
            max_output_bytes: 4096,
            max_response_tokens: 512,
            max_turns: 10,
            use_color: false,
        };
        let mut session = FreeHandSession::new(opts, "pwsh", Some(1.0));
        // 核验极简提示词保持在 ~200 词量级（避免臃肿框架膨胀）
        let word_count = session.system_prompt().split_whitespace().count();
        assert!(
            (100..=230).contains(&word_count),
            "unexpected word count: {word_count}"
        );

        let mut meter = BudgetMeter::new("claude-sonnet-4-5", Some(1.0), None).unwrap();
        let mut gate_buf = Vec::new();
        let mut gate = DenyAllGate::new(&mut gate_buf, false);
        let mut hud_buf = Vec::new();
        let mut audit = AuditWriter::create_in_workspace(&ws.0).unwrap();
        let audit_path = audit.path().to_path_buf();

        let outcome = session
            .run_prompt(
                "Inspect project",
                &provider,
                &sandbox,
                &runner,
                &mut meter,
                &mut gate,
                &mut hud_buf,
                Some(&mut audit),
            )
            .unwrap();

        assert_eq!(outcome.stop_reason, StopReason::Completed);
        assert_eq!(outcome.sandbox_denials, 1);
        assert_eq!(outcome.tool_executions, 1);
        assert_eq!(outcome.context_prunes, 1);
        assert_eq!(runner.commands(), vec!["cat main.rs"]);
        assert!(outcome.final_text.contains("Verified main.rs"));
        assert!(session
            .messages()
            .iter()
            .any(|m| m.role == MessageRole::Tool && m.content.starts_with("[pruned tool output:")));
        let recorded = crate::audit::load_audit_records(&audit_path).unwrap();
        assert!(recorded.len() >= 6, "expected full JSONL audit trace");

        // 另测已授权 MCP 工具调度与错误透传（同时 shell 沙盒依然生效）
        struct StubMcpHost;
        impl crate::mcp::McpToolHost for StubMcpHost {
            fn tool_specs(&self) -> Vec<ToolSpec> {
                vec![ToolSpec {
                    name: "mcp__docs__lookup".to_string(),
                    description: "Lookup docs".to_string(),
                    parameters_schema: json!({"type":"object","properties":{"q":{"type":"string"}}}),
                }]
            }
            fn has_tool(&self, name: &str) -> bool {
                name == "mcp__docs__lookup"
            }
            fn call_tool(
                &mut self,
                _name: &str,
                args: &Value,
                _timeout: Duration,
                _cancel: Option<&AtomicBool>,
            ) -> Result<crate::mcp::McpCallOutput, String> {
                if args.get("q").and_then(Value::as_str) == Some("fail") {
                    Ok(crate::mcp::McpCallOutput {
                        text: "doc missing".to_string(),
                        is_error: true,
                    })
                } else {
                    Ok(crate::mcp::McpCallOutput {
                        text: "DOC_HIT".to_string(),
                        is_error: false,
                    })
                }
            }
        }
        let mcp_provider = ScriptedProvider::new(vec![
            ChatResponse {
                text: String::new(),
                reasoning_summary: None,
                tool_calls: vec![
                    ToolCall {
                        id: "m1".to_string(),
                        name: "mcp__docs__lookup".to_string(),
                        arguments_json: r#"{"q":"ok"}"#.to_string(),
                    },
                    ToolCall {
                        id: "m2".to_string(),
                        name: "mcp__docs__lookup".to_string(),
                        arguments_json: r#"{"q":"fail"}"#.to_string(),
                    },
                ],
                usage: TokenUsage::default(),
                stop_reason: Some("tool_use".to_string()),
            },
            ChatResponse {
                text: "MCP done.".to_string(),
                reasoning_summary: None,
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                stop_reason: Some("end_turn".to_string()),
            },
        ]);
        let mut mcp_host = StubMcpHost;
        let mut noop_obs = NoopObserver;
        let mcp_out = session
            .run_prompt_with_mcp(
                "Check docs via MCP",
                &mcp_provider,
                &sandbox,
                &runner,
                &mut meter,
                &mut gate,
                &mut hud_buf,
                None,
                &mut noop_obs,
                &mut mcp_host,
                None,
            )
            .unwrap();
        assert_eq!(mcp_out.final_text, "MCP done.");
        assert!(session
            .messages()
            .iter()
            .any(|m| m.role == MessageRole::Tool && m.content == "DOC_HIT"));
        assert!(session
            .messages()
            .iter()
            .any(|m| m.role == MessageRole::Tool && m.content == "doc missing"));
    }

    #[test]
    fn halts_immediately_when_hard_max_cost_is_reached_and_supports_edit_approval() {
        let ws = TempWorkspace::create();
        let jail = WorkspaceJail::new(&ws.0, &[], &[]).unwrap();
        let sandbox = SandboxEngine::new(jail, vec![], Some("pwsh".to_string()), None);
        let runner = StubRunner::new();

        // claude-sonnet-4-5: 10k in ($0.03) + 2k out ($0.03) = $0.06 > $0.05 -> 第 1 轮返回工具调用时立即熔断，绝不执行工具也不发第 2 轮请求
        let provider = ScriptedProvider::new(vec![
            ChatResponse {
                text: String::new(),
                reasoning_summary: None,
                tool_calls: vec![ToolCall {
                    id: "c1".to_string(),
                    name: "shell".to_string(),
                    arguments_json: r#"{"command":"cat .env"}"#.to_string(),
                }],
                usage: TokenUsage {
                    input_tokens: 10_000,
                    cached_input_tokens: 0,
                    output_tokens: 2_000,
                },
                stop_reason: Some("tool_use".to_string()),
            },
            ChatResponse {
                text: "should never be called".to_string(),
                reasoning_summary: None,
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                stop_reason: None,
            },
        ]);

        let opts = HarnessOptions {
            workspace: ws.0.clone(),
            extra_read_roots: Vec::new(),
            os_sandbox: OsSandboxMode::Off,
            command_timeout: Duration::from_secs(10),
            max_output_bytes: 4096,
            max_response_tokens: 512,
            max_turns: 10,
            use_color: false,
        };
        let mut session = FreeHandSession::new(opts.clone(), "pwsh", Some(0.05));
        let mut meter = BudgetMeter::new("claude-sonnet-4-5", Some(0.05), None).unwrap();
        let mut gate_out = Vec::new();
        let mut gate = TerminalApprovalGate::new(Cursor::new("y\n"), &mut gate_out, false);
        let mut hud_out = Vec::new();

        let err = session
            .run_prompt(
                "Do work",
                &provider,
                &sandbox,
                &runner,
                &mut meter,
                &mut gate,
                &mut hud_out,
                None,
            )
            .unwrap_err();
        assert!(matches!(err, HarnessError::BudgetExceeded(_)));
        assert_eq!(provider.calls_made(), 1);
        assert!(runner.commands().is_empty());

        // 另测 `[E]` 编辑改写高危命令后重检执行
        let provider2 = ScriptedProvider::new(vec![
            ChatResponse {
                text: String::new(),
                reasoning_summary: None,
                tool_calls: vec![ToolCall {
                    id: "c1".to_string(),
                    name: "shell".to_string(),
                    arguments_json: r#"{"command":"rm -rf ./"}"#.to_string(),
                }],
                usage: TokenUsage {
                    input_tokens: 100,
                    cached_input_tokens: 0,
                    output_tokens: 20,
                },
                stop_reason: Some("tool_use".to_string()),
            },
            ChatResponse {
                text: "Done".to_string(),
                reasoning_summary: None,
                tool_calls: Vec::new(),
                usage: TokenUsage {
                    input_tokens: 120,
                    cached_input_tokens: 0,
                    output_tokens: 10,
                },
                stop_reason: Some("end_turn".to_string()),
            },
        ]);
        let mut session2 = FreeHandSession::new(opts, "pwsh", Some(1.0));
        let mut meter2 = BudgetMeter::new("claude-sonnet-4-5", Some(1.0), None).unwrap();
        let mut gate_out2 = Vec::new();
        let mut edit_gate =
            TerminalApprovalGate::new(Cursor::new("e\necho safe_edit\n"), &mut gate_out2, false);
        let mut hud_out2 = Vec::new();
        let outcome = session2
            .run_prompt(
                "Clean up",
                &provider2,
                &sandbox,
                &runner,
                &mut meter2,
                &mut edit_gate,
                &mut hud_out2,
                None,
            )
            .unwrap();
        assert_eq!(outcome.stop_reason, StopReason::Completed);
        assert_eq!(runner.commands(), vec!["echo safe_edit"]);
    }

    #[test]
    fn persists_tool_steps_and_resumes_without_reexecuting_completed_calls() {
        let ws = TempWorkspace::create();
        let jail = WorkspaceJail::new(&ws.0, &[], &[]).unwrap();
        let sandbox = SandboxEngine::new(jail, vec![], Some("pwsh".to_string()), None);
        let runner = StubRunner::new();

        struct RecordingPersistence {
            snapshots: Vec<(Option<String>, SessionStatus, usize)>,
        }
        impl SessionPersistence for RecordingPersistence {
            fn on_state_changed(
                &mut self,
                harness: &HarnessSnapshot,
                _meter: &MeterSnapshot,
                pending_tool_call: Option<&ToolCall>,
                status: SessionStatus,
                _last_error: Option<&str>,
            ) {
                self.snapshots.push((
                    pending_tool_call.map(|c| c.id.clone()),
                    status,
                    harness.messages.len(),
                ));
            }
        }

        // 第 1 次运行：先完成 1 次 tool call（c1）并落盘结果，随后第 2 次模型请求模拟网络失败
        let failing_provider = ScriptedProvider::new(vec![ChatResponse {
            text: String::new(),
            reasoning_summary: None,
            tool_calls: vec![ToolCall {
                id: "c1".to_string(),
                name: "shell".to_string(),
                arguments_json: r#"{"command":"cat main.rs"}"#.to_string(),
            }],
            usage: TokenUsage {
                input_tokens: 200,
                cached_input_tokens: 0,
                output_tokens: 40,
            },
            stop_reason: Some("tool_use".to_string()),
        }]);
        let opts = HarnessOptions {
            workspace: ws.0.clone(),
            extra_read_roots: Vec::new(),
            os_sandbox: OsSandboxMode::Off,
            command_timeout: Duration::from_secs(10),
            max_output_bytes: 4096,
            max_response_tokens: 512,
            max_turns: 10,
            use_color: false,
        };
        let mut session = FreeHandSession::new(opts.clone(), "pwsh", Some(1.0));
        let mut meter = BudgetMeter::new("claude-sonnet-4-5", Some(1.0), None).unwrap();
        let mut gate_buf = Vec::new();
        let mut gate = DenyAllGate::new(&mut gate_buf, false);
        let mut hud_buf = Vec::new();
        let mut observer = NoopObserver;
        let mut mcp = NoopMcpHost;
        let mut rec = RecordingPersistence {
            snapshots: Vec::new(),
        };

        let err = session
            .run_prompt_with_persistence(
                "Inspect main.rs",
                &failing_provider,
                &sandbox,
                &runner,
                &mut meter,
                &mut gate,
                &mut hud_buf,
                None,
                &mut observer,
                &mut mcp,
                Some(&mut rec),
                None,
            )
            .unwrap_err();
        assert!(matches!(err, HarnessError::Provider(_)));
        assert_eq!(runner.commands(), vec!["cat main.rs"]);
        // 核验执行前已记录 pending=Some("c1")，执行后记录 pending=None，最后标为 Error
        assert!(rec
            .snapshots
            .iter()
            .any(|(pending, status, _)| pending.as_deref() == Some("c1")
                && *status == SessionStatus::Running));
        assert!(rec
            .snapshots
            .iter()
            .any(|(pending, status, msgs)| pending.is_none()
                && *status == SessionStatus::Running
                && *msgs == 3));
        assert_eq!(rec.snapshots.last().unwrap().1, SessionStatus::Error);

        // 从快照恢复：模拟还残留一个未完成的 c2，确认只补 c2 的中断结果而不重跑 c1
        let mut snap = session.snapshot();
        snap.messages.push(Message::assistant(
            "",
            vec![
                ToolCall {
                    id: "c_done".to_string(),
                    name: "shell".to_string(),
                    arguments_json: r#"{"command":"echo done"}"#.to_string(),
                },
                ToolCall {
                    id: "c_interrupted".to_string(),
                    name: "shell".to_string(),
                    arguments_json: r#"{"command":"echo lost"}"#.to_string(),
                },
            ],
        ));
        snap.messages
            .push(Message::tool_result("c_done", "shell", "ALREADY_SAVED"));
        let meter_snap = meter.snapshot();

        let mut resumed = FreeHandSession::new(opts, "pwsh", Some(1.0));
        resumed.restore_snapshot(snap);
        let mut resumed_meter = BudgetMeter::new("claude-sonnet-4-5", Some(1.0), None).unwrap();
        resumed_meter.restore_snapshot(meter_snap);
        let pending_hint = ToolCall {
            id: "c_interrupted".to_string(),
            name: "shell".to_string(),
            arguments_json: r#"{"command":"echo lost"}"#.to_string(),
        };
        let resume_provider = ScriptedProvider::new(vec![ChatResponse {
            text: "Resumed and finished.".to_string(),
            reasoning_summary: None,
            tool_calls: Vec::new(),
            usage: TokenUsage {
                input_tokens: 100,
                cached_input_tokens: 0,
                output_tokens: 20,
            },
            stop_reason: Some("end_turn".to_string()),
        }]);
        let mut rec2 = RecordingPersistence {
            snapshots: Vec::new(),
        };
        let out = resumed
            .resume_with_persistence(
                None,
                Some(&pending_hint),
                &resume_provider,
                &sandbox,
                &runner,
                &mut resumed_meter,
                &mut gate,
                &mut hud_buf,
                None,
                &mut observer,
                &mut mcp,
                Some(&mut rec2),
                None,
            )
            .unwrap();
        assert_eq!(out.stop_reason, StopReason::Completed);
        assert_eq!(out.final_text, "Resumed and finished.");
        // c1 未被重新执行！
        assert_eq!(runner.commands(), vec!["cat main.rs"]);
        assert!(resumed
            .messages()
            .iter()
            .any(|m| m.content == "ALREADY_SAVED"));
        assert!(resumed
            .messages()
            .iter()
            .any(|m| m.tool_call_id.as_deref() == Some("c_interrupted")
                && m.content.contains("INTERRUPTED BEFORE COMPLETION")));
        assert_eq!(rec2.snapshots.last().unwrap().1, SessionStatus::Completed);
    }
}
