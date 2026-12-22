//! Agent Client Protocol (ACP v1) over stdio 智能体端运行时。
//!
//! 严格遵守 ACP v1 规范：
//! - `stdin`/`stdout` 使用按行分隔（`\n`）的紧凑 UTF-8 JSON-RPC 2.0 消息；
//! - `stdout` 严禁输出任何非 ACP 协议内容，所有 HUD 与诊断日志均写往 `stderr`；
//! - 独立读线程实时消费 `stdin`，确保运行中的 `session/prompt` 能被并发 `session/cancel`
//!   或 `session/request_permission` 客户端响应及时唤醒而不死锁；
//! - 完整复用 `SandboxEngine`、`WorkspaceJail`（含 `extra_read_roots`）、`BudgetMeter`
//!   与 `AuditWriter`，支持无人值守（`--non-interactive`）与交互式权限请求双模式。

use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;

use serde_json::{json, Value};

use crate::audit::{AuditEvent, AuditWriter};
use crate::config::{ApprovalMode, ConfigOverrides, RuntimeConfig};
use crate::harness::{FreeHandSession, HarnessError, HarnessObserver, HarnessOptions, StopReason};
use crate::hook::build_hook;
use crate::meter::BudgetMeter;
use crate::provider::{HttpProvider, ModelProvider, ProviderError};
use crate::pty::{NativePtyRunner, PtyError, ShellRunner};
use crate::sandbox::approval::{ApprovalDecision, ApprovalGate, RiskReport};
use crate::sandbox::path_guard::WorkspaceJail;
use crate::sandbox::SandboxEngine;

pub const ACP_PROTOCOL_VERSION: u16 = 1;

const ERR_PARSE_ERROR: i32 = -32700;
const ERR_INVALID_REQUEST: i32 = -32600;
const ERR_METHOD_NOT_FOUND: i32 = -32601;
const ERR_INVALID_PARAMS: i32 = -32602;
const ERR_INTERNAL_ERROR: i32 = -32603;
const ERR_AUTH_REQUIRED: i32 = -32000;
const ERR_RESOURCE_NOT_FOUND: i32 = -32002;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// 构造模型与 Shell 执行器的依赖注入点（生产默认直连 `HttpProvider` + `NativePtyRunner`，测试可无网注入替身）。
pub trait AcpRuntimeFactory: Send + Sync {
    fn create_runner(&self, cfg: &RuntimeConfig) -> Result<Box<dyn ShellRunner>, String>;
    fn create_provider(&self, cfg: &RuntimeConfig)
        -> Result<Box<dyn ModelProvider>, ProviderError>;
}

/// 生产环境默认工厂：原生 ConPTY/PTY + `ureq`/`rustls` HTTP 模型客户端。
pub struct DefaultAcpRuntimeFactory;

impl AcpRuntimeFactory for DefaultAcpRuntimeFactory {
    fn create_runner(&self, cfg: &RuntimeConfig) -> Result<Box<dyn ShellRunner>, String> {
        let runner = NativePtyRunner::auto(cfg.shell.as_deref()).map_err(|err| err.to_string())?;
        Ok(Box::new(runner))
    }

    fn create_provider(
        &self,
        cfg: &RuntimeConfig,
    ) -> Result<Box<dyn ModelProvider>, ProviderError> {
        let provider = HttpProvider::from_config(cfg)?;
        Ok(Box::new(provider))
    }
}

struct StreamingAcpRuntimeFactory;

impl AcpRuntimeFactory for StreamingAcpRuntimeFactory {
    fn create_runner(&self, cfg: &RuntimeConfig) -> Result<Box<dyn ShellRunner>, String> {
        DefaultAcpRuntimeFactory.create_runner(cfg)
    }

    fn create_provider(
        &self,
        cfg: &RuntimeConfig,
    ) -> Result<Box<dyn ModelProvider>, ProviderError> {
        Ok(Box::new(
            HttpProvider::from_config(cfg)?.with_streaming(cfg),
        ))
    }
}

/// 运行生产 stdio ACP 智能体主循环（`stdout` 独占输出 ACP JSON-RPC，诊断输出走 `stderr`）。
pub fn run_stdio_server(base_overrides: ConfigOverrides) -> Result<(), String> {
    run_stdio_server_with_streaming(base_overrides, false)
}

/// `acp --stream` 仅为兼容 Chat Completions 的端点启用 SSE。
pub fn run_stdio_server_with_streaming(
    base_overrides: ConfigOverrides,
    stream: bool,
) -> Result<(), String> {
    let factory: Arc<dyn AcpRuntimeFactory> = if stream {
        Arc::new(StreamingAcpRuntimeFactory)
    } else {
        Arc::new(DefaultAcpRuntimeFactory)
    };
    serve_stream(
        io::stdin(),
        io::stdout(),
        io::stderr(),
        base_overrides,
        factory,
    )
}

#[derive(Debug)]
enum IncomingItem {
    Request {
        id: Value,
        method: String,
        params: Value,
        prompt_seq: Option<u64>,
    },
    ParseError(String),
    InvalidRequest {
        id: Value,
        detail: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PermissionReply {
    AllowOnce,
    Deny,
    Cancelled,
}

struct PendingPermission {
    session_id: String,
    tx: mpsc::Sender<PermissionReply>,
}

/// 读线程与调度线程共享的取消与权限回调状态（零轮询、无竞态）。
struct SessionControl {
    latest_prompt_seq: AtomicU64,
    cancelled_upto_seq: AtomicU64,
    active_cancel: Arc<AtomicBool>,
}

impl SessionControl {
    fn new() -> Self {
        Self {
            latest_prompt_seq: AtomicU64::new(0),
            cancelled_upto_seq: AtomicU64::new(0),
            active_cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    fn next_prompt_seq(&self) -> u64 {
        self.latest_prompt_seq.fetch_add(1, Ordering::AcqRel) + 1
    }

    fn mark_cancelled(&self) {
        let latest = self.latest_prompt_seq.load(Ordering::Acquire);
        self.cancelled_upto_seq.fetch_max(latest, Ordering::AcqRel);
        self.active_cancel.store(true, Ordering::Release);
    }

    fn is_seq_cancelled(&self, seq: u64) -> bool {
        self.cancelled_upto_seq.load(Ordering::Acquire) >= seq
    }
}

struct SharedBridge {
    sessions: Mutex<HashMap<String, Arc<SessionControl>>>,
    pending_permissions: Mutex<HashMap<u64, PendingPermission>>,
    next_outbound_id: AtomicU64,
}

impl SharedBridge {
    fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            pending_permissions: Mutex::new(HashMap::new()),
            next_outbound_id: AtomicU64::new(1),
        }
    }

    fn register_session(&self, session_id: &str) -> Arc<SessionControl> {
        let ctrl = Arc::new(SessionControl::new());
        if let Ok(mut map) = self.sessions.lock() {
            map.insert(session_id.to_string(), Arc::clone(&ctrl));
        }
        ctrl
    }

    fn allocate_prompt_seq(&self, session_id: &str) -> Option<u64> {
        let map = self.sessions.lock().ok()?;
        map.get(session_id).map(|ctrl| ctrl.next_prompt_seq())
    }

    fn cancel_session(&self, session_id: &str) {
        if let Ok(map) = self.sessions.lock() {
            if let Some(ctrl) = map.get(session_id) {
                ctrl.mark_cancelled();
            }
        }
        if let Ok(mut pending) = self.pending_permissions.lock() {
            let matching_ids: Vec<u64> = pending
                .iter()
                .filter_map(|(&id, p)| (p.session_id == session_id).then_some(id))
                .collect();
            for id in matching_ids {
                if let Some(entry) = pending.remove(&id) {
                    let _ = entry.tx.send(PermissionReply::Cancelled);
                }
            }
        }
    }

    fn cancel_all(&self) {
        if let Ok(map) = self.sessions.lock() {
            for ctrl in map.values() {
                ctrl.mark_cancelled();
            }
        }
        if let Ok(mut pending) = self.pending_permissions.lock() {
            for (_, entry) in pending.drain() {
                let _ = entry.tx.send(PermissionReply::Cancelled);
            }
        }
    }

    fn register_permission(&self, session_id: &str) -> (u64, mpsc::Receiver<PermissionReply>) {
        let id = self.next_outbound_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        if let Ok(mut pending) = self.pending_permissions.lock() {
            pending.insert(
                id,
                PendingPermission {
                    session_id: session_id.to_string(),
                    tx,
                },
            );
        }
        (id, rx)
    }

    fn resolve_permission_response(&self, id: u64, msg: &Value) {
        let entry = self
            .pending_permissions
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&id));
        let Some(pending) = entry else {
            return;
        };

        let reply = parse_permission_response(msg);
        let _ = pending.tx.send(reply);
    }
}

fn parse_permission_response(msg: &Value) -> PermissionReply {
    if msg.get("error").is_some() {
        return PermissionReply::Deny;
    }
    let Some(outcome) = msg.get("result").and_then(|r| r.get("outcome")) else {
        return PermissionReply::Deny;
    };
    match outcome.get("outcome").and_then(Value::as_str) {
        Some("cancelled") => PermissionReply::Cancelled,
        Some("selected") => match outcome.get("optionId").and_then(Value::as_str) {
            Some("allow_once") => PermissionReply::AllowOnce,
            _ => PermissionReply::Deny,
        },
        _ => PermissionReply::Deny,
    }
}

/// 可测试的通用流式 ACP 服务端核心（生产由 `run_stdio_server` 接入 `stdin`/`stdout`/`stderr`）。
pub fn serve_stream<R, W, E>(
    input: R,
    output: W,
    mut diag_out: E,
    base_overrides: ConfigOverrides,
    factory: Arc<dyn AcpRuntimeFactory>,
) -> Result<(), String>
where
    R: io::Read + Send + 'static,
    W: Write + Send + 'static,
    E: Write,
{
    let writer = Arc::new(Mutex::new(output));
    let bridge = Arc::new(SharedBridge::new());
    let (req_tx, req_rx) = mpsc::channel::<IncomingItem>();

    // 独立读线程：即时拦截 `session/cancel` 通知与 `session/request_permission` 响应，避免阻塞死锁。
    let reader_bridge = Arc::clone(&bridge);
    let reader_handle = thread::spawn(move || {
        let mut reader = io::BufReader::new(input);
        let mut line = String::new();

        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let parsed: Value = match serde_json::from_str(trimmed) {
                        Ok(v) => v,
                        Err(err) => {
                            let _ = req_tx.send(IncomingItem::ParseError(err.to_string()));
                            continue;
                        }
                    };
                    let Some(obj) = parsed.as_object() else {
                        let _ = req_tx.send(IncomingItem::InvalidRequest {
                            id: Value::Null,
                            detail: "JSON-RPC message must be a JSON object".to_string(),
                        });
                        continue;
                    };

                    let method = obj.get("method").and_then(Value::as_str);
                    let id = obj.get("id").cloned();

                    match (method, id) {
                        // 客户端对 Agent 发起的 `session/request_permission` 的响应
                        (None, Some(resp_id)) => {
                            if let Some(num_id) = resp_id.as_u64() {
                                reader_bridge.resolve_permission_response(num_id, &parsed);
                            }
                        }
                        // 客户端通知（无 id）
                        (Some("session/cancel"), None) => {
                            if let Some(sid) = obj
                                .get("params")
                                .and_then(|p| p.get("sessionId"))
                                .and_then(Value::as_str)
                            {
                                reader_bridge.cancel_session(sid);
                            }
                        }
                        (Some(_other_notification), None) => {
                            // 未知单向通知按 JSON-RPC 2.0 静默忽略（不回包）
                        }
                        // 客户端请求（带 id）
                        (Some(method_name), Some(req_id)) => {
                            let params = obj.get("params").cloned().unwrap_or(Value::Null);
                            let prompt_seq = if method_name == "session/prompt" {
                                params
                                    .get("sessionId")
                                    .and_then(Value::as_str)
                                    .and_then(|sid| reader_bridge.allocate_prompt_seq(sid))
                            } else {
                                None
                            };
                            if req_tx
                                .send(IncomingItem::Request {
                                    id: req_id,
                                    method: method_name.to_string(),
                                    params,
                                    prompt_seq,
                                })
                                .is_err()
                            {
                                break;
                            }
                        }
                        (None, None) => {
                            let _ = req_tx.send(IncomingItem::InvalidRequest {
                                id: Value::Null,
                                detail: "JSON-RPC message missing `method` and `id`".to_string(),
                            });
                        }
                    }
                }
                Err(_) => break,
            }
        }

        reader_bridge.cancel_all();
    });

    let mut dispatcher = AcpDispatcher {
        initialized: false,
        base_overrides,
        factory,
        writer,
        bridge,
        sessions: HashMap::new(),
        next_session_num: 1,
    };

    for item in req_rx {
        match item {
            IncomingItem::ParseError(err) => {
                dispatcher.send_error(Value::Null, ERR_PARSE_ERROR, format!("parse error: {err}"));
            }
            IncomingItem::InvalidRequest { id, detail } => {
                dispatcher.send_error(id, ERR_INVALID_REQUEST, detail);
            }
            IncomingItem::Request {
                id,
                method,
                params,
                prompt_seq,
            } => {
                dispatcher.handle_request(id, &method, params, prompt_seq, &mut diag_out);
            }
        }
    }

    let _ = reader_handle.join();
    Ok(())
}

struct AcpSessionState {
    cfg: RuntimeConfig,
    sandbox: SandboxEngine,
    runner: Box<dyn ShellRunner>,
    provider: Option<Box<dyn ModelProvider>>,
    meter: BudgetMeter,
    audit: Option<AuditWriter>,
    harness: FreeHandSession,
    control: Arc<SessionControl>,
}

struct AcpDispatcher<W: Write + Send + 'static> {
    initialized: bool,
    base_overrides: ConfigOverrides,
    factory: Arc<dyn AcpRuntimeFactory>,
    writer: Arc<Mutex<W>>,
    bridge: Arc<SharedBridge>,
    sessions: HashMap<String, AcpSessionState>,
    next_session_num: u64,
}

impl<W: Write + Send + 'static> AcpDispatcher<W> {
    fn handle_request<E: Write>(
        &mut self,
        id: Value,
        method: &str,
        params: Value,
        prompt_seq: Option<u64>,
        diag_out: &mut E,
    ) {
        match method {
            "initialize" => self.handle_initialize(id, params),
            "session/new" => {
                if !self.initialized {
                    self.send_error(
                        id,
                        ERR_INVALID_REQUEST,
                        "agent not initialized: call `initialize` first".to_string(),
                    );
                    return;
                }
                self.handle_session_new(id, params, diag_out);
            }
            "session/prompt" => {
                if !self.initialized {
                    self.send_error(
                        id,
                        ERR_INVALID_REQUEST,
                        "agent not initialized: call `initialize` first".to_string(),
                    );
                    return;
                }
                self.handle_session_prompt(id, params, prompt_seq, diag_out);
            }
            other => {
                self.send_error(id, ERR_METHOD_NOT_FOUND, format!("unknown method: {other}"));
            }
        }
    }

    fn handle_initialize(&mut self, id: Value, params: Value) {
        let Some(version) = params.get("protocolVersion").and_then(Value::as_u64) else {
            self.send_error(
                id,
                ERR_INVALID_PARAMS,
                "`initialize` requires integer `protocolVersion`".to_string(),
            );
            return;
        };
        if version > u64::from(u16::MAX) {
            self.send_error(
                id,
                ERR_INVALID_PARAMS,
                "`protocolVersion` out of uint16 range".to_string(),
            );
            return;
        }

        self.initialized = true;
        self.send_result(
            id,
            json!({
                "protocolVersion": ACP_PROTOCOL_VERSION,
                "agentCapabilities": {
                    "loadSession": false,
                    "promptCapabilities": {
                        "image": false,
                        "audio": false,
                        "embeddedContext": true
                    },
                    "mcpCapabilities": {
                        "http": false,
                        "sse": false
                    },
                    "sessionCapabilities": {}
                },
                "agentInfo": {
                    "name": "freehand-box",
                    "title": "freehand-box",
                    "version": VERSION
                },
                "authMethods": []
            }),
        );
    }

    fn handle_session_new<E: Write>(&mut self, id: Value, params: Value, diag_out: &mut E) {
        let Some(cwd_raw) = params.get("cwd").and_then(Value::as_str) else {
            self.send_error(
                id,
                ERR_INVALID_PARAMS,
                "`session/new` requires absolute string `cwd`".to_string(),
            );
            return;
        };
        let cwd_path = Path::new(cwd_raw);
        if cwd_raw.trim().is_empty() || !cwd_path.is_absolute() {
            self.send_error(
                id,
                ERR_INVALID_PARAMS,
                format!("`cwd` must be an absolute path, got `{cwd_raw}`"),
            );
            return;
        }

        if let Some(servers) = params.get("mcpServers") {
            if !servers.is_array() && !servers.is_null() {
                self.send_error(
                    id,
                    ERR_INVALID_PARAMS,
                    "`mcpServers` must be an array when provided".to_string(),
                );
                return;
            }
        }

        let mut overrides = self.base_overrides.clone();
        overrides.workspace = Some(PathBuf::from(cwd_path));

        let cfg = match RuntimeConfig::load(overrides) {
            Ok(c) => c,
            Err(err) => {
                self.send_error(id, ERR_INVALID_PARAMS, err.to_string());
                return;
            }
        };

        let runner = match self.factory.create_runner(&cfg) {
            Ok(r) => r,
            Err(err) => {
                self.send_error(id, ERR_INTERNAL_ERROR, err);
                return;
            }
        };
        let shell_label = runner.shell().kind.label().to_string();

        let jail = match WorkspaceJail::new(
            &cfg.workspace,
            &cfg.extra_read_roots,
            &cfg.extra_secret_patterns,
        ) {
            Ok(j) => j,
            Err(err) => {
                self.send_error(id, ERR_INVALID_PARAMS, err);
                return;
            }
        };
        let hook = match build_hook(&cfg.hook) {
            Ok(h) => h,
            Err(err) => {
                self.send_error(id, ERR_INVALID_PARAMS, err.to_string());
                return;
            }
        };
        let sandbox = SandboxEngine::new(
            jail,
            cfg.extra_blocked_commands.clone(),
            Some(shell_label.clone()),
            hook,
        );

        let meter = match BudgetMeter::new(&cfg.model, cfg.max_cost_usd, cfg.context_window) {
            Ok(m) => m,
            Err(err) => {
                self.send_error(id, ERR_INVALID_PARAMS, err);
                return;
            }
        };

        let mut audit = match open_session_audit(&cfg) {
            Ok(a) => a,
            Err(err) => {
                self.send_error(id, ERR_INTERNAL_ERROR, err);
                return;
            }
        };

        if let Some(ref mut w) = audit {
            let _ = w.record(AuditEvent::SessionStart {
                workspace: cfg.workspace.display().to_string(),
                provider: cfg.provider.as_str().to_string(),
                model: cfg.model.clone(),
                shell: shell_label.clone(),
                max_cost_usd: cfg.max_cost_usd,
                os_sandbox: cfg.os_sandbox.as_str().to_string(),
            });
        }

        let harness = FreeHandSession::new(
            HarnessOptions {
                workspace: cfg.workspace.clone(),
                extra_read_roots: cfg.extra_read_roots.clone(),
                os_sandbox: cfg.os_sandbox,
                command_timeout: cfg.command_timeout,
                max_output_bytes: cfg.max_output_bytes,
                max_response_tokens: cfg.max_response_tokens,
                max_turns: cfg.max_turns,
                use_color: false,
            },
            &shell_label,
            cfg.max_cost_usd,
        );

        let session_id = format!("sess_{}_{}", std::process::id(), self.next_session_num);
        self.next_session_num += 1;
        let control = self.bridge.register_session(&session_id);

        let _ = writeln!(
            diag_out,
            "[freehand-box acp] created {session_id} workspace={} model={} mode={:?} read_roots={}",
            cfg.workspace.display(),
            cfg.model,
            cfg.approval_mode,
            cfg.extra_read_roots.len()
        );
        let _ = diag_out.flush();

        self.sessions.insert(
            session_id.clone(),
            AcpSessionState {
                cfg,
                sandbox,
                runner,
                provider: None,
                meter,
                audit,
                harness,
                control,
            },
        );

        self.send_result(id, json!({ "sessionId": session_id }));
    }

    fn handle_session_prompt<E: Write>(
        &mut self,
        id: Value,
        params: Value,
        prompt_seq: Option<u64>,
        diag_out: &mut E,
    ) {
        let Some(session_id) = params.get("sessionId").and_then(Value::as_str) else {
            self.send_error(
                id,
                ERR_INVALID_PARAMS,
                "`session/prompt` requires string `sessionId`".to_string(),
            );
            return;
        };

        let Some(prompt_blocks) = params.get("prompt").and_then(Value::as_array) else {
            self.send_error(
                id,
                ERR_INVALID_PARAMS,
                "`session/prompt` requires array `prompt`".to_string(),
            );
            return;
        };

        let user_prompt = match extract_prompt_text(prompt_blocks) {
            Ok(text) => text,
            Err(detail) => {
                self.send_error(id, ERR_INVALID_PARAMS, detail);
                return;
            }
        };

        let Some(session) = self.sessions.get_mut(session_id) else {
            self.send_error(
                id,
                ERR_RESOURCE_NOT_FOUND,
                format!("unknown sessionId: `{session_id}`"),
            );
            return;
        };

        // 无竞态取消判定：若 `session/cancel` 已先于调度到达，直接返回 `cancelled`。
        if let Some(seq) = prompt_seq {
            if session.control.is_seq_cancelled(seq) {
                self.send_result(id, json!({ "stopReason": "cancelled" }));
                return;
            }
            session
                .control
                .active_cancel
                .store(false, Ordering::Release);
            // 复位后再二次检查一次，彻底闭合 `store(false)` 与 `cancel_session` 之间的微小竞态窗口。
            if session.control.is_seq_cancelled(seq) {
                session.control.active_cancel.store(true, Ordering::Release);
                self.send_result(id, json!({ "stopReason": "cancelled" }));
                return;
            }
        } else {
            session
                .control
                .active_cancel
                .store(false, Ordering::Release);
        }

        if session.provider.is_none() {
            match self.factory.create_provider(&session.cfg) {
                Ok(p) => session.provider = Some(p),
                Err(err @ ProviderError::MissingApiKey { .. }) => {
                    self.send_error(id, ERR_AUTH_REQUIRED, err.to_string());
                    return;
                }
                Err(err) => {
                    self.send_error(id, ERR_INTERNAL_ERROR, err.to_string());
                    return;
                }
            }
        }

        let current_tool_call = Arc::new(Mutex::new(None::<String>));
        let mut observer = AcpObserver {
            session_id: session_id.to_string(),
            writer: Arc::clone(&self.writer),
            current_tool_call: Arc::clone(&current_tool_call),
        };
        let mut gate = AcpApprovalGate {
            interactive: session.cfg.approval_mode == ApprovalMode::Interactive,
            session_id: session_id.to_string(),
            writer: Arc::clone(&self.writer),
            bridge: Arc::clone(&self.bridge),
            cancel: Arc::clone(&session.control.active_cancel),
            current_tool_call,
        };

        let provider = session.provider.as_deref().expect("provider initialized");
        let run_result = session.harness.run_prompt_with_observer(
            &user_prompt,
            provider,
            &session.sandbox,
            session.runner.as_ref(),
            &mut session.meter,
            &mut gate,
            diag_out,
            session.audit.as_mut(),
            &mut observer,
            Some(Arc::clone(&session.control.active_cancel)),
        );

        match run_result {
            Ok(outcome) => {
                if let Some(w) = session.audit.as_mut() {
                    let _ = w.record(AuditEvent::SessionEnd {
                        stop_reason: format!("{:?}", outcome.stop_reason),
                        turns: outcome.turns,
                        tool_executions: outcome.tool_executions,
                        sandbox_denials: outcome.sandbox_denials,
                        context_prunes: outcome.context_prunes,
                        spent_usd: outcome.spent_usd,
                    });
                }
                let stop_reason = match outcome.stop_reason {
                    StopReason::Completed => "end_turn",
                    StopReason::MaxTurnsReached => "max_turn_requests",
                    StopReason::Cancelled => "cancelled",
                };
                self.send_result(
                    id,
                    json!({
                        "stopReason": stop_reason,
                        "_meta": {
                            "freehandBox": {
                                "turns": outcome.turns,
                                "toolExecutions": outcome.tool_executions,
                                "sandboxDenials": outcome.sandbox_denials,
                                "spentUsd": outcome.spent_usd
                            }
                        }
                    }),
                );
            }
            Err(HarnessError::BudgetExceeded(exceeded)) => {
                if let Some(w) = session.audit.as_mut() {
                    let _ = w.record(AuditEvent::SessionEnd {
                        stop_reason: "BudgetExceeded".to_string(),
                        turns: exceeded.turns,
                        tool_executions: 0,
                        sandbox_denials: 0,
                        context_prunes: 0,
                        spent_usd: exceeded.spent_usd,
                    });
                }
                let report = exceeded.format_report();
                let _ = write_json_line(
                    &self.writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "method": "session/update",
                        "params": {
                            "sessionId": session_id,
                            "update": {
                                "sessionUpdate": "agent_message_chunk",
                                "content": {
                                    "type": "text",
                                    "text": report
                                }
                            }
                        }
                    }),
                );
                self.send_result(
                    id,
                    json!({
                        "stopReason": "refusal",
                        "_meta": {
                            "freehandBox": {
                                "budgetExceeded": true,
                                "spentUsd": exceeded.spent_usd,
                                "maxCostUsd": exceeded.max_cost_usd,
                                "phase": exceeded.phase.to_string()
                            }
                        }
                    }),
                );
            }
            Err(HarnessError::Pty(PtyError::Cancelled)) => {
                self.send_result(id, json!({ "stopReason": "cancelled" }));
            }
            Err(HarnessError::Provider(err @ ProviderError::MissingApiKey { .. })) => {
                self.send_error(id, ERR_AUTH_REQUIRED, err.to_string());
            }
            Err(err) => {
                // ACP 规范要求：若底层因客户端取消抛出错误，必须收敛为 `cancelled` 而非 RPC 错误。
                if session.control.active_cancel.load(Ordering::Acquire) {
                    self.send_result(id, json!({ "stopReason": "cancelled" }));
                } else {
                    self.send_error(id, ERR_INTERNAL_ERROR, err.to_string());
                }
            }
        }
    }

    fn send_result(&self, id: Value, result: Value) {
        let _ = write_json_line(
            &self.writer,
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result
            }),
        );
    }

    fn send_error(&self, id: Value, code: i32, message: String) {
        let _ = write_json_line(
            &self.writer,
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": code,
                    "message": message
                }
            }),
        );
    }
}

struct AcpObserver<W: Write + Send + 'static> {
    session_id: String,
    writer: Arc<Mutex<W>>,
    current_tool_call: Arc<Mutex<Option<String>>>,
}

impl<W: Write + Send + 'static> AcpObserver<W> {
    fn emit_update(&self, update: Value) {
        let _ = write_json_line(
            &self.writer,
            &json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": self.session_id,
                    "update": update
                }
            }),
        );
    }
}

impl<W: Write + Send + 'static> HarnessObserver for AcpObserver<W> {
    fn on_assistant_text(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        self.emit_update(json!({
            "sessionUpdate": "agent_message_chunk",
            "content": {
                "type": "text",
                "text": text
            }
        }));
    }

    fn on_tool_start(&mut self, call_id: &str, tool_name: &str, raw_input: &Value) {
        if let Ok(mut cur) = self.current_tool_call.lock() {
            *cur = Some(call_id.to_string());
        }
        let (title, kind) = match tool_name {
            "shell" => {
                let cmd = raw_input
                    .get("command")
                    .and_then(Value::as_str)
                    .unwrap_or("shell");
                (format!("$ {cmd}"), "execute")
            }
            "manage_context" => {
                let action = raw_input
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or("prune_outputs");
                (format!("manage_context ({action})"), "think")
            }
            other => (other.to_string(), "other"),
        };
        self.emit_update(json!({
            "sessionUpdate": "tool_call",
            "toolCallId": call_id,
            "title": title,
            "name": tool_name,
            "kind": kind,
            "status": "pending",
            "rawInput": raw_input
        }));
    }

    fn on_tool_in_progress(&mut self, call_id: &str) {
        self.emit_update(json!({
            "sessionUpdate": "tool_call_update",
            "toolCallId": call_id,
            "status": "in_progress"
        }));
    }

    fn on_tool_finished(
        &mut self,
        call_id: &str,
        _tool_name: &str,
        succeeded: bool,
        output: &str,
        raw_output: &Value,
    ) {
        if let Ok(mut cur) = self.current_tool_call.lock() {
            *cur = None;
        }
        let status = if succeeded { "completed" } else { "failed" };
        self.emit_update(json!({
            "sessionUpdate": "tool_call_update",
            "toolCallId": call_id,
            "status": status,
            "content": [
                {
                    "type": "content",
                    "content": {
                        "type": "text",
                        "text": output
                    }
                }
            ],
            "rawOutput": raw_output
        }));
    }
}

struct AcpApprovalGate<W: Write + Send + 'static> {
    interactive: bool,
    session_id: String,
    writer: Arc<Mutex<W>>,
    bridge: Arc<SharedBridge>,
    cancel: Arc<AtomicBool>,
    current_tool_call: Arc<Mutex<Option<String>>>,
}

impl<W: Write + Send + 'static> ApprovalGate for AcpApprovalGate<W> {
    fn request_approval(&mut self, report: &RiskReport) -> ApprovalDecision {
        // 无人值守模式（`--non-interactive` / `approval_mode = "deny_all"`）直接 Fail-Closed 拒绝，不等待输入。
        if !self.interactive || self.cancel.load(Ordering::Acquire) {
            return ApprovalDecision::Deny;
        }

        let tool_call_id = self
            .current_tool_call
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| "shell_approval".to_string());

        let reasons: Vec<String> = report
            .findings
            .iter()
            .map(|f| format!("- [{}] {}", f.rule_id, f.message))
            .collect();
        let detail = format!(
            "Sandbox approval required ({})\nCommand: {}\nReasons:\n{}",
            report.banner_summary(),
            report.command,
            reasons.join("\n")
        );

        let (req_id, rx) = self.bridge.register_permission(&self.session_id);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "session/request_permission",
            "params": {
                "sessionId": self.session_id,
                "toolCall": {
                    "toolCallId": tool_call_id,
                    "title": format!("$ {}", report.command),
                    "kind": "execute",
                    "status": "pending",
                    "content": [
                        {
                            "type": "content",
                            "content": {
                                "type": "text",
                                "text": detail
                            }
                        }
                    ],
                    "rawInput": {
                        "command": report.command
                    }
                },
                "options": [
                    {
                        "optionId": "allow_once",
                        "name": "Allow once",
                        "kind": "allow_once"
                    },
                    {
                        "optionId": "reject_once",
                        "name": "Deny",
                        "kind": "reject_once"
                    }
                ]
            }
        });

        if write_json_line(&self.writer, &payload).is_err() {
            return ApprovalDecision::Deny;
        }

        match rx.recv() {
            Ok(PermissionReply::AllowOnce) => ApprovalDecision::AllowOnce,
            Ok(PermissionReply::Deny) | Ok(PermissionReply::Cancelled) | Err(_) => {
                ApprovalDecision::Deny
            }
        }
    }

    fn notify_hard_deny(&mut self, _report: &RiskReport) {
        // 硬拒绝信息由 `AcpObserver::on_tool_finished` 通过 `tool_call_update` 统一回报客户端。
    }
}

fn write_json_line<W: Write>(writer: &Arc<Mutex<W>>, value: &Value) -> io::Result<()> {
    let encoded = serde_json::to_string(value)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    let mut guard = writer
        .lock()
        .map_err(|_| io::Error::other("ACP output writer lock poisoned"))?;
    guard.write_all(encoded.as_bytes())?;
    guard.write_all(b"\n")?;
    guard.flush()
}

fn open_session_audit(cfg: &RuntimeConfig) -> Result<Option<AuditWriter>, String> {
    if !cfg.audit_enabled {
        return Ok(None);
    }
    let writer = match &cfg.audit_log_path {
        Some(path) => AuditWriter::open_path(path.clone(), format!("acp-{}", std::process::id())),
        None => AuditWriter::create_in_workspace(&cfg.workspace),
    }
    .map_err(|err| err.to_string())?;
    Ok(Some(writer))
}

/// 将 ACP v1 `ContentBlock[]` 规整为 FreeHand 主循环文本提示（支持 `text`、`resource_link` 与文本型 `resource`）。
fn extract_prompt_text(blocks: &[Value]) -> Result<String, String> {
    if blocks.is_empty() {
        return Err("`prompt` must contain at least one content block".to_string());
    }

    let mut parts = Vec::new();
    for block in blocks {
        let Some(kind) = block.get("type").and_then(Value::as_str) else {
            return Err("each prompt content block must include string `type`".to_string());
        };
        match kind {
            "text" => {
                let Some(text) = block.get("text").and_then(Value::as_str) else {
                    return Err("`text` content block requires string `text`".to_string());
                };
                if !text.trim().is_empty() {
                    parts.push(text.to_string());
                }
            }
            "resource_link" => {
                let Some(name) = block.get("name").and_then(Value::as_str) else {
                    return Err("`resource_link` block requires string `name`".to_string());
                };
                let Some(uri) = block.get("uri").and_then(Value::as_str) else {
                    return Err("`resource_link` block requires string `uri`".to_string());
                };
                let mut line = format!("[Resource: {name} ({uri})]");
                if let Some(desc) = block.get("description").and_then(Value::as_str) {
                    if !desc.trim().is_empty() {
                        line.push_str(&format!(" - {desc}"));
                    }
                }
                parts.push(line);
            }
            "resource" => {
                if let Some(res) = block.get("resource") {
                    if let Some(text) = res.get("text").and_then(Value::as_str) {
                        let uri = res.get("uri").and_then(Value::as_str).unwrap_or("embedded");
                        parts.push(format!("[Embedded resource: {uri}]\n{text}"));
                    }
                }
            }
            other => {
                return Err(format!(
                    "unsupported prompt content block type `{other}` (supported: `text`, `resource_link`, text `resource`)"
                ));
            }
        }
    }

    let joined = parts.join("\n\n");
    if joined.trim().is_empty() {
        return Err("`prompt` produced empty text".to_string());
    }
    Ok(joined)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::fs;
    use std::io::Cursor;
    use std::sync::atomic::AtomicU64;
    use std::time::Duration;

    use crate::meter::TokenUsage;
    use crate::provider::{ChatRequest, ChatResponse, ToolCall};
    use crate::pty::{ExecRequest, ExecResult, ShellKind, ShellSpec};

    use super::*;

    static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(1);

    struct TestDirs {
        base: PathBuf,
        workspace: PathBuf,
        docs_dir: PathBuf,
    }

    impl TestDirs {
        fn create() -> Self {
            let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
            let base = std::env::temp_dir().join(format!(
                "freehand_box_acp_test_{}_{}",
                std::process::id(),
                id
            ));
            let workspace = base.join("workspace");
            let docs_dir = base.join("approved_docs");
            fs::create_dir_all(&workspace).unwrap();
            fs::create_dir_all(&docs_dir).unwrap();
            fs::write(workspace.join("README.md"), "workspace readme").unwrap();
            fs::write(docs_dir.join("spec.md"), "APPROVED_DOC_SPEC_CONTENT").unwrap();
            Self {
                base,
                workspace,
                docs_dir,
            }
        }
    }

    impl Drop for TestDirs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    struct ScriptedProvider {
        responses: Mutex<VecDeque<ChatResponse>>,
        seen_message_counts: Arc<Mutex<Vec<usize>>>,
    }

    impl ScriptedProvider {
        fn new(responses: Vec<ChatResponse>, seen_message_counts: Arc<Mutex<Vec<usize>>>) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
                seen_message_counts,
            }
        }
    }

    impl ModelProvider for ScriptedProvider {
        fn name(&self) -> &str {
            "scripted-test"
        }

        fn model(&self) -> &str {
            "claude-sonnet-4-5"
        }

        fn complete(&self, req: &ChatRequest) -> Result<ChatResponse, ProviderError> {
            self.seen_message_counts
                .lock()
                .unwrap()
                .push(req.messages.len());
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| ProviderError::Transport("no scripted response left".to_string()))
        }
    }

    struct MockShellRunner {
        shell: ShellSpec,
        executed: Arc<Mutex<Vec<String>>>,
        block_until_cancel: bool,
        on_start: Option<mpsc::Sender<()>>,
    }

    impl MockShellRunner {
        fn fast(executed: Arc<Mutex<Vec<String>>>) -> Self {
            Self {
                shell: ShellSpec {
                    kind: ShellKind::Sh,
                    path: PathBuf::from("sh"),
                },
                executed,
                block_until_cancel: false,
                on_start: None,
            }
        }

        fn blocking(executed: Arc<Mutex<Vec<String>>>, on_start: mpsc::Sender<()>) -> Self {
            Self {
                shell: ShellSpec {
                    kind: ShellKind::Sh,
                    path: PathBuf::from("sh"),
                },
                executed,
                block_until_cancel: true,
                on_start: Some(on_start),
            }
        }
    }

    impl ShellRunner for MockShellRunner {
        fn shell(&self) -> &ShellSpec {
            &self.shell
        }

        fn run(&self, request: &ExecRequest) -> Result<ExecResult, PtyError> {
            self.executed.lock().unwrap().push(request.command.clone());
            if let Some(ref tx) = self.on_start {
                let _ = tx.send(());
            }
            if self.block_until_cancel {
                for _ in 0..400 {
                    if request.is_cancelled() {
                        return Err(PtyError::Cancelled);
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                return Err(PtyError::Io("mock wait timed out".to_string()));
            }
            Ok(ExecResult {
                exit_code: 0,
                output: format!("READ_OK: {}", request.command),
                truncated: false,
                timed_out: false,
                os_isolated: true,
                duration: Duration::from_millis(2),
                shell: "sh".to_string(),
            })
        }
    }

    struct TestFactory {
        responses: Mutex<Vec<ChatResponse>>,
        executed: Arc<Mutex<Vec<String>>>,
        seen_message_counts: Arc<Mutex<Vec<usize>>>,
        blocking_runner: Mutex<Option<mpsc::Sender<()>>>,
    }

    impl AcpRuntimeFactory for TestFactory {
        fn create_runner(&self, _cfg: &RuntimeConfig) -> Result<Box<dyn ShellRunner>, String> {
            if let Some(tx) = self.blocking_runner.lock().unwrap().take() {
                return Ok(Box::new(MockShellRunner::blocking(
                    Arc::clone(&self.executed),
                    tx,
                )));
            }
            Ok(Box::new(MockShellRunner::fast(Arc::clone(&self.executed))))
        }

        fn create_provider(
            &self,
            _cfg: &RuntimeConfig,
        ) -> Result<Box<dyn ModelProvider>, ProviderError> {
            let items = std::mem::take(&mut *self.responses.lock().unwrap());
            Ok(Box::new(ScriptedProvider::new(
                items,
                Arc::clone(&self.seen_message_counts),
            )))
        }
    }

    struct ChannelReader {
        rx: mpsc::Receiver<Vec<u8>>,
        buf: Vec<u8>,
        pos: usize,
    }

    impl ChannelReader {
        fn new(rx: mpsc::Receiver<Vec<u8>>) -> Self {
            Self {
                rx,
                buf: Vec::new(),
                pos: 0,
            }
        }
    }

    impl io::Read for ChannelReader {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            while self.pos >= self.buf.len() {
                match self.rx.recv() {
                    Ok(chunk) if !chunk.is_empty() => {
                        self.buf = chunk;
                        self.pos = 0;
                    }
                    Ok(_) => continue,
                    Err(_) => return Ok(0),
                }
            }
            let avail = &self.buf[self.pos..];
            let n = avail.len().min(out.len());
            out[..n].copy_from_slice(&avail[..n]);
            self.pos += n;
            Ok(n)
        }
    }

    struct ChannelWriter {
        tx: mpsc::Sender<String>,
        buf: Vec<u8>,
    }

    impl ChannelWriter {
        fn new(tx: mpsc::Sender<String>) -> Self {
            Self {
                tx,
                buf: Vec::new(),
            }
        }
    }

    impl Write for ChannelWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.buf.extend_from_slice(data);
            while let Some(idx) = self.buf.iter().position(|&b| b == b'\n') {
                let line = String::from_utf8_lossy(&self.buf[..idx]).into_owned();
                self.buf.drain(..=idx);
                let _ = self.tx.send(line);
            }
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn parse_lines(raw: &[u8]) -> Vec<Value> {
        let text = String::from_utf8(raw.to_vec()).expect("stdout must be valid UTF-8");
        text.lines()
            .map(|line| {
                serde_json::from_str::<Value>(line).expect("every stdout line must be valid JSON")
            })
            .collect()
    }

    #[test]
    fn acp_unattended_multi_turn_honors_extra_read_roots_and_reports_denied_writes() {
        let dirs = TestDirs::create();
        let doc_file = dirs.docs_dir.join("spec.md");
        let denied_out = dirs.docs_dir.join("mutated.md");

        // 写入策略文件：显式授权 docs_dir 为只读扩展目录
        let policy_toml = format!(
            "extra_read_roots = [\"{}\"]\napproval_mode = \"deny_all\"\naudit_enabled = false\n",
            dirs.docs_dir.display().to_string().replace('\\', "\\\\")
        );
        fs::write(dirs.workspace.join(".freehand-box.toml"), policy_toml).unwrap();

        let read_cmd = format!("cat \"{}\"", doc_file.display());
        let write_cmd = format!(
            "cat \"{}\" > \"{}\"",
            doc_file.display(),
            denied_out.display()
        );

        let executed = Arc::new(Mutex::new(Vec::new()));
        let seen_counts = Arc::new(Mutex::new(Vec::new()));
        let factory = Arc::new(TestFactory {
            responses: Mutex::new(vec![
                // Turn 1, Step 1: 读取 extra_read_roots（合法）+ 尝试向 extra_read_roots 写入（必须被拒）
                ChatResponse {
                    text: "Checking approved docs.".to_string(),
                    tool_calls: vec![
                        ToolCall {
                            id: "tc_read".to_string(),
                            name: "shell".to_string(),
                            arguments_json: json!({ "command": read_cmd }).to_string(),
                        },
                        ToolCall {
                            id: "tc_write".to_string(),
                            name: "shell".to_string(),
                            arguments_json: json!({ "command": write_cmd }).to_string(),
                        },
                    ],
                    usage: TokenUsage {
                        input_tokens: 120,
                        cached_input_tokens: 0,
                        output_tokens: 40,
                    },
                    stop_reason: Some("tool_use".to_string()),
                },
                // Turn 1, Step 2: 总结读结果与写拒绝
                ChatResponse {
                    text: "Read approved doc; write was denied by sandbox.".to_string(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage {
                        input_tokens: 180,
                        cached_input_tokens: 0,
                        output_tokens: 25,
                    },
                    stop_reason: Some("end_turn".to_string()),
                },
                // Turn 2: 同一会话连续多轮追问
                ChatResponse {
                    text: "Follow-up answered from session history.".to_string(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage {
                        input_tokens: 220,
                        cached_input_tokens: 0,
                        output_tokens: 20,
                    },
                    stop_reason: Some("end_turn".to_string()),
                },
            ]),
            executed: Arc::clone(&executed),
            seen_message_counts: Arc::clone(&seen_counts),
            blocking_runner: Mutex::new(None),
        });

        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>();
        let (out_tx, out_rx) = mpsc::channel::<String>();

        let overrides = ConfigOverrides {
            approval_mode: Some(ApprovalMode::DenyAll),
            audit_enabled: Some(false),
            ..Default::default()
        };
        let srv_factory = Arc::clone(&factory);
        let server = thread::spawn(move || {
            let mut diag = Vec::new();
            serve_stream(
                ChannelReader::new(in_rx),
                ChannelWriter::new(out_tx),
                &mut diag,
                overrides,
                srv_factory,
            )
            .unwrap();
        });

        let send = |v: Value| {
            let mut line = serde_json::to_string(&v).unwrap();
            line.push('\n');
            in_tx.send(line.into_bytes()).unwrap();
        };

        // 1. initialize
        send(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": 1, "clientCapabilities": {} }
        }));
        let init_resp: Value = serde_json::from_str(&out_rx.recv().unwrap()).unwrap();
        assert_eq!(init_resp["id"], 1);
        assert_eq!(init_resp["result"]["protocolVersion"], 1);
        assert_eq!(init_resp["result"]["agentInfo"]["name"], "freehand-box");

        // 2. session/new
        send(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/new",
            "params": { "cwd": dirs.workspace.to_string_lossy(), "mcpServers": [] }
        }));
        let new_resp: Value = serde_json::from_str(&out_rx.recv().unwrap()).unwrap();
        let session_id = new_resp["result"]["sessionId"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(session_id.starts_with("sess_"));

        // 3. session/prompt (Turn 1)
        send(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": "Read approved spec and test write guard." }]
            }
        }));

        let mut turn1_updates = Vec::new();
        let turn1_resp = loop {
            let msg: Value = serde_json::from_str(&out_rx.recv().unwrap()).unwrap();
            if msg.get("id") == Some(&json!(3)) {
                break msg;
            }
            assert_eq!(msg["method"], "session/update");
            turn1_updates.push(msg["params"]["update"].clone());
        };
        assert_eq!(turn1_resp["result"]["stopReason"], "end_turn");
        assert_eq!(
            turn1_resp["result"]["_meta"]["freehandBox"]["toolExecutions"],
            1
        );
        assert_eq!(
            turn1_resp["result"]["_meta"]["freehandBox"]["sandboxDenials"],
            1
        );

        // 只执行了读命令，写命令被拦在沙盒外从未下发 PTY
        let ran = executed.lock().unwrap().clone();
        assert_eq!(ran.len(), 1);
        assert_eq!(ran[0], read_cmd);

        // 验证 tool_call / tool_call_update / agent_message_chunk 事件完整且符合 ACP v1 结构
        assert!(turn1_updates.iter().any(|u| {
            u["sessionUpdate"] == "tool_call_update"
                && u["toolCallId"] == "tc_read"
                && u["status"] == "completed"
        }));
        assert!(turn1_updates.iter().any(|u| {
            u["sessionUpdate"] == "tool_call_update"
                && u["toolCallId"] == "tc_write"
                && u["status"] == "failed"
                && u["rawOutput"]["denied"] == true
                && u["content"][0]["type"] == "content"
                && u["content"][0]["content"]["type"] == "text"
        }));
        assert!(turn1_updates.iter().any(|u| {
            u["sessionUpdate"] == "agent_message_chunk"
                && u["content"]["text"]
                    .as_str()
                    .is_some_and(|t| t.contains("write was denied"))
        }));

        // 4. session/prompt (Turn 2 on same sessionId — 验证保留历史上下文)
        send(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": "Summarize again." }]
            }
        }));
        let turn2_resp = loop {
            let msg: Value = serde_json::from_str(&out_rx.recv().unwrap()).unwrap();
            if msg.get("id") == Some(&json!(4)) {
                break msg;
            }
        };
        assert_eq!(turn2_resp["result"]["stopReason"], "end_turn");

        let counts = seen_counts.lock().unwrap().clone();
        assert_eq!(counts, vec![1, 4, 6]);

        drop(in_tx);
        server.join().unwrap();
    }

    #[test]
    fn acp_supports_live_session_cancel_and_interactive_permission_request() {
        let dirs = TestDirs::create();
        let (started_tx, started_rx) = mpsc::channel::<()>();
        let executed = Arc::new(Mutex::new(Vec::new()));
        let seen_counts = Arc::new(Mutex::new(Vec::new()));
        let outside_file = dirs.docs_dir.join("outside.txt");

        let factory = Arc::new(TestFactory {
            responses: Mutex::new(vec![
                // Prompt 1: 发起会被 `session/cancel` 中断的长耗时命令
                ChatResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "tc_slow".to_string(),
                        name: "shell".to_string(),
                        arguments_json: json!({ "command": "echo slow_task" }).to_string(),
                    }],
                    usage: TokenUsage::default(),
                    stop_reason: Some("tool_use".to_string()),
                },
                // Prompt 2: 同一会话取消后仍可继续，触发交互式 `session/request_permission`
                ChatResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "tc_perm".to_string(),
                        name: "shell".to_string(),
                        arguments_json: json!({
                            "command": format!("cat \"{}\"", outside_file.display())
                        })
                        .to_string(),
                    }],
                    usage: TokenUsage::default(),
                    stop_reason: Some("tool_use".to_string()),
                },
                ChatResponse {
                    text: "Denied risky read safely.".to_string(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    stop_reason: Some("end_turn".to_string()),
                },
            ]),
            executed: Arc::clone(&executed),
            seen_message_counts: Arc::clone(&seen_counts),
            blocking_runner: Mutex::new(Some(started_tx)),
        });

        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>();
        let (out_tx, out_rx) = mpsc::channel::<String>();

        let overrides = ConfigOverrides {
            approval_mode: Some(ApprovalMode::Interactive),
            audit_enabled: Some(false),
            ..Default::default()
        };
        let srv_factory = Arc::clone(&factory);
        let server = thread::spawn(move || {
            let mut diag = Vec::new();
            serve_stream(
                ChannelReader::new(in_rx),
                ChannelWriter::new(out_tx),
                &mut diag,
                overrides,
                srv_factory,
            )
            .unwrap();
        });

        let send = |v: Value| {
            let mut line = serde_json::to_string(&v).unwrap();
            line.push('\n');
            in_tx.send(line.into_bytes()).unwrap();
        };

        send(
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": 1 } }),
        );
        let _ = out_rx.recv().unwrap();

        send(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/new",
            "params": { "cwd": dirs.workspace.to_string_lossy(), "mcpServers": [] }
        }));
        let new_resp: Value = serde_json::from_str(&out_rx.recv().unwrap()).unwrap();
        let session_id = new_resp["result"]["sessionId"]
            .as_str()
            .unwrap()
            .to_string();

        // 发起 Prompt 1，待命令进入运行后并发发送 `session/cancel`
        send(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": "Run slow job" }]
            }
        }));
        started_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("slow tool should start");
        send(json!({
            "jsonrpc": "2.0",
            "method": "session/cancel",
            "params": { "sessionId": session_id }
        }));

        let cancel_resp = loop {
            let msg: Value = serde_json::from_str(&out_rx.recv().unwrap()).unwrap();
            if msg.get("id") == Some(&json!(3)) {
                break msg;
            }
        };
        assert_eq!(cancel_resp["result"]["stopReason"], "cancelled");

        // 同一会话续发 Prompt 2，收到 `session/request_permission` 后客户端选择 `reject_once`
        send(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": "Read outside file" }]
            }
        }));

        let mut saw_perm_req = false;
        let prompt2_resp = loop {
            let msg: Value = serde_json::from_str(&out_rx.recv().unwrap()).unwrap();
            if msg.get("method") == Some(&json!("session/request_permission")) {
                saw_perm_req = true;
                let perm_id = msg["id"].clone();
                assert_eq!(msg["params"]["sessionId"], session_id);
                send(json!({
                    "jsonrpc": "2.0",
                    "id": perm_id,
                    "result": {
                        "outcome": {
                            "outcome": "selected",
                            "optionId": "reject_once"
                        }
                    }
                }));
                continue;
            }
            if msg.get("id") == Some(&json!(4)) {
                break msg;
            }
        };
        assert!(saw_perm_req);
        assert_eq!(prompt2_resp["result"]["stopReason"], "end_turn");

        drop(in_tx);
        server.join().unwrap();
    }

    #[test]
    fn acp_validates_protocol_errors_and_hard_budget_circuit_breaker() {
        let dirs = TestDirs::create();
        let factory = Arc::new(TestFactory {
            responses: Mutex::new(Vec::new()),
            executed: Arc::new(Mutex::new(Vec::new())),
            seen_message_counts: Arc::new(Mutex::new(Vec::new())),
            blocking_runner: Mutex::new(None),
        });

        let mut input = String::new();
        // 1. 畸形 JSON -> -32700
        input.push_str("{not-json\n");
        // 2. initialize 前调用 session/new -> -32600
        input.push_str(&format!(
            "{}\n",
            json!({ "jsonrpc": "2.0", "id": 1, "method": "session/new", "params": { "cwd": dirs.workspace.to_string_lossy(), "mcpServers": [] } })
        ));
        // 3. 正常 initialize
        input.push_str(&format!(
            "{}\n",
            json!({ "jsonrpc": "2.0", "id": 2, "method": "initialize", "params": { "protocolVersion": 1 } })
        ));
        // 4. 相对路径 cwd -> -32602
        input.push_str(&format!(
            "{}\n",
            json!({ "jsonrpc": "2.0", "id": 3, "method": "session/new", "params": { "cwd": "relative/path", "mcpServers": [] } })
        ));
        // 5. 未知方法 -> -32601
        input.push_str(&format!(
            "{}\n",
            json!({ "jsonrpc": "2.0", "id": 4, "method": "session/unknown", "params": {} })
        ));
        // 6. 未知 sessionId -> -32002
        input.push_str(&format!(
            "{}\n",
            json!({ "jsonrpc": "2.0", "id": 5, "method": "session/prompt", "params": { "sessionId": "sess_missing", "prompt": [{ "type": "text", "text": "hi" }] } })
        ));
        // 7. 正常建会话但预算上限 0.0 -> 立即触发硬熔断并返回 refusal
        input.push_str(&format!(
            "{}\n",
            json!({ "jsonrpc": "2.0", "id": 6, "method": "session/new", "params": { "cwd": dirs.workspace.to_string_lossy(), "mcpServers": [] } })
        ));
        input.push_str(&format!(
            "{}\n",
            json!({ "jsonrpc": "2.0", "id": 7, "method": "session/prompt", "params": { "sessionId": format!("sess_{}_1", std::process::id()), "prompt": [{ "type": "text", "text": "trigger budget cap" }] } })
        ));

        let shared_out = Arc::new(Mutex::new(Vec::<u8>::new()));
        struct BufWriter(Arc<Mutex<Vec<u8>>>);
        impl Write for BufWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut diag = Vec::new();
        serve_stream(
            Cursor::new(input.into_bytes()),
            BufWriter(Arc::clone(&shared_out)),
            &mut diag,
            ConfigOverrides {
                max_cost_usd: Some(0.0),
                approval_mode: Some(ApprovalMode::DenyAll),
                audit_enabled: Some(false),
                ..Default::default()
            },
            factory,
        )
        .unwrap();

        let messages = parse_lines(&shared_out.lock().unwrap());
        let find_id = |id: Value| messages.iter().find(|m| m.get("id") == Some(&id)).unwrap();

        assert_eq!(find_id(Value::Null)["error"]["code"], ERR_PARSE_ERROR);
        assert_eq!(find_id(json!(1))["error"]["code"], ERR_INVALID_REQUEST);
        assert_eq!(find_id(json!(2))["result"]["protocolVersion"], 1);
        assert_eq!(find_id(json!(3))["error"]["code"], ERR_INVALID_PARAMS);
        assert_eq!(find_id(json!(4))["error"]["code"], ERR_METHOD_NOT_FOUND);
        assert_eq!(find_id(json!(5))["error"]["code"], ERR_RESOURCE_NOT_FOUND);
        assert_eq!(find_id(json!(7))["result"]["stopReason"], "refusal");
        assert_eq!(
            find_id(json!(7))["result"]["_meta"]["freehandBox"]["budgetExceeded"],
            true
        );
    }
}
