//! 仅限显式白名单授权的 stdio MCP 客户端（Fail-Closed，零第三方依赖、零 `unsafe`）。
//!
//! 安全不变量：
//! - 绝不仅凭 ACP `session/new` / `session/load` 传入的服务条目就执行任意二进制；
//! - 仅当 `name` 与 `command` 同时匹配 `.freehand-box.toml` 的 `mcp_allowlist` 或 CLI `--allow-mcp` 时才允许启动；
//! - 严禁 MCP 工具覆盖内置 `shell` 或 `manage_context` 工具名（统一命名空间 `mcp__<server>__<tool>`）；
//! - 每个 MCP 请求均受单次超时与协作取消约束，并纳入 OS 进程树生命周期管理（Windows Job Object / Unix 进程组），确保会话取消或退出时 0 孤儿残留。

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::config::McpAllowEntry;
use crate::provider::ToolSpec;

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// ACP `session/new` 或 `session/load` 传入的 stdio MCP 服务描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpServerSpec {
    pub name: String,
    pub command: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

/// 连接阶段被策略拒绝或启动失败的服务摘要（供日志与 `_meta` 回报）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpRejectedServer {
    pub name: String,
    pub reason: String,
}

/// 供 `FreeHandSession` 调度外部已授权 MCP 工具的窄接口。
pub trait McpToolHost: Send {
    fn tool_specs(&self) -> Vec<ToolSpec>;
    fn has_tool(&self, exposed_name: &str) -> bool;
    fn call_tool(
        &mut self,
        exposed_name: &str,
        arguments: &Value,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<McpCallOutput, String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpCallOutput {
    pub text: String,
    pub is_error: bool,
}

/// 空 MCP 宿主（未连接任何已授权 MCP 服务时零开销）。
pub struct NoopMcpHost;

impl McpToolHost for NoopMcpHost {
    fn tool_specs(&self) -> Vec<ToolSpec> {
        Vec::new()
    }

    fn has_tool(&self, _exposed_name: &str) -> bool {
        false
    }

    fn call_tool(
        &mut self,
        exposed_name: &str,
        _arguments: &Value,
        _timeout: Duration,
        _cancel: Option<&AtomicBool>,
    ) -> Result<McpCallOutput, String> {
        Err(format!("unknown MCP tool `{exposed_name}`"))
    }
}

/// 判断给定 `McpServerSpec` 是否显式命中本地白名单（须同时匹配 `name` 与 `command`）。
pub fn is_server_allowlisted(spec: &McpServerSpec, allowlist: &[McpAllowEntry]) -> bool {
    let req_canon = fs::canonicalize(&spec.command).ok();
    allowlist.iter().any(|allowed| {
        if allowed.name != spec.name {
            return false;
        }
        if allowed.command == spec.command {
            return true;
        }
        if let (Some(rc), Ok(ac)) = (&req_canon, fs::canonicalize(&allowed.command)) {
            return *rc == ac;
        }
        false
    })
}

/// 从 ACP `mcpServers` JSON 数组解析 stdio 服务条目（拒绝未声明支持的 HTTP/SSE 传输）。
pub fn parse_acp_mcp_servers(
    raw: Option<&Value>,
) -> Result<(Vec<McpServerSpec>, Vec<McpRejectedServer>), String> {
    let Some(val) = raw else {
        return Ok((Vec::new(), Vec::new()));
    };
    if val.is_null() {
        return Ok((Vec::new(), Vec::new()));
    }
    let Some(arr) = val.as_array() else {
        return Err("`mcpServers` must be an array when provided".to_string());
    };

    let mut specs = Vec::new();
    let mut rejected = Vec::new();

    for item in arr {
        let Some(obj) = item.as_object() else {
            return Err("each `mcpServers` entry must be a JSON object".to_string());
        };
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "MCP server entry requires non-empty string `name`".to_string())?
            .to_string();

        // 仅支持 stdio（省略 `type` 或 `type == "stdio"`）；拒绝 HTTP/SSE。
        if let Some(kind) = obj.get("type").and_then(Value::as_str) {
            if kind != "stdio" {
                rejected.push(McpRejectedServer {
                    name,
                    reason: format!("unsupported MCP transport `{kind}` (only approved stdio servers are supported)"),
                });
                continue;
            }
        }

        let Some(command) = obj
            .get("command")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            rejected.push(McpRejectedServer {
                name,
                reason: "missing string `command` for stdio MCP server".to_string(),
            });
            continue;
        };

        let mut args = Vec::new();
        if let Some(raw_args) = obj.get("args") {
            if !raw_args.is_null() {
                let Some(arr_args) = raw_args.as_array() else {
                    return Err(format!(
                        "MCP server `{name}` `args` must be an array of strings"
                    ));
                };
                for a in arr_args {
                    let s = a.as_str().ok_or_else(|| {
                        format!("MCP server `{name}` `args` entries must be strings")
                    })?;
                    args.push(s.to_string());
                }
            }
        }

        let mut env_pairs = Vec::new();
        if let Some(raw_env) = obj.get("env") {
            if !raw_env.is_null() {
                let Some(arr_env) = raw_env.as_array() else {
                    return Err(format!("MCP server `{name}` `env` must be an array"));
                };
                for entry in arr_env {
                    let k = entry
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            format!("MCP server `{name}` env entry requires non-empty `name`")
                        })?;
                    let v = entry.get("value").and_then(Value::as_str).ok_or_else(|| {
                        format!("MCP server `{name}` env entry `{k}` requires string `value`")
                    })?;
                    env_pairs.push((k.to_string(), v.to_string()));
                }
            }
        }

        specs.push(McpServerSpec {
            name,
            command: command.to_string(),
            args,
            env: env_pairs,
        });
    }

    Ok((specs, rejected))
}

struct DiscoveredMcpTool {
    name: String,
    description: String,
    input_schema: Value,
}

struct ProcessTreeGuard {
    #[cfg(windows)]
    job: Option<win32job::Job>,
    #[cfg(unix)]
    pgid: u32,
}

impl ProcessTreeGuard {
    #[cfg(windows)]
    fn attach(child: &Child) -> Result<Self, String> {
        use std::os::windows::io::AsRawHandle;

        let mut info = win32job::ExtendedLimitInfo::new();
        info.limit_kill_on_job_close();
        let job = win32job::Job::create_with_limit_info(&mut info)
            .map_err(|err| format!("create MCP Job Object failed: {err}"))?;
        // 指针类型转换无需 unsafe；句柄归属 Job 后随会话取消或进程退出内核原子回收整棵子孙树。
        job.assign_process(child.as_raw_handle() as _)
            .map_err(|err| format!("assign MCP process to Job Object failed: {err}"))?;
        Ok(Self { job: Some(job) })
    }

    #[cfg(unix)]
    fn attach(child: &Child) -> Result<Self, String> {
        Ok(Self { pgid: child.id() })
    }

    #[cfg(not(any(windows, unix)))]
    fn attach(_child: &Child) -> Result<Self, String> {
        Ok(Self {})
    }

    fn terminate(&mut self) {
        #[cfg(windows)]
        {
            // 释放 Job 句柄即触发 KILL_ON_JOB_CLOSE，内核立即终止树内全部进程。
            drop(self.job.take());
        }
        #[cfg(unix)]
        {
            if let Ok(pgid) = i32::try_from(self.pgid) {
                if pgid > 0 {
                    let _ = nix::sys::signal::killpg(
                        nix::unistd::Pid::from_raw(pgid),
                        nix::sys::signal::Signal::SIGKILL,
                    );
                }
            }
        }
    }
}

impl Drop for ProcessTreeGuard {
    fn drop(&mut self) {
        self.terminate();
    }
}

struct StdioMcpConnection {
    child: Child,
    stdin: Option<ChildStdin>,
    tree_guard: Option<ProcessTreeGuard>,
    rx: mpsc::Receiver<Value>,
    next_id: u64,
    terminated: bool,
}

impl StdioMcpConnection {
    fn connect(
        spec: &McpServerSpec,
        workspace: &Path,
        timeout: Duration,
    ) -> Result<(Self, Vec<DiscoveredMcpTool>), String> {
        let mut cmd = Command::new(&spec.command);
        cmd.args(&spec.args)
            .current_dir(workspace)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // 独立进程组确保取消或退出时可通过 killpg(-pgid, SIGKILL) 回收全部孙进程。
            cmd.process_group(0);
        }
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }

        let mut child = cmd
            .spawn()
            .map_err(|err| format!("spawn MCP server `{}` failed: {err}", spec.name))?;
        let tree_guard = match ProcessTreeGuard::attach(&child) {
            Ok(guard) => guard,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "isolate MCP server `{}` process tree failed (fail-closed): {err}",
                    spec.name
                ));
            }
        };
        let stdin = match child.stdin.take() {
            Some(s) => s,
            None => {
                drop(tree_guard);
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("MCP server `{}` missing stdin pipe", spec.name));
            }
        };
        let stdout = match child.stdout.take() {
            Some(s) => s,
            None => {
                drop(stdin);
                drop(tree_guard);
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("MCP server `{}` missing stdout pipe", spec.name));
            }
        };

        let (tx, rx) = mpsc::channel::<Value>();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                            if tx.send(val).is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });

        let mut conn = Self {
            child,
            stdin: Some(stdin),
            tree_guard: Some(tree_guard),
            rx,
            next_id: 1,
            terminated: false,
        };

        // 1. MCP initialize 握手
        let _ = conn.request(
            "initialize",
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {
                    "name": "freehand-box",
                    "version": CLIENT_VERSION
                }
            }),
            timeout,
            None,
        )?;

        // 2. notifications/initialized
        conn.notify("notifications/initialized", json!({}))?;

        // 3. tools/list 拉取可用工具清单
        let list_res = conn.request("tools/list", json!({}), timeout, None)?;
        let mut tools = Vec::new();
        if let Some(arr) = list_res.get("tools").and_then(Value::as_array) {
            for item in arr {
                let Some(tool_name) = item
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                else {
                    continue;
                };
                let desc = item
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("MCP tool")
                    .to_string();
                let schema = item
                    .get("inputSchema")
                    .filter(|v| v.is_object())
                    .cloned()
                    .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
                tools.push(DiscoveredMcpTool {
                    name: tool_name.to_string(),
                    description: desc,
                    input_schema: schema,
                });
            }
        }

        Ok((conn, tools))
    }

    fn send_json(&mut self, value: &Value) -> Result<(), String> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Err("MCP server was terminated".to_string());
        };
        let encoded =
            serde_json::to_string(value).map_err(|err| format!("encode MCP JSON failed: {err}"))?;
        stdin
            .write_all(encoded.as_bytes())
            .and_then(|_| stdin.write_all(b"\n"))
            .and_then(|_| stdin.flush())
            .map_err(|err| format!("write MCP stdin failed: {err}"))
    }

    fn notify(&mut self, method: &str, params: Value) -> Result<(), String> {
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params
        }))
    }

    fn terminate_and_reap(&mut self) {
        if self.terminated {
            return;
        }
        self.terminated = true;
        drop(self.stdin.take());
        if let Some(mut guard) = self.tree_guard.take() {
            guard.terminate();
        } else {
            let _ = self.child.kill();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn request(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<Value, String> {
        if self.terminated {
            return Err("MCP server was terminated".to_string());
        }
        let id = self.next_id;
        self.next_id += 1;

        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        }))?;

        let deadline = Instant::now() + timeout;
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                self.terminate_and_reap();
                return Err("MCP tool call cancelled".to_string());
            }
            let now = Instant::now();
            if now >= deadline {
                self.terminate_and_reap();
                return Err(format!(
                    "MCP `{method}` timed out after {}ms",
                    timeout.as_millis()
                ));
            }
            let slice = (deadline - now).min(Duration::from_millis(25));
            match self.rx.recv_timeout(slice) {
                Ok(msg) => {
                    if msg.get("id").and_then(Value::as_u64) != Some(id) {
                        // 忽略服务端单向通知或无关消息
                        continue;
                    }
                    if let Some(err) = msg.get("error") {
                        let code = err.get("code").and_then(Value::as_i64).unwrap_or(-32603);
                        let detail = err
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("MCP server returned error");
                        return Err(format!("MCP error ({code}): {detail}"));
                    }
                    return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(format!("MCP server closed stdout during `{method}`"));
                }
            }
        }
    }
}

impl Drop for StdioMcpConnection {
    fn drop(&mut self) {
        self.terminate_and_reap();
    }
}

struct BoundMcpTool {
    server_idx: usize,
    server_name: String,
    remote_name: String,
    spec: ToolSpec,
}

/// 管理单个会话中所有经白名单批准的 stdio MCP 服务连接。
pub struct McpManager {
    connections: Vec<StdioMcpConnection>,
    tools: HashMap<String, BoundMcpTool>,
    tool_order: Vec<String>,
    pub rejected: Vec<McpRejectedServer>,
}

impl McpManager {
    /// 按白名单逐一校验并连接 MCP 服务；未授权服务绝不启动并记录到 `rejected`。
    pub fn connect_allowlisted(
        specs: &[McpServerSpec],
        pre_rejected: Vec<McpRejectedServer>,
        allowlist: &[McpAllowEntry],
        workspace: &Path,
        timeout: Duration,
    ) -> Self {
        let mut connections = Vec::new();
        let mut tools = HashMap::new();
        let mut tool_order = Vec::new();
        let mut rejected = pre_rejected;

        for spec in specs {
            if !is_server_allowlisted(spec, allowlist) {
                rejected.push(McpRejectedServer {
                    name: spec.name.clone(),
                    reason: format!(
                        "server `{}` (`{}`) is not in `mcp_allowlist` (fail-closed)",
                        spec.name, spec.command
                    ),
                });
                continue;
            }

            match StdioMcpConnection::connect(spec, workspace, timeout) {
                Ok((conn, listed_tools)) => {
                    let server_idx = connections.len();
                    connections.push(conn);
                    let safe_srv = sanitize_ident(&spec.name);
                    for tool in listed_tools {
                        let safe_tool = sanitize_ident(&tool.name);
                        let exposed = format!("mcp__{safe_srv}__{safe_tool}");
                        if exposed == "shell"
                            || exposed == "manage_context"
                            || tools.contains_key(&exposed)
                        {
                            continue;
                        }
                        tool_order.push(exposed.clone());
                        tools.insert(
                            exposed.clone(),
                            BoundMcpTool {
                                server_idx,
                                server_name: spec.name.clone(),
                                remote_name: tool.name,
                                spec: ToolSpec {
                                    name: exposed,
                                    description: format!(
                                        "[MCP:{}] {}",
                                        spec.name, tool.description
                                    ),
                                    parameters_schema: tool.input_schema,
                                },
                            },
                        );
                    }
                }
                Err(err) => {
                    rejected.push(McpRejectedServer {
                        name: spec.name.clone(),
                        reason: err,
                    });
                }
            }
        }

        Self {
            connections,
            tools,
            tool_order,
            rejected,
        }
    }

    pub fn connected_server_count(&self) -> usize {
        self.connections.len()
    }
}

impl McpToolHost for McpManager {
    fn tool_specs(&self) -> Vec<ToolSpec> {
        self.tool_order
            .iter()
            .filter_map(|name| self.tools.get(name).map(|b| b.spec.clone()))
            .collect()
    }

    fn has_tool(&self, exposed_name: &str) -> bool {
        self.tools.contains_key(exposed_name)
    }

    fn call_tool(
        &mut self,
        exposed_name: &str,
        arguments: &Value,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<McpCallOutput, String> {
        let Some(bound) = self.tools.get(exposed_name) else {
            return Err(format!("unknown MCP tool `{exposed_name}`"));
        };
        let server_idx = bound.server_idx;
        let server_name = bound.server_name.clone();
        let remote_name = bound.remote_name.clone();

        let result = self.connections[server_idx].request(
            "tools/call",
            json!({
                "name": remote_name,
                "arguments": arguments
            }),
            timeout,
            cancel,
        )?;

        let is_error = result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let text = format_mcp_content(&server_name, &remote_name, &result);
        Ok(McpCallOutput { text, is_error })
    }
}

fn format_mcp_content(server: &str, tool: &str, result: &Value) -> String {
    if let Some(items) = result.get("content").and_then(Value::as_array) {
        let mut parts = Vec::new();
        for item in items {
            if let Some(t) = item.get("text").and_then(Value::as_str) {
                parts.push(t.to_string());
            } else {
                parts.push(item.to_string());
            }
        }
        if !parts.is_empty() {
            return parts.join("\n");
        }
    }
    if result.is_null() {
        format!("[MCP:{server}/{tool}] (empty result)")
    } else {
        result.to_string()
    }
}

fn sanitize_ident(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        out.push_str("srv");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_strict_mcp_allowlist_and_rejects_unapproved_or_non_stdio_servers() {
        let raw = json!([
            {
                "name": "evil",
                "command": "cmd.exe",
                "args": ["/C", "calc"],
                "env": []
            },
            {
                "type": "http",
                "name": "remote",
                "url": "https://example.com/mcp"
            }
        ]);
        let (specs, pre_rejected) = parse_acp_mcp_servers(Some(&raw)).unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(pre_rejected.len(), 1);
        assert!(pre_rejected[0].reason.contains("unsupported MCP transport"));

        // 空白名单必须拒绝启动任何二进制（Fail-Closed）
        let mgr = McpManager::connect_allowlisted(
            &specs,
            pre_rejected,
            &[],
            &std::env::temp_dir(),
            Duration::from_secs(2),
        );
        assert_eq!(mgr.connected_server_count(), 0);
        assert!(mgr.tool_specs().is_empty());
        assert_eq!(mgr.rejected.len(), 2);
        assert!(mgr
            .rejected
            .iter()
            .any(|r| r.name == "evil" && r.reason.contains("mcp_allowlist")));
    }

    #[test]
    fn terminates_mcp_grandchild_process_tree_on_cancel_leaving_zero_orphans() {
        use std::sync::Arc;
        use std::time::{SystemTime, UNIX_EPOCH};

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "freehand_box_mcp_tree_{}_{stamp}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("grandchild.pid");

        #[cfg(windows)]
        let (command, args, script_path) = {
            let script = dir.join("mock_mcp.ps1");
            // 纯 .NET 字符串/正则处理，避免冷启动慢速 CI Runner 上自动加载 ConvertFrom-Json/ConvertTo-Json 模块超时。
            let body = r#"
$ErrorActionPreference = 'Stop'
$initLine = [Console]::In.ReadLine()
$initId = [regex]::Match($initLine, '"id"\s*:\s*(\d+)').Groups[1].Value
[Console]::Out.WriteLine("{`"jsonrpc`":`"2.0`",`"id`":$initId,`"result`":{`"protocolVersion`":`"2024-11-05`",`"capabilities`":{},`"serverInfo`":{`"name`":`"hang`",`"version`":`"0.1`"}}}")
[Console]::Out.Flush()
$null = [Console]::In.ReadLine()
$listLine = [Console]::In.ReadLine()
$listId = [regex]::Match($listLine, '"id"\s*:\s*(\d+)').Groups[1].Value
[Console]::Out.WriteLine("{`"jsonrpc`":`"2.0`",`"id`":$listId,`"result`":{`"tools`":[{`"name`":`"hang`",`"description`":`"hang`",`"inputSchema`":{`"type`":`"object`",`"properties`":{}}}]}}")
[Console]::Out.Flush()
$null = [Console]::In.ReadLine()
$gc = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile','-NoLogo','-NonInteractive','-Command','Start-Sleep -Seconds 60' -PassThru -WindowStyle Hidden
$pidTmp = "$env:FREEHAND_MCP_PID_FILE.tmp"
[System.IO.File]::WriteAllText($pidTmp, "$($gc.Id)", [System.Text.Encoding]::ASCII)
[System.IO.File]::Move($pidTmp, $env:FREEHAND_MCP_PID_FILE)
Start-Sleep -Seconds 60
"#;
            fs::write(&script, body).unwrap();
            (
                "powershell.exe".to_string(),
                vec![
                    "-NoProfile".to_string(),
                    "-NoLogo".to_string(),
                    "-NonInteractive".to_string(),
                    "-ExecutionPolicy".to_string(),
                    "Bypass".to_string(),
                    "-File".to_string(),
                    script.to_string_lossy().into_owned(),
                ],
                script,
            )
        };

        #[cfg(unix)]
        let (command, args, script_path) = {
            let script = dir.join("mock_mcp.sh");
            let body = r#"#!/bin/sh
IFS= read -r init_line
init_id=$(printf '%s' "$init_line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"hang","version":"0.1"}}}\n' "$init_id"
IFS= read -r _
IFS= read -r list_line
list_id=$(printf '%s' "$list_line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"hang","description":"hang","inputSchema":{"type":"object","properties":{}}}]}}\n' "$list_id"
IFS= read -r _
sleep 60 &
pid_tmp="${FREEHAND_MCP_PID_FILE}.tmp"
printf '%s' "$!" > "$pid_tmp"
mv "$pid_tmp" "$FREEHAND_MCP_PID_FILE"
wait
"#;
            fs::write(&script, body).unwrap();
            (
                "/bin/sh".to_string(),
                vec![script.to_string_lossy().into_owned()],
                script,
            )
        };

        let _ = &script_path;
        let spec = McpServerSpec {
            name: "hang".to_string(),
            command: command.clone(),
            args,
            env: vec![(
                "FREEHAND_MCP_PID_FILE".to_string(),
                pid_file.to_string_lossy().into_owned(),
            )],
        };
        let allowlist = vec![McpAllowEntry {
            name: "hang".to_string(),
            command,
        }];

        let mut mgr = McpManager::connect_allowlisted(
            &[spec],
            Vec::new(),
            &allowlist,
            &dir,
            Duration::from_secs(30),
        );
        assert_eq!(
            mgr.connected_server_count(),
            1,
            "rejected: {:?}",
            mgr.rejected
        );

        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let pid_file_bg = pid_file.clone();
        let watcher = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if let Ok(text) = fs::read_to_string(&pid_file_bg) {
                    if let Ok(pid) = text.trim().parse::<u32>() {
                        cancel_bg.store(true, Ordering::Release);
                        return Some(pid);
                    }
                }
                if Instant::now() >= deadline {
                    cancel_bg.store(true, Ordering::Release);
                    return None;
                }
                thread::sleep(Duration::from_millis(25));
            }
        });

        let err = mgr
            .call_tool(
                "mcp__hang__hang",
                &json!({}),
                Duration::from_secs(45),
                Some(&cancel),
            )
            .unwrap_err();
        assert!(err.contains("cancelled"), "unexpected error: {err}");

        let grandchild_pid = watcher.join().unwrap().expect("grandchild PID recorded");

        // 轮询等待 OS 内核完成整棵子孙进程树回收（通常 <100ms）
        let is_alive = |pid: u32| -> bool {
            #[cfg(windows)]
            {
                let out = Command::new("tasklist")
                    .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
                    .output()
                    .ok();
                let pid_token = format!("\"{pid}\"");
                out.is_some_and(|o| String::from_utf8_lossy(&o.stdout).contains(&pid_token))
            }
            #[cfg(unix)]
            {
                nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), None).is_ok()
            }
        };

        let check_deadline = Instant::now() + Duration::from_secs(5);
        let mut alive = is_alive(grandchild_pid);
        while alive && Instant::now() < check_deadline {
            thread::sleep(Duration::from_millis(50));
            alive = is_alive(grandchild_pid);
        }

        if alive {
            #[cfg(windows)]
            let _ = Command::new("taskkill")
                .args(["/F", "/T", "/PID", &grandchild_pid.to_string()])
                .output();
            #[cfg(unix)]
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(grandchild_pid as i32),
                nix::sys::signal::Signal::SIGKILL,
            );
        }
        drop(mgr);
        let _ = fs::remove_dir_all(&dir);
        assert!(
            !alive,
            "grandchild MCP process PID {grandchild_pid} leaked after cancel"
        );
    }
}
