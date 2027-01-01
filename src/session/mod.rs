//! 可恢复会话持久化（`freehand-box sessions` / `freehand-box resume <session-id>`）。
//!
//! 每次用户输入、模型轮次与每步 tool call 前后即时原子落盘至
//! `.freehand-box/sessions/<session_id>.session.json`，确保网络故障、Ctrl+C 中断或预算熔断后
//! 直接沿用已完成工具结果续跑，不重复消耗 Token。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::audit::default_sessions_dir;
use crate::checkpoint::CheckpointStore;
use crate::config::ProviderKind;
use crate::harness::{HarnessSnapshot, SessionPersistence, SessionStatus};
use crate::meter::MeterSnapshot;
use crate::provider::ToolCall;
use crate::sandbox::path_guard::strip_verbatim_prefix;

pub const SESSION_SCHEMA_VERSION: u32 = 1;
const PROMPT_SUMMARY_MAX_BYTES: usize = 96;

static SESSION_ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// 正在执行中的工具调用记录（用于识别硬中断前未落盘结果的调用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingToolCall {
    pub id: String,
    pub name: String,
    pub arguments_json: String,
}

impl PendingToolCall {
    pub fn from_tool_call(call: &ToolCall) -> Self {
        Self {
            id: call.id.clone(),
            name: call.name.clone(),
            arguments_json: call.arguments_json.clone(),
        }
    }

    pub fn to_tool_call(&self) -> ToolCall {
        ToolCall {
            id: self.id.clone(),
            name: self.name.clone(),
            arguments_json: self.arguments_json.clone(),
        }
    }
}

/// 持久化会话快照文件结构。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistedSession {
    pub schema_version: u32,
    pub session_id: String,
    pub workspace: String,
    pub provider: ProviderKind,
    pub model: String,
    pub max_cost_usd: Option<f64>,
    pub status: SessionStatus,
    pub last_error: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub prompt_summary: String,
    pub pending_tool_call: Option<PendingToolCall>,
    pub meter: MeterSnapshot,
    pub harness: HarnessSnapshot,
}

/// 供 `freehand-box sessions` 列表展示的摘要信息。
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SessionSummary {
    pub session_id: String,
    pub status: SessionStatus,
    pub model: String,
    pub provider: ProviderKind,
    pub turns: u32,
    pub spent_usd: f64,
    pub max_cost_usd: Option<f64>,
    pub checkpoints: usize,
    pub updated_at_ms: u64,
    pub prompt_summary: String,
    pub last_error: Option<String>,
    pub path: String,
}

pub fn generate_session_id() -> String {
    let ts = unix_epoch_ms();
    let seq = SESSION_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("s-{ts}-{}-{seq}", std::process::id())
}

pub fn is_valid_session_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn session_file_path(workspace: &Path, session_id: &str) -> Result<PathBuf, String> {
    if !is_valid_session_id(session_id) {
        return Err(format!("invalid session id `{session_id}`"));
    }
    Ok(default_sessions_dir(workspace).join(format!("{session_id}.session.json")))
}

/// 会话断点持久化写入器。
pub struct SessionStore {
    path: PathBuf,
    state: PersistedSession,
}

/// 创建新持久化会话所需的参数包。
pub struct NewSessionParams<'a> {
    pub workspace: &'a Path,
    pub session_id: String,
    pub provider: ProviderKind,
    pub model: String,
    pub max_cost_usd: Option<f64>,
    pub prompt: &'a str,
    pub harness: HarnessSnapshot,
    pub meter: MeterSnapshot,
}

impl SessionStore {
    pub fn create(params: NewSessionParams<'_>) -> Result<Self, String> {
        let canon_ws = fs::canonicalize(params.workspace).map_err(|err| {
            format!(
                "cannot canonicalize workspace `{}`: {err}",
                params.workspace.display()
            )
        })?;
        let path = session_file_path(&canon_ws, &params.session_id)?;
        let now = unix_epoch_ms();
        let state = PersistedSession {
            schema_version: SESSION_SCHEMA_VERSION,
            session_id: params.session_id,
            workspace: strip_verbatim_prefix(&canon_ws).display().to_string(),
            provider: params.provider,
            model: params.model,
            max_cost_usd: params.max_cost_usd,
            status: SessionStatus::Running,
            last_error: None,
            created_at_ms: now,
            updated_at_ms: now,
            prompt_summary: summarize_prompt(params.prompt),
            pending_tool_call: None,
            meter: params.meter,
            harness: params.harness,
        };
        let store = Self { path, state };
        store.flush()?;
        Ok(store)
    }

    pub fn open_existing(workspace: &Path, state: PersistedSession) -> Result<Self, String> {
        let path = session_file_path(workspace, &state.session_id)?;
        Ok(Self { path, state })
    }

    pub fn update_runtime_config(
        &mut self,
        provider: ProviderKind,
        model: String,
        max_cost_usd: Option<f64>,
    ) {
        self.state.provider = provider;
        self.state.model = model;
        self.state.max_cost_usd = max_cost_usd;
    }

    pub fn session_id(&self) -> &str {
        &self.state.session_id
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 校验并加载指定会话（ID 非法、文件缺失、损坏或工作区不一致一律 Fail-Closed 报错）。
    pub fn load(workspace: &Path, session_id: &str) -> Result<PersistedSession, String> {
        let canon_ws = fs::canonicalize(workspace).map_err(|err| {
            format!(
                "cannot canonicalize workspace `{}`: {err}",
                workspace.display()
            )
        })?;
        let path = session_file_path(&canon_ws, session_id)?;
        if !path.exists() {
            return Err(format!(
                "session `{session_id}` not found in `{}` (run `freehand-box sessions` to list saved sessions)",
                canon_ws.display()
            ));
        }
        let raw = fs::read_to_string(&path)
            .map_err(|err| format!("failed to read session `{session_id}`: {err}"))?;
        let parsed: PersistedSession = serde_json::from_str(&raw).map_err(|err| {
            format!(
                "corrupted session file `{}` (fail-closed): {err}",
                path.display()
            )
        })?;
        if parsed.schema_version != SESSION_SCHEMA_VERSION || parsed.session_id != session_id {
            return Err(format!(
                "incompatible session snapshot metadata for `{session_id}`"
            ));
        }
        let stored_ws = fs::canonicalize(&parsed.workspace).map_err(|err| {
            format!(
                "cannot canonicalize stored workspace `{}`: {err}",
                parsed.workspace
            )
        })?;
        if stored_ws != canon_ws {
            return Err(format!(
                "session `{session_id}` belongs to workspace `{}`, not `{}`",
                parsed.workspace,
                canon_ws.display()
            ));
        }
        Ok(parsed)
    }

    /// 按最近更新时间倒序枚举工作区下所有可恢复会话。
    pub fn list(workspace: &Path) -> Result<Vec<SessionSummary>, String> {
        let dir = default_sessions_dir(workspace);
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let rd = fs::read_dir(&dir)
            .map_err(|err| format!("read sessions dir `{}`: {err}", dir.display()))?;
        let mut items = Vec::new();
        for entry in rd.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if !name_s.ends_with(".session.json") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(parsed) = serde_json::from_str::<PersistedSession>(&raw) else {
                continue;
            };
            let checkpoints = CheckpointStore::open(workspace, &parsed.session_id)
                .map(|c| c.checkpoint_count())
                .unwrap_or(0);
            items.push(SessionSummary {
                session_id: parsed.session_id,
                status: parsed.status,
                model: parsed.model,
                provider: parsed.provider,
                turns: parsed.meter.turns,
                spent_usd: (parsed.meter.spent_nanos as f64) / 1_000_000_000.0,
                max_cost_usd: parsed.max_cost_usd,
                checkpoints,
                updated_at_ms: parsed.updated_at_ms,
                prompt_summary: parsed.prompt_summary,
                last_error: parsed.last_error,
                path: path.display().to_string(),
            });
        }
        items.sort_by(|a, b| {
            b.updated_at_ms
                .cmp(&a.updated_at_ms)
                .then_with(|| b.session_id.cmp(&a.session_id))
        });
        Ok(items)
    }

    fn flush(&self) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|err| format!("create sessions dir `{}`: {err}", parent.display()))?;
            }
        }
        let encoded = serde_json::to_string_pretty(&self.state)
            .map_err(|err| format!("serialize session `{}`: {err}", self.state.session_id))?;
        let tmp = self.path.with_extension("session.json.tmp");
        fs::write(&tmp, encoded.as_bytes())
            .map_err(|err| format!("write temp session `{}`: {err}", tmp.display()))?;
        if let Err(err) = fs::rename(&tmp, &self.path) {
            let _ = fs::remove_file(&tmp);
            return Err(format!(
                "atomic rename session `{}` failed: {err}",
                self.path.display()
            ));
        }
        Ok(())
    }
}

impl SessionPersistence for SessionStore {
    fn on_state_changed(
        &mut self,
        harness: &HarnessSnapshot,
        meter: &MeterSnapshot,
        pending_tool_call: Option<&ToolCall>,
        status: SessionStatus,
        last_error: Option<&str>,
    ) {
        self.state.harness = harness.clone();
        self.state.meter = *meter;
        self.state.pending_tool_call = pending_tool_call.map(PendingToolCall::from_tool_call);
        self.state.status = status;
        self.state.last_error = last_error.map(str::to_string);
        self.state.updated_at_ms = unix_epoch_ms();
        let _ = self.flush();
    }
}

fn summarize_prompt(prompt: &str) -> String {
    let collapsed = prompt.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.len() <= PROMPT_SUMMARY_MAX_BYTES {
        return collapsed;
    }
    let mut cut = PROMPT_SUMMARY_MAX_BYTES;
    while cut > 0 && !collapsed.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}...", &collapsed[..cut])
}

fn unix_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::{Message, ReasoningEffort};

    #[test]
    fn persists_loads_and_lists_sessions_with_fail_closed_validation() {
        let ws = std::env::temp_dir().join(format!(
            "freehand_box_session_test_{}_{}",
            std::process::id(),
            unix_epoch_ms()
        ));
        fs::create_dir_all(&ws).unwrap();

        let harness = HarnessSnapshot {
            messages: vec![Message::user("Fix tests")],
            reasoning_effort: ReasoningEffort::Default,
            tool_executions: 1,
            sandbox_denials: 0,
            context_prunes: 0,
        };
        let meter = MeterSnapshot {
            spent_nanos: 12_500_000,
            total_input_tokens: 1_000,
            total_cached_input_tokens: 0,
            total_output_tokens: 200,
            current_context_tokens: 1_200,
            turns: 1,
        };
        let mut store = SessionStore::create(NewSessionParams {
            workspace: &ws,
            session_id: "s-resume-1".to_string(),
            provider: ProviderKind::Anthropic,
            model: "claude-sonnet-4-5".to_string(),
            max_cost_usd: Some(0.5),
            prompt: "Fix failing unit tests",
            harness: harness.clone(),
            meter,
        })
        .unwrap();

        let pending = ToolCall {
            id: "call_1".to_string(),
            name: "shell".to_string(),
            arguments_json: r#"{"command":"cargo test"}"#.to_string(),
        };
        store.on_state_changed(
            &harness,
            &meter,
            Some(&pending),
            SessionStatus::Running,
            None,
        );

        let loaded = SessionStore::load(&ws, "s-resume-1").unwrap();
        assert_eq!(loaded.pending_tool_call.unwrap().id, "call_1");
        assert_eq!(loaded.meter.turns, 1);

        let list = SessionStore::list(&ws).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].session_id, "s-resume-1");

        // 非法 ID 路径穿越与跨工作区加载必须拒绝（Fail-Closed）
        assert!(SessionStore::load(&ws, "../evil").is_err());
        let other = ws.join("other");
        fs::create_dir_all(&other).unwrap();
        assert!(SessionStore::load(&other, "s-resume-1").is_err());

        // 损坏文件必须拒绝
        fs::write(store.path(), "{broken json").unwrap();
        assert!(SessionStore::load(&ws, "s-resume-1").is_err());

        let _ = fs::remove_dir_all(&ws);
    }
}
