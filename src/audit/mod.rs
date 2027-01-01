//! 结构化会话执行轨迹 JSONL 审计日志与离线复盘（`freehand-box replay`）。
//!
//! 每条事件以单行 JSON 追加落盘至 `.freehand-box/sessions/<session_id>.jsonl`
//! （或用户通过 `--audit-log` 指定的路径），支持离线回放、风险筛选与成本核对。

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const AUDIT_SCHEMA_VERSION: &str = "1";
const OUTPUT_PREVIEW_MAX_BYTES: usize = 512;

static SESSION_COUNTER: AtomicU64 = AtomicU64::new(1);

/// 单条 JSONL 审计记录。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub schema_version: String,
    pub session_id: String,
    pub seq: u64,
    pub ts_ms: u64,
    #[serde(flatten)]
    pub event: AuditEvent,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum AuditEvent {
    SessionStart {
        workspace: String,
        provider: String,
        model: String,
        shell: String,
        max_cost_usd: Option<f64>,
        os_sandbox: String,
    },
    ModelTurn {
        turn: u32,
        input_tokens: u64,
        cached_input_tokens: u64,
        output_tokens: u64,
        turn_cost_usd: f64,
        total_cost_usd: f64,
        context_tokens: usize,
        stop_reason: Option<String>,
    },
    SandboxDecision {
        command: String,
        outcome: String,
        approved_command: Option<String>,
        required_approval: bool,
        hard_deny: bool,
        findings: Vec<String>,
    },
    ShellExec {
        command: String,
        exit_code: i32,
        duration_ms: u64,
        timed_out: bool,
        truncated: bool,
        os_isolated: bool,
        output_preview: String,
    },
    ContextManaged {
        action: String,
        detail: String,
    },
    BudgetHalted {
        phase: String,
        spent_usd: f64,
        max_cost_usd: f64,
        estimated_next_usd: f64,
    },
    SessionEnd {
        stop_reason: String,
        turns: u32,
        tool_executions: usize,
        sandbox_denials: usize,
        context_prunes: usize,
        spent_usd: f64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    Io(String),
    Parse { line: usize, detail: String },
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "audit I/O error: {msg}"),
            Self::Parse { line, detail } => {
                write!(f, "invalid audit JSONL at line {line}: {detail}")
            }
        }
    }
}

impl std::error::Error for AuditError {}

/// 追加式 JSONL 会话审计写入器。
pub struct AuditWriter {
    session_id: String,
    path: PathBuf,
    file: File,
    seq: u64,
}

impl AuditWriter {
    /// 在工作区 `.freehand-box/sessions/` 下自动创建新会话审计文件。
    pub fn create_in_workspace(workspace: &Path) -> Result<Self, AuditError> {
        let session_id = generate_session_id();
        Self::open_in_workspace(workspace, &session_id)
    }

    /// 在工作区 `.freehand-box/sessions/` 下按指定会话 ID 打开或追加审计文件。
    pub fn open_in_workspace(workspace: &Path, session_id: &str) -> Result<Self, AuditError> {
        let dir = default_sessions_dir(workspace);
        let path = dir.join(format!("{session_id}.jsonl"));
        Self::open_path(path, session_id.to_string())
    }

    /// 在指定路径打开或创建 JSONL 审计文件。
    pub fn open_path(path: PathBuf, session_id: String) -> Result<Self, AuditError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| {
                    AuditError::Io(format!("create audit dir `{}`: {err}", parent.display()))
                })?;
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|err| AuditError::Io(format!("open audit log `{}`: {err}", path.display())))?;
        Ok(Self {
            session_id,
            path,
            file,
            seq: 0,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn record(&mut self, event: AuditEvent) -> Result<(), AuditError> {
        self.seq = self.seq.saturating_add(1);
        let record = AuditRecord {
            schema_version: AUDIT_SCHEMA_VERSION.to_string(),
            session_id: self.session_id.clone(),
            seq: self.seq,
            ts_ms: unix_epoch_ms(),
            event,
        };
        let line = serde_json::to_string(&record)
            .map_err(|err| AuditError::Io(format!("serialize audit event: {err}")))?;
        writeln!(self.file, "{line}")
            .and_then(|_| self.file.flush())
            .map_err(|err| AuditError::Io(format!("write audit event: {err}")))
    }
}

/// 截断工具输出摘要供 JSONL 审计记录保存（严格按 UTF-8 字符边界）。
pub fn preview_output(output: &str) -> String {
    if output.len() <= OUTPUT_PREVIEW_MAX_BYTES {
        return output.to_string();
    }
    let mut cut = OUTPUT_PREVIEW_MAX_BYTES;
    while cut > 0 && !output.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}...[+{} bytes]", &output[..cut], output.len() - cut)
}

pub fn default_sessions_dir(workspace: &Path) -> PathBuf {
    workspace.join(".freehand-box").join("sessions")
}

/// 读取并校验整份 JSONL 审计日志（遇到损坏行直接报错，不静默跳过）。
pub fn load_audit_records(path: &Path) -> Result<Vec<AuditRecord>, AuditError> {
    let file = File::open(path)
        .map_err(|err| AuditError::Io(format!("open `{}`: {err}", path.display())))?;
    let reader = BufReader::new(file);
    let mut records = Vec::new();

    for (idx, line_res) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_res.map_err(|err| AuditError::Io(format!("read line {line_no}: {err}")))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: AuditRecord = serde_json::from_str(trimmed).map_err(|err| AuditError::Parse {
            line: line_no,
            detail: err.to_string(),
        })?;
        records.push(rec);
    }

    Ok(records)
}

/// 列出工作区 `.freehand-box/sessions/` 下按修改时间倒序排列的审计会话摘要。
#[derive(Debug, Clone, PartialEq)]
pub struct SessionDigest {
    pub path: PathBuf,
    pub session_id: String,
    pub events: usize,
    pub turns: u32,
    pub denials: usize,
    pub budget_halted: bool,
    pub spent_usd: f64,
    pub model: Option<String>,
}

pub fn list_session_digests(workspace: &Path) -> Result<Vec<SessionDigest>, AuditError> {
    let dir = default_sessions_dir(workspace);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }

    let mut entries: Vec<(u64, PathBuf)> = Vec::new();
    let rd = fs::read_dir(&dir)
        .map_err(|err| AuditError::Io(format!("read `{}`: {err}", dir.display())))?;
    for entry in rd.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("jsonl") {
            continue;
        }
        let mtime = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        entries.push((mtime, path));
    }
    entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    let mut digests = Vec::with_capacity(entries.len());
    for (_, path) in entries {
        if let Ok(records) = load_audit_records(&path) {
            digests.push(summarize_records(&path, &records));
        }
    }
    Ok(digests)
}

pub fn summarize_records(path: &Path, records: &[AuditRecord]) -> SessionDigest {
    let session_id = records
        .first()
        .map(|r| r.session_id.clone())
        .or_else(|| {
            path.file_stem()
                .and_then(|s| s.to_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "unknown".to_string());

    let mut turns = 0u32;
    let mut denials = 0usize;
    let mut budget_halted = false;
    let mut spent_usd = 0.0f64;
    let mut model = None;

    for rec in records {
        match &rec.event {
            AuditEvent::SessionStart { model: m, .. } => {
                model = Some(m.clone());
            }
            AuditEvent::ModelTurn {
                turn,
                total_cost_usd,
                ..
            } => {
                turns = turns.max(*turn);
                spent_usd = spent_usd.max(*total_cost_usd);
            }
            AuditEvent::SandboxDecision { outcome, .. } => {
                if outcome == "denied" {
                    denials += 1;
                }
            }
            AuditEvent::BudgetHalted { spent_usd: s, .. } => {
                budget_halted = true;
                spent_usd = spent_usd.max(*s);
            }
            AuditEvent::SessionEnd {
                turns: t,
                sandbox_denials,
                spent_usd: s,
                ..
            } => {
                turns = turns.max(*t);
                denials = denials.max(*sandbox_denials);
                spent_usd = spent_usd.max(*s);
            }
            _ => {}
        }
    }

    SessionDigest {
        path: path.to_path_buf(),
        session_id,
        events: records.len(),
        turns,
        denials,
        budget_halted,
        spent_usd,
        model,
    }
}

/// 将 JSONL 审计轨迹渲染为可读的离线时间线复盘报告。
pub fn render_replay(records: &[AuditRecord], only_blocked: bool) -> String {
    if records.is_empty() {
        return "No audit events recorded.".to_string();
    }

    let first_ts = records[0].ts_ms;
    let mut out = String::new();
    let mut shown = 0usize;

    for rec in records {
        let is_blocked_or_halt = matches!(
            &rec.event,
            AuditEvent::SandboxDecision { outcome, .. } if outcome == "denied"
        ) || matches!(&rec.event, AuditEvent::BudgetHalted { .. });

        if only_blocked && !is_blocked_or_halt {
            continue;
        }

        shown += 1;
        let offset_s = rec.ts_ms.saturating_sub(first_ts) as f64 / 1000.0;
        let prefix = format!("[#{:03} +{:>5.1}s]", rec.seq, offset_s);

        match &rec.event {
            AuditEvent::SessionStart {
                workspace,
                provider,
                model,
                shell,
                max_cost_usd,
                os_sandbox,
            } => {
                let cap = max_cost_usd
                    .map(|c| format!("${c:.4}"))
                    .unwrap_or_else(|| "unlimited".to_string());
                out.push_str(&format!(
                    "{prefix} SESSION START  provider={provider} model={model} shell={shell} os_sandbox={os_sandbox} cap={cap}\n             workspace={workspace}\n"
                ));
            }
            AuditEvent::ModelTurn {
                turn,
                input_tokens,
                cached_input_tokens,
                output_tokens,
                turn_cost_usd,
                total_cost_usd,
                context_tokens,
                stop_reason,
            } => {
                out.push_str(&format!(
                    "{prefix} MODEL TURN #{turn}  tok={input_tokens} in ({cached_input_tokens} cached) / {output_tokens} out | ctx={context_tokens} | +${turn_cost_usd:.4} (total ${total_cost_usd:.4}) | stop={}\n",
                    stop_reason.as_deref().unwrap_or("-")
                ));
            }
            AuditEvent::SandboxDecision {
                command,
                outcome,
                approved_command,
                required_approval,
                hard_deny,
                findings,
            } => {
                let tag = if outcome == "denied" {
                    if *hard_deny {
                        "SANDBOX HARD-DENY"
                    } else {
                        "SANDBOX BLOCKED"
                    }
                } else if *required_approval {
                    "SANDBOX APPROVED (MANUAL)"
                } else {
                    "SANDBOX ALLOW"
                };
                out.push_str(&format!("{prefix} {tag}  cmd=`{command}`\n"));
                if let Some(edited) = approved_command {
                    if edited != command {
                        out.push_str(&format!("             edited_cmd=`{edited}`\n"));
                    }
                }
                for finding in findings {
                    out.push_str(&format!("             - {finding}\n"));
                }
            }
            AuditEvent::ShellExec {
                command,
                exit_code,
                duration_ms,
                timed_out,
                truncated,
                os_isolated,
                output_preview,
            } => {
                out.push_str(&format!(
                    "{prefix} SHELL EXEC     exit={exit_code} {duration_ms}ms timeout={timed_out} trunc={truncated} os_isolated={os_isolated} cmd=`{command}`\n"
                ));
                if !output_preview.trim().is_empty() {
                    let first_line = output_preview.lines().next().unwrap_or("");
                    out.push_str(&format!("             out: {first_line}\n"));
                }
            }
            AuditEvent::ContextManaged { action, detail } => {
                out.push_str(&format!(
                    "{prefix} CONTEXT        action={action} | {detail}\n"
                ));
            }
            AuditEvent::BudgetHalted {
                phase,
                spent_usd,
                max_cost_usd,
                estimated_next_usd,
            } => {
                out.push_str(&format!(
                    "{prefix} BUDGET HALTED  phase={phase} spent=${spent_usd:.4}/${max_cost_usd:.4} (next est +${estimated_next_usd:.4})\n"
                ));
            }
            AuditEvent::SessionEnd {
                stop_reason,
                turns,
                tool_executions,
                sandbox_denials,
                context_prunes,
                spent_usd,
            } => {
                out.push_str(&format!(
                    "{prefix} SESSION END    stop={stop_reason} turns={turns} execs={tool_executions} denials={sandbox_denials} prunes={context_prunes} total=${spent_usd:.4}\n"
                ));
            }
        }
    }

    if shown == 0 {
        return "No blocked or budget-halted events found in this session.".to_string();
    }
    out
}

fn generate_session_id() -> String {
    let ts = unix_epoch_ms();
    let seq = SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("s-{ts}-{}-{seq}", std::process::id())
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

    #[test]
    fn round_trips_jsonl_audit_events_and_renders_filtered_replay() {
        let dir = std::env::temp_dir().join(format!(
            "freehand_box_audit_test_{}_{}",
            std::process::id(),
            unix_epoch_ms()
        ));
        fs::create_dir_all(&dir).unwrap();

        let mut writer = AuditWriter::create_in_workspace(&dir).unwrap();
        let log_path = writer.path().to_path_buf();

        writer
            .record(AuditEvent::SessionStart {
                workspace: dir.display().to_string(),
                provider: "anthropic".to_string(),
                model: "claude-sonnet-4-5".to_string(),
                shell: "pwsh".to_string(),
                max_cost_usd: Some(0.05),
                os_sandbox: "windows-job-object".to_string(),
            })
            .unwrap();
        writer
            .record(AuditEvent::SandboxDecision {
                command: "cat ../.env".to_string(),
                outcome: "denied".to_string(),
                approved_command: None,
                required_approval: false,
                hard_deny: false,
                findings: vec!["[secret.env_file] protected `.env`".to_string()],
            })
            .unwrap();
        writer
            .record(AuditEvent::BudgetHalted {
                phase: "pre-request gate".to_string(),
                spent_usd: 0.0498,
                max_cost_usd: 0.05,
                estimated_next_usd: 0.008,
            })
            .unwrap();
        writer
            .record(AuditEvent::SessionEnd {
                stop_reason: "budget_halted".to_string(),
                turns: 2,
                tool_executions: 1,
                sandbox_denials: 1,
                context_prunes: 0,
                spent_usd: 0.0498,
            })
            .unwrap();

        let loaded = load_audit_records(&log_path).unwrap();
        assert_eq!(loaded.len(), 4);
        assert_eq!(loaded[0].seq, 1);
        assert_eq!(loaded[3].seq, 4);

        let full_replay = render_replay(&loaded, false);
        assert!(full_replay.contains("SESSION START"));
        assert!(full_replay.contains("SANDBOX BLOCKED"));
        assert!(full_replay.contains("BUDGET HALTED"));

        let blocked_only = render_replay(&loaded, true);
        assert!(!blocked_only.contains("SESSION START"));
        assert!(blocked_only.contains("SANDBOX BLOCKED"));
        assert!(blocked_only.contains("BUDGET HALTED"));

        let digests = list_session_digests(&dir).unwrap();
        assert_eq!(digests.len(), 1);
        assert_eq!(digests[0].denials, 1);
        assert!(digests[0].budget_halted);

        // 损坏 JSONL 必须显式报错（Fail-Closed）
        let broken = dir.join("broken.jsonl");
        fs::write(&broken, "{\"not_valid_json\n").unwrap();
        assert!(matches!(
            load_audit_records(&broken),
            Err(AuditError::Parse { line: 1, .. })
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
