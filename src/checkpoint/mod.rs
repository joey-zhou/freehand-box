//! 安全文件检查点与 `/undo` 原子回滚（Fail-Closed，纯 Rust 零第三方依赖、零 `unsafe`）。
//!
//! 安全不变量：
//! - 快照与内容寻址对象统一落盘在 `.freehand-box/checkpoints/`（已在 `.gitignore` 中忽略）；
//! - 严格区分「本轮新建文件（回滚删除）」与「本轮前已存在文件（回滚恢复原字节，绝不误删如 `.env`）」；
//! - 单文件 `>10 MiB` 或超出单轮 `100 MiB` 捕获预算的既有文件仅登记为 `Skipped`，回滚时绝不误删；
//! - 单会话最多保留 100 个检查点；回滚前强制校验工作区边界、禁止跟随符号链接并校验对象 SHA-256。

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::sandbox::path_guard::strip_verbatim_prefix;

pub const CHECKPOINT_SCHEMA_VERSION: u32 = 1;
pub const MAX_CHECKPOINT_FILE_BYTES: u64 = 10 * 1024 * 1024;
pub const MAX_TURN_CAPTURE_BYTES: u64 = 100 * 1024 * 1024;
pub const MAX_CHECKPOINTS_PER_SESSION: usize = 100;

const MAX_DIFF_BYTES: usize = 64 * 1024;
const MAX_DIFF_LINES: usize = 8;

const SKIPPED_DIRS: &[&str] = &[
    ".git",
    ".freehand-box",
    "target",
    "node_modules",
    ".venv",
    "__pycache__",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    TooLarge,
    BudgetExceeded,
    Unreadable,
    WalkIncomplete,
}

impl SkipReason {
    pub fn label(&self) -> &'static str {
        match self {
            Self::TooLarge => "exceeds 10 MiB per-file limit",
            Self::BudgetExceeded => "exceeds 100 MiB per-turn capture budget",
            Self::Unreadable => "file unreadable during capture",
            Self::WalkIncomplete => "directory scan incomplete before tool execution",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FilePreState {
    /// 事前已确认不存在；回滚时允许安全删除本轮新建文件。
    Missing,
    /// 事前已存在且已将原始字节写入内容寻址仓库。
    Existing { sha256: String, size: u64 },
    /// 事前已存在（或无法确认缺失），因体积/预算/读取限制跳过内容捕获；回滚时绝不删除。
    Skipped { size: u64, reason: SkipReason },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FilePostState {
    Missing,
    Present { sha256: Option<String>, size: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDelta {
    /// 相对工作区根的规范路径（统一使用 `/` 分隔）。
    pub rel_path: String,
    pub before: FilePreState,
    pub after: FilePostState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCheckpoint {
    pub id: u64,
    pub ts_ms: u64,
    pub tool_call_id: String,
    pub command: String,
    pub changes: Vec<FileDelta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CheckpointManifest {
    schema_version: u32,
    session_id: String,
    workspace: String,
    next_id: u64,
    checkpoints: Vec<FileCheckpoint>,
}

/// 单步工具调用执行前捕获的内存态快照句柄。
pub struct PendingCheckpoint {
    tool_call_id: String,
    command: String,
    walk_complete: bool,
    /// 以平台规范键存储 `rel_path -> pre_state`。
    before_files: HashMap<String, (String, FilePreState)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointSummary {
    pub id: u64,
    pub changed_files: usize,
    pub created_files: usize,
    pub modified_or_deleted_files: usize,
    pub skipped_files: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UndoActionKind {
    DeleteCreated,
    RestoreExisting {
        sha256: String,
        size: u64,
        deleted_now: bool,
        diff_preview: Vec<String>,
    },
    AlreadyClean,
    SkipProtected {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoAction {
    pub rel_path: String,
    pub kind: UndoActionKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoPlan {
    pub session_id: String,
    pub checkpoint_ids: Vec<u64>,
    pub actions: Vec<UndoAction>,
}

impl UndoPlan {
    pub fn format_preview(&self) -> String {
        if self.checkpoint_ids.is_empty() {
            return "No checkpoints to undo.".to_string();
        }
        let ids: Vec<String> = self
            .checkpoint_ids
            .iter()
            .map(|id| format!("#{id}"))
            .collect();
        let mut out = format!(
            "Undo plan for session `{}` ({} checkpoint(s): {}):\n",
            self.session_id,
            self.checkpoint_ids.len(),
            ids.join(", ")
        );
        for action in &self.actions {
            match &action.kind {
                UndoActionKind::DeleteCreated => {
                    out.push_str(&format!(
                        "  DELETE   {} (created in checkpoint, will be removed)\n",
                        action.rel_path
                    ));
                }
                UndoActionKind::RestoreExisting {
                    sha256,
                    size,
                    deleted_now,
                    diff_preview,
                } => {
                    let state = if *deleted_now { "deleted" } else { "modified" };
                    let short = &sha256[..sha256.len().min(12)];
                    out.push_str(&format!(
                        "  RESTORE  {} ({state}, restore {size} bytes, sha256={short})\n",
                        action.rel_path
                    ));
                    for line in diff_preview {
                        out.push_str(&format!("           {line}\n"));
                    }
                }
                UndoActionKind::AlreadyClean => {
                    out.push_str(&format!(
                        "  UNCHANGED {} (already matches pre-checkpoint state)\n",
                        action.rel_path
                    ));
                }
                UndoActionKind::SkipProtected { reason } => {
                    out.push_str(&format!(
                        "  SKIP     {} (preserved, never deleted: {reason})\n",
                        action.rel_path
                    ));
                }
            }
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoReport {
    pub session_id: String,
    pub undone_checkpoint_ids: Vec<u64>,
    pub deleted: usize,
    pub restored: usize,
    pub skipped: usize,
    pub unchanged: usize,
    pub details: Vec<String>,
}

impl UndoReport {
    pub fn format_summary(&self) -> String {
        let ids: Vec<String> = self
            .undone_checkpoint_ids
            .iter()
            .map(|id| format!("#{id}"))
            .collect();
        let mut out = format!(
            "Undid {} checkpoint(s) [{}] in session `{}`: {} restored, {} deleted, {} skipped, {} unchanged.\n",
            self.undone_checkpoint_ids.len(),
            ids.join(", "),
            self.session_id,
            self.restored,
            self.deleted,
            self.skipped,
            self.unchanged
        );
        for line in &self.details {
            out.push_str(&format!("  {line}\n"));
        }
        out
    }
}

pub fn checkpoints_dir(workspace: &Path) -> PathBuf {
    workspace.join(".freehand-box").join("checkpoints")
}

fn blobs_dir(dir: &Path) -> PathBuf {
    dir.join("blobs")
}

fn manifest_path(dir: &Path, session_id: &str) -> PathBuf {
    dir.join(format!("{session_id}.json"))
}

pub fn is_valid_checkpoint_session_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// 会话级文件检查点存储。
pub struct CheckpointStore {
    workspace: PathBuf,
    dir: PathBuf,
    manifest: CheckpointManifest,
}

impl CheckpointStore {
    /// 打开或初始化指定会话的检查点清单（工作区不一致或损坏清单均 Fail-Closed 拒绝）。
    pub fn open(workspace: &Path, session_id: &str) -> Result<Self, String> {
        if !is_valid_checkpoint_session_id(session_id) {
            return Err(format!("invalid session id `{session_id}`"));
        }
        let canon_ws = fs::canonicalize(workspace).map_err(|err| {
            format!(
                "cannot canonicalize workspace `{}` for checkpoints: {err}",
                workspace.display()
            )
        })?;
        let dir = checkpoints_dir(&canon_ws);
        let path = manifest_path(&dir, session_id);

        let manifest = if path.exists() {
            let raw = fs::read_to_string(&path).map_err(|err| {
                format!(
                    "failed to read checkpoint manifest `{}`: {err}",
                    path.display()
                )
            })?;
            let parsed: CheckpointManifest = serde_json::from_str(&raw).map_err(|err| {
                format!(
                    "corrupted checkpoint manifest `{}` (fail-closed): {err}",
                    path.display()
                )
            })?;
            if parsed.schema_version != CHECKPOINT_SCHEMA_VERSION || parsed.session_id != session_id
            {
                return Err(format!(
                    "incompatible checkpoint manifest metadata for session `{session_id}`"
                ));
            }
            let stored_ws = fs::canonicalize(&parsed.workspace)
                .map_err(|err| format!("checkpoint workspace invalid: {err}"))?;
            if stored_ws != canon_ws {
                return Err(format!(
                    "checkpoint session `{session_id}` belongs to `{}`, not `{}`",
                    parsed.workspace,
                    canon_ws.display()
                ));
            }
            parsed
        } else {
            CheckpointManifest {
                schema_version: CHECKPOINT_SCHEMA_VERSION,
                session_id: session_id.to_string(),
                workspace: strip_verbatim_prefix(&canon_ws).display().to_string(),
                next_id: 1,
                checkpoints: Vec::new(),
            }
        };

        Ok(Self {
            workspace: canon_ws,
            dir,
            manifest,
        })
    }

    pub fn session_id(&self) -> &str {
        &self.manifest.session_id
    }

    pub fn list_checkpoints(&self) -> &[FileCheckpoint] {
        &self.manifest.checkpoints
    }

    pub fn checkpoint_count(&self) -> usize {
        self.manifest.checkpoints.len()
    }

    /// 查找工作区内最近更新过的检查点会话 ID。
    pub fn latest_session_id(workspace: &Path) -> Result<Option<String>, String> {
        let dir = checkpoints_dir(workspace);
        if !dir.is_dir() {
            return Ok(None);
        }
        let mut entries: Vec<(u64, u64, String)> = Vec::new();
        let rd = fs::read_dir(&dir)
            .map_err(|err| format!("read checkpoints dir `{}`: {err}", dir.display()))?;
        for entry in rd.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(parsed) = serde_json::from_str::<CheckpointManifest>(&raw) else {
                continue;
            };
            if parsed.checkpoints.is_empty() {
                continue;
            }
            let last_ts = parsed.checkpoints.last().map(|c| c.ts_ms).unwrap_or(0);
            let mtime = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            entries.push((last_ts, mtime, parsed.session_id));
        }
        entries.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.cmp(&a.2))
        });
        Ok(entries.into_iter().next().map(|(_, _, id)| id))
    }

    /// 在写/改文件工具执行前扫描工作区并持久化既有文件快照对象（跳过大文件与超预算部分，绝不阻塞读取 `.env` 备份）。
    pub fn capture_before(
        &self,
        tool_call_id: &str,
        command: &str,
    ) -> Result<PendingCheckpoint, String> {
        let blob_root = blobs_dir(&self.dir);
        fs::create_dir_all(&blob_root).map_err(|err| {
            format!(
                "create checkpoint blobs dir `{}`: {err}",
                blob_root.display()
            )
        })?;

        let mut files = Vec::new();
        let mut walk_complete = true;
        walk_workspace_files(
            &self.workspace,
            &self.workspace,
            &mut files,
            &mut walk_complete,
        );

        let mut before_files = HashMap::with_capacity(files.len());
        let mut captured_bytes = 0u64;

        for (rel_path, full_path, size) in files {
            let key = path_key(&rel_path);
            let state = if size > MAX_CHECKPOINT_FILE_BYTES {
                FilePreState::Skipped {
                    size,
                    reason: SkipReason::TooLarge,
                }
            } else if captured_bytes.saturating_add(size) > MAX_TURN_CAPTURE_BYTES {
                FilePreState::Skipped {
                    size,
                    reason: SkipReason::BudgetExceeded,
                }
            } else {
                match fs::read(&full_path) {
                    Ok(bytes) => {
                        let actual_size = bytes.len() as u64;
                        if actual_size > MAX_CHECKPOINT_FILE_BYTES {
                            FilePreState::Skipped {
                                size: actual_size,
                                reason: SkipReason::TooLarge,
                            }
                        } else if captured_bytes.saturating_add(actual_size)
                            > MAX_TURN_CAPTURE_BYTES
                        {
                            FilePreState::Skipped {
                                size: actual_size,
                                reason: SkipReason::BudgetExceeded,
                            }
                        } else {
                            let hash = sha256_hex(&bytes);
                            write_blob_if_absent(&blob_root, &hash, &bytes)?;
                            captured_bytes = captured_bytes.saturating_add(actual_size);
                            FilePreState::Existing {
                                sha256: hash,
                                size: actual_size,
                            }
                        }
                    }
                    Err(_) => FilePreState::Skipped {
                        size,
                        reason: SkipReason::Unreadable,
                    },
                }
            };
            before_files.insert(key, (rel_path, state));
        }

        Ok(PendingCheckpoint {
            tool_call_id: tool_call_id.to_string(),
            command: command.to_string(),
            walk_complete,
            before_files,
        })
    }

    /// 在工具执行完毕后对比差异；仅当存在实际增删改时落盘检查点记录，并裁剪超出 100 条的旧检查点。
    pub fn commit_after(
        &mut self,
        pending: PendingCheckpoint,
    ) -> Result<Option<CheckpointSummary>, String> {
        let mut after_list = Vec::new();
        let mut after_walk_complete = true;
        walk_workspace_files(
            &self.workspace,
            &self.workspace,
            &mut after_list,
            &mut after_walk_complete,
        );

        let mut after_map: HashMap<String, (String, PathBuf, u64)> =
            HashMap::with_capacity(after_list.len());
        for (rel, full, size) in after_list {
            after_map.insert(path_key(&rel), (rel, full, size));
        }

        let mut changes_by_key: BTreeMap<String, FileDelta> = BTreeMap::new();
        let mut created_files = 0usize;
        let mut modified_or_deleted_files = 0usize;
        let mut skipped_files = 0usize;

        // 1. 检查事前已存在文件的修改或删除
        for (key, (rel_path, before_state)) in &pending.before_files {
            match after_map.get(key) {
                None => {
                    // 仅当本次扫描确认该路径确实已不存在（而非目录读取失败）时才记为删除。
                    let target = self.workspace.join(rel_path);
                    let really_missing = matches!(
                        fs::symlink_metadata(&target),
                        Err(err) if err.kind() == ErrorKind::NotFound
                    );
                    if !really_missing {
                        continue;
                    }
                    match before_state {
                        FilePreState::Existing { .. } => modified_or_deleted_files += 1,
                        FilePreState::Skipped { .. } => skipped_files += 1,
                        FilePreState::Missing => continue,
                    }
                    changes_by_key.insert(
                        key.clone(),
                        FileDelta {
                            rel_path: rel_path.clone(),
                            before: before_state.clone(),
                            after: FilePostState::Missing,
                        },
                    );
                }
                Some((_, full_path, after_size)) => match before_state {
                    FilePreState::Existing {
                        sha256: before_hash,
                        size: before_size,
                    } => {
                        let (changed, after_hash) = if after_size != before_size {
                            let h = if *after_size <= MAX_CHECKPOINT_FILE_BYTES {
                                fs::read(full_path).ok().map(|b| sha256_hex(&b))
                            } else {
                                None
                            };
                            (true, h)
                        } else if *after_size <= MAX_CHECKPOINT_FILE_BYTES {
                            match fs::read(full_path) {
                                Ok(bytes) => {
                                    let h = sha256_hex(&bytes);
                                    (h != *before_hash, Some(h))
                                }
                                Err(_) => (false, None),
                            }
                        } else {
                            (true, None)
                        };
                        if changed {
                            modified_or_deleted_files += 1;
                            changes_by_key.insert(
                                key.clone(),
                                FileDelta {
                                    rel_path: rel_path.clone(),
                                    before: before_state.clone(),
                                    after: FilePostState::Present {
                                        sha256: after_hash,
                                        size: *after_size,
                                    },
                                },
                            );
                        }
                    }
                    FilePreState::Skipped {
                        size: before_size, ..
                    } => {
                        if after_size != before_size {
                            skipped_files += 1;
                            changes_by_key.insert(
                                key.clone(),
                                FileDelta {
                                    rel_path: rel_path.clone(),
                                    before: before_state.clone(),
                                    after: FilePostState::Present {
                                        sha256: None,
                                        size: *after_size,
                                    },
                                },
                            );
                        }
                    }
                    FilePreState::Missing => {}
                },
            }
        }

        // 2. 检查本轮新建文件（若事前扫描不完整，一律标 Skipped 防止误删既有文件）
        for (key, (rel_path, full_path, after_size)) in &after_map {
            if pending.before_files.contains_key(key) {
                continue;
            }
            let after_hash = if *after_size <= MAX_CHECKPOINT_FILE_BYTES {
                fs::read(full_path).ok().map(|b| sha256_hex(&b))
            } else {
                None
            };
            let before = if pending.walk_complete {
                created_files += 1;
                FilePreState::Missing
            } else {
                skipped_files += 1;
                FilePreState::Skipped {
                    size: *after_size,
                    reason: SkipReason::WalkIncomplete,
                }
            };
            changes_by_key.insert(
                key.clone(),
                FileDelta {
                    rel_path: rel_path.clone(),
                    before,
                    after: FilePostState::Present {
                        sha256: after_hash,
                        size: *after_size,
                    },
                },
            );
        }

        if changes_by_key.is_empty() {
            return Ok(None);
        }

        let id = self.manifest.next_id;
        self.manifest.next_id = self.manifest.next_id.saturating_add(1);
        let changes: Vec<FileDelta> = changes_by_key.into_values().collect();
        let total = changes.len();

        self.manifest.checkpoints.push(FileCheckpoint {
            id,
            ts_ms: unix_epoch_ms(),
            tool_call_id: pending.tool_call_id,
            command: pending.command,
            changes,
        });

        let mut pruned = false;
        if self.manifest.checkpoints.len() > MAX_CHECKPOINTS_PER_SESSION {
            let excess = self.manifest.checkpoints.len() - MAX_CHECKPOINTS_PER_SESSION;
            self.manifest.checkpoints.drain(0..excess);
            pruned = true;
        }

        self.save_manifest()?;
        if pruned {
            let _ = gc_unreferenced_blobs(&self.dir);
        }

        Ok(Some(CheckpointSummary {
            id,
            changed_files: total,
            created_files,
            modified_or_deleted_files,
            skipped_files,
        }))
    }

    /// 预览最近 `steps` 个检查点的净回滚计划（不修改工作区文件或弹出检查点）。
    pub fn preview_undo(&self, steps: usize) -> Result<UndoPlan, String> {
        if steps == 0 {
            return Err("undo steps must be >= 1".to_string());
        }
        if self.manifest.checkpoints.is_empty() {
            return Ok(UndoPlan {
                session_id: self.manifest.session_id.clone(),
                checkpoint_ids: Vec::new(),
                actions: Vec::new(),
            });
        }

        let count = steps.min(self.manifest.checkpoints.len());
        let start = self.manifest.checkpoints.len() - count;
        let selected = &self.manifest.checkpoints[start..];

        // 从新到旧合并，每个文件最终以该回滚窗口内最早涉及它的检查点的事前状态为准。
        let mut net: BTreeMap<String, (String, FilePreState)> = BTreeMap::new();
        for cp in selected.iter().rev() {
            for delta in &cp.changes {
                net.insert(
                    path_key(&delta.rel_path),
                    (delta.rel_path.clone(), delta.before.clone()),
                );
            }
        }

        let blob_root = blobs_dir(&self.dir);
        let mut actions = Vec::with_capacity(net.len());

        for (_, (rel_path, before_state)) in net {
            let target = self.safe_resolve_target(&rel_path)?;
            let kind = match before_state {
                FilePreState::Missing => match fs::symlink_metadata(&target) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(format!(
                            "refusing to remove symlink `{rel_path}` during undo (fail-closed)"
                        ));
                    }
                    Ok(meta) if meta.is_file() => UndoActionKind::DeleteCreated,
                    Ok(_) => UndoActionKind::SkipProtected {
                        reason: "target is no longer a regular file".to_string(),
                    },
                    Err(err) if err.kind() == ErrorKind::NotFound => UndoActionKind::AlreadyClean,
                    Err(err) => {
                        return Err(format!("cannot inspect `{rel_path}` for undo: {err}"));
                    }
                },
                FilePreState::Existing { sha256, size } => {
                    let expected_bytes = read_verified_blob(&blob_root, &sha256)?;
                    match fs::symlink_metadata(&target) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            return Err(format!(
                                "refusing to overwrite symlink `{rel_path}` during undo (fail-closed)"
                            ));
                        }
                        Ok(meta) if meta.is_file() => {
                            let cur_bytes = fs::read(&target)
                                .map_err(|err| format!("read `{rel_path}` failed: {err}"))?;
                            if sha256_hex(&cur_bytes) == sha256 {
                                UndoActionKind::AlreadyClean
                            } else {
                                UndoActionKind::RestoreExisting {
                                    sha256,
                                    size,
                                    deleted_now: false,
                                    diff_preview: compact_diff_preview(&cur_bytes, &expected_bytes),
                                }
                            }
                        }
                        Ok(_) => {
                            return Err(format!(
                                "refusing to overwrite non-file `{rel_path}` during undo (fail-closed)"
                            ));
                        }
                        Err(err) if err.kind() == ErrorKind::NotFound => {
                            UndoActionKind::RestoreExisting {
                                sha256,
                                size,
                                deleted_now: true,
                                diff_preview: Vec::new(),
                            }
                        }
                        Err(err) => {
                            return Err(format!("cannot inspect `{rel_path}` for undo: {err}"));
                        }
                    }
                }
                FilePreState::Skipped { reason, .. } => UndoActionKind::SkipProtected {
                    reason: reason.label().to_string(),
                },
            };
            actions.push(UndoAction { rel_path, kind });
        }

        Ok(UndoPlan {
            session_id: self.manifest.session_id.clone(),
            checkpoint_ids: selected.iter().map(|c| c.id).collect(),
            actions,
        })
    }

    /// 原子执行回滚：先完成全量边界与 SHA-256 预检，全部通过后再落盘并弹出已回滚检查点。
    pub fn apply_undo(&mut self, steps: usize) -> Result<UndoReport, String> {
        let plan = self.preview_undo(steps)?;
        if plan.checkpoint_ids.is_empty() {
            return Ok(UndoReport {
                session_id: plan.session_id,
                undone_checkpoint_ids: Vec::new(),
                deleted: 0,
                restored: 0,
                skipped: 0,
                unchanged: 0,
                details: Vec::new(),
            });
        }

        let blob_root = blobs_dir(&self.dir);
        let mut deleted = 0usize;
        let mut restored = 0usize;
        let mut skipped = 0usize;
        let mut unchanged = 0usize;
        let mut details = Vec::new();

        for action in &plan.actions {
            let target = self.safe_resolve_target(&action.rel_path)?;
            match &action.kind {
                UndoActionKind::DeleteCreated => {
                    fs::remove_file(&target).map_err(|err| {
                        format!("failed to delete created file `{}`: {err}", action.rel_path)
                    })?;
                    deleted += 1;
                    details.push(format!("DELETE   {}", action.rel_path));
                }
                UndoActionKind::RestoreExisting { sha256, size, .. } => {
                    let bytes = read_verified_blob(&blob_root, sha256)?;
                    atomic_write_file(&target, &bytes)?;
                    restored += 1;
                    details.push(format!("RESTORE  {} ({size} bytes)", action.rel_path));
                }
                UndoActionKind::AlreadyClean => {
                    unchanged += 1;
                }
                UndoActionKind::SkipProtected { reason } => {
                    skipped += 1;
                    details.push(format!("SKIP     {} ({reason})", action.rel_path));
                }
            }
        }

        let count = plan.checkpoint_ids.len();
        let new_len = self.manifest.checkpoints.len().saturating_sub(count);
        self.manifest.checkpoints.truncate(new_len);
        self.save_manifest()?;
        let _ = gc_unreferenced_blobs(&self.dir);

        Ok(UndoReport {
            session_id: plan.session_id,
            undone_checkpoint_ids: plan.checkpoint_ids,
            deleted,
            restored,
            skipped,
            unchanged,
            details,
        })
    }

    fn save_manifest(&self) -> Result<(), String> {
        fs::create_dir_all(&self.dir)
            .map_err(|err| format!("create checkpoints dir `{}`: {err}", self.dir.display()))?;
        let path = manifest_path(&self.dir, &self.manifest.session_id);
        let encoded = serde_json::to_string_pretty(&self.manifest)
            .map_err(|err| format!("encode checkpoint manifest: {err}"))?;
        atomic_write_file(&path, encoded.as_bytes())
    }

    /// 校验相对路径绝不越出工作区根目录、绝不指向 `.git` / `.freehand-box` 且不经由符号链接逃逸。
    fn safe_resolve_target(&self, rel_path: &str) -> Result<PathBuf, String> {
        if rel_path.is_empty() || rel_path.contains('\0') {
            return Err("invalid empty checkpoint path".to_string());
        }
        let rel = Path::new(rel_path);
        if rel.is_absolute() {
            return Err(format!(
                "refusing absolute path `{rel_path}` in checkpoint (fail-closed)"
            ));
        }

        let mut parts = Vec::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => {
                    let s = seg.to_string_lossy();
                    if parts.is_empty() && (s == ".git" || s == ".freehand-box") {
                        return Err(format!(
                            "refusing protected internal path `{rel_path}` in checkpoint"
                        ));
                    }
                    parts.push(seg);
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(format!(
                        "refusing escaping path `{rel_path}` in checkpoint (fail-closed)"
                    ));
                }
            }
        }
        if parts.is_empty() {
            return Err(format!("invalid checkpoint path `{rel_path}`"));
        }

        // 逐级检查已存在的祖先目录不能是符号链接。
        let mut cursor = self.workspace.clone();
        for (idx, seg) in parts.iter().enumerate() {
            cursor.push(seg);
            if idx + 1 < parts.len() {
                if let Ok(meta) = fs::symlink_metadata(&cursor) {
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "refusing path traversing symlink `{}` during undo (fail-closed)",
                            cursor.display()
                        ));
                    }
                    let canon = fs::canonicalize(&cursor)
                        .map_err(|err| format!("canonicalize `{}`: {err}", cursor.display()))?;
                    if !canon.starts_with(&self.workspace) {
                        return Err(format!(
                            "refusing path escaping workspace `{rel_path}` (fail-closed)"
                        ));
                    }
                }
            }
        }
        Ok(cursor)
    }
}

fn walk_workspace_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf, u64)>,
    walk_complete: &mut bool,
) {
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => {
            *walk_complete = false;
            return;
        }
    };

    for entry_res in rd {
        let Ok(entry) = entry_res else {
            *walk_complete = false;
            continue;
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            *walk_complete = false;
            continue;
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if SKIPPED_DIRS
                .iter()
                .any(|d| name_str.eq_ignore_ascii_case(d))
            {
                continue;
            }
            walk_workspace_files(root, &path, out, walk_complete);
        } else if ft.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                let rel_norm = rel
                    .components()
                    .filter_map(|c| match c {
                        Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("/");
                if !rel_norm.is_empty() {
                    out.push((rel_norm, path, meta.len()));
                }
            }
        }
    }
}

fn write_blob_if_absent(blob_root: &Path, sha256: &str, bytes: &[u8]) -> Result<(), String> {
    let path = blob_root.join(sha256);
    if path.exists() {
        return Ok(());
    }
    atomic_write_file(&path, bytes)
}

fn read_verified_blob(blob_root: &Path, expected_sha256: &str) -> Result<Vec<u8>, String> {
    if !is_valid_sha256_hex(expected_sha256) {
        return Err(format!(
            "invalid blob hash `{expected_sha256}` (fail-closed)"
        ));
    }
    let path = blob_root.join(expected_sha256);
    let bytes = fs::read(&path).map_err(|err| {
        format!("missing checkpoint blob `{expected_sha256}` (fail-closed): {err}")
    })?;
    let actual = sha256_hex(&bytes);
    if actual != expected_sha256 {
        return Err(format!(
            "checkpoint blob hash mismatch for `{expected_sha256}` (got `{actual}`, fail-closed)"
        ));
    }
    Ok(bytes)
}

fn gc_unreferenced_blobs(dir: &Path) -> Result<(), String> {
    let blob_root = blobs_dir(dir);
    if !blob_root.is_dir() {
        return Ok(());
    }
    let mut keep = HashSet::new();
    let rd = fs::read_dir(dir).map_err(|err| format!("read `{}`: {err}", dir.display()))?;
    for entry in rd.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            // 读取失败时中止 GC，避免误删仍在引用的对象。
            return Ok(());
        };
        let Ok(manifest) = serde_json::from_str::<CheckpointManifest>(&raw) else {
            return Ok(());
        };
        for cp in manifest.checkpoints {
            for delta in cp.changes {
                if let FilePreState::Existing { sha256, .. } = delta.before {
                    keep.insert(sha256);
                }
            }
        }
    }
    if let Ok(blobs) = fs::read_dir(&blob_root) {
        for entry in blobs.flatten() {
            let name = entry.file_name();
            let key = name.to_string_lossy();
            if is_valid_sha256_hex(&key) && !keep.contains(key.as_ref()) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
    Ok(())
}

fn atomic_write_file(target: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("create parent dir `{}`: {err}", parent.display()))?;
        }
    }
    let tmp_name = format!(
        ".{}.{}.{}.tmp",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file"),
        std::process::id(),
        unix_epoch_ms()
    );
    let tmp_path = target.with_file_name(tmp_name);
    fs::write(&tmp_path, bytes)
        .map_err(|err| format!("write temp file `{}`: {err}", tmp_path.display()))?;
    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "atomic rename to `{}` failed: {err}",
            target.display()
        ));
    }
    Ok(())
}

fn compact_diff_preview(current: &[u8], restore: &[u8]) -> Vec<String> {
    if current.len() > MAX_DIFF_BYTES || restore.len() > MAX_DIFF_BYTES {
        return vec![format!(
            "diff omitted (current {} bytes -> restore {} bytes)",
            current.len(),
            restore.len()
        )];
    }
    let (Ok(cur_s), Ok(res_s)) = (std::str::from_utf8(current), std::str::from_utf8(restore))
    else {
        return vec![format!(
            "binary change (current {} bytes -> restore {} bytes)",
            current.len(),
            restore.len()
        )];
    };
    let cur_lines: Vec<&str> = cur_s.lines().collect();
    let res_lines: Vec<&str> = res_s.lines().collect();
    let mut lines = Vec::new();
    let max_len = cur_lines.len().max(res_lines.len());
    for i in 0..max_len {
        let c = cur_lines.get(i).copied();
        let r = res_lines.get(i).copied();
        if c == r {
            continue;
        }
        if let Some(old_line) = c {
            lines.push(format!("- L{}: {}", i + 1, truncate_line(old_line, 96)));
            if lines.len() >= MAX_DIFF_LINES {
                lines.push("... (more lines omitted)".to_string());
                break;
            }
        }
        if let Some(new_line) = r {
            lines.push(format!("+ L{}: {}", i + 1, truncate_line(new_line, 96)));
            if lines.len() >= MAX_DIFF_LINES {
                lines.push("... (more lines omitted)".to_string());
                break;
            }
        }
    }
    lines
}

fn truncate_line(line: &str, max_bytes: usize) -> &str {
    if line.len() <= max_bytes {
        return line;
    }
    let mut cut = max_bytes;
    while cut > 0 && !line.is_char_boundary(cut) {
        cut -= 1;
    }
    &line[..cut]
}

fn path_key(rel: &str) -> String {
    #[cfg(windows)]
    {
        rel.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        rel.to_string()
    }
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn unix_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 纯 Rust FIPS 180-4 SHA-256（避免引入额外加密依赖以严守 `<5MB` 体积预算）。
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.chunks_exact(64) {
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempWs(PathBuf);
    impl TempWs {
        fn new() -> Self {
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "freehand_box_ckpt_{}_{}_{}",
                std::process::id(),
                unix_epoch_ms(),
                id
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempWs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn sha256_matches_standard_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn distinguishes_created_vs_existing_files_and_never_deletes_dotenv_on_undo() {
        let ws = TempWs::new();
        fs::write(ws.0.join(".env"), "API_KEY=original\n").unwrap();
        fs::write(ws.0.join("keep.txt"), "hello world\n").unwrap();
        let mut store = CheckpointStore::open(&ws.0, "sess-undo-1").unwrap();

        // Turn 1: 修改既有 .env、删除 keep.txt、新建 created.txt
        let pending1 = store.capture_before("tc1", "edit files").unwrap();
        fs::write(ws.0.join(".env"), "API_KEY=corrupted\n").unwrap();
        fs::remove_file(ws.0.join("keep.txt")).unwrap();
        fs::write(ws.0.join("created.txt"), "new file\n").unwrap();
        let sum1 = store.commit_after(pending1).unwrap().unwrap();
        assert_eq!(sum1.created_files, 1);
        assert_eq!(sum1.modified_or_deleted_files, 2);

        // --dry-run 预览不应改动磁盘也不弹出检查点
        let plan = store.preview_undo(1).unwrap();
        let preview = plan.format_preview();
        assert!(preview.contains("DELETE   created.txt"));
        assert!(preview.contains("RESTORE  .env"));
        assert!(preview.contains("RESTORE  keep.txt"));
        assert!(ws.0.join("created.txt").exists());
        assert_eq!(store.checkpoint_count(), 1);

        // 真实回滚：新建文件删除，既有 .env 与 keep.txt 原样恢复
        let report = store.apply_undo(1).unwrap();
        assert_eq!(report.deleted, 1);
        assert_eq!(report.restored, 2);
        assert!(!ws.0.join("created.txt").exists());
        assert_eq!(
            fs::read_to_string(ws.0.join(".env")).unwrap(),
            "API_KEY=original\n"
        );
        assert_eq!(
            fs::read_to_string(ws.0.join("keep.txt")).unwrap(),
            "hello world\n"
        );
        assert_eq!(store.checkpoint_count(), 0);
    }

    #[test]
    fn skips_oversized_files_safely_and_caps_session_history_at_100() {
        let ws = TempWs::new();
        let big_path = ws.0.join("large.bin");
        let big_file = fs::File::create(&big_path).unwrap();
        big_file.set_len(MAX_CHECKPOINT_FILE_BYTES + 1).unwrap();
        drop(big_file);

        let mut store = CheckpointStore::open(&ws.0, "sess-cap-1").unwrap();
        // 大文件在修改后仍应标为 Skipped，回滚时绝不删除
        let p_big = store.capture_before("tc0", "shrink big").unwrap();
        fs::write(&big_path, b"tiny").unwrap();
        let s_big = store.commit_after(p_big).unwrap().unwrap();
        assert_eq!(s_big.skipped_files, 1);
        let r_big = store.apply_undo(1).unwrap();
        assert_eq!(r_big.skipped, 1);
        assert_eq!(r_big.deleted, 0);
        assert!(big_path.exists());

        // 连续提交 105 次变更，单会话最多保留 100 个检查点
        fs::remove_file(&big_path).unwrap();
        let target = ws.0.join("counter.txt");
        fs::write(&target, "0").unwrap();
        for i in 1..=105 {
            let p = store.capture_before(&format!("tc{i}"), "bump").unwrap();
            fs::write(&target, format!("{i}")).unwrap();
            assert!(store.commit_after(p).unwrap().is_some());
        }
        assert_eq!(store.checkpoint_count(), MAX_CHECKPOINTS_PER_SESSION);
        assert_eq!(store.list_checkpoints().first().unwrap().id, 7);
        assert_eq!(store.list_checkpoints().last().unwrap().id, 106);

        // 损坏对象校验 Fail-Closed
        let last_hash = match &store.list_checkpoints().last().unwrap().changes[0].before {
            FilePreState::Existing { sha256, .. } => sha256.clone(),
            other => panic!("expected Existing, got {other:?}"),
        };
        let blob_path = blobs_dir(&checkpoints_dir(&store.workspace)).join(last_hash);
        fs::write(&blob_path, b"tampered").unwrap();
        assert!(store.apply_undo(1).unwrap_err().contains("hash mismatch"));
        assert_eq!(store.checkpoint_count(), MAX_CHECKPOINTS_PER_SESSION);
    }

    #[test]
    fn multi_step_undo_collapses_created_then_modified_file_into_delete() {
        let ws = TempWs::new();
        let mut store = CheckpointStore::open(&ws.0, "sess-multi-1").unwrap();

        let p1 = store.capture_before("tc1", "create").unwrap();
        fs::write(ws.0.join("note.txt"), "v1").unwrap();
        store.commit_after(p1).unwrap().unwrap();

        let p2 = store.capture_before("tc2", "modify").unwrap();
        fs::write(ws.0.join("note.txt"), "v2").unwrap();
        store.commit_after(p2).unwrap().unwrap();

        let plan = store.preview_undo(2).unwrap();
        assert_eq!(plan.actions.len(), 1);
        assert_eq!(plan.actions[0].kind, UndoActionKind::DeleteCreated);

        let report = store.apply_undo(2).unwrap();
        assert_eq!(report.deleted, 1);
        assert!(!ws.0.join("note.txt").exists());
        assert_eq!(store.checkpoint_count(), 0);
    }
}
