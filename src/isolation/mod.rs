//! 操作系统级内核沙盒加固（全仓维持 `#![forbid(unsafe_code)]`）：
//! - Windows：基于 `win32job` 的 Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`），保证超时/退出时内核原子回收整棵子孙进程树；
//! - Linux：基于 `landlock` LSM 的内核文件系统隔离（仅工作区与 `/tmp` 可写，系统目录只读）。

use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// OS 级内核沙盒加固模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OsSandboxMode {
    /// 仅启用用户态路径围栏与命令规则，不套用 OS 内核隔离。
    Off,
    /// 默认启用：在支持的系统（Windows Job Object / Linux Landlock）自动加固，不支持时平滑降级。
    #[default]
    Auto,
    /// 严格模式（Fail-Closed）：若当前内核/宿主环境无法施加 OS 级隔离则直接拒绝执行。
    Strict,
}

impl OsSandboxMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Auto => "auto",
            Self::Strict => "strict",
        }
    }

    pub fn parse_name(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "disabled" => Ok(Self::Off),
            "auto" | "best_effort" | "best-effort" => Ok(Self::Auto),
            "strict" | "required" | "enforce" => Ok(Self::Strict),
            other => Err(format!(
                "invalid `--os-sandbox` mode `{other}` (expected `off`, `auto`, or `strict`)"
            )),
        }
    }
}

impl fmt::Display for OsSandboxMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 当前平台支持的 OS 级内核隔离后端名称。
pub fn os_sandbox_backend_name() -> &'static str {
    #[cfg(windows)]
    {
        "Windows Job Object (KILL_ON_JOB_CLOSE process-tree confinement)"
    }
    #[cfg(target_os = "linux")]
    {
        "Linux Landlock LSM (workspace RW / system RO)"
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        "policy-only (kernel isolation planned on this OS)"
    }
}

/// 探测当前主机 OS 内核隔离能力（纯轻量探测 <1ms，供 `doctor` 展示）。
pub fn probe_os_sandbox() -> Result<String, String> {
    #[cfg(windows)]
    {
        let mut info = win32job::ExtendedLimitInfo::new();
        info.limit_kill_on_job_close();
        let job = win32job::Job::create_with_limit_info(&mut info)
            .map_err(|err| format!("CreateJobObject failed: {err}"))?;
        let queried = job
            .query_extended_limit_info()
            .map_err(|err| format!("QueryInformationJobObject failed: {err}"))?;
        drop(job);
        let flags = queried.0.BasicLimitInformation.LimitFlags;
        Ok(format!("Windows Job Object OK (flags=0x{flags:x})"))
    }
    #[cfg(target_os = "linux")]
    {
        use landlock::{Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr, ABI};
        let abi = ABI::V5;
        let created = Ruleset::default()
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(AccessFs::from_all(abi))
            .and_then(|r| r.create());
        match created {
            Ok(_) => Ok("Linux Landlock LSM available (ABI up to v5)".to_string()),
            Err(err) => Err(format!("Linux Landlock unavailable: {err}")),
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Ok("policy-only on this OS".to_string())
    }
}

/// 判断当前可执行文件是否为真正的 `freehand-box` 入口（避免单元测试 harness 二进制自调失败）。
pub fn resolve_trampoline_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let stem = exe.file_stem()?.to_str()?.to_ascii_lowercase();
    if stem == "freehand-box" {
        Some(exe)
    } else {
        None
    }
}

/// 隐藏子命令 `__isolate-exec` 入口：先对当前子进程施加 OS 内核隔离，再启动目标 Shell。
pub fn run_isolate_trampoline(
    mode: OsSandboxMode,
    workspace: &Path,
    extra_read_roots: &[PathBuf],
    program: &str,
    args: &[String],
) -> Result<i32, String> {
    #[cfg(windows)]
    {
        let _ = (workspace, extra_read_roots);
        run_windows_job_trampoline(mode, program, args)
    }
    #[cfg(target_os = "linux")]
    {
        run_linux_landlock_trampoline(mode, workspace, extra_read_roots, program, args)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (workspace, extra_read_roots);
        if mode == OsSandboxMode::Strict {
            return Err(format!(
                "strict OS sandbox is not yet supported on `{}` (fail-closed)",
                std::env::consts::OS
            ));
        }
        run_plain_exec(program, args)
    }
}

#[cfg(windows)]
fn run_windows_job_trampoline(
    mode: OsSandboxMode,
    program: &str,
    args: &[String],
) -> Result<i32, String> {
    use std::process::Command;

    let mut job_guard: Option<win32job::Job> = None;
    if mode != OsSandboxMode::Off {
        let mut info = win32job::ExtendedLimitInfo::new();
        info.limit_kill_on_job_close();
        match win32job::Job::create_with_limit_info(&mut info)
            .and_then(|job| job.assign_current_process().map(|()| job))
        {
            Ok(job) => {
                job_guard = Some(job);
            }
            Err(err) => {
                if mode == OsSandboxMode::Strict {
                    return Err(format!(
                        "Windows Job Object enforcement failed (strict fail-closed): {err}"
                    ));
                }
                eprintln!("[freehand-box] notice: Job Object unavailable in host environment ({err}); continuing with policy sandbox");
            }
        }
    }

    let status = Command::new(program)
        .args(args)
        .status()
        .map_err(|err| format!("spawn `{program}` inside Job Object failed: {err}"))?;

    let code = status.code().unwrap_or(1);
    if let Some(job) = job_guard {
        // 交由进程退出时由 Windows 内核关闭句柄并原子回收残留子孙进程，避免 drop 提前中止当前进程导致退出码丢失。
        std::mem::forget(job);
    }
    Ok(code)
}

#[cfg(target_os = "linux")]
fn run_linux_landlock_trampoline(
    mode: OsSandboxMode,
    workspace: &Path,
    extra_read_roots: &[PathBuf],
    program: &str,
    args: &[String],
) -> Result<i32, String> {
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    use landlock::{
        path_beneath_rules, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr,
        RulesetCreatedAttr, RulesetStatus, ABI,
    };

    if mode != OsSandboxMode::Off {
        let abi = ABI::V5;
        let compat = if mode == OsSandboxMode::Strict {
            CompatLevel::HardRequirement
        } else {
            CompatLevel::BestEffort
        };

        let mut ro_paths: Vec<PathBuf> = [
            "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/proc", "/dev", "/sys",
        ]
        .iter()
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .collect();
        for extra in extra_read_roots {
            if extra.exists() {
                ro_paths.push(extra.clone());
            }
        }

        let mut rw_paths = vec![workspace.to_path_buf()];
        for tmp in ["/tmp", "/var/tmp"] {
            let p = PathBuf::from(tmp);
            if p.exists() {
                rw_paths.push(p);
            }
        }

        let enforce_res = Ruleset::default()
            .set_compatibility(compat)
            .handle_access(AccessFs::from_all(abi))
            .and_then(|r| r.create())
            .and_then(|r| r.add_rules(path_beneath_rules(&ro_paths, AccessFs::from_read(abi))))
            .and_then(|r| r.add_rules(path_beneath_rules(&rw_paths, AccessFs::from_all(abi))))
            .and_then(|r| r.restrict_self());

        match enforce_res {
            Ok(status) => {
                if mode == OsSandboxMode::Strict && status.ruleset == RulesetStatus::NotEnforced {
                    return Err(
                        "Linux Landlock ruleset was not enforced by kernel (strict fail-closed)"
                            .to_string(),
                    );
                }
            }
            Err(err) => {
                if mode == OsSandboxMode::Strict {
                    return Err(format!(
                        "Linux Landlock enforcement failed (strict fail-closed): {err}"
                    ));
                }
                eprintln!("[freehand-box] notice: Linux Landlock unavailable ({err}); continuing with policy sandbox");
            }
        }
    }

    let err = Command::new(program).args(args).exec();
    Err(format!("exec `{program}` after Landlock failed: {err}"))
}

#[cfg(not(any(windows, target_os = "linux")))]
fn run_plain_exec(program: &str, args: &[String]) -> Result<i32, String> {
    use std::os::unix::process::CommandExt;
    use std::process::Command;
    let err = Command::new(program).args(args).exec();
    Err(format!("exec `{program}` failed: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_os_sandbox_modes_and_probes_host_kernel_capability() {
        assert_eq!(
            OsSandboxMode::parse_name("off").unwrap(),
            OsSandboxMode::Off
        );
        assert_eq!(
            OsSandboxMode::parse_name("auto").unwrap(),
            OsSandboxMode::Auto
        );
        assert_eq!(
            OsSandboxMode::parse_name("strict").unwrap(),
            OsSandboxMode::Strict
        );
        assert!(OsSandboxMode::parse_name("invalid").is_err());

        let probe = probe_os_sandbox();
        assert!(probe.is_ok(), "host OS sandbox probe failed: {probe:?}");
    }
}
