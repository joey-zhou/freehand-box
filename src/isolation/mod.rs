//! 操作系统级内核沙盒加固（全仓维持 `#![forbid(unsafe_code)]`）：
//! - Windows：基于 `win32job` 的 Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`），保证超时/退出时内核原子回收整棵子孙进程树；
//! - Linux：基于 `landlock` LSM 的内核文件系统隔离（仅工作区与 `/tmp` 可写，系统目录只读）；
//! - macOS：基于系统原生 Seatbelt（`/usr/bin/sandbox-exec`）限制仅工作区与临时目录可写，并阻断读取 SSH/AWS/钥匙串/浏览器凭据目录。

use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// OS 级内核沙盒加固模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OsSandboxMode {
    /// 仅启用用户态路径围栏与命令规则，不套用 OS 内核隔离。
    Off,
    /// 默认启用：在支持的系统（Windows Job Object / Linux Landlock / macOS Seatbelt）自动加固，不支持时平滑降级。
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
    #[cfg(target_os = "macos")]
    {
        "macOS Seatbelt (sandbox-exec: workspace RW + credential read deny)"
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        "policy-only (kernel isolation unavailable on this OS)"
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
    #[cfg(target_os = "macos")]
    {
        if Path::new("/usr/bin/sandbox-exec").is_file() {
            Ok("macOS Seatbelt OK (/usr/bin/sandbox-exec available)".to_string())
        } else {
            Err("/usr/bin/sandbox-exec not found".to_string())
        }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Ok("policy-only on this OS".to_string())
    }
}

/// 生成 macOS Seatbelt SBPL 策略（全平台可单测）：仅允许工作区与临时目录写入，并禁止读取常见敏感凭据目录。
pub fn build_macos_seatbelt_profile(workspace: &Path, home: Option<&Path>) -> String {
    let ws = escape_sbpl_string(&workspace.to_string_lossy());
    let mut profile = format!(
        "(version 1)\n\
         (allow default)\n\
         (deny file-write*)\n\
         (allow file-write*\n\
           (subpath \"{ws}\")\n\
           (subpath \"/tmp\")\n\
           (subpath \"/private/tmp\")\n\
           (subpath \"/var/tmp\")\n\
           (subpath \"/private/var/tmp\")\n\
           (subpath \"/var/folders\")\n\
           (subpath \"/private/var/folders\")\n\
           (subpath \"/dev\"))\n"
    );

    if let Some(home_dir) = home {
        let secret_rel_dirs = [
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".config/gh",
            "Library/Keychains",
            "Library/Cookies",
            "Library/Safari",
            "Library/Application Support/Google/Chrome",
            "Library/Application Support/Microsoft Edge",
            "Library/Application Support/Firefox",
            "Library/Application Support/BraveSoftware",
        ];
        profile.push_str("(deny file-read*\n");
        for rel in secret_rel_dirs {
            let full = home_dir.join(rel);
            let escaped = escape_sbpl_string(&full.to_string_lossy());
            profile.push_str(&format!("  (subpath \"{escaped}\")\n"));
        }
        profile.push_str(")\n");
    }

    profile
}

fn escape_sbpl_string(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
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
    #[cfg(target_os = "macos")]
    {
        let _ = extra_read_roots;
        run_macos_seatbelt_trampoline(mode, workspace, program, args)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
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

#[cfg(target_os = "macos")]
fn run_macos_seatbelt_trampoline(
    mode: OsSandboxMode,
    workspace: &Path,
    program: &str,
    args: &[String],
) -> Result<i32, String> {
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

    if mode != OsSandboxMode::Off {
        if Path::new(SANDBOX_EXEC).is_file() {
            let canon_ws =
                std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .map(|p| std::fs::canonicalize(&p).unwrap_or(p));
            let profile = build_macos_seatbelt_profile(&canon_ws, home.as_deref());
            let err = Command::new(SANDBOX_EXEC)
                .arg("-p")
                .arg(&profile)
                .arg(program)
                .args(args)
                .exec();
            return Err(format!(
                "exec `{program}` under macOS Seatbelt failed: {err}"
            ));
        }
        if mode == OsSandboxMode::Strict {
            return Err(
                "macOS `/usr/bin/sandbox-exec` not available (strict fail-closed)".to_string(),
            );
        }
        eprintln!("[freehand-box] notice: `/usr/bin/sandbox-exec` unavailable; continuing with policy sandbox");
    }

    let err = Command::new(program).args(args).exec();
    Err(format!("exec `{program}` failed: {err}"))
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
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
    fn parses_os_sandbox_modes_probes_kernel_and_builds_seatbelt_profile() {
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

        let profile = build_macos_seatbelt_profile(
            Path::new("/Users/dev/my \"app\""),
            Some(Path::new("/Users/dev")),
        );
        assert!(profile.contains("(deny file-write*)"));
        assert!(profile.contains(r#"(subpath "/Users/dev/my \"app\"")"#));
        assert!(profile.contains("(deny file-read*"));
        assert!(profile.contains("Library/Keychains"));
        assert!(profile.contains(".ssh"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn enforces_real_macos_seatbelt_write_confinement() {
        use std::process::Command;

        let ws =
            std::env::temp_dir().join(format!("freehand_box_seatbelt_test_{}", std::process::id()));
        std::fs::create_dir_all(&ws).unwrap();
        let canon_ws = std::fs::canonicalize(&ws).unwrap();
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|p| std::fs::canonicalize(&p).unwrap_or(p));
        let profile = build_macos_seatbelt_profile(&canon_ws, home.as_deref());

        // 工作区内写入必须允许
        let allowed_file = canon_ws.join("inside.txt");
        let ok_status = Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(&profile)
            .arg("/bin/sh")
            .arg("-c")
            .arg(format!("echo ok > '{}'", allowed_file.display()))
            .status()
            .unwrap();
        assert!(ok_status.success(), "write inside workspace must succeed");

        // 工作区与临时目录之外（$HOME 根下）写入必须被 macOS 内核拒绝
        if let Some(ref home_dir) = home {
            let denied_file = home_dir.join(format!(
                ".freehand_box_seatbelt_denied_{}",
                std::process::id()
            ));
            let deny_status = Command::new("/usr/bin/sandbox-exec")
                .arg("-p")
                .arg(&profile)
                .arg("/bin/sh")
                .arg("-c")
                .arg(format!("echo bad > '{}'", denied_file.display()))
                .status()
                .unwrap();
            assert!(
                !deny_status.success(),
                "write outside workspace must be denied by Seatbelt"
            );
            let _ = std::fs::remove_file(&denied_file);
        }

        let _ = std::fs::remove_dir_all(&ws);
    }
}
