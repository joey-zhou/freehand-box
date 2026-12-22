//! 跨平台原生 Shell 执行层：Windows 走原生 ConPTY（零 WSL2），macOS/Linux 走 POSIX PTY。

pub mod sanitize;

use std::env;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use portable_pty::{native_pty_system, CommandBuilder, PtySize};

use crate::isolation::{resolve_trampoline_exe, OsSandboxMode};

use self::sanitize::{strip_ansi_and_control, truncate_utf8_bytes};

const DEFAULT_PTY_COLS: u16 = 120;
const DEFAULT_PTY_ROWS: u16 = 32;
const RAW_BUFFER_MULTIPLIER: usize = 4;
const MIN_RAW_BUFFER_BYTES: usize = 64 * 1024;
const MAX_RAW_BUFFER_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellKind {
    Pwsh,
    PowerShell,
    GitBash,
    Cmd,
    Zsh,
    Bash,
    Sh,
    Custom(String),
}

impl ShellKind {
    pub fn label(&self) -> &str {
        match self {
            Self::Pwsh => "pwsh",
            Self::PowerShell => "powershell",
            Self::GitBash => "git-bash",
            Self::Cmd => "cmd",
            Self::Zsh => "zsh",
            Self::Bash => "bash",
            Self::Sh => "sh",
            Self::Custom(name) => name.as_str(),
        }
    }
}

/// 已探测到的原生 Shell 可执行文件及其非交互单命令调用参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellSpec {
    pub kind: ShellKind,
    pub path: PathBuf,
}

impl ShellSpec {
    /// 返回各 Shell 的非交互单命令调用参数列表。
    pub fn command_args(&self, command: &str) -> Vec<String> {
        match self.kind {
            ShellKind::Pwsh | ShellKind::PowerShell => vec![
                "-NoLogo".to_string(),
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-Command".to_string(),
                command.to_string(),
            ],
            ShellKind::Cmd => vec![
                "/D".to_string(),
                "/S".to_string(),
                "/C".to_string(),
                command.to_string(),
            ],
            ShellKind::GitBash | ShellKind::Zsh | ShellKind::Bash | ShellKind::Sh => {
                vec!["-c".to_string(), command.to_string()]
            }
            ShellKind::Custom(_) => {
                #[cfg(windows)]
                {
                    vec!["/C".to_string(), command.to_string()]
                }
                #[cfg(not(windows))]
                {
                    vec!["-c".to_string(), command.to_string()]
                }
            }
        }
    }

    /// 组装跨平台单命令执行参数（可选经由 `freehand-box __isolate-exec` 施加 OS 内核沙盒）。
    pub fn build_command(&self, request: &ExecRequest) -> Result<(CommandBuilder, bool), PtyError> {
        let clean_cwd = strip_verbatim_cwd(&request.cwd);
        let shell_args = self.command_args(&request.command);

        let (mut cmd, os_isolated) = if request.os_sandbox != OsSandboxMode::Off {
            if let Some(trampoline) = resolve_trampoline_exe() {
                let ws = request
                    .workspace_root
                    .as_deref()
                    .map(strip_verbatim_cwd)
                    .unwrap_or_else(|| clean_cwd.clone());
                let mut cb = CommandBuilder::new(&trampoline);
                cb.args([
                    "__isolate-exec",
                    "--mode",
                    request.os_sandbox.as_str(),
                    "--workspace",
                ]);
                cb.arg(ws.as_os_str());
                for ro in &request.extra_read_roots {
                    cb.arg("--read-root");
                    cb.arg(strip_verbatim_cwd(ro).as_os_str());
                }
                cb.arg("--");
                cb.arg(self.path.as_os_str());
                cb.args(&shell_args);
                (cb, true)
            } else if request.os_sandbox == OsSandboxMode::Strict {
                return Err(PtyError::Spawn(
                    "strict OS sandbox requires `freehand-box` executable trampoline (fail-closed)"
                        .to_string(),
                ));
            } else {
                let mut cb = CommandBuilder::new(&self.path);
                cb.args(&shell_args);
                (cb, false)
            }
        } else {
            let mut cb = CommandBuilder::new(&self.path);
            cb.args(&shell_args);
            (cb, false)
        };

        cmd.cwd(clean_cwd);
        cmd.env("TERM", "xterm-256color");
        cmd.env("NO_COLOR", "1");
        for (k, v) in &request.env_overrides {
            cmd.env(k, v);
        }
        Ok((cmd, os_isolated))
    }
}

fn strip_verbatim_cwd(cwd: &Path) -> PathBuf {
    let text = cwd.to_string_lossy();
    if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{unc}"));
    }
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    cwd.to_path_buf()
}

#[derive(Debug, Clone)]
pub struct ExecRequest {
    pub command: String,
    pub cwd: PathBuf,
    pub workspace_root: Option<PathBuf>,
    pub extra_read_roots: Vec<PathBuf>,
    pub os_sandbox: OsSandboxMode,
    pub timeout: Duration,
    pub max_output_bytes: usize,
    pub cols: u16,
    pub rows: u16,
    pub env_overrides: Vec<(String, String)>,
    pub cancel: Option<Arc<AtomicBool>>,
}

impl ExecRequest {
    pub fn new(
        command: impl Into<String>,
        cwd: PathBuf,
        timeout: Duration,
        max_output_bytes: usize,
    ) -> Self {
        Self {
            command: command.into(),
            cwd,
            workspace_root: None,
            extra_read_roots: Vec::new(),
            os_sandbox: OsSandboxMode::Off,
            timeout,
            max_output_bytes,
            cols: DEFAULT_PTY_COLS,
            rows: DEFAULT_PTY_ROWS,
            env_overrides: Vec::new(),
            cancel: None,
        }
    }

    pub fn with_os_sandbox(
        mut self,
        mode: OsSandboxMode,
        workspace_root: PathBuf,
        extra_read_roots: Vec<PathBuf>,
    ) -> Self {
        self.os_sandbox = mode;
        self.workspace_root = Some(workspace_root);
        self.extra_read_roots = extra_read_roots;
        self
    }

    pub fn with_cancel(mut self, cancel: Option<Arc<AtomicBool>>) -> Self {
        self.cancel = cancel;
        self
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    pub exit_code: i32,
    pub output: String,
    pub truncated: bool,
    pub timed_out: bool,
    pub os_isolated: bool,
    pub duration: Duration,
    pub shell: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtyError {
    ShellNotFound(String),
    OpenPty(String),
    Spawn(String),
    Io(String),
    Cancelled,
}

impl fmt::Display for PtyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ShellNotFound(msg) => write!(f, "shell not found: {msg}"),
            Self::OpenPty(msg) => write!(f, "failed to open native PTY/ConPTY: {msg}"),
            Self::Spawn(msg) => write!(f, "failed to spawn shell command: {msg}"),
            Self::Io(msg) => write!(f, "PTY I/O error: {msg}"),
            Self::Cancelled => write!(f, "shell command cancelled"),
        }
    }
}

impl std::error::Error for PtyError {}

/// 统一 Shell 执行抽象，便于替换测试替身与后续内核沙盒后端。
pub trait ShellRunner: Send + Sync {
    fn shell(&self) -> &ShellSpec;
    fn run(&self, request: &ExecRequest) -> Result<ExecResult, PtyError>;
}

/// 基于 `portable-pty` 的原生跨平台 PTY 执行器（Windows ConPTY / Unix PTY）。
#[derive(Debug, Clone)]
pub struct NativePtyRunner {
    shell: ShellSpec,
}

impl NativePtyRunner {
    pub fn new(shell: ShellSpec) -> Self {
        Self { shell }
    }

    pub fn auto(preferred: Option<&str>) -> Result<Self, PtyError> {
        Ok(Self::new(detect_shell(preferred)?))
    }
}

impl ShellRunner for NativePtyRunner {
    fn shell(&self) -> &ShellSpec {
        &self.shell
    }

    fn run(&self, request: &ExecRequest) -> Result<ExecResult, PtyError> {
        if request.is_cancelled() {
            return Err(PtyError::Cancelled);
        }
        let start = Instant::now();
        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows: request.rows,
                cols: request.cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|err| PtyError::OpenPty(err.to_string()))?;

        let reader = pair
            .master
            .try_clone_reader()
            .map_err(|err| PtyError::Io(err.to_string()))?;
        #[cfg(windows)]
        let mut writer = pair
            .master
            .take_writer()
            .map_err(|err| PtyError::Io(err.to_string()))?;

        // portable-pty 在 Windows 上启用了 PSEUDOCONSOLE_INHERIT_CURSOR，
        // ConPTY 初始化时会发送 DSR (`ESC[6n`) 等待宿主回复光标位置 (`ESC[1;1R`)，
        // 若不回复会挂起数秒；在 spawn 前或收到 DSR 时回写一次即可毫秒级完成握手。
        #[cfg(windows)]
        {
            use std::io::Write;
            let _ = writer.write_all(b"\x1b[1;1R");
            let _ = writer.flush();
        }

        let (cmd, os_isolated) = self.shell.build_command(request)?;

        let mut child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|err| PtyError::Spawn(err.to_string()))?;
        // 必须在 spawn 后立即释放 slave 句柄，否则读端无法正常感知 EOF。
        drop(pair.slave);

        let raw_cap = request
            .max_output_bytes
            .saturating_mul(RAW_BUFFER_MULTIPLIER)
            .clamp(MIN_RAW_BUFFER_BYTES, MAX_RAW_BUFFER_BYTES);

        let (tx, rx) = mpsc::channel();
        #[cfg(windows)]
        let mut conpty_writer = Some(writer);
        thread::spawn(move || {
            let captured = drain_pty_reader(reader, raw_cap);
            let _ = tx.send(captured);
        });

        let mut master = Some(pair.master);
        let deadline = start + request.timeout;
        let mut timed_out = false;
        let mut exit_code: i32 = -1;

        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    exit_code = status.exit_code() as i32;
                    // 给 Windows ConPTY 极短缓冲窗口刷出最后一行再关闭伪终端。
                    thread::sleep(Duration::from_millis(20));
                    #[cfg(windows)]
                    conpty_writer.take();
                    master.take();
                    break;
                }
                Ok(None) => {
                    if request.is_cancelled() {
                        let _ = child.kill();
                        let _ = child.wait();
                        #[cfg(windows)]
                        conpty_writer.take();
                        master.take();
                        return Err(PtyError::Cancelled);
                    }
                    if Instant::now() >= deadline {
                        timed_out = true;
                        let _ = child.kill();
                        let _ = child.wait();
                        #[cfg(windows)]
                        conpty_writer.take();
                        master.take();
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    #[cfg(windows)]
                    conpty_writer.take();
                    master.take();
                    return Err(PtyError::Io(format!("wait child failed: {err}")));
                }
            }
        }

        // 关闭 master 后 ConPTY/PTY 会触发 EOF；设兜底等待上限防止孤儿孙进程拖挂。
        let (raw_bytes, raw_overflow) = rx
            .recv_timeout(Duration::from_millis(800))
            .unwrap_or_else(|_| (Vec::new(), false));

        let raw_text = String::from_utf8_lossy(&raw_bytes);
        let cleaned = strip_ansi_and_control(&raw_text);
        let trimmed = cleaned.trim_matches(|c| c == '\n' || c == '\r');
        let (mut output, mut truncated) = truncate_utf8_bytes(trimmed, request.max_output_bytes);
        if raw_overflow && !truncated {
            truncated = true;
            output.push_str("\n...[output truncated: raw PTY stream exceeded cap]");
        }
        if timed_out {
            if !output.is_empty() {
                output.push('\n');
            }
            output.push_str(&format!(
                "[killed: command timed out after {}s]",
                request.timeout.as_secs()
            ));
        }

        Ok(ExecResult {
            exit_code: if timed_out { 124 } else { exit_code },
            output,
            truncated,
            timed_out,
            os_isolated,
            duration: start.elapsed(),
            shell: self.shell.kind.label().to_string(),
        })
    }
}

/// 持续排空 PTY 输出管道防止子进程写满阻塞，同时将内存占用严格封顶在 `raw_cap`。
fn drain_pty_reader<R: Read>(mut reader: R, raw_cap: usize) -> (Vec<u8>, bool) {
    let mut captured = Vec::new();
    let mut overflow = false;
    let mut buf = [0u8; 4096];

    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if captured.len() < raw_cap {
                    let keep = (raw_cap - captured.len()).min(n);
                    captured.extend_from_slice(&buf[..keep]);
                    if keep < n {
                        overflow = true;
                    }
                } else {
                    overflow = true;
                }
            }
            Err(_) => break,
        }
    }
    (captured, overflow)
}

/// 当前平台的原生 PTY 后端名称（用于 `doctor` 诊断）。
pub fn native_pty_backend_name() -> &'static str {
    #[cfg(windows)]
    {
        "Windows ConPTY (native, zero WSL2)"
    }
    #[cfg(not(windows))]
    {
        "POSIX PTY (native)"
    }
}

/// 实际打开并立即释放一对原生 PTY，用于 `doctor --probe-pty` 端到端健康校验。
pub fn probe_native_pty() -> Result<Duration, PtyError> {
    let start = Instant::now();
    let pair = native_pty_system()
        .openpty(PtySize {
            rows: 24,
            cols: 80,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|err| PtyError::OpenPty(err.to_string()))?;
    #[cfg(windows)]
    if let Ok(mut writer) = pair.master.take_writer() {
        use std::io::Write;
        let _ = writer.write_all(b"\x1b[1;1R");
    }
    drop(pair);
    Ok(start.elapsed())
}

/// 自动探测本机可用原生 Shell（Windows 优先 pwsh -> powershell -> Git Bash -> cmd，绝不依赖 WSL2）。
pub fn detect_shell(preferred: Option<&str>) -> Result<ShellSpec, PtyError> {
    if let Some(pref) = preferred {
        return resolve_explicit_shell(pref);
    }

    #[cfg(windows)]
    {
        if let Some(p) = find_in_path("pwsh.exe") {
            return Ok(ShellSpec {
                kind: ShellKind::Pwsh,
                path: p,
            });
        }
        if let Some(p) = find_in_path("powershell.exe") {
            return Ok(ShellSpec {
                kind: ShellKind::PowerShell,
                path: p,
            });
        }
        if let Some(p) = find_windows_git_bash() {
            return Ok(ShellSpec {
                kind: ShellKind::GitBash,
                path: p,
            });
        }
        if let Ok(comspec) = env::var("COMSPEC") {
            let p = PathBuf::from(comspec);
            if p.is_file() {
                return Ok(ShellSpec {
                    kind: ShellKind::Cmd,
                    path: p,
                });
            }
        }
        if let Some(p) = find_in_path("cmd.exe") {
            return Ok(ShellSpec {
                kind: ShellKind::Cmd,
                path: p,
            });
        }
        Err(PtyError::ShellNotFound(
            "none of pwsh.exe, powershell.exe, Git Bash, or cmd.exe found".to_string(),
        ))
    }

    #[cfg(not(windows))]
    {
        if let Ok(shell_env) = env::var("SHELL") {
            let p = PathBuf::from(&shell_env);
            if p.is_file() {
                return Ok(ShellSpec {
                    kind: classify_unix_shell(&p),
                    path: p,
                });
            }
        }
        for (name, kind) in [
            ("zsh", ShellKind::Zsh),
            ("bash", ShellKind::Bash),
            ("sh", ShellKind::Sh),
        ] {
            if let Some(p) = find_in_path(name) {
                return Ok(ShellSpec { kind, path: p });
            }
        }
        Err(PtyError::ShellNotFound(
            "none of $SHELL, zsh, bash, or sh found".to_string(),
        ))
    }
}

/// 列出当前机器上探测到的全部可用原生 Shell（单次扫描 `PATH`，供 `doctor` 毫秒级展示）。
pub fn discover_available_shells() -> Vec<ShellSpec> {
    #[cfg(windows)]
    {
        let mut pwsh: Option<PathBuf> = None;
        let mut powershell: Option<PathBuf> = None;
        let mut git_bash: Option<PathBuf> = None;
        let mut cmd_exe: Option<PathBuf> = env::var_os("COMSPEC")
            .map(PathBuf::from)
            .filter(|p| p.is_file());

        if let Some(path_var) = env::var_os("PATH") {
            for dir in env::split_paths(&path_var) {
                if pwsh.is_none() {
                    let c = dir.join("pwsh.exe");
                    if c.is_file() {
                        pwsh = Some(c);
                    }
                }
                if powershell.is_none() {
                    let c = dir.join("powershell.exe");
                    if c.is_file() {
                        powershell = Some(c);
                    }
                }
                if git_bash.is_none() {
                    let git_c = dir.join("git.exe");
                    if git_c.is_file() {
                        if let Some(git_root) = git_c.parent().and_then(Path::parent) {
                            for rel in ["bin\\bash.exe", "usr\\bin\\bash.exe"] {
                                let b = git_root.join(rel);
                                if b.is_file() {
                                    git_bash = Some(b);
                                    break;
                                }
                            }
                        }
                    }
                }
                if cmd_exe.is_none() {
                    let c = dir.join("cmd.exe");
                    if c.is_file() {
                        cmd_exe = Some(c);
                    }
                }
                if pwsh.is_some() && powershell.is_some() && git_bash.is_some() && cmd_exe.is_some()
                {
                    break;
                }
            }
        }

        if git_bash.is_none() {
            git_bash = find_windows_git_bash_fallback_dirs();
        }

        let mut found = Vec::with_capacity(4);
        if let Some(path) = pwsh {
            found.push(ShellSpec {
                kind: ShellKind::Pwsh,
                path,
            });
        }
        if let Some(path) = powershell {
            found.push(ShellSpec {
                kind: ShellKind::PowerShell,
                path,
            });
        }
        if let Some(path) = git_bash {
            found.push(ShellSpec {
                kind: ShellKind::GitBash,
                path,
            });
        }
        if let Some(path) = cmd_exe {
            found.push(ShellSpec {
                kind: ShellKind::Cmd,
                path,
            });
        }
        found
    }
    #[cfg(not(windows))]
    {
        let mut zsh: Option<PathBuf> = None;
        let mut bash: Option<PathBuf> = None;
        let mut sh: Option<PathBuf> = None;

        if let Some(path_var) = env::var_os("PATH") {
            for dir in env::split_paths(&path_var) {
                if zsh.is_none() {
                    let c = dir.join("zsh");
                    if c.is_file() {
                        zsh = Some(c);
                    }
                }
                if bash.is_none() {
                    let c = dir.join("bash");
                    if c.is_file() {
                        bash = Some(c);
                    }
                }
                if sh.is_none() {
                    let c = dir.join("sh");
                    if c.is_file() {
                        sh = Some(c);
                    }
                }
                if zsh.is_some() && bash.is_some() && sh.is_some() {
                    break;
                }
            }
        }

        let mut found = Vec::with_capacity(3);
        if let Some(path) = zsh {
            found.push(ShellSpec {
                kind: ShellKind::Zsh,
                path,
            });
        }
        if let Some(path) = bash {
            found.push(ShellSpec {
                kind: ShellKind::Bash,
                path,
            });
        }
        if let Some(path) = sh {
            found.push(ShellSpec {
                kind: ShellKind::Sh,
                path,
            });
        }
        found
    }
}

fn resolve_explicit_shell(pref: &str) -> Result<ShellSpec, PtyError> {
    let trimmed = pref.trim();
    if trimmed.is_empty() {
        return Err(PtyError::ShellNotFound("empty --shell value".to_string()));
    }

    match trimmed.to_ascii_lowercase().as_str() {
        "pwsh" | "pwsh.exe" => {
            let bin = if cfg!(windows) { "pwsh.exe" } else { "pwsh" };
            let path = find_in_path(bin)
                .ok_or_else(|| PtyError::ShellNotFound(format!("`{bin}` not found in PATH")))?;
            Ok(ShellSpec {
                kind: ShellKind::Pwsh,
                path,
            })
        }
        "powershell" | "powershell.exe" => {
            let path = find_in_path("powershell.exe")
                .ok_or_else(|| PtyError::ShellNotFound("`powershell.exe` not found".to_string()))?;
            Ok(ShellSpec {
                kind: ShellKind::PowerShell,
                path,
            })
        }
        "git-bash" | "gitbash" => {
            let path = find_windows_git_bash()
                .ok_or_else(|| PtyError::ShellNotFound("Git Bash not found".to_string()))?;
            Ok(ShellSpec {
                kind: ShellKind::GitBash,
                path,
            })
        }
        "cmd" | "cmd.exe" => {
            let path = env::var_os("COMSPEC")
                .map(PathBuf::from)
                .filter(|p| p.is_file())
                .or_else(|| find_in_path("cmd.exe"))
                .ok_or_else(|| PtyError::ShellNotFound("`cmd.exe` not found".to_string()))?;
            Ok(ShellSpec {
                kind: ShellKind::Cmd,
                path,
            })
        }
        "zsh" => {
            let path = find_in_path("zsh")
                .ok_or_else(|| PtyError::ShellNotFound("`zsh` not found".to_string()))?;
            Ok(ShellSpec {
                kind: ShellKind::Zsh,
                path,
            })
        }
        "bash" => {
            #[cfg(windows)]
            let path = find_windows_git_bash()
                .ok_or_else(|| PtyError::ShellNotFound("Git Bash not found".to_string()))?;
            #[cfg(not(windows))]
            let path = find_in_path("bash")
                .ok_or_else(|| PtyError::ShellNotFound("`bash` not found".to_string()))?;
            Ok(ShellSpec {
                kind: if cfg!(windows) {
                    ShellKind::GitBash
                } else {
                    ShellKind::Bash
                },
                path,
            })
        }
        "sh" => {
            let path = find_in_path("sh")
                .ok_or_else(|| PtyError::ShellNotFound("`sh` not found".to_string()))?;
            Ok(ShellSpec {
                kind: ShellKind::Sh,
                path,
            })
        }
        _ => {
            let direct = PathBuf::from(trimmed);
            let resolved = if direct.is_file() {
                direct
            } else {
                find_in_path(trimmed)
                    .ok_or_else(|| PtyError::ShellNotFound(format!("`{trimmed}` not found")))?
            };
            Ok(ShellSpec {
                kind: classify_custom_shell(&resolved),
                path: resolved,
            })
        }
    }
}

fn classify_custom_shell(path: &Path) -> ShellKind {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("custom")
        .to_ascii_lowercase();
    match stem.as_str() {
        "pwsh" => ShellKind::Pwsh,
        "powershell" => ShellKind::PowerShell,
        "cmd" => ShellKind::Cmd,
        "zsh" => ShellKind::Zsh,
        "bash" if cfg!(windows) => ShellKind::GitBash,
        "bash" => ShellKind::Bash,
        "sh" => ShellKind::Sh,
        _ => ShellKind::Custom(stem),
    }
}

#[cfg(not(windows))]
fn classify_unix_shell(path: &Path) -> ShellKind {
    classify_custom_shell(path)
}

fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn find_windows_git_bash_fallback_dirs() -> Option<PathBuf> {
    for env_key in ["ProgramFiles", "ProgramFiles(x86)", "LocalAppData"] {
        if let Ok(base) = env::var(env_key) {
            for suffix in [
                "Git\\bin\\bash.exe",
                "Git\\usr\\bin\\bash.exe",
                "Programs\\Git\\bin\\bash.exe",
            ] {
                let candidate = PathBuf::from(&base).join(suffix);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

/// 在 Windows 上仅定位 Git for Windows 自带的 `bash.exe`，显式排除 `System32\bash.exe`（WSL）。
fn find_windows_git_bash() -> Option<PathBuf> {
    if let Some(git_exe) = find_in_path("git.exe") {
        // 典型路径：<GitRoot>\cmd\git.exe 或 <GitRoot>\bin\git.exe
        if let Some(git_root) = git_exe.parent().and_then(Path::parent) {
            for rel in ["bin\\bash.exe", "usr\\bin\\bash.exe"] {
                let candidate = git_root.join(rel);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    if let Some(path) = find_windows_git_bash_fallback_dirs() {
        return Some(path);
    }

    // 若 PATH 里显式配置了 bash.exe，过滤掉 System32/SysWOW64 下的 WSL 入口
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let lower = dir.to_string_lossy().to_ascii_lowercase();
            if lower.contains("system32")
                || lower.contains("syswow64")
                || lower.contains("windowsapps")
            {
                continue;
            }
            let candidate = dir.join("bash.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_ansi_osc_carriage_return_and_truncates_utf8_safely() {
        let noisy = "\x1b]0;Title\x07\x1b[31mError:\x1b[0m \x1b[?25lhello\r\nstep 1\rstep 2\x00\n";
        let clean = strip_ansi_and_control(noisy);
        assert_eq!(clean, "Error: hello\nstep 2\n");

        let utf8 = "你好世界-freehand-box-截断测试";
        let (short, truncated) = truncate_utf8_bytes(utf8, 60);
        assert!(!truncated);
        assert_eq!(short, utf8);

        let long_utf8 = "中文输出".repeat(30);
        let (cut, truncated) = truncate_utf8_bytes(&long_utf8, 80);
        assert!(truncated);
        assert!(cut.contains("output truncated"));
        assert!(cut.len() <= 80);
    }

    #[test]
    fn runs_real_command_and_enforces_timeout_in_native_pty() {
        #[cfg(windows)]
        let runner = NativePtyRunner::auto(Some("cmd")).expect("cmd.exe available on Windows");
        #[cfg(not(windows))]
        let runner = NativePtyRunner::auto(Some("sh")).expect("sh available on Unix");

        let cwd = env::current_dir().unwrap();

        // 1. 正常命令执行 + 输出清洗（即便传入 canonicalize 带 \\?\ 的路径也必须正常设 cwd）
        let canonical_cwd = std::fs::canonicalize(&cwd).unwrap_or_else(|_| cwd.clone());
        let res = runner
            .run(&ExecRequest::new(
                "echo FREEHAND_PTY_OK",
                canonical_cwd,
                Duration::from_secs(10),
                4096,
            ))
            .expect("native PTY execution should succeed");
        assert_eq!(res.exit_code, 0);
        assert!(!res.timed_out);
        assert!(
            res.output.contains("FREEHAND_PTY_OK"),
            "unexpected PTY output: {:?}",
            res.output
        );
        assert!(
            !res.output.contains("UNC"),
            "cmd.exe should not receive raw \\\\?\\ verbatim cwd: {:?}",
            res.output
        );

        // 2. 超时强杀验证
        #[cfg(windows)]
        let sleep_cmd = "ping -n 6 127.0.0.1 >nul";
        #[cfg(not(windows))]
        let sleep_cmd = "sleep 5";

        let killed = runner
            .run(&ExecRequest::new(
                sleep_cmd,
                cwd,
                Duration::from_millis(600),
                4096,
            ))
            .expect("timeout kill should return structured ExecResult");
        assert!(killed.timed_out);
        assert_eq!(killed.exit_code, 124);
        assert!(killed.output.contains("timed out"));
    }
}
