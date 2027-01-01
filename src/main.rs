#![forbid(unsafe_code)]

use std::env;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use freehand_box::acp::run_stdio_server_with_streaming;
use freehand_box::audit::{
    list_session_digests, load_audit_records, render_replay, AuditEvent, AuditWriter,
};
use freehand_box::checkpoint::CheckpointStore;
use freehand_box::config::{
    ApprovalMode, ConfigOverrides, HookConfig, McpAllowEntry, ProviderKind, RuntimeConfig,
    DEFAULT_HOOK_TIMEOUT_MS,
};
use freehand_box::harness::{
    FreeHandSession, HarnessError, HarnessObserver, HarnessOptions, NoopObserver, StopReason,
    TurnUsageSnapshot,
};
use freehand_box::hook::build_hook;
use freehand_box::isolation::{probe_os_sandbox, run_isolate_trampoline, OsSandboxMode};
use freehand_box::mcp::NoopMcpHost;
use freehand_box::meter::BudgetMeter;
use freehand_box::provider::{HttpProvider, ProviderEndpoint, ToolCall};
use freehand_box::pty::{
    detect_shell, discover_available_shells, native_pty_backend_name, probe_native_pty,
    ExecRequest, NativePtyRunner, PtyError, ShellRunner,
};
use freehand_box::sandbox::approval::{render_approval_box, DenyAllGate, TerminalApprovalGate};
use freehand_box::sandbox::path_guard::WorkspaceJail;
use freehand_box::sandbox::{AuthorizationOutcome, SandboxEngine, SandboxVerdict};
use freehand_box::session::{generate_session_id, NewSessionParams, SessionStore};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, PartialEq)]
enum PolicyAction {
    Show,
    Check,
    Test(String),
}

#[derive(Debug, PartialEq)]
enum ReplayAction {
    List,
    Show {
        file: Option<PathBuf>,
        only_blocked: bool,
        as_json: bool,
    },
}

#[derive(Debug, PartialEq)]
enum Command {
    Run {
        prompt: Option<String>,
        opts: CliOptions,
        stream: bool,
    },
    Resume {
        session_id: String,
        prompt: Option<String>,
        opts: CliOptions,
        stream: bool,
    },
    Sessions {
        as_json: bool,
        opts: CliOptions,
    },
    Undo {
        session_id: Option<String>,
        steps: usize,
        dry_run: bool,
        opts: CliOptions,
    },
    Acp {
        opts: CliOptions,
        stream: bool,
    },
    Exec {
        command: String,
        opts: CliOptions,
    },
    Policy {
        action: PolicyAction,
        opts: CliOptions,
    },
    Replay {
        action: ReplayAction,
        opts: CliOptions,
    },
    Doctor {
        probe_pty: bool,
        probe_hook: bool,
        opts: CliOptions,
    },
    IsolateExec {
        mode: OsSandboxMode,
        workspace: PathBuf,
        read_roots: Vec<PathBuf>,
        program: String,
        args: Vec<String>,
    },
    Version,
    Help,
}

#[derive(Debug, Default, PartialEq)]
struct CliOptions {
    workspace: Option<PathBuf>,
    extra_read_roots: Vec<PathBuf>,
    policy_path: Option<PathBuf>,
    max_cost_usd: Option<f64>,
    model: Option<String>,
    provider: Option<ProviderKind>,
    base_url: Option<String>,
    api_key_env: Option<String>,
    api_timeout_secs: Option<u64>,
    max_response_tokens: Option<u32>,
    max_turns: Option<usize>,
    context_window: Option<usize>,
    shell: Option<String>,
    command_timeout_secs: Option<u64>,
    max_output_bytes: Option<usize>,
    os_sandbox: Option<OsSandboxMode>,
    audit_enabled: Option<bool>,
    audit_log_path: Option<PathBuf>,
    mcp_allowlist: Vec<McpAllowEntry>,
    non_interactive: bool,
    no_color: bool,
    hook_preset: Option<String>,
    hook_cmd: Option<String>,
    hook_args: Vec<String>,
    hook_url: Option<String>,
    hook_timeout_ms: Option<u64>,
}

impl CliOptions {
    fn into_overrides(self) -> Result<ConfigOverrides, String> {
        let hook_sources = usize::from(self.hook_preset.is_some())
            + usize::from(self.hook_cmd.is_some())
            + usize::from(self.hook_url.is_some());
        if hook_sources > 1 {
            return Err(
                "specify at most one of `--hook-preset`, `--hook-cmd`, or `--hook-url`".to_string(),
            );
        }

        let timeout_ms = self.hook_timeout_ms.unwrap_or(DEFAULT_HOOK_TIMEOUT_MS);
        let hook = if let Some(preset) = self.hook_preset {
            Some(HookConfig::from_preset(&preset, timeout_ms).map_err(|err| err.to_string())?)
        } else if let Some(program) = self.hook_cmd {
            Some(HookConfig::Subprocess {
                program,
                args: self.hook_args,
                timeout_ms,
            })
        } else {
            self.hook_url
                .map(|url| HookConfig::LoopbackHttp { url, timeout_ms })
        };

        Ok(ConfigOverrides {
            workspace: self.workspace,
            extra_read_roots: self.extra_read_roots,
            policy_path: self.policy_path,
            max_cost_usd: self.max_cost_usd,
            model: self.model,
            provider: self.provider,
            base_url: self.base_url,
            api_key_env: self.api_key_env,
            api_timeout_secs: self.api_timeout_secs,
            max_response_tokens: self.max_response_tokens,
            max_turns: self.max_turns,
            context_window: self.context_window,
            shell: self.shell,
            command_timeout_secs: self.command_timeout_secs,
            max_output_bytes: self.max_output_bytes,
            approval_mode: self.non_interactive.then_some(ApprovalMode::DenyAll),
            os_sandbox: self.os_sandbox,
            audit_enabled: self.audit_enabled,
            audit_log_path: self.audit_log_path,
            mcp_allowlist: self.mcp_allowlist,
            hook,
        })
    }
}

fn parse_cli(args: &[String]) -> Result<Command, String> {
    let Some(first) = args.first().map(String::as_str) else {
        return Ok(Command::Help);
    };

    match first {
        "help" | "-h" | "--help" => Ok(Command::Help),
        "version" | "-v" | "--version" => Ok(Command::Version),
        "__isolate-exec" => parse_isolate_exec(&args[1..]),
        "doctor" => parse_doctor(&args[1..]),
        "policy" => parse_policy(&args[1..]),
        "replay" => parse_replay(&args[1..]),
        "sessions" => parse_sessions(&args[1..]),
        "resume" => parse_resume(&args[1..]),
        "undo" => parse_undo(&args[1..]),
        "exec" => parse_exec(&args[1..]),
        "run" => parse_run(&args[1..]),
        "acp" => parse_acp(&args[1..]),
        other => Err(format!("unknown subcommand: {other}")),
    }
}

fn parse_isolate_exec(args: &[String]) -> Result<Command, String> {
    let mut mode = OsSandboxMode::Auto;
    let mut workspace: Option<PathBuf> = None;
    let mut read_roots = Vec::new();
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            i += 1;
            break;
        }
        match arg {
            "--mode" => {
                mode = OsSandboxMode::parse_name(require_value(args, i, "--mode")?)?;
                i += 2;
            }
            "--workspace" => {
                workspace = Some(PathBuf::from(require_value(args, i, "--workspace")?));
                i += 2;
            }
            "--read-root" => {
                read_roots.push(PathBuf::from(require_value(args, i, "--read-root")?));
                i += 2;
            }
            other => return Err(format!("unknown `__isolate-exec` option: {other}")),
        }
    }

    let Some(program) = args.get(i).cloned() else {
        return Err("`__isolate-exec` requires a target program after `--`".to_string());
    };
    let rest = args[i + 1..].to_vec();
    let workspace =
        workspace.ok_or_else(|| "`__isolate-exec` requires `--workspace`".to_string())?;

    Ok(Command::IsolateExec {
        mode,
        workspace,
        read_roots,
        program,
        args: rest,
    })
}

fn parse_doctor(args: &[String]) -> Result<Command, String> {
    let mut opts = CliOptions::default();
    let mut probe_pty = false;
    let mut probe_hook = false;
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--probe-pty" {
            probe_pty = true;
            i += 1;
        } else if arg == "--probe-hook" {
            probe_hook = true;
            i += 1;
        } else if let Some(consumed) = parse_common_option(args, i, &mut opts)? {
            i += consumed;
        } else {
            return Err(format!("unknown option for `doctor`: {arg}"));
        }
    }

    Ok(Command::Doctor {
        probe_pty,
        probe_hook,
        opts,
    })
}

fn parse_policy(args: &[String]) -> Result<Command, String> {
    let mut opts = CliOptions::default();
    let mut positional = Vec::new();
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        let collecting_test_cmd =
            positional.first().is_some_and(|a| a == "test") && positional.len() >= 2;
        if !collecting_test_cmd && arg == "--" {
            positional.extend(args[i + 1..].iter().cloned());
            break;
        }
        if !collecting_test_cmd && arg.starts_with('-') {
            if let Some(consumed) = parse_common_option(args, i, &mut opts)? {
                i += consumed;
                continue;
            }
            return Err(format!("unknown option for `policy`: {arg}"));
        }
        positional.push(args[i].clone());
        i += 1;
    }

    let action = match positional.first().map(String::as_str) {
        None | Some("show") => PolicyAction::Show,
        Some("check") => PolicyAction::Check,
        Some("test") => {
            if positional.len() < 2 {
                return Err("`policy test` requires a command string to inspect".to_string());
            }
            PolicyAction::Test(positional[1..].join(" "))
        }
        Some(other) => {
            return Err(format!(
                "unknown `policy` action `{other}` (expected `show`, `check`, or `test`)"
            ));
        }
    };

    Ok(Command::Policy { action, opts })
}

fn parse_replay(args: &[String]) -> Result<Command, String> {
    let mut opts = CliOptions::default();
    let mut positional = Vec::new();
    let mut only_blocked = false;
    let mut as_json = false;
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--only-blocked" {
            only_blocked = true;
            i += 1;
        } else if arg == "--json" {
            as_json = true;
            i += 1;
        } else if arg.starts_with('-') {
            if let Some(consumed) = parse_common_option(args, i, &mut opts)? {
                i += consumed;
                continue;
            }
            return Err(format!("unknown option for `replay`: {arg}"));
        } else {
            positional.push(args[i].clone());
            i += 1;
        }
    }

    let action = match positional.first().map(String::as_str) {
        Some("list") => ReplayAction::List,
        Some(path) => ReplayAction::Show {
            file: Some(PathBuf::from(path)),
            only_blocked,
            as_json,
        },
        None => ReplayAction::Show {
            file: None,
            only_blocked,
            as_json,
        },
    };

    Ok(Command::Replay { action, opts })
}

fn parse_exec(args: &[String]) -> Result<Command, String> {
    let mut opts = CliOptions::default();
    let mut cmd_parts = Vec::new();
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            cmd_parts.extend(args[i + 1..].iter().cloned());
            break;
        }
        if cmd_parts.is_empty() && arg.starts_with('-') {
            if let Some(consumed) = parse_common_option(args, i, &mut opts)? {
                i += consumed;
                continue;
            }
            return Err(format!("unknown option for `exec`: {arg}"));
        }
        cmd_parts.push(args[i].clone());
        i += 1;
    }

    let command = cmd_parts.join(" ");
    if command.trim().is_empty() {
        return Err("`exec` requires a shell command to run".to_string());
    }

    Ok(Command::Exec { command, opts })
}

fn parse_run(args: &[String]) -> Result<Command, String> {
    let mut opts = CliOptions::default();
    let mut prompt_parts = Vec::new();
    let mut stream = false;
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            prompt_parts.extend(args[i + 1..].iter().cloned());
            break;
        }
        if arg == "--stream" {
            stream = true;
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            if let Some(consumed) = parse_common_option(args, i, &mut opts)? {
                i += consumed;
                continue;
            }
            return Err(format!("unknown option for `run`: {arg}"));
        }
        prompt_parts.push(args[i].clone());
        i += 1;
    }

    let prompt = if prompt_parts.is_empty() {
        None
    } else {
        Some(prompt_parts.join(" "))
    };

    Ok(Command::Run {
        prompt,
        opts,
        stream,
    })
}

fn parse_acp(args: &[String]) -> Result<Command, String> {
    let mut opts = CliOptions::default();
    let mut stream = false;
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--stream" {
            stream = true;
            i += 1;
        } else if let Some(consumed) = parse_common_option(args, i, &mut opts)? {
            i += consumed;
        } else {
            return Err(format!("unknown option for `acp`: {arg}"));
        }
    }

    Ok(Command::Acp { opts, stream })
}

fn parse_sessions(args: &[String]) -> Result<Command, String> {
    let mut opts = CliOptions::default();
    let mut as_json = false;
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--json" {
            as_json = true;
            i += 1;
        } else if let Some(consumed) = parse_common_option(args, i, &mut opts)? {
            i += consumed;
        } else {
            return Err(format!("unknown option for `sessions`: {arg}"));
        }
    }

    Ok(Command::Sessions { as_json, opts })
}

fn parse_resume(args: &[String]) -> Result<Command, String> {
    let mut opts = CliOptions::default();
    let mut stream = false;
    let mut positional = Vec::new();
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            positional.extend(args[i + 1..].iter().cloned());
            break;
        }
        if arg == "--stream" {
            stream = true;
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            if let Some(consumed) = parse_common_option(args, i, &mut opts)? {
                i += consumed;
                continue;
            }
            return Err(format!("unknown option for `resume`: {arg}"));
        }
        positional.push(args[i].clone());
        i += 1;
    }

    let Some(session_id) = positional.first().cloned() else {
        return Err(
            "`resume` requires a `<session-id>` (run `freehand-box sessions` to list saved sessions)"
                .to_string(),
        );
    };
    let prompt = if positional.len() > 1 {
        Some(positional[1..].join(" "))
    } else {
        None
    };

    Ok(Command::Resume {
        session_id,
        prompt,
        opts,
        stream,
    })
}

fn parse_undo(args: &[String]) -> Result<Command, String> {
    let mut opts = CliOptions::default();
    let mut session_id: Option<String> = None;
    let mut steps = 1usize;
    let mut dry_run = false;
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--session" => {
                session_id = Some(require_value(args, i, "--session")?.to_string());
                i += 2;
            }
            "--steps" => {
                let raw = require_value(args, i, "--steps")?;
                let parsed = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid integer for `--steps`: `{raw}`"))?;
                if parsed == 0 {
                    return Err("`--steps` must be >= 1".to_string());
                }
                steps = parsed;
                i += 2;
            }
            _ => {
                if let Some(consumed) = parse_common_option(args, i, &mut opts)? {
                    i += consumed;
                } else {
                    return Err(format!("unknown option for `undo`: {arg}"));
                }
            }
        }
    }

    Ok(Command::Undo {
        session_id,
        steps,
        dry_run,
        opts,
    })
}

fn parse_common_option(
    args: &[String],
    idx: usize,
    opts: &mut CliOptions,
) -> Result<Option<usize>, String> {
    let flag = args[idx].as_str();
    match flag {
        "-w" | "--workspace" => {
            let val = require_value(args, idx, flag)?;
            opts.workspace = Some(PathBuf::from(val));
            Ok(Some(2))
        }
        "--extra-read-root" => {
            let val = require_value(args, idx, flag)?;
            opts.extra_read_roots.push(PathBuf::from(val));
            Ok(Some(2))
        }
        "-p" | "--policy" => {
            let val = require_value(args, idx, flag)?;
            opts.policy_path = Some(PathBuf::from(val));
            Ok(Some(2))
        }
        "--max-cost" => {
            let val = require_value(args, idx, flag)?;
            let parsed = val
                .parse::<f64>()
                .map_err(|_| format!("invalid USD amount for `{flag}`: `{val}`"))?;
            opts.max_cost_usd = Some(parsed);
            Ok(Some(2))
        }
        "-m" | "--model" => {
            opts.model = Some(require_value(args, idx, flag)?.to_string());
            Ok(Some(2))
        }
        "--provider" => {
            let val = require_value(args, idx, flag)?;
            let kind = ProviderKind::parse_name(val).map_err(|err| err.to_string())?;
            opts.provider = Some(kind);
            Ok(Some(2))
        }
        "--base-url" => {
            opts.base_url = Some(require_value(args, idx, flag)?.to_string());
            Ok(Some(2))
        }
        "--api-key-env" => {
            opts.api_key_env = Some(require_value(args, idx, flag)?.to_string());
            Ok(Some(2))
        }
        "--api-timeout" => {
            let val = require_value(args, idx, flag)?;
            let parsed = val
                .parse::<u64>()
                .map_err(|_| format!("invalid seconds for `{flag}`: `{val}`"))?;
            opts.api_timeout_secs = Some(parsed);
            Ok(Some(2))
        }
        "--max-tokens" => {
            let val = require_value(args, idx, flag)?;
            let parsed = val
                .parse::<u32>()
                .map_err(|_| format!("invalid token count for `{flag}`: `{val}`"))?;
            opts.max_response_tokens = Some(parsed);
            Ok(Some(2))
        }
        "--max-turns" => {
            let val = require_value(args, idx, flag)?;
            let parsed = val
                .parse::<usize>()
                .map_err(|_| format!("invalid turn count for `{flag}`: `{val}`"))?;
            opts.max_turns = Some(parsed);
            Ok(Some(2))
        }
        "--context-limit" => {
            let val = require_value(args, idx, flag)?;
            let parsed = val
                .parse::<usize>()
                .map_err(|_| format!("invalid integer for `{flag}`: `{val}`"))?;
            opts.context_window = Some(parsed);
            Ok(Some(2))
        }
        "--shell" => {
            opts.shell = Some(require_value(args, idx, flag)?.to_string());
            Ok(Some(2))
        }
        "--timeout" => {
            let val = require_value(args, idx, flag)?;
            let parsed = val
                .parse::<u64>()
                .map_err(|_| format!("invalid seconds for `{flag}`: `{val}`"))?;
            opts.command_timeout_secs = Some(parsed);
            Ok(Some(2))
        }
        "--max-output" => {
            let val = require_value(args, idx, flag)?;
            let parsed = val
                .parse::<usize>()
                .map_err(|_| format!("invalid byte count for `{flag}`: `{val}`"))?;
            opts.max_output_bytes = Some(parsed);
            Ok(Some(2))
        }
        "--os-sandbox" => {
            let val = require_value(args, idx, flag)?;
            opts.os_sandbox = Some(OsSandboxMode::parse_name(val)?);
            Ok(Some(2))
        }
        "--audit-log" => {
            let val = require_value(args, idx, flag)?;
            opts.audit_log_path = Some(PathBuf::from(val));
            opts.audit_enabled = Some(true);
            Ok(Some(2))
        }
        "--no-audit" => {
            opts.audit_enabled = Some(false);
            Ok(Some(1))
        }
        "--allow-mcp" => {
            let raw = require_value(args, idx, flag)?;
            let Some((name, command)) = raw.split_once('=') else {
                return Err(format!(
                    "invalid `{flag}` value `{raw}` (expected `<NAME>=<COMMAND>`)"
                ));
            };
            let name = name.trim();
            let command = command.trim();
            if name.is_empty() || command.is_empty() {
                return Err(format!(
                    "invalid `{flag}` value `{raw}` (expected non-empty `<NAME>=<COMMAND>`)"
                ));
            }
            opts.mcp_allowlist.push(McpAllowEntry {
                name: name.to_string(),
                command: command.to_string(),
            });
            Ok(Some(2))
        }
        "--hook-preset" => {
            opts.hook_preset = Some(require_value(args, idx, flag)?.to_string());
            Ok(Some(2))
        }
        "--hook-cmd" => {
            opts.hook_cmd = Some(require_value(args, idx, flag)?.to_string());
            Ok(Some(2))
        }
        "--hook-arg" => {
            opts.hook_args
                .push(require_value(args, idx, flag)?.to_string());
            Ok(Some(2))
        }
        "--hook-url" => {
            opts.hook_url = Some(require_value(args, idx, flag)?.to_string());
            Ok(Some(2))
        }
        "--hook-timeout-ms" => {
            let val = require_value(args, idx, flag)?;
            let parsed = val
                .parse::<u64>()
                .map_err(|_| format!("invalid milliseconds for `{flag}`: `{val}`"))?;
            opts.hook_timeout_ms = Some(parsed);
            Ok(Some(2))
        }
        "--non-interactive" => {
            opts.non_interactive = true;
            Ok(Some(1))
        }
        "--no-color" => {
            opts.no_color = true;
            Ok(Some(1))
        }
        _ => Ok(None),
    }
}

fn require_value<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, String> {
    args.get(idx + 1)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for option `{flag}`"))
}

fn should_use_color(no_color_flag: bool) -> bool {
    !no_color_flag && env::var_os("NO_COLOR").is_none() && io::stderr().is_terminal()
}

fn load_config(opts: CliOptions) -> Result<(RuntimeConfig, bool), String> {
    let use_color = should_use_color(opts.no_color);
    let overrides = opts.into_overrides()?;
    let cfg = RuntimeConfig::load(overrides).map_err(|err| err.to_string())?;
    Ok((cfg, use_color))
}

fn build_sandbox(
    cfg: &RuntimeConfig,
    shell_label: Option<String>,
) -> Result<SandboxEngine, String> {
    let jail = WorkspaceJail::new(
        &cfg.workspace,
        &cfg.extra_read_roots,
        &cfg.extra_secret_patterns,
    )?;
    let hook = build_hook(&cfg.hook).map_err(|err| err.to_string())?;
    Ok(SandboxEngine::new(
        jail,
        cfg.extra_blocked_commands.clone(),
        shell_label,
        hook,
    ))
}

fn handle_doctor(probe_pty: bool, probe_hook: bool, opts: CliOptions) -> Result<ExitCode, String> {
    let start = std::time::Instant::now();
    let (cfg, _) = load_config(opts)?;
    let available = discover_available_shells();
    let selected_shell = match cfg.shell.as_deref() {
        Some(pref) => detect_shell(Some(pref)),
        None => available.first().cloned().ok_or_else(|| {
            freehand_box::pty::PtyError::ShellNotFound("no native shell detected".to_string())
        }),
    };
    let endpoint = ProviderEndpoint::from_config(&cfg);
    let os_probe = probe_os_sandbox();

    println!("freehand-box v{VERSION} doctor");
    println!(
        "Platform       : {} / {}",
        env::consts::OS,
        env::consts::ARCH
    );
    println!("PTY Backend    : {}", native_pty_backend_name());
    match os_probe {
        Ok(desc) => println!("OS Kernel Probe: {desc}"),
        Err(err) => println!("OS Kernel Probe: unavailable ({err})"),
    }

    match &selected_shell {
        Ok(spec) => println!(
            "Active Shell   : {} ({})",
            spec.kind.label(),
            spec.path.display()
        ),
        Err(err) => println!("Active Shell   : ERROR ({err})"),
    }

    let discovered: Vec<String> = available
        .iter()
        .map(|s| format!("{}={}", s.kind.label(), s.path.display()))
        .collect();
    println!(
        "Detected Shells: {}",
        if discovered.is_empty() {
            "none".to_string()
        } else {
            discovered.join(", ")
        }
    );
    println!(
        "Provider Auth  : {} @ {} [{}]",
        endpoint.kind.as_str(),
        endpoint.base_url,
        endpoint.auth_status_summary()
    );

    if probe_pty {
        match probe_native_pty() {
            Ok(elapsed) => println!(
                "PTY Live Probe : OK ({:.2}ms)",
                elapsed.as_secs_f64() * 1000.0
            ),
            Err(err) => return Err(format!("native PTY probe failed: {err}")),
        }
    }

    if probe_hook {
        match build_hook(&cfg.hook).map_err(|err| err.to_string())? {
            None => println!("Hook Probe     : skipped (no external hook configured)"),
            Some(hook) => {
                let req = freehand_box::hook::HookRequest::for_shell(
                    "echo doctor_probe",
                    cfg.workspace.to_string_lossy(),
                    cfg.workspace.to_string_lossy(),
                    selected_shell
                        .as_ref()
                        .ok()
                        .map(|s| s.kind.label().to_string()),
                    Vec::new(),
                );
                let probe_start = std::time::Instant::now();
                match hook.evaluate(&req) {
                    Ok(resp) => println!(
                        "Hook Probe     : OK ({:?}, {:.2}ms)",
                        resp.decision,
                        probe_start.elapsed().as_secs_f64() * 1000.0
                    ),
                    Err(err) => {
                        return Err(format!("external hook probe failed (fail-closed): {err}"));
                    }
                }
            }
        }
    }

    for line in cfg.summary_lines() {
        println!("{line}");
    }
    println!(
        "Doctor Ready   : {:.2}ms",
        start.elapsed().as_secs_f64() * 1000.0
    );

    if selected_shell.is_err() {
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}

fn handle_policy(action: PolicyAction, opts: CliOptions) -> Result<ExitCode, String> {
    let (cfg, use_color) = load_config(opts)?;

    match action {
        PolicyAction::Show => {
            println!("freehand-box v{VERSION} effective policy:");
            for line in cfg.summary_lines() {
                println!("  {line}");
            }
            Ok(ExitCode::SUCCESS)
        }
        PolicyAction::Check => {
            let _ = build_sandbox(&cfg, cfg.shell.clone())?;
            let _ = BudgetMeter::new(&cfg.model, cfg.max_cost_usd, cfg.context_window)?;
            println!(
                "policy OK: workspace=`{}` os_sandbox={} fail-closed guards active",
                cfg.workspace.display(),
                cfg.os_sandbox
            );
            Ok(ExitCode::SUCCESS)
        }
        PolicyAction::Test(cmd) => {
            let shell_label = detect_shell(cfg.shell.as_deref())
                .ok()
                .map(|s| s.kind.label().to_string());
            let engine = build_sandbox(&cfg, shell_label)?;
            match engine.inspect(&cmd, &cfg.workspace) {
                SandboxVerdict::Allow => {
                    println!("VERDICT: ALLOW");
                    Ok(ExitCode::SUCCESS)
                }
                SandboxVerdict::RequireApproval(report) => {
                    println!("VERDICT: APPROVAL_REQUIRED");
                    print!("{}", render_approval_box(&report, use_color, true));
                    Ok(ExitCode::from(2))
                }
                SandboxVerdict::HardDeny(report) => {
                    println!("VERDICT: HARD_DENY");
                    print!("{}", render_approval_box(&report, use_color, false));
                    Ok(ExitCode::from(3))
                }
            }
        }
    }
}

fn handle_replay(action: ReplayAction, opts: CliOptions) -> Result<ExitCode, String> {
    let (cfg, _) = load_config(opts)?;
    match action {
        ReplayAction::List => {
            let digests = list_session_digests(&cfg.workspace).map_err(|err| err.to_string())?;
            if digests.is_empty() {
                println!(
                    "No session audit logs found under `{}`.",
                    cfg.workspace
                        .join(".freehand-box")
                        .join("sessions")
                        .display()
                );
                return Ok(ExitCode::SUCCESS);
            }
            println!("Recorded audit sessions (newest first):");
            for d in digests {
                let status = if d.budget_halted {
                    "BUDGET_HALTED"
                } else {
                    "OK"
                };
                println!(
                    "  {} | model={} | turns={} | denials={} | ${:.4} | {} | {}",
                    d.session_id,
                    d.model.as_deref().unwrap_or("-"),
                    d.turns,
                    d.denials,
                    d.spent_usd,
                    status,
                    d.path.display()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        ReplayAction::Show {
            file,
            only_blocked,
            as_json,
        } => {
            let target = match file {
                Some(path) => path,
                None => {
                    let digests =
                        list_session_digests(&cfg.workspace).map_err(|err| err.to_string())?;
                    digests.first().map(|d| d.path.clone()).ok_or_else(|| {
                        "no audit session logs found; pass a `.jsonl` path or run a session first"
                            .to_string()
                    })?
                }
            };

            let records = load_audit_records(&target).map_err(|err| err.to_string())?;
            if as_json {
                let encoded = serde_json::to_string_pretty(&records)
                    .map_err(|err| format!("serialize replay JSON failed: {err}"))?;
                println!("{encoded}");
            } else {
                println!(
                    "Replay source: {} ({} events)",
                    target.display(),
                    records.len()
                );
                print!("{}", render_replay(&records, only_blocked));
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn handle_exec(command: String, opts: CliOptions) -> Result<ExitCode, String> {
    let (cfg, use_color) = load_config(opts)?;
    let runner = NativePtyRunner::auto(cfg.shell.as_deref()).map_err(|err| err.to_string())?;
    let engine = build_sandbox(&cfg, Some(runner.shell().kind.label().to_string()))?;
    let meter = BudgetMeter::new(&cfg.model, cfg.max_cost_usd, cfg.context_window)?;

    let stdin = io::stdin();
    let stderr = io::stderr();
    let interactive = cfg.approval_mode == ApprovalMode::Interactive && stdin.is_terminal();

    let outcome = if interactive {
        let mut gate = TerminalApprovalGate::new(stdin.lock(), stderr.lock(), use_color);
        engine.authorize(&command, &cfg.workspace, &mut gate)
    } else {
        let mut gate = DenyAllGate::new(stderr.lock(), use_color);
        engine.authorize(&command, &cfg.workspace, &mut gate)
    };

    let approved_cmd = match outcome {
        AuthorizationOutcome::Approved { command, .. } => command,
        AuthorizationOutcome::Denied(report) => {
            eprintln!(
                "[freehand-box] execution denied ({})",
                report.banner_summary()
            );
            return Ok(ExitCode::from(2));
        }
    };

    let req = ExecRequest::new(
        approved_cmd,
        cfg.workspace.clone(),
        cfg.command_timeout,
        cfg.max_output_bytes,
    )
    .with_os_sandbox(
        cfg.os_sandbox,
        cfg.workspace.clone(),
        cfg.extra_read_roots.clone(),
    );
    let result = runner.run(&req).map_err(|err| err.to_string())?;

    if !result.output.is_empty() {
        println!("{}", result.output);
    }
    eprintln!(
        "{} | shell={} | os_isolated={} | exit={} | {:.2}s",
        meter.render_hud(use_color),
        result.shell,
        result.os_isolated,
        result.exit_code,
        result.duration.as_secs_f64()
    );

    if result.exit_code == 0 {
        Ok(ExitCode::SUCCESS)
    } else {
        let code = u8::try_from(result.exit_code.clamp(1, 255)).unwrap_or(1);
        Ok(ExitCode::from(code))
    }
}

fn open_audit_writer(cfg: &RuntimeConfig, session_id: &str) -> Result<Option<AuditWriter>, String> {
    if !cfg.audit_enabled {
        return Ok(None);
    }
    let writer = match &cfg.audit_log_path {
        Some(path) => AuditWriter::open_path(path.clone(), session_id.to_string()),
        None => AuditWriter::open_in_workspace(&cfg.workspace, session_id),
    }
    .map_err(|err| err.to_string())?;
    Ok(Some(writer))
}

fn handle_sessions(as_json: bool, opts: CliOptions) -> Result<ExitCode, String> {
    let (cfg, _) = load_config(opts)?;
    let list = SessionStore::list(&cfg.workspace)?;
    if as_json {
        let encoded = serde_json::to_string_pretty(&list)
            .map_err(|err| format!("serialize sessions JSON failed: {err}"))?;
        println!("{encoded}");
        return Ok(ExitCode::SUCCESS);
    }
    if list.is_empty() {
        println!(
            "No resumable sessions found under `{}`.",
            cfg.workspace
                .join(".freehand-box")
                .join("sessions")
                .display()
        );
        return Ok(ExitCode::SUCCESS);
    }
    println!("Saved sessions (newest first):");
    for s in list {
        let cap = s
            .max_cost_usd
            .map(|c| format!("${c:.4}"))
            .unwrap_or_else(|| "unlimited".to_string());
        println!(
            "  {} | {} | model={} | turns={} | ${:.4}/{} | ckpt={} | {}",
            s.session_id,
            s.status.as_str(),
            s.model,
            s.turns,
            s.spent_usd,
            cap,
            s.checkpoints,
            s.prompt_summary
        );
        if let Some(err) = s.last_error {
            println!("      last_error: {err}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn handle_undo(
    session_id: Option<String>,
    steps: usize,
    dry_run: bool,
    opts: CliOptions,
) -> Result<ExitCode, String> {
    let (cfg, _) = load_config(opts)?;
    let target_session = match session_id {
        Some(id) => id,
        None => CheckpointStore::latest_session_id(&cfg.workspace)?.ok_or_else(|| {
            "no file checkpoints found in this workspace; run a session first".to_string()
        })?,
    };
    let mut store = CheckpointStore::open(&cfg.workspace, &target_session)?;
    if dry_run {
        let plan = store.preview_undo(steps)?;
        print!("{}", plan.format_preview());
    } else {
        let report = store.apply_undo(steps)?;
        print!("{}", report.format_summary());
    }
    Ok(ExitCode::SUCCESS)
}

fn handle_repl_undo(arg: &str, session: &mut FreeHandSession) {
    let mut dry_run = false;
    let mut steps = 1usize;
    for tok in arg.split_whitespace() {
        if tok == "--dry-run" || tok == "-n" {
            dry_run = true;
        } else if let Ok(n) = tok.parse::<usize>() {
            if n == 0 {
                eprintln!("[undo] steps must be >= 1");
                return;
            }
            steps = n;
        } else {
            eprintln!("[undo] usage: /undo [--dry-run] [STEPS]");
            return;
        }
    }

    let Some(store) = session.checkpoint_store_mut() else {
        eprintln!("[undo] checkpoints are disabled for this session");
        return;
    };
    if dry_run {
        match store.preview_undo(steps) {
            Ok(plan) => eprint!("{}", plan.format_preview()),
            Err(err) => eprintln!("[undo error] {err}"),
        }
    } else {
        match store.apply_undo(steps) {
            Ok(report) => eprint!("{}", report.format_summary()),
            Err(err) => eprintln!("[undo error] {err}"),
        }
    }
}

fn install_ctrlc_handler() -> Arc<AtomicBool> {
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_for_signal = Arc::clone(&cancel);
    // 首次 Ctrl+C 触发优雅取消（终止 PTY、刷写断点与审计日志）；再次按下立即强制退出 130 防止网络读阻塞。
    let _ = ctrlc::set_handler(move || {
        if cancel_for_signal.swap(true, Ordering::AcqRel) {
            std::process::exit(130);
        }
        let _ = io::stderr()
            .write_all(b"\n[freehand-box] interrupting... (press Ctrl+C again to force exit)\n");
        let _ = io::stderr().flush();
    });
    cancel
}

struct CliStreamObserver {
    wrote_text: bool,
    ended_with_newline: bool,
}

impl CliStreamObserver {
    fn new() -> Self {
        Self {
            wrote_text: false,
            ended_with_newline: true,
        }
    }

    fn finish_line(&mut self) {
        if self.wrote_text && !self.ended_with_newline {
            let mut out = io::stdout();
            let _ = out.write_all(b"\n");
            let _ = out.flush();
            self.ended_with_newline = true;
        }
    }
}

impl HarnessObserver for CliStreamObserver {
    fn on_assistant_text(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        let mut out = io::stdout();
        let _ = out.write_all(text.as_bytes());
        let _ = out.flush();
        self.wrote_text = true;
        self.ended_with_newline = text.ends_with('\n');
    }

    fn on_usage_update(&mut self, _usage: &TurnUsageSnapshot) {
        self.finish_line();
    }

    fn on_tool_start(&mut self, _call_id: &str, _tool_name: &str, _raw_input: &serde_json::Value) {
        self.finish_line();
    }
}

fn handle_run(prompt: Option<String>, opts: CliOptions, stream: bool) -> Result<ExitCode, String> {
    let (cfg, use_color) = load_config(opts)?;
    let runner = NativePtyRunner::auto(cfg.shell.as_deref()).map_err(|err| err.to_string())?;
    let shell_label = runner.shell().kind.label().to_string();
    let sandbox = build_sandbox(&cfg, Some(shell_label.clone()))?;
    let mut meter = BudgetMeter::new(&cfg.model, cfg.max_cost_usd, cfg.context_window)?;

    // 在初始化模型客户端与发起首轮请求前即执行 `--max-cost` 硬熔断校验。
    if let Err(exceeded) = meter.check_before_request(0, 0) {
        eprintln!("{}", exceeded.format_report());
        return Ok(ExitCode::from(4));
    }

    let mut provider = HttpProvider::from_config(&cfg).map_err(|err| err.to_string())?;
    if stream {
        provider = provider.with_streaming(&cfg);
    }

    let cancel = install_ctrlc_handler();
    let session_id = generate_session_id();

    let mut audit = open_audit_writer(&cfg, &session_id)?;
    if let Some(ref mut w) = audit {
        let _ = w.record(AuditEvent::SessionStart {
            workspace: cfg.workspace.display().to_string(),
            provider: provider.endpoint().kind.as_str().to_string(),
            model: provider.endpoint().wire_model.clone(),
            shell: shell_label.clone(),
            max_cost_usd: cfg.max_cost_usd,
            os_sandbox: cfg.os_sandbox.as_str().to_string(),
        });
    }

    let mut session = FreeHandSession::new(
        HarnessOptions {
            workspace: cfg.workspace.clone(),
            extra_read_roots: cfg.extra_read_roots.clone(),
            os_sandbox: cfg.os_sandbox,
            command_timeout: cfg.command_timeout,
            max_output_bytes: cfg.max_output_bytes,
            max_response_tokens: cfg.max_response_tokens,
            max_turns: cfg.max_turns,
            use_color,
        },
        &shell_label,
        cfg.max_cost_usd,
    );

    let checkpoints = CheckpointStore::open(&cfg.workspace, &session_id)?;
    session.set_checkpoint_store(Some(checkpoints));

    let audit_hint = audit
        .as_ref()
        .map(|w| format!(" audit={}", w.path().display()))
        .unwrap_or_default();
    eprintln!(
        "[freehand-box v{VERSION}] session={session_id} provider={} model={} shell={} os_sandbox={} stream={} workspace={}{audit_hint}",
        provider.endpoint().kind.as_str(),
        provider.endpoint().wire_model,
        shell_label,
        cfg.os_sandbox,
        stream,
        cfg.workspace.display()
    );

    let stdin_is_tty = io::stdin().is_terminal();
    let interactive_approval = cfg.approval_mode == ApprovalMode::Interactive && stdin_is_tty;

    if let Some(task) = prompt {
        let mut store = SessionStore::create(NewSessionParams {
            workspace: &cfg.workspace,
            session_id: session_id.clone(),
            provider: cfg.provider,
            model: cfg.model.clone(),
            max_cost_usd: cfg.max_cost_usd,
            prompt: &task,
            harness: session.snapshot(),
            meter: meter.snapshot(),
        })?;
        return run_single_prompt(
            &mut session,
            Some(&task),
            None,
            &provider,
            &sandbox,
            &runner,
            &mut meter,
            interactive_approval,
            use_color,
            stream,
            &cancel,
            audit.as_mut(),
            &mut store,
        );
    }

    if !stdin_is_tty {
        return Err(
            "`run` requires a prompt argument when stdin is not an interactive terminal"
                .to_string(),
        );
    }

    let mut store = SessionStore::create(NewSessionParams {
        workspace: &cfg.workspace,
        session_id,
        provider: cfg.provider,
        model: cfg.model.clone(),
        max_cost_usd: cfg.max_cost_usd,
        prompt: "interactive session",
        harness: session.snapshot(),
        meter: meter.snapshot(),
    })?;

    eprintln!(
        "Interactive FreeHand session ready. Type your task, `/undo [--dry-run]`, `:hud`, or `:quit`."
    );
    loop {
        cancel.store(false, Ordering::Release);
        eprint!("freehand> ");
        let _ = io::stderr().flush();

        let mut line = String::new();
        let read_bytes = io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|err| format!("failed to read prompt: {err}"))?;
        if read_bytes == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if matches!(trimmed, ":quit" | ":exit" | "exit" | "quit") {
            eprintln!("{}", meter.render_hud(use_color));
            break;
        }
        if trimmed == ":hud" {
            eprintln!("{}", meter.render_hud(use_color));
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("/undo") {
            if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                handle_repl_undo(rest, &mut session);
                continue;
            }
        }

        let code = run_single_prompt(
            &mut session,
            Some(trimmed),
            None,
            &provider,
            &sandbox,
            &runner,
            &mut meter,
            interactive_approval,
            use_color,
            stream,
            &cancel,
            audit.as_mut(),
            &mut store,
        )?;
        if code == ExitCode::from(4) {
            return Ok(code);
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn handle_resume(
    session_id: String,
    prompt: Option<String>,
    mut opts: CliOptions,
    stream: bool,
) -> Result<ExitCode, String> {
    let ws_hint = match opts.workspace.clone() {
        Some(w) => w,
        None => env::current_dir().map_err(|err| format!("cannot determine cwd: {err}"))?,
    };
    let persisted = SessionStore::load(&ws_hint, &session_id)?;

    // 未显式覆盖时沿用原会话的模型、服务商与预算上限，确保断点续跑不意外绕过 `--max-cost`。
    if opts.model.is_none() {
        opts.model = Some(persisted.model.clone());
    }
    if opts.provider.is_none() && opts.base_url.is_none() {
        opts.provider = Some(persisted.provider);
    }
    if opts.max_cost_usd.is_none() {
        opts.max_cost_usd = persisted.max_cost_usd;
    }

    let (cfg, use_color) = load_config(opts)?;
    let runner = NativePtyRunner::auto(cfg.shell.as_deref()).map_err(|err| err.to_string())?;
    let shell_label = runner.shell().kind.label().to_string();
    let sandbox = build_sandbox(&cfg, Some(shell_label.clone()))?;
    let mut meter = BudgetMeter::new(&cfg.model, cfg.max_cost_usd, cfg.context_window)?;
    meter.restore_snapshot(persisted.meter);

    if let Err(exceeded) = meter.check_before_request(0, 0) {
        eprintln!("{}", exceeded.format_report());
        let suggested = (exceeded.max_cost_usd * 2.0).max(exceeded.spent_usd + 0.25);
        eprintln!("Resume Command : freehand-box resume {session_id} --max-cost {suggested:.2}");
        return Ok(ExitCode::from(4));
    }

    let mut provider = HttpProvider::from_config(&cfg).map_err(|err| err.to_string())?;
    if stream {
        provider = provider.with_streaming(&cfg);
    }

    let pending_hint: Option<ToolCall> = persisted
        .pending_tool_call
        .as_ref()
        .map(|p| p.to_tool_call());
    let mut store = SessionStore::open_existing(&cfg.workspace, persisted.clone())?;
    store.update_runtime_config(cfg.provider, cfg.model.clone(), cfg.max_cost_usd);

    let mut session = FreeHandSession::new(
        HarnessOptions {
            workspace: cfg.workspace.clone(),
            extra_read_roots: cfg.extra_read_roots.clone(),
            os_sandbox: cfg.os_sandbox,
            command_timeout: cfg.command_timeout,
            max_output_bytes: cfg.max_output_bytes,
            max_response_tokens: cfg.max_response_tokens,
            max_turns: cfg.max_turns,
            use_color,
        },
        &shell_label,
        cfg.max_cost_usd,
    );
    session.restore_snapshot(persisted.harness);
    let checkpoints = CheckpointStore::open(&cfg.workspace, &session_id)?;
    session.set_checkpoint_store(Some(checkpoints));

    let cancel = install_ctrlc_handler();
    let mut audit = open_audit_writer(&cfg, &session_id)?;

    eprintln!(
        "[freehand-box v{VERSION}] resuming session={session_id} status={} turns={} spent=${:.4} provider={} model={} stream={}",
        persisted.status.as_str(),
        meter.turns(),
        meter.spent_usd(),
        provider.endpoint().kind.as_str(),
        provider.endpoint().wire_model,
        stream
    );

    let stdin_is_tty = io::stdin().is_terminal();
    let interactive_approval = cfg.approval_mode == ApprovalMode::Interactive && stdin_is_tty;
    run_single_prompt(
        &mut session,
        prompt.as_deref(),
        pending_hint.as_ref(),
        &provider,
        &sandbox,
        &runner,
        &mut meter,
        interactive_approval,
        use_color,
        stream,
        &cancel,
        audit.as_mut(),
        &mut store,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_single_prompt(
    session: &mut FreeHandSession,
    prompt: Option<&str>,
    pending_hint: Option<&ToolCall>,
    provider: &HttpProvider,
    sandbox: &SandboxEngine,
    runner: &NativePtyRunner,
    meter: &mut BudgetMeter,
    interactive_approval: bool,
    use_color: bool,
    stream: bool,
    cancel: &Arc<AtomicBool>,
    mut audit: Option<&mut AuditWriter>,
    store: &mut SessionStore,
) -> Result<ExitCode, String> {
    let mut hud_out = io::stderr();
    let mut stream_observer = CliStreamObserver::new();
    let mut noop_observer = NoopObserver;
    let observer: &mut dyn HarnessObserver = if stream {
        &mut stream_observer
    } else {
        &mut noop_observer
    };
    let mut noop_mcp = NoopMcpHost;
    let cancel_opt = Some(Arc::clone(cancel));
    let session_id = store.session_id().to_string();

    let result = if interactive_approval {
        let stdin = io::stdin();
        let stderr = io::stderr();
        let mut gate = TerminalApprovalGate::new(stdin.lock(), stderr.lock(), use_color);
        match prompt {
            Some(p) if pending_hint.is_none() => session.run_prompt_with_persistence(
                p,
                provider,
                sandbox,
                runner,
                meter,
                &mut gate,
                &mut hud_out,
                audit.as_deref_mut(),
                observer,
                &mut noop_mcp,
                Some(store),
                cancel_opt,
            ),
            p => session.resume_with_persistence(
                p,
                pending_hint,
                provider,
                sandbox,
                runner,
                meter,
                &mut gate,
                &mut hud_out,
                audit.as_deref_mut(),
                observer,
                &mut noop_mcp,
                Some(store),
                cancel_opt,
            ),
        }
    } else {
        let stderr = io::stderr();
        let mut gate = DenyAllGate::new(stderr.lock(), use_color);
        match prompt {
            Some(p) if pending_hint.is_none() => session.run_prompt_with_persistence(
                p,
                provider,
                sandbox,
                runner,
                meter,
                &mut gate,
                &mut hud_out,
                audit.as_deref_mut(),
                observer,
                &mut noop_mcp,
                Some(store),
                cancel_opt,
            ),
            p => session.resume_with_persistence(
                p,
                pending_hint,
                provider,
                sandbox,
                runner,
                meter,
                &mut gate,
                &mut hud_out,
                audit.as_deref_mut(),
                observer,
                &mut noop_mcp,
                Some(store),
                cancel_opt,
            ),
        }
    };
    if stream {
        stream_observer.finish_line();
    }

    match result {
        Ok(outcome) => {
            if let Some(w) = audit {
                let _ = w.record(AuditEvent::SessionEnd {
                    stop_reason: format!("{:?}", outcome.stop_reason),
                    turns: outcome.turns,
                    tool_executions: outcome.tool_executions,
                    sandbox_denials: outcome.sandbox_denials,
                    context_prunes: outcome.context_prunes,
                    spent_usd: outcome.spent_usd,
                });
            }
            if !stream && !outcome.final_text.is_empty() {
                println!("{}", outcome.final_text);
            }
            if outcome.stop_reason == StopReason::Cancelled {
                eprintln!(
                    "[freehand-box] interrupted; session saved. Resume with: freehand-box resume {session_id}"
                );
                return Ok(ExitCode::from(130));
            }
            if outcome.stop_reason == StopReason::MaxTurnsReached {
                eprintln!(
                    "[freehand-box] reached max turns ({}); raise with `--max-turns` or continue with `freehand-box resume {session_id}`.",
                    outcome.turns
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(HarnessError::BudgetExceeded(exceeded)) => {
            if let Some(w) = audit {
                let _ = w.record(AuditEvent::SessionEnd {
                    stop_reason: "BudgetExceeded".to_string(),
                    turns: exceeded.turns,
                    tool_executions: 0,
                    sandbox_denials: 0,
                    context_prunes: 0,
                    spent_usd: exceeded.spent_usd,
                });
            }
            eprintln!("{}", exceeded.format_report());
            let suggested = (exceeded.max_cost_usd * 2.0).max(exceeded.spent_usd + 0.25);
            eprintln!(
                "Resume Command : freehand-box resume {session_id} --max-cost {suggested:.2}"
            );
            Ok(ExitCode::from(4))
        }
        Err(HarnessError::Pty(PtyError::Cancelled)) => {
            if let Some(w) = audit {
                let _ = w.record(AuditEvent::SessionEnd {
                    stop_reason: "Cancelled".to_string(),
                    turns: meter.turns(),
                    tool_executions: 0,
                    sandbox_denials: 0,
                    context_prunes: 0,
                    spent_usd: meter.spent_usd(),
                });
            }
            eprintln!(
                "[freehand-box] interrupted; session saved. Resume with: freehand-box resume {session_id}"
            );
            Ok(ExitCode::from(130))
        }
        Err(HarnessError::Provider(err)) => {
            if cancel.load(Ordering::Acquire) {
                if let Some(w) = audit {
                    let _ = w.record(AuditEvent::SessionEnd {
                        stop_reason: "Cancelled".to_string(),
                        turns: meter.turns(),
                        tool_executions: 0,
                        sandbox_denials: 0,
                        context_prunes: 0,
                        spent_usd: meter.spent_usd(),
                    });
                }
                eprintln!(
                    "[freehand-box] interrupted; session saved. Resume with: freehand-box resume {session_id}"
                );
                return Ok(ExitCode::from(130));
            }
            Err(format!(
                "{err}\nResume with: freehand-box resume {session_id}"
            ))
        }
        Err(HarnessError::Pty(err)) => Err(format!(
            "{err}\nResume with: freehand-box resume {session_id}"
        )),
    }
}

fn handle_acp(opts: CliOptions, stream: bool) -> Result<ExitCode, String> {
    let overrides = opts.into_overrides()?;
    run_stdio_server_with_streaming(overrides, stream)?;
    Ok(ExitCode::SUCCESS)
}

fn print_help() {
    println!(
        "freehand-box v{VERSION}
Cross-platform <5MB Rust sandboxed runtime for the FreeHand agent harness.

USAGE:
  freehand-box <COMMAND> [OPTIONS]

COMMANDS:
  run [PROMPT]                   Launch the sandboxed FreeHand loop (single-shot or REPL)
  resume <SESSION_ID> [PROMPT]   Resume an interrupted, failed, or budget-halted session
  sessions [--json]              List persisted resumable sessions and checkpoint counts
  undo [--session ID] [--steps N] [--dry-run]
                                 Atomically roll back file checkpoints (preserves existing files)
  acp                            Serve Agent Client Protocol (ACP v1) JSON-RPC over stdio
  exec [--] <COMMAND>            Run a command via sandbox, approval gate, OS isolation & PTY
  policy [show|check|test <CMD>] Inspect, validate, or dry-run workspace & command guard policy
  replay [list | <FILE.jsonl>]   Inspect recorded JSONL audit trails offline (`--only-blocked`, `--json`)
  doctor [--probe-pty] [--probe-hook]
                                 Verify ConPTY/PTY, OS kernel sandbox, shells, provider & hooks
  version                        Print version information
  help                           Print this help message

OPTIONS:
  -w, --workspace <DIR>        Workspace root allowlist (default: current directory)
      --extra-read-root <DIR>  Additional read-only directory outside workspace (repeatable)
  -p, --policy <FILE>          TOML policy file (default: .freehand-box.toml if present)
      --max-cost <USD>         Hard USD budget circuit breaker (fail-closed)
  -m, --model <NAME>           Model name (default: claude-sonnet-4-5; e.g. ollama/qwen2.5-coder)
      --provider <PRESET>      openai | anthropic | gemini | openrouter | ollama | lmstudio | custom
      --base-url <URL>         Override provider API base URL (local / enterprise gateway)
      --api-key-env <VAR>      Environment variable holding the API key
      --stream                 `run` / `acp`: enable real-time SSE streaming (Chat Completions & Anthropic)
      --api-timeout <SECS>     Model HTTP request timeout in seconds (default: 120)
      --max-tokens <N>         Max output tokens per turn (default: 4096)
      --max-turns <N>          Max agent turns per prompt (default: 40)
      --context-limit <N>      Override context window token size for HUD
      --shell <NAME|PATH>      Shell override (pwsh, powershell, git-bash, cmd, zsh, bash, sh)
      --timeout <SECS>         Per-command timeout before forced kill (default: 60)
      --max-output <BYTES>     Max sanitized PTY output bytes (default: 32768)
      --os-sandbox <MODE>      OS kernel hardening: auto (default) | strict | off
      --audit-log <PATH>       Write JSONL session audit events to explicit path
      --no-audit               Disable JSONL audit log recording
      --allow-mcp <NAME=CMD>   Allowlist a trusted stdio MCP server for `acp` (repeatable)
      --hook-preset <NAME>     One-line guard preset (`hookwall` or `shield-onnx-bi`)
      --hook-cmd <BIN>         External pre-exec JSON hook binary
      --hook-arg <ARG>         Repeatable argument passed to --hook-cmd
      --hook-url <URL>         Loopback HTTP pre-exec hook (127.0.0.1 / localhost / [::1])
      --hook-timeout-ms <MS>   External hook timeout in milliseconds (default: 5000)
      --non-interactive        Fail-closed deny any risky command without prompting
      --no-color               Disable ANSI colors"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = match parse_cli(&args) {
        Ok(Command::Help) => {
            print_help();
            Ok(ExitCode::SUCCESS)
        }
        Ok(Command::Version) => {
            println!("freehand-box {VERSION}");
            Ok(ExitCode::SUCCESS)
        }
        Ok(Command::IsolateExec {
            mode,
            workspace,
            read_roots,
            program,
            args,
        }) => match run_isolate_trampoline(mode, &workspace, &read_roots, &program, &args) {
            Ok(code) => {
                if code == 0 {
                    Ok(ExitCode::SUCCESS)
                } else {
                    Ok(ExitCode::from(
                        u8::try_from(code.clamp(1, 255)).unwrap_or(1),
                    ))
                }
            }
            Err(msg) => Err(msg),
        },
        Ok(Command::Doctor {
            probe_pty,
            probe_hook,
            opts,
        }) => handle_doctor(probe_pty, probe_hook, opts),
        Ok(Command::Policy { action, opts }) => handle_policy(action, opts),
        Ok(Command::Replay { action, opts }) => handle_replay(action, opts),
        Ok(Command::Exec { command, opts }) => handle_exec(command, opts),
        Ok(Command::Run {
            prompt,
            opts,
            stream,
        }) => handle_run(prompt, opts, stream),
        Ok(Command::Resume {
            session_id,
            prompt,
            opts,
            stream,
        }) => handle_resume(session_id, prompt, opts, stream),
        Ok(Command::Sessions { as_json, opts }) => handle_sessions(as_json, opts),
        Ok(Command::Undo {
            session_id,
            steps,
            dry_run,
            opts,
        }) => handle_undo(session_id, steps, dry_run, opts),
        Ok(Command::Acp { opts, stream }) => handle_acp(opts, stream),
        Err(msg) => {
            eprintln!("error: {msg}\nRun `freehand-box --help` for usage.");
            return ExitCode::FAILURE;
        }
    };

    match result {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_subcommands_provider_os_sandbox_replay_and_hook_preset_options() {
        assert_eq!(parse_cli(&[]), Ok(Command::Help));
        assert_eq!(parse_cli(&vec_s(&["--version"])), Ok(Command::Version));

        let doctor = parse_cli(&vec_s(&[
            "doctor",
            "--probe-pty",
            "--probe-hook",
            "--shell",
            "pwsh",
        ]))
        .unwrap();
        assert!(matches!(
            doctor,
            Command::Doctor {
                probe_pty: true,
                probe_hook: true,
                opts: CliOptions {
                    shell: Some(ref s),
                    ..
                }
            } if s == "pwsh"
        ));

        let replay_list = parse_cli(&vec_s(&["replay", "list"])).unwrap();
        assert!(matches!(
            replay_list,
            Command::Replay {
                action: ReplayAction::List,
                ..
            }
        ));

        let replay_file = parse_cli(&vec_s(&[
            "replay",
            "session.jsonl",
            "--only-blocked",
            "--json",
        ]))
        .unwrap();
        assert!(matches!(
            replay_file,
            Command::Replay {
                action: ReplayAction::Show {
                    file: Some(ref p),
                    only_blocked: true,
                    as_json: true,
                },
                ..
            } if p == &PathBuf::from("session.jsonl")
        ));

        let exec = parse_cli(&vec_s(&[
            "exec",
            "--os-sandbox",
            "strict",
            "--timeout",
            "15",
            "--",
            "echo",
            "hello",
        ]))
        .unwrap();
        assert!(matches!(
            exec,
            Command::Exec {
                command: ref c,
                opts: CliOptions {
                    os_sandbox: Some(OsSandboxMode::Strict),
                    command_timeout_secs: Some(15),
                    ..
                }
            } if c == "echo hello"
        ));

        let run = parse_cli(&vec_s(&[
            "run",
            "--stream",
            "--provider",
            "ollama",
            "--model",
            "ollama/qwen2.5-coder",
            "--max-cost",
            "0.05",
            "--no-audit",
            "--hook-preset",
            "hookwall",
            "Fix",
            "tests",
        ]))
        .unwrap();
        match run {
            Command::Run {
                prompt,
                opts,
                stream,
            } => {
                assert!(stream);
                assert_eq!(prompt.as_deref(), Some("Fix tests"));
                assert_eq!(opts.provider, Some(ProviderKind::Ollama));
                assert_eq!(opts.audit_enabled, Some(false));
                let overrides = opts.into_overrides().unwrap();
                assert!(matches!(
                    overrides.hook,
                    Some(HookConfig::Subprocess { ref program, .. }) if program == "hookwall"
                ));
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }

        assert!(matches!(
            parse_cli(&vec_s(&["acp", "--stream"])),
            Ok(Command::Acp { stream: true, .. })
        ));
        let acp = parse_cli(&vec_s(&[
            "acp",
            "--non-interactive",
            "--extra-read-root",
            "/approved/docs",
            "--allow-mcp",
            "docs=/usr/bin/docs-mcp",
            "--max-cost",
            "0.25",
        ]))
        .unwrap();
        assert!(matches!(
            acp,
            Command::Acp {
                stream: false,
                opts: CliOptions {
                    non_interactive: true,
                    max_cost_usd: Some(cap),
                    ref extra_read_roots,
                    ref mcp_allowlist,
                    ..
                }
            } if (cap - 0.25).abs() < f64::EPSILON
                && extra_read_roots == &[PathBuf::from("/approved/docs")]
                && mcp_allowlist == &[McpAllowEntry { name: "docs".to_string(), command: "/usr/bin/docs-mcp".to_string() }]
        ));

        let resume = parse_cli(&vec_s(&[
            "resume",
            "s-123",
            "--stream",
            "--max-cost",
            "1.5",
            "Keep",
            "going",
        ]))
        .unwrap();
        assert!(matches!(
            resume,
            Command::Resume {
                ref session_id,
                prompt: Some(ref p),
                stream: true,
                opts: CliOptions {
                    max_cost_usd: Some(cap),
                    ..
                }
            } if session_id == "s-123" && p == "Keep going" && (cap - 1.5).abs() < f64::EPSILON
        ));

        assert!(matches!(
            parse_cli(&vec_s(&["sessions", "--json"])),
            Ok(Command::Sessions { as_json: true, .. })
        ));
        assert!(matches!(
            parse_cli(&vec_s(&[
                "undo",
                "--session",
                "s-123",
                "--steps",
                "2",
                "--dry-run"
            ])),
            Ok(Command::Undo {
                session_id: Some(ref id),
                steps: 2,
                dry_run: true,
                ..
            }) if id == "s-123"
        ));
        assert!(parse_cli(&vec_s(&["undo", "--steps", "0"])).is_err());
        assert!(parse_cli(&vec_s(&["resume"])).is_err());
    }

    #[test]
    fn rejects_invalid_cli_arguments_and_conflicting_hooks() {
        assert!(parse_cli(&vec_s(&["unknown"])).is_err());
        assert!(parse_cli(&vec_s(&["run", "--max-cost", "abc"])).is_err());
        assert!(parse_cli(&vec_s(&["run", "--os-sandbox", "bogus"])).is_err());
        assert!(parse_cli(&vec_s(&["exec"])).is_err());
        assert!(parse_cli(&vec_s(&["policy", "test"])).is_err());

        let conflicting = CliOptions {
            hook_preset: Some("hookwall".to_string()),
            hook_url: Some("http://127.0.0.1:8787/inspect".to_string()),
            ..Default::default()
        };
        assert!(conflicting.into_overrides().is_err());
    }
}
