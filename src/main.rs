#![forbid(unsafe_code)]

use std::env;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;

use freehand_box::config::{
    ApprovalMode, ConfigOverrides, HookConfig, RuntimeConfig, DEFAULT_HOOK_TIMEOUT_MS,
};
use freehand_box::hook::build_hook;
use freehand_box::meter::BudgetMeter;
use freehand_box::pty::{
    detect_shell, discover_available_shells, native_pty_backend_name, probe_native_pty,
    ExecRequest, NativePtyRunner, ShellRunner,
};
use freehand_box::sandbox::approval::{render_approval_box, DenyAllGate, TerminalApprovalGate};
use freehand_box::sandbox::path_guard::WorkspaceJail;
use freehand_box::sandbox::{AuthorizationOutcome, SandboxEngine, SandboxVerdict};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, PartialEq)]
enum PolicyAction {
    Show,
    Check,
    Test(String),
}

#[derive(Debug, PartialEq)]
enum Command {
    Run {
        prompt: Option<String>,
        opts: CliOptions,
    },
    Exec {
        command: String,
        opts: CliOptions,
    },
    Policy {
        action: PolicyAction,
        opts: CliOptions,
    },
    Doctor {
        probe_pty: bool,
        opts: CliOptions,
    },
    Version,
    Help,
}

#[derive(Debug, Default, PartialEq)]
struct CliOptions {
    workspace: Option<PathBuf>,
    policy_path: Option<PathBuf>,
    max_cost_usd: Option<f64>,
    model: Option<String>,
    context_window: Option<usize>,
    shell: Option<String>,
    command_timeout_secs: Option<u64>,
    max_output_bytes: Option<usize>,
    non_interactive: bool,
    no_color: bool,
    hook_cmd: Option<String>,
    hook_args: Vec<String>,
    hook_url: Option<String>,
    hook_timeout_ms: Option<u64>,
}

impl CliOptions {
    fn into_overrides(self) -> Result<ConfigOverrides, String> {
        let hook = match (self.hook_cmd, self.hook_url) {
            (Some(_), Some(_)) => {
                return Err(
                    "cannot specify both `--hook-cmd` and `--hook-url` at the same time"
                        .to_string(),
                );
            }
            (Some(program), None) => Some(HookConfig::Subprocess {
                program,
                args: self.hook_args,
                timeout_ms: self.hook_timeout_ms.unwrap_or(DEFAULT_HOOK_TIMEOUT_MS),
            }),
            (None, Some(url)) => Some(HookConfig::LoopbackHttp {
                url,
                timeout_ms: self.hook_timeout_ms.unwrap_or(DEFAULT_HOOK_TIMEOUT_MS),
            }),
            (None, None) => None,
        };

        Ok(ConfigOverrides {
            workspace: self.workspace,
            policy_path: self.policy_path,
            max_cost_usd: self.max_cost_usd,
            model: self.model,
            context_window: self.context_window,
            shell: self.shell,
            command_timeout_secs: self.command_timeout_secs,
            max_output_bytes: self.max_output_bytes,
            approval_mode: self.non_interactive.then_some(ApprovalMode::DenyAll),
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
        "doctor" => parse_doctor(&args[1..]),
        "policy" => parse_policy(&args[1..]),
        "exec" => parse_exec(&args[1..]),
        "run" => parse_run(&args[1..]),
        other => Err(format!("unknown subcommand: {other}")),
    }
}

fn parse_doctor(args: &[String]) -> Result<Command, String> {
    let mut opts = CliOptions::default();
    let mut probe_pty = false;
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--probe-pty" {
            probe_pty = true;
            i += 1;
        } else if let Some(consumed) = parse_common_option(args, i, &mut opts)? {
            i += consumed;
        } else {
            return Err(format!("unknown option for `doctor`: {arg}"));
        }
    }

    Ok(Command::Doctor { probe_pty, opts })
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
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            prompt_parts.extend(args[i + 1..].iter().cloned());
            break;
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

    Ok(Command::Run { prompt, opts })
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

fn handle_doctor(probe_pty: bool, opts: CliOptions) -> Result<ExitCode, String> {
    let start = std::time::Instant::now();
    let (cfg, _) = load_config(opts)?;
    let available = discover_available_shells();
    let selected_shell = match cfg.shell.as_deref() {
        Some(pref) => detect_shell(Some(pref)),
        None => available.first().cloned().ok_or_else(|| {
            freehand_box::pty::PtyError::ShellNotFound("no native shell detected".to_string())
        }),
    };

    println!("freehand-box v{VERSION} doctor");
    println!(
        "Platform       : {} / {}",
        env::consts::OS,
        env::consts::ARCH
    );
    println!("PTY Backend    : {}", native_pty_backend_name());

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

    if probe_pty {
        match probe_native_pty() {
            Ok(elapsed) => println!(
                "PTY Live Probe : OK ({:.2}ms)",
                elapsed.as_secs_f64() * 1000.0
            ),
            Err(err) => return Err(format!("native PTY probe failed: {err}")),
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
                "policy OK: workspace=`{}` fail-closed guards active",
                cfg.workspace.display()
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
    );
    let result = runner.run(&req).map_err(|err| err.to_string())?;

    if !result.output.is_empty() {
        println!("{}", result.output);
    }
    eprintln!(
        "{} | shell={} | exit={} | {:.2}s",
        meter.render_hud(use_color),
        result.shell,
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

fn handle_run(prompt: Option<String>, opts: CliOptions) -> Result<ExitCode, String> {
    let (cfg, use_color) = load_config(opts)?;
    let shell = detect_shell(cfg.shell.as_deref()).map_err(|err| err.to_string())?;
    let _engine = build_sandbox(&cfg, Some(shell.kind.label().to_string()))?;
    let meter = BudgetMeter::new(&cfg.model, cfg.max_cost_usd, cfg.context_window)?;

    // 在任何模型调用前强制执行 `--max-cost` 硬熔断校验。
    if let Err(exceeded) = meter.check_before_request(0, 0) {
        eprintln!("{}", exceeded.format_report());
        return Ok(ExitCode::from(4));
    }

    println!(
        "[freehand-box v{VERSION}] Sandbox armed (workspace={}, shell={}, backend={}).",
        cfg.workspace.display(),
        shell.kind.label(),
        native_pty_backend_name()
    );
    if let Some(task) = prompt {
        println!("Prompt queued : {task}");
    }
    println!("{}", meter.render_hud(use_color));
    println!(
        "Note: Milestone 1 sandbox, native PTY, and hard USD breaker are active. Use `freehand-box exec \"<cmd>\"` to run sandboxed commands directly; remote LLM provider loop lands in Milestone 2."
    );
    Ok(ExitCode::SUCCESS)
}

fn print_help() {
    println!(
        "freehand-box v{VERSION}
Cross-platform <5MB Rust sandboxed runtime for the FreeHand agent harness.

USAGE:
  freehand-box <COMMAND> [OPTIONS]

COMMANDS:
  run [PROMPT]            Validate sandbox/budget guards and launch session runtime
  exec [--] <COMMAND>     Run a shell command through sandbox, red-border approval & native PTY
  policy [show|check|test <CMD>]
                          Inspect, validate, or dry-run workspace & command guard policy
  doctor [--probe-pty]    Verify native ConPTY/PTY, shell detection, policy & hook readiness
  version                 Print version information
  help                    Print this help message

OPTIONS:
  -w, --workspace <DIR>       Workspace root allowlist (default: current directory)
  -p, --policy <FILE>         TOML policy file (default: .freehand-box.toml if present)
      --max-cost <USD>        Hard USD budget circuit breaker (fail-closed)
  -m, --model <NAME>          Model pricing profile (default: claude-sonnet-4-5)
      --context-limit <N>     Override context window token size for HUD
      --shell <NAME|PATH>     Shell override (pwsh, powershell, git-bash, cmd, zsh, bash, sh)
      --timeout <SECS>        Per-command timeout before forced kill (default: 60)
      --max-output <BYTES>    Max sanitized PTY output bytes (default: 32768)
      --hook-cmd <BIN>        External pre-exec JSON hook binary (e.g. hookwall)
      --hook-arg <ARG>        Repeatable argument passed to --hook-cmd
      --hook-url <URL>        Loopback HTTP pre-exec hook (127.0.0.1 / localhost / [::1])
      --hook-timeout-ms <MS>  External hook timeout in milliseconds (default: 5000)
      --non-interactive       Fail-closed deny any risky command without prompting
      --no-color              Disable ANSI colors"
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
        Ok(Command::Doctor { probe_pty, opts }) => handle_doctor(probe_pty, opts),
        Ok(Command::Policy { action, opts }) => handle_policy(action, opts),
        Ok(Command::Exec { command, opts }) => handle_exec(command, opts),
        Ok(Command::Run { prompt, opts }) => handle_run(prompt, opts),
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
    fn parses_subcommands_and_milestone1_options() {
        assert_eq!(parse_cli(&[]), Ok(Command::Help));
        assert_eq!(parse_cli(&vec_s(&["--version"])), Ok(Command::Version));

        let doctor = parse_cli(&vec_s(&["doctor", "--probe-pty", "--shell", "pwsh"])).unwrap();
        assert!(matches!(
            doctor,
            Command::Doctor {
                probe_pty: true,
                opts: CliOptions {
                    shell: Some(ref s),
                    ..
                }
            } if s == "pwsh"
        ));

        let policy_test = parse_cli(&vec_s(&[
            "policy",
            "--non-interactive",
            "test",
            "rm",
            "-rf",
            "./src",
        ]))
        .unwrap();
        assert!(matches!(
            policy_test,
            Command::Policy {
                action: PolicyAction::Test(ref c),
                opts: CliOptions {
                    non_interactive: true,
                    ..
                }
            } if c == "rm -rf ./src"
        ));

        let exec = parse_cli(&vec_s(&[
            "exec",
            "--workspace",
            ".",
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
                    command_timeout_secs: Some(15),
                    ..
                }
            } if c == "echo hello"
        ));

        let run = parse_cli(&vec_s(&[
            "run",
            "--max-cost",
            "0.05",
            "--hook-url",
            "http://127.0.0.1:8787/inspect",
            "Fix",
            "tests",
        ]))
        .unwrap();
        assert!(matches!(
            run,
            Command::Run {
                prompt: Some(ref p),
                opts: CliOptions {
                    max_cost_usd: Some(v),
                    hook_url: Some(ref u),
                    ..
                }
            } if p == "Fix tests" && (v - 0.05).abs() < 1e-9 && u == "http://127.0.0.1:8787/inspect"
        ));
    }

    #[test]
    fn rejects_invalid_cli_arguments_and_conflicting_hooks() {
        assert!(parse_cli(&vec_s(&["unknown"])).is_err());
        assert!(parse_cli(&vec_s(&["run", "--max-cost", "abc"])).is_err());
        assert!(parse_cli(&vec_s(&["exec"])).is_err());
        assert!(parse_cli(&vec_s(&["policy", "test"])).is_err());

        let conflicting = CliOptions {
            hook_cmd: Some("hookwall".to_string()),
            hook_url: Some("http://127.0.0.1:8787/inspect".to_string()),
            ..Default::default()
        };
        assert!(conflicting.into_overrides().is_err());
    }
}
