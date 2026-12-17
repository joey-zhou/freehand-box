#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// 支持的子命令：保持纯标准库零依赖，为后续 ConPTY/沙盒/费用熔断模块提供清晰入口。
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Run,
    Policy,
    Doctor,
    Version,
    Help,
}

fn parse_command(args: &[String]) -> Result<Command, String> {
    match args.first().map(String::as_str) {
        None | Some("help" | "-h" | "--help") => Ok(Command::Help),
        Some("version" | "-v" | "--version") => Ok(Command::Version),
        Some("run") => Ok(Command::Run),
        Some("policy") => Ok(Command::Policy),
        Some("doctor") => Ok(Command::Doctor),
        Some(other) => Err(format!("unknown subcommand: {other}")),
    }
}

fn print_help() {
    println!(
        "freehand-box v{VERSION}
Cross-platform <5MB Rust sandboxed runtime for the FreeHand agent harness.

USAGE:
  freehand-box <COMMAND> [OPTIONS]

COMMANDS:
  run        Launch a sandboxed FreeHand session with live context/cost/time HUD
  policy     Inspect or validate workspace allowlist, command guard & budget rules
  doctor     Verify native PTY/ConPTY, shell, provider endpoint & optional guard hooks
  version    Print version information
  help       Print this help message"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match parse_command(&args) {
        Ok(Command::Help) => {
            print_help();
            ExitCode::SUCCESS
        }
        Ok(Command::Version) => {
            println!("freehand-box {VERSION}");
            ExitCode::SUCCESS
        }
        Ok(Command::Run) => {
            println!("[freehand-box v{VERSION}] Sandboxed harness runtime is under active Milestone 1 development.");
            ExitCode::SUCCESS
        }
        Ok(Command::Policy) => {
            println!("[freehand-box v{VERSION}] Policy engine scaffold ready (workspace jail + approval gate + USD cap).");
            ExitCode::SUCCESS
        }
        Ok(Command::Doctor) => {
            println!(
                "[freehand-box v{VERSION}] Platform: {} / {} (zero-dependency static binary).",
                env::consts::OS,
                env::consts::ARCH
            );
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("error: {msg}\nRun `freehand-box --help` for usage.");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_command, Command};

    #[test]
    fn parses_known_subcommands() {
        assert_eq!(parse_command(&[]), Ok(Command::Help));
        assert_eq!(
            parse_command(&["--version".to_string()]),
            Ok(Command::Version)
        );
        assert_eq!(parse_command(&["run".to_string()]), Ok(Command::Run));
        assert_eq!(parse_command(&["policy".to_string()]), Ok(Command::Policy));
        assert_eq!(parse_command(&["doctor".to_string()]), Ok(Command::Doctor));
    }

    #[test]
    fn rejects_unknown_subcommand() {
        let err = parse_command(&["unknown".to_string()]).unwrap_err();
        assert!(err.contains("unknown subcommand"));
    }
}
