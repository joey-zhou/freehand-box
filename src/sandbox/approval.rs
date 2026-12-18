//! 终端内联红色审批框（不弹窗、不抢占原生终端焦点，默认 Fail-Closed 拒绝）。

use std::io::{BufRead, Write};

use super::rules::{render_command_safely, RiskFinding};

const ANSI_RED_BOLD: &str = "\x1b[1;31m";
const ANSI_YELLOW_BOLD: &str = "\x1b[1;33m";
const ANSI_DIM: &str = "\x1b[2m";
const ANSI_RESET: &str = "\x1b[0m";

/// 命中的风险报告，供审批框展示与审计记录使用。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskReport {
    pub command: String,
    pub findings: Vec<RiskFinding>,
    pub hard_deny: bool,
}

impl RiskReport {
    pub fn banner_summary(&self) -> String {
        let mut labels = Vec::new();
        for f in &self.findings {
            let label = f.category.banner_label();
            if !labels.contains(&label) {
                labels.push(label);
            }
        }
        if labels.is_empty() {
            "Policy Blocked".to_string()
        } else {
            labels.join(" / ")
        }
    }

    pub fn flagged_paths(&self) -> Vec<String> {
        let mut paths = Vec::new();
        for f in &self.findings {
            if let Some(p) = &f.path {
                if !paths.contains(p) {
                    paths.push(p.clone());
                }
            }
        }
        paths
    }
}

/// 开发者对高危命令的交互审批决定。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalDecision {
    AllowOnce,
    Deny,
    Edit(String),
}

/// 审批闸门接口，方便 CLI 交互终端与单测替身共用。
pub trait ApprovalGate {
    fn request_approval(&mut self, report: &RiskReport) -> ApprovalDecision;
    fn notify_hard_deny(&mut self, report: &RiskReport);
}

/// 格式化内联红色审批框文本（当 `use_color = false` 时输出纯文本便于日志/单测）。
pub fn render_approval_box(report: &RiskReport, use_color: bool, interactive: bool) -> String {
    let (red, yellow, dim, reset) = if use_color {
        (ANSI_RED_BOLD, ANSI_YELLOW_BOLD, ANSI_DIM, ANSI_RESET)
    } else {
        ("", "", "", "")
    };

    let border = "=".repeat(70);
    let divider = "-".repeat(70);
    let safe_cmd = render_command_safely(&report.command);
    let header_tag = if report.hard_deny {
        "HARD DENIED (FAIL-CLOSED)"
    } else {
        "BLOCKED"
    };

    let mut out = String::new();
    out.push_str(&format!("\n{red}+{border}+{reset}\n"));
    out.push_str(&format!(
        "{red}| [{header_tag}: {}]{reset}\n",
        report.banner_summary()
    ));
    out.push_str(&format!("{red}+{divider}+{reset}\n"));
    out.push_str(&format!(
        "{red}|{reset} Command : {yellow}{safe_cmd}{reset}\n"
    ));

    let paths = report.flagged_paths();
    if !paths.is_empty() {
        out.push_str(&format!("{red}|{reset} Paths   : {}\n", paths.join(", ")));
    }

    out.push_str(&format!("{red}|{reset} Reasons :\n"));
    for finding in &report.findings {
        out.push_str(&format!(
            "{red}|{reset}   - [{}] {}\n",
            finding.rule_id, finding.message
        ));
    }

    if interactive && !report.hard_deny {
        out.push_str(&format!("{red}+{divider}+{reset}\n"));
        out.push_str(&format!(
            "{red}|{reset} {yellow}[Y]{reset} Allow Once   {red}[N]{reset} Deny {dim}(default){reset}   {yellow}[E]{reset} Edit Command\n"
        ));
    }
    out.push_str(&format!("{red}+{border}+{reset}\n"));
    out
}

/// 当前终端内联交互审批器。
pub struct TerminalApprovalGate<R, W> {
    reader: R,
    writer: W,
    use_color: bool,
}

impl<R: BufRead, W: Write> TerminalApprovalGate<R, W> {
    pub fn new(reader: R, writer: W, use_color: bool) -> Self {
        Self {
            reader,
            writer,
            use_color,
        }
    }
}

impl<R: BufRead, W: Write> ApprovalGate for TerminalApprovalGate<R, W> {
    fn request_approval(&mut self, report: &RiskReport) -> ApprovalDecision {
        let rendered = render_approval_box(report, self.use_color, true);
        let _ = self.writer.write_all(rendered.as_bytes());
        let _ = self.writer.write_all(b"Decision [y/N/e]: ");
        let _ = self.writer.flush();

        let mut choice = String::new();
        match self.reader.read_line(&mut choice) {
            Ok(0) | Err(_) => ApprovalDecision::Deny,
            Ok(_) => match choice.trim().to_ascii_lowercase().as_str() {
                "y" | "yes" => ApprovalDecision::AllowOnce,
                "e" | "edit" => {
                    let _ = self.writer.write_all(b"Edited command: ");
                    let _ = self.writer.flush();
                    let mut edited = String::new();
                    match self.reader.read_line(&mut edited) {
                        Ok(0) | Err(_) => ApprovalDecision::Deny,
                        Ok(_) => {
                            let next = edited.trim().to_string();
                            if next.is_empty() {
                                ApprovalDecision::Deny
                            } else {
                                ApprovalDecision::Edit(next)
                            }
                        }
                    }
                }
                _ => ApprovalDecision::Deny,
            },
        }
    }

    fn notify_hard_deny(&mut self, report: &RiskReport) {
        let rendered = render_approval_box(report, self.use_color, false);
        let _ = self.writer.write_all(rendered.as_bytes());
        let _ = self.writer.flush();
    }
}

/// 非交互 / CI 模式审批器：打印红框阻断信息后一律拒绝（Fail-Closed）。
pub struct DenyAllGate<W> {
    writer: W,
    use_color: bool,
}

impl<W: Write> DenyAllGate<W> {
    pub fn new(writer: W, use_color: bool) -> Self {
        Self { writer, use_color }
    }
}

impl<W: Write> ApprovalGate for DenyAllGate<W> {
    fn request_approval(&mut self, report: &RiskReport) -> ApprovalDecision {
        self.notify_hard_deny(report);
        ApprovalDecision::Deny
    }

    fn notify_hard_deny(&mut self, report: &RiskReport) {
        let rendered = render_approval_box(report, self.use_color, false);
        let _ = self.writer.write_all(rendered.as_bytes());
        let _ = self.writer.flush();
    }
}
