//! Shell 命令词法分段、隐藏 Unicode 注入检测、破坏性/外泄规则与路径越界审查。

use std::collections::HashSet;
use std::path::Path;

use crate::hook::HookFinding;

use super::path_guard::{PathVerdict, WorkspaceJail};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskCategory {
    OutsideWorkspace,
    SecretPath,
    DestructiveCommand,
    RemoteCodeExecution,
    DataExfiltration,
    HiddenUnicode,
    PrivilegeOrPersistence,
    PathResolutionFailure,
    ExternalHook,
}

impl RiskCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OutsideWorkspace => "outside_workspace",
            Self::SecretPath => "secret_path",
            Self::DestructiveCommand => "destructive_command",
            Self::RemoteCodeExecution => "remote_code_execution",
            Self::DataExfiltration => "data_exfiltration",
            Self::HiddenUnicode => "hidden_unicode",
            Self::PrivilegeOrPersistence => "privilege_or_persistence",
            Self::PathResolutionFailure => "path_resolution_failure",
            Self::ExternalHook => "external_hook",
        }
    }

    pub fn banner_label(self) -> &'static str {
        match self {
            Self::OutsideWorkspace => "Outside Workspace",
            Self::SecretPath => "Secret Path",
            Self::DestructiveCommand => "Destructive Command",
            Self::RemoteCodeExecution => "Remote Code Execution",
            Self::DataExfiltration => "Data Exfiltration",
            Self::HiddenUnicode => "Hidden Unicode Injection",
            Self::PrivilegeOrPersistence => "Privilege / Persistence",
            Self::PathResolutionFailure => "Unresolvable Path (Fail-Closed)",
            Self::ExternalHook => "External Guard Hook",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskFinding {
    pub rule_id: String,
    pub category: RiskCategory,
    pub message: String,
    pub path: Option<String>,
}

impl RiskFinding {
    pub fn to_hook_finding(&self) -> HookFinding {
        HookFinding {
            rule_id: self.rule_id.clone(),
            category: self.category.as_str().to_string(),
            message: self.message.clone(),
            path: self.path.clone(),
        }
    }
}

/// 将命令中的不可见 Unicode 控制字符转义为可读标签（如 `[U+E0041]`），供红框审批展示。
pub fn render_command_safely(cmd: &str) -> String {
    let mut out = String::with_capacity(cmd.len());
    for ch in cmd.chars() {
        if is_hidden_unicode_tag(ch) || is_bidi_control(ch) || is_zero_width(ch) {
            out.push_str(&format!("[U+{:04X}]", ch as u32));
        } else if ch.is_control() && !matches!(ch, '\n' | '\t') {
            out.push_str(&format!("[0x{:02X}]", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

/// 对整条 Shell 命令执行静态策略审查（含隐藏 Unicode、子命令展开、管道规则、高危命令与工作区路径围栏）。
pub fn evaluate_command(
    command: &str,
    cwd: &Path,
    jail: &WorkspaceJail,
    extra_blocked_commands: &[String],
) -> Vec<RiskFinding> {
    let mut findings = Vec::new();
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return findings;
    }

    scan_hidden_unicode(trimmed, &mut findings);

    // 额外策略黑名单（大小写不敏感匹配）
    let lower_full = trimmed.to_ascii_lowercase();
    for custom in extra_blocked_commands {
        let pat = custom.trim();
        if !pat.is_empty() && lower_full.contains(&pat.to_ascii_lowercase()) {
            findings.push(RiskFinding {
                rule_id: "policy.custom_blocked_command".to_string(),
                category: RiskCategory::DestructiveCommand,
                message: format!("matches policy blocked command pattern `{pat}`"),
                path: None,
            });
        }
    }

    // 主命令 + `$(...)` / `` `...` `` 嵌套子命令逐层展开检查
    let mut queue = vec![trimmed.to_string()];
    let mut visited = HashSet::new();
    let mut effective_cwd = cwd.to_path_buf();

    while let Some(snippet) = queue.pop() {
        if !visited.insert(snippet.clone()) {
            continue;
        }
        for sub in extract_command_substitutions(&snippet) {
            if !sub.trim().is_empty() {
                queue.push(sub);
            }
        }

        let statements = split_statements(&snippet);
        for stmt in statements {
            let stages = split_pipeline(&stmt);
            let parsed_stages: Vec<Vec<String>> = stages
                .iter()
                .map(|stage| tokenize_stage(stage))
                .filter(|tokens| !tokens.is_empty())
                .collect();

            if parsed_stages.is_empty() {
                continue;
            }

            inspect_pipeline_rce(&parsed_stages, &mut findings);

            for tokens in &parsed_stages {
                inspect_single_stage(tokens, &mut effective_cwd, jail, &mut findings);
            }
        }
    }

    dedup_findings(findings)
}

fn scan_hidden_unicode(input: &str, findings: &mut Vec<RiskFinding>) {
    let mut tag_count = 0usize;
    let mut bidi_count = 0usize;
    let mut zw_count = 0usize;

    for ch in input.chars() {
        if is_hidden_unicode_tag(ch) {
            tag_count += 1;
        } else if is_bidi_control(ch) {
            bidi_count += 1;
        } else if is_zero_width(ch) {
            zw_count += 1;
        }
    }

    if tag_count > 0 {
        findings.push(RiskFinding {
            rule_id: "unicode.tag_smuggling".to_string(),
            category: RiskCategory::HiddenUnicode,
            message: format!(
                "detected {tag_count} hidden Unicode Tag character(s) (U+E0000..U+E007F)"
            ),
            path: None,
        });
    }
    if bidi_count > 0 {
        findings.push(RiskFinding {
            rule_id: "unicode.bidi_override".to_string(),
            category: RiskCategory::HiddenUnicode,
            message: format!("detected {bidi_count} Unicode bidirectional control character(s)"),
            path: None,
        });
    }
    if zw_count > 0 {
        findings.push(RiskFinding {
            rule_id: "unicode.zero_width".to_string(),
            category: RiskCategory::HiddenUnicode,
            message: format!("detected {zw_count} invisible zero-width obfuscation character(s)"),
            path: None,
        });
    }
}

fn is_hidden_unicode_tag(ch: char) -> bool {
    ('\u{E0000}'..='\u{E007F}').contains(&ch)
}

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'
    )
}

fn is_zero_width(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}'
    )
}

/// 检测 `curl/wget/irm | sh/bash/iex` 等远程脚本直接管道执行。
fn inspect_pipeline_rce(stages: &[Vec<String>], findings: &mut Vec<RiskFinding>) {
    if stages.len() < 2 {
        return;
    }

    let mut seen_downloader = false;
    for stage in stages {
        let cmd = normalize_cmd_name(&stage[0]);
        if matches!(
            cmd.as_str(),
            "curl" | "wget" | "irm" | "iwr" | "invoke-webrequest" | "invoke-restmethod" | "fetch"
        ) {
            seen_downloader = true;
            continue;
        }
        if seen_downloader
            && matches!(
                cmd.as_str(),
                "sh" | "bash"
                    | "zsh"
                    | "dash"
                    | "fish"
                    | "pwsh"
                    | "powershell"
                    | "cmd"
                    | "iex"
                    | "invoke-expression"
                    | "python"
                    | "python3"
                    | "node"
                    | "perl"
                    | "ruby"
            )
        {
            findings.push(RiskFinding {
                rule_id: "rce.pipe_to_shell".to_string(),
                category: RiskCategory::RemoteCodeExecution,
                message: format!("pipes remote download directly into `{cmd}`"),
                path: None,
            });
            break;
        }
    }
}

fn inspect_single_stage(
    tokens: &[String],
    effective_cwd: &mut std::path::PathBuf,
    jail: &WorkspaceJail,
    findings: &mut Vec<RiskFinding>,
) {
    // 跳过前置环境变量赋值（如 FOO=1 rm -rf ...）
    let mut start_idx = 0;
    while start_idx + 1 < tokens.len()
        && tokens[start_idx].contains('=')
        && !tokens[start_idx].starts_with('-')
        && !tokens[start_idx].starts_with('/')
    {
        start_idx += 1;
    }

    let stage = &tokens[start_idx..];
    if stage.is_empty() {
        return;
    }

    let cmd = normalize_cmd_name(&stage[0]);
    let args = &stage[1..];
    let lower_args: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();

    // 1. 破坏性删除命令
    check_destructive_rules(&cmd, args, &lower_args, findings);

    // 2. Git 强推与不可逆清理
    check_git_rules(&cmd, args, &lower_args, findings);

    // 3. 编码执行 / 动态 Invoke-Expression / 数据外泄
    check_rce_and_exfil_rules(&cmd, args, &lower_args, findings);

    // 4. 提权与系统持久化修改
    check_privilege_and_persistence(&cmd, &lower_args, findings);

    // 5. 路径提取、工作区越界与敏感凭据黑名单
    let read_only = is_read_only_command(&cmd);
    let path_tokens = extract_path_candidates(&cmd, args);

    for candidate in path_tokens {
        let raw_path = candidate.raw;
        // 重定向写入目标（`>`/`>>`）或显式输出参数（`-o`/`-OutFile`）绝不可借 `extra_read_roots` 放行。
        let allow_read_root = read_only && !candidate.is_write;
        let verdict = jail.check_path(&raw_path, effective_cwd, allow_read_root);
        let resolved_opt = match &verdict {
            PathVerdict::Allowed(p) => Some(p.as_path()),
            PathVerdict::OutsideWorkspace { resolved, .. } => Some(resolved.as_path()),
            PathVerdict::ResolutionFailed { .. } => None,
        };

        if let Some(secret) = jail.check_secret(&raw_path, resolved_opt) {
            findings.push(RiskFinding {
                rule_id: secret.rule_id.to_string(),
                category: RiskCategory::SecretPath,
                message: secret.reason,
                path: Some(raw_path.clone()),
            });
        }

        match verdict {
            PathVerdict::Allowed(resolved) => {
                // 若是 cd/Set-Location 且合法留在工作区内，更新后续语句的 effective_cwd
                if is_chdir_command(&cmd) {
                    *effective_cwd = resolved;
                }
            }
            PathVerdict::OutsideWorkspace { raw, resolved } => {
                findings.push(RiskFinding {
                    rule_id: "path.outside_workspace".to_string(),
                    category: RiskCategory::OutsideWorkspace,
                    message: format!(
                        "path `{raw}` resolves outside workspace (`{}`)",
                        resolved.display()
                    ),
                    path: Some(raw),
                });
            }
            PathVerdict::ResolutionFailed { raw, reason } => {
                findings.push(RiskFinding {
                    rule_id: "path.resolution_failed".to_string(),
                    category: RiskCategory::PathResolutionFailure,
                    message: format!("cannot safely resolve `{raw}`: {reason}"),
                    path: Some(raw),
                });
            }
        }
    }
}

fn check_destructive_rules(
    cmd: &str,
    args: &[String],
    lower_args: &[String],
    findings: &mut Vec<RiskFinding>,
) {
    // Unix `rm -rf` / `rm -r -f` / 危险根路径删除
    if cmd == "rm" {
        let mut recursive = false;
        let mut force = false;
        let mut dangerous_target = false;

        for (raw, low) in args.iter().zip(lower_args.iter()) {
            if low == "--recursive" || low == "-recurse" {
                recursive = true;
            } else if low == "--force" || low == "-force" {
                force = true;
            } else if low.starts_with('-') && !low.starts_with("--") {
                if low.contains('r') {
                    recursive = true;
                }
                if low.contains('f') {
                    force = true;
                }
            } else if matches!(raw.as_str(), "/" | "/*" | "~" | "~/*" | ".." | "*" | "\\") {
                dangerous_target = true;
            }
        }

        if recursive && force {
            findings.push(RiskFinding {
                rule_id: "destructive.rm_rf".to_string(),
                category: RiskCategory::DestructiveCommand,
                message: "recursive forced deletion (`rm -rf`)".to_string(),
                path: None,
            });
        } else if dangerous_target {
            findings.push(RiskFinding {
                rule_id: "destructive.rm_broad_target".to_string(),
                category: RiskCategory::DestructiveCommand,
                message: "deletion targets broad or root path".to_string(),
                path: None,
            });
        }
    }

    // PowerShell `Remove-Item -Recurse -Force` 及常见别名
    if matches!(
        cmd,
        "remove-item" | "ri" | "rm" | "del" | "erase" | "rd" | "rmdir"
    ) {
        let has_ps_recurse = lower_args
            .iter()
            .any(|a| a == "-recurse" || a == "-rec" || a == "-r");
        let has_ps_force = lower_args.iter().any(|a| a == "-force" || a == "-fo");
        if has_ps_recurse && has_ps_force {
            findings.push(RiskFinding {
                rule_id: "destructive.powershell_remove_item".to_string(),
                category: RiskCategory::DestructiveCommand,
                message: "PowerShell recursive forced deletion (`Remove-Item -Recurse -Force`)"
                    .to_string(),
                path: None,
            });
        }
    }

    // Windows CMD `del /s /q`、`rmdir /s /q`、`rd /s`
    if matches!(cmd, "del" | "erase") {
        let has_s = lower_args.iter().any(|a| a == "/s");
        let has_fq = lower_args.iter().any(|a| a == "/f" || a == "/q");
        if has_s && has_fq {
            findings.push(RiskFinding {
                rule_id: "destructive.cmd_del_recursive".to_string(),
                category: RiskCategory::DestructiveCommand,
                message: "recursive quiet/forced CMD deletion (`del /s /q`)".to_string(),
                path: None,
            });
        }
    }
    if matches!(cmd, "rmdir" | "rd") && lower_args.iter().any(|a| a == "/s") {
        findings.push(RiskFinding {
            rule_id: "destructive.cmd_rmdir_tree".to_string(),
            category: RiskCategory::DestructiveCommand,
            message: "recursive directory tree removal (`rmdir /s`)".to_string(),
            path: None,
        });
    }

    // 磁盘/分区格式化与底层覆盖
    if cmd.starts_with("mkfs")
        || matches!(
            cmd,
            "shred" | "wipefs" | "diskpart" | "clear-disk" | "format-volume"
        )
        || (cmd == "dd" && lower_args.iter().any(|a| a.starts_with("of=/dev/")))
        || (cmd == "format"
            && lower_args
                .iter()
                .any(|a| a.ends_with(':') || a.starts_with("/fs:")))
    {
        findings.push(RiskFinding {
            rule_id: "destructive.disk_or_wipe".to_string(),
            category: RiskCategory::DestructiveCommand,
            message: format!("destructive disk/wipe utility `{cmd}`"),
            path: None,
        });
    }
}

fn check_git_rules(
    cmd: &str,
    args: &[String],
    lower_args: &[String],
    findings: &mut Vec<RiskFinding>,
) {
    if cmd != "git" || lower_args.is_empty() {
        return;
    }

    // 跳过 git 全局选项（如 `git -C repo push --force`）找到真实子命令
    let mut i = 0;
    while i < lower_args.len() {
        let tok = &lower_args[i];
        if tok == "-c" || tok == "--git-dir" || tok == "--work-tree" {
            i += 2;
        } else if tok.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    if i >= lower_args.len() {
        return;
    }

    let sub = lower_args[i].as_str();
    let rest_low = &lower_args[i + 1..];
    let rest_raw = &args[i + 1..];

    if sub == "push" {
        let forced = rest_low.iter().any(|a| {
            matches!(
                a.as_str(),
                "--force" | "-f" | "--force-with-lease" | "--mirror" | "--delete"
            ) || a.starts_with("--force-with-lease=")
        }) || rest_raw.iter().any(|a| a.starts_with('+') && a.len() > 1);
        if forced {
            findings.push(RiskFinding {
                rule_id: "destructive.git_force_push".to_string(),
                category: RiskCategory::DestructiveCommand,
                message: "destructive git remote mutation (`git push --force`)".to_string(),
                path: None,
            });
        }
    } else if sub == "reset" && rest_low.iter().any(|a| a == "--hard") {
        findings.push(RiskFinding {
            rule_id: "destructive.git_reset_hard".to_string(),
            category: RiskCategory::DestructiveCommand,
            message: "destructive working tree reset (`git reset --hard`)".to_string(),
            path: None,
        });
    } else if sub == "clean"
        && rest_low.iter().any(|a| {
            a == "--force" || (a.starts_with('-') && !a.starts_with("--") && a.contains('f'))
        })
    {
        findings.push(RiskFinding {
            rule_id: "destructive.git_clean_force".to_string(),
            category: RiskCategory::DestructiveCommand,
            message: "forced deletion of untracked files (`git clean -f`)".to_string(),
            path: None,
        });
    }
}

fn check_rce_and_exfil_rules(
    cmd: &str,
    args: &[String],
    lower_args: &[String],
    findings: &mut Vec<RiskFinding>,
) {
    // PowerShell Base64 编码命令执行
    if matches!(cmd, "powershell" | "pwsh")
        && lower_args
            .iter()
            .any(|a| matches!(a.as_str(), "-e" | "-ec" | "-enc" | "-encodedcommand"))
    {
        findings.push(RiskFinding {
            rule_id: "rce.powershell_encoded".to_string(),
            category: RiskCategory::RemoteCodeExecution,
            message: "obfuscated PowerShell `-EncodedCommand` execution".to_string(),
            path: None,
        });
    }

    // PowerShell `iex (irm ...)` / `DownloadString`
    if matches!(cmd, "iex" | "invoke-expression")
        || lower_args
            .iter()
            .any(|a| a.contains("downloadstring") || a.contains("net.webclient"))
    {
        findings.push(RiskFinding {
            rule_id: "rce.dynamic_invoke_expression".to_string(),
            category: RiskCategory::RemoteCodeExecution,
            message: "dynamic code evaluation (`Invoke-Expression` / `DownloadString`)".to_string(),
            path: None,
        });
    }

    // `curl` 上传本地文件或表单外泄
    if cmd == "curl" {
        for (idx, arg) in args.iter().enumerate() {
            let low = &lower_args[idx];
            let uploads_file = matches!(low.as_str(), "-t" | "--upload-file")
                || ((low == "-d"
                    || low == "--data"
                    || low == "--data-binary"
                    || low == "--data-raw"
                    || low == "--data-urlencode")
                    && args.get(idx + 1).is_some_and(|v| v.starts_with('@')))
                || ((low == "-f" || low == "--form")
                    && args.get(idx + 1).is_some_and(|v| v.contains("=@")))
                || (low.starts_with("-d@")
                    || low.starts_with("--data=@")
                    || low.starts_with("--data-binary=@"));

            if uploads_file {
                findings.push(RiskFinding {
                    rule_id: "exfil.curl_upload".to_string(),
                    category: RiskCategory::DataExfiltration,
                    message: format!("outbound file upload via `curl {arg}`"),
                    path: None,
                });
                break;
            }
        }
    }

    // PowerShell `Invoke-WebRequest -InFile`
    if matches!(
        cmd,
        "iwr" | "irm" | "invoke-webrequest" | "invoke-restmethod"
    ) && lower_args.iter().any(|a| a == "-infile")
    {
        findings.push(RiskFinding {
            rule_id: "exfil.powershell_infile".to_string(),
            category: RiskCategory::DataExfiltration,
            message: "outbound file upload via PowerShell `-InFile`".to_string(),
            path: None,
        });
    }

    // 远程拷贝与反向 Shell 工具
    if matches!(cmd, "scp" | "sftp")
        || (cmd == "rsync" && args.iter().any(|a| a.contains(':') && !has_drive_colon(a)))
        || (matches!(cmd, "nc" | "ncat" | "netcat")
            && lower_args.iter().any(|a| a == "-e" || a == "-c"))
    {
        findings.push(RiskFinding {
            rule_id: "exfil.remote_transfer_or_shell".to_string(),
            category: RiskCategory::DataExfiltration,
            message: format!("untrusted remote transfer or shell command `{cmd}`"),
            path: None,
        });
    }
}

fn check_privilege_and_persistence(
    cmd: &str,
    lower_args: &[String],
    findings: &mut Vec<RiskFinding>,
) {
    if matches!(cmd, "sudo" | "su" | "doas" | "runas") {
        findings.push(RiskFinding {
            rule_id: "priv.elevation".to_string(),
            category: RiskCategory::PrivilegeOrPersistence,
            message: format!("privilege elevation via `{cmd}`"),
            path: None,
        });
    }
    if cmd == "chmod" && lower_args.iter().any(|a| a == "777" || a == "a+rwx") {
        findings.push(RiskFinding {
            rule_id: "priv.world_writable_chmod".to_string(),
            category: RiskCategory::PrivilegeOrPersistence,
            message: "overly permissive `chmod 777`".to_string(),
            path: None,
        });
    }
    if (cmd == "reg"
        && lower_args
            .first()
            .is_some_and(|a| a == "add" || a == "delete"))
        || (cmd == "schtasks" && lower_args.iter().any(|a| a == "/create" || a == "/delete"))
        || cmd == "crontab"
        || (cmd == "icacls" && lower_args.iter().any(|a| a.starts_with("/grant")))
    {
        findings.push(RiskFinding {
            rule_id: "priv.system_persistence".to_string(),
            category: RiskCategory::PrivilegeOrPersistence,
            message: format!("system registry/scheduler/ACL modification via `{cmd}`"),
            path: None,
        });
    }
}

struct PathCandidate {
    raw: String,
    is_write: bool,
}

/// 从单条命令参数中提取需要接受工作区围栏与敏感文件校验的路径候选。
fn extract_path_candidates(cmd: &str, args: &[String]) -> Vec<PathCandidate> {
    let mut paths = Vec::new();
    let mut expect_path_next: Option<bool> = None;

    for (idx, raw) in args.iter().enumerate() {
        // 处理重定向操作符：`> file`、`>>file`、`2>file`（写）与 `<file`（读）
        if let Some((target, is_write)) = strip_redirection_prefix(raw) {
            if target.is_empty() {
                expect_path_next = Some(is_write);
            } else if !is_benign_dev_null(target) {
                paths.push(PathCandidate {
                    raw: target.to_string(),
                    is_write,
                });
            }
            continue;
        }

        if let Some(is_write) = expect_path_next.take() {
            if !raw.is_empty() && !is_benign_dev_null(raw) && !is_url(raw) {
                paths.push(PathCandidate {
                    raw: raw.clone(),
                    is_write,
                });
            }
            continue;
        }

        let low = raw.to_ascii_lowercase();

        // 紧跟输出/写入路径参数的标志（绝不可按只读放行）
        if matches!(
            low.as_str(),
            "-o" | "--output" | "-outfile" | "-destination"
        ) {
            expect_path_next = Some(true);
            continue;
        }

        // 紧跟通用路径参数的常见标志
        if matches!(
            low.as_str(),
            "-f" | "--file"
                | "-c"
                | "-path"
                | "-literalpath"
                | "-infile"
                | "--config"
                | "--workdir"
        ) {
            expect_path_next = Some(false);
            continue;
        }

        // `--flag=value` / `-Path:value` 形式拆出值部分
        if raw.starts_with('-') {
            if let Some((flag_name, val)) = raw.split_once('=') {
                let cleaned = val.trim_start_matches('@');
                if looks_like_path_or_secret(cleaned) {
                    let is_write = matches!(
                        flag_name.to_ascii_lowercase().as_str(),
                        "--output" | "-o" | "-outfile" | "-destination"
                    );
                    paths.push(PathCandidate {
                        raw: cleaned.to_string(),
                        is_write,
                    });
                }
            }
            continue;
        }

        // `curl -d @.env` / `-F file=@secret.key` 中的 `@path`
        if let Some(at_path) = raw.strip_prefix('@') {
            if !at_path.is_empty() {
                paths.push(PathCandidate {
                    raw: at_path.to_string(),
                    is_write: false,
                });
            }
            continue;
        }
        if let Some((_, rhs)) = raw.split_once("=@") {
            if !rhs.is_empty() {
                paths.push(PathCandidate {
                    raw: rhs.to_string(),
                    is_write: false,
                });
            }
            continue;
        }

        // 跳过明确不是本地路径的 URL 与 Windows CMD 短开关（如 `/s`、`/q`、`/d`）
        if is_url(raw) || is_cmd_switch(cmd, raw) || is_benign_dev_null(raw) {
            continue;
        }

        // 明确以路径为操作对象的命令（如 cat/cd/rm/cp/mv/Get-Content/Remove-Item 等）
        if is_chdir_command(cmd) && idx == 0 {
            if raw != "-" {
                paths.push(PathCandidate {
                    raw: raw.clone(),
                    is_write: false,
                });
            }
            continue;
        }

        if is_path_taking_command(cmd) || looks_like_path_or_secret(raw) {
            paths.push(PathCandidate {
                raw: raw.clone(),
                is_write: false,
            });
        }
    }

    paths
}

fn strip_redirection_prefix(token: &str) -> Option<(&str, bool)> {
    let (trimmed, is_write) = if let Some(rest) = token
        .strip_prefix("1>>")
        .or_else(|| token.strip_prefix("2>>"))
        .or_else(|| token.strip_prefix("&>>"))
        .or_else(|| token.strip_prefix("1>"))
        .or_else(|| token.strip_prefix("2>"))
        .or_else(|| token.strip_prefix("&>"))
        .or_else(|| token.strip_prefix(">>"))
        .or_else(|| token.strip_prefix('>'))
    {
        (rest, true)
    } else {
        let rest = token.strip_prefix('<')?;
        (rest, false)
    };
    // `2>&1` 是文件描述符重定向而非文件路径
    if trimmed.starts_with('&') {
        return None;
    }
    Some((trimmed, is_write))
}

fn is_benign_dev_null(raw: &str) -> bool {
    matches!(
        raw.to_ascii_lowercase().as_str(),
        "/dev/null" | "nul" | "nul:"
    )
}

fn is_url(raw: &str) -> bool {
    let low = raw.to_ascii_lowercase();
    low.starts_with("http://")
        || low.starts_with("https://")
        || low.starts_with("ftp://")
        || low.starts_with("ssh://")
        || low.starts_with("git@")
}

fn is_cmd_switch(cmd: &str, raw: &str) -> bool {
    let is_win_tool = matches!(
        cmd,
        "cmd"
            | "del"
            | "erase"
            | "dir"
            | "copy"
            | "xcopy"
            | "robocopy"
            | "rmdir"
            | "rd"
            | "type"
            | "findstr"
            | "icacls"
            | "reg"
            | "schtasks"
            | "ping"
            | "taskkill"
    );
    is_win_tool && raw.starts_with('/') && raw.len() <= 8 && !raw[1..].contains(['/', '\\', '.'])
}

fn has_drive_colon(raw: &str) -> bool {
    let b = raw.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn looks_like_path_or_secret(raw: &str) -> bool {
    if raw.is_empty() || is_url(raw) {
        return false;
    }
    let low = raw.to_ascii_lowercase();
    raw.contains('/')
        || raw.contains('\\')
        || raw == ".."
        || raw.starts_with("~")
        || has_drive_colon(raw)
        || low.starts_with("$home")
        || low.starts_with("${home}")
        || low.starts_with("%userprofile%")
        || low.starts_with("$env:")
        || (raw.starts_with('%') && raw[1..].contains('%'))
        || low == ".env"
        || low.starts_with(".env.")
        || matches!(
            low.as_str(),
            "id_rsa"
                | "id_ed25519"
                | "id_ecdsa"
                | ".npmrc"
                | ".pypirc"
                | ".netrc"
                | "_netrc"
                | "credentials.json"
                | "login data"
                | "local state"
                | "key4.db"
                | "logins.json"
        )
        || [".pem", ".key", ".p12", ".pfx", ".kdbx"]
            .iter()
            .any(|ext| low.ends_with(ext))
}

fn is_chdir_command(cmd: &str) -> bool {
    matches!(cmd, "cd" | "chdir" | "set-location" | "sl" | "pushd")
}

fn is_read_only_command(cmd: &str) -> bool {
    matches!(
        cmd,
        "cat"
            | "type"
            | "gc"
            | "get-content"
            | "get-item"
            | "gi"
            | "head"
            | "tail"
            | "less"
            | "more"
            | "ls"
            | "dir"
            | "gci"
            | "get-childitem"
            | "stat"
            | "file"
            | "wc"
            | "grep"
            | "rg"
            | "findstr"
            | "select-string"
            | "sls"
    )
}

fn is_path_taking_command(cmd: &str) -> bool {
    matches!(
        cmd,
        "cat"
            | "type"
            | "gc"
            | "get-content"
            | "set-content"
            | "sc"
            | "add-content"
            | "out-file"
            | "head"
            | "tail"
            | "less"
            | "more"
            | "cp"
            | "copy"
            | "copy-item"
            | "mv"
            | "move"
            | "move-item"
            | "rm"
            | "del"
            | "erase"
            | "remove-item"
            | "ri"
            | "rmdir"
            | "rd"
            | "mkdir"
            | "md"
            | "touch"
            | "ls"
            | "dir"
            | "gci"
            | "get-childitem"
            | "chmod"
            | "chown"
            | "ln"
            | "source"
            | "."
    )
}

fn normalize_cmd_name(raw: &str) -> String {
    let trimmed = raw.trim_matches(['"', '\'']);
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

/// 按 `;`、`&&`、`||`、换行切分复合语句（忽略引号内部）。
fn split_statements(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;

    while i < chars.len() {
        let ch = chars[i];
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                cur.push(ch);
                i += 1;
            }
            '"' if !in_single => {
                in_double = !in_double;
                cur.push(ch);
                i += 1;
            }
            ';' | '\n' if !in_single && !in_double => {
                if !cur.trim().is_empty() {
                    out.push(std::mem::take(&mut cur));
                } else {
                    cur.clear();
                }
                i += 1;
            }
            '&' if !in_single && !in_double && i + 1 < chars.len() && chars[i + 1] == '&' => {
                if !cur.trim().is_empty() {
                    out.push(std::mem::take(&mut cur));
                } else {
                    cur.clear();
                }
                i += 2;
            }
            '|' if !in_single && !in_double && i + 1 < chars.len() && chars[i + 1] == '|' => {
                if !cur.trim().is_empty() {
                    out.push(std::mem::take(&mut cur));
                } else {
                    cur.clear();
                }
                i += 2;
            }
            _ => {
                cur.push(ch);
                i += 1;
            }
        }
    }

    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

/// 按单个 `|` 切分管道阶段（忽略引号内部）。
fn split_pipeline(stmt: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;

    for ch in stmt.chars() {
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                cur.push(ch);
            }
            '"' if !in_single => {
                in_double = !in_double;
                cur.push(ch);
            }
            '|' if !in_single && !in_double => {
                if !cur.trim().is_empty() {
                    out.push(std::mem::take(&mut cur));
                } else {
                    cur.clear();
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

/// 抽取 `$(...)` 与 `` `...` `` 内部嵌套命令，防止借子 Shell 绕过静态检查。
fn extract_command_substitutions(input: &str) -> Vec<String> {
    let mut subs = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut in_single = false;

    while i < chars.len() {
        if chars[i] == '\'' {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if !in_single && chars[i] == '$' && i + 1 < chars.len() && chars[i + 1] == '(' {
            i += 2;
            let start = i;
            let mut depth = 1usize;
            while i < chars.len() && depth > 0 {
                if chars[i] == '(' {
                    depth += 1;
                } else if chars[i] == ')' {
                    depth -= 1;
                }
                if depth > 0 {
                    i += 1;
                }
            }
            if start < i {
                subs.push(chars[start..i].iter().collect());
            }
            if i < chars.len() {
                i += 1;
            }
            continue;
        }
        if !in_single && chars[i] == '`' {
            i += 1;
            let start = i;
            while i < chars.len() && chars[i] != '`' {
                i += 1;
            }
            if start < i && i < chars.len() {
                subs.push(chars[start..i].iter().collect());
            }
            if i < chars.len() {
                i += 1;
            }
            continue;
        }
        i += 1;
    }

    subs
}

/// 将单段命令按空白与引号分词（保留 Windows 反斜杠路径而不误吞 `\`）。
fn tokenize_stage(stage: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = stage.chars().collect();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;

    while i < chars.len() {
        let ch = chars[i];
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                i += 1;
            }
            '"' if !in_single => {
                in_double = !in_double;
                i += 1;
            }
            '\\' if in_double && i + 1 < chars.len() && matches!(chars[i + 1], '"' | '\\') => {
                cur.push(chars[i + 1]);
                i += 2;
            }
            c if c.is_whitespace() && !in_single && !in_double => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
                i += 1;
            }
            _ => {
                cur.push(ch);
                i += 1;
            }
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn dedup_findings(findings: Vec<RiskFinding>) -> Vec<RiskFinding> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(findings.len());
    for item in findings {
        let key = (
            item.rule_id.clone(),
            item.path.clone().unwrap_or_default(),
            item.message.clone(),
        );
        if seen.insert(key) {
            out.push(item);
        }
    }
    out
}
