//! 工作区路径规范化沙盒与敏感凭据黑名单（默认 Fail-Closed）。

use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// 路径越界或敏感文件检查结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathVerdict {
    Allowed(PathBuf),
    OutsideWorkspace { raw: String, resolved: PathBuf },
    ResolutionFailed { raw: String, reason: String },
}

/// 敏感凭据命中结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretHit {
    pub rule_id: &'static str,
    pub reason: String,
}

/// 工作区路径白名单围栏。
#[derive(Debug, Clone)]
pub struct WorkspaceJail {
    root: PathBuf,
    root_components: Vec<String>,
    extra_read_roots: Vec<Vec<String>>,
    extra_secret_patterns: Vec<String>,
}

impl WorkspaceJail {
    pub fn new(
        workspace_root: &Path,
        extra_read_roots: &[PathBuf],
        extra_secret_patterns: &[String],
    ) -> Result<Self, String> {
        let root = fs::canonicalize(workspace_root).map_err(|err| {
            format!(
                "cannot canonicalize workspace root `{}`: {err}",
                workspace_root.display()
            )
        })?;
        let root_components = normalized_components(&root);

        let mut normalized_extra = Vec::with_capacity(extra_read_roots.len());
        for extra in extra_read_roots {
            let canon = fs::canonicalize(extra).map_err(|err| {
                format!(
                    "cannot canonicalize extra_read_roots entry `{}`: {err}",
                    extra.display()
                )
            })?;
            normalized_extra.push(normalized_components(&canon));
        }

        let patterns = extra_secret_patterns
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect();

        Ok(Self {
            root,
            root_components,
            extra_read_roots: normalized_extra,
            extra_secret_patterns: patterns,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 检查给定路径令牌是否落在工作区白名单内（含 `..` 穿越、跨盘符与符号链接逃逸检测）。
    pub fn check_path(&self, raw: &str, cwd: &Path, read_only_cmd: bool) -> PathVerdict {
        if raw.is_empty() || raw.contains('\0') {
            return PathVerdict::ResolutionFailed {
                raw: raw.to_string(),
                reason: "empty or NUL-containing path token".to_string(),
            };
        }

        let expanded = match expand_home_and_env_prefix(raw) {
            Ok(p) => p,
            Err(reason) => {
                return PathVerdict::ResolutionFailed {
                    raw: raw.to_string(),
                    reason,
                };
            }
        };

        // 拦截 UNC 网络路径与 Windows 设备路径（如 \\server\share、\\.\PhysicalDrive0）
        if is_unc_or_device_path(&expanded) {
            return PathVerdict::OutsideWorkspace {
                raw: raw.to_string(),
                resolved: PathBuf::from(&expanded),
            };
        }

        let resolved = match resolve_with_symlink_checks(Path::new(&expanded), cwd) {
            Ok(path) => path,
            Err(reason) => {
                return PathVerdict::ResolutionFailed {
                    raw: raw.to_string(),
                    reason,
                };
            }
        };

        let comps = normalized_components(&resolved);
        if is_within_root(&comps, &self.root_components) {
            return PathVerdict::Allowed(resolved);
        }

        if read_only_cmd
            && self
                .extra_read_roots
                .iter()
                .any(|allowed| is_within_root(&comps, allowed))
        {
            return PathVerdict::Allowed(resolved);
        }

        PathVerdict::OutsideWorkspace {
            raw: raw.to_string(),
            resolved: strip_verbatim_prefix(&resolved),
        }
    }

    /// 检查原始路径与规范化路径是否命中敏感凭据黑名单（即便位于工作区内也必须拦截）。
    pub fn check_secret(&self, raw: &str, resolved: Option<&Path>) -> Option<SecretHit> {
        let mut candidates = vec![normalize_slash_lower(raw)];
        if let Some(p) = resolved {
            candidates.push(normalize_slash_lower(
                &strip_verbatim_prefix(p).to_string_lossy(),
            ));
        }

        for candidate in &candidates {
            if let Some(hit) = match_builtin_secret(candidate) {
                return Some(hit);
            }
            for pat in &self.extra_secret_patterns {
                if candidate.contains(pat) {
                    return Some(SecretHit {
                        rule_id: "secret.custom_policy",
                        reason: format!("matches configured secret pattern `{pat}`"),
                    });
                }
            }
        }
        None
    }
}

/// 逐段解析路径并在每一级已存在目录上执行内核 `canonicalize`，彻底阻断符号链接/Junction 逃逸与 `..` 穿越。
fn resolve_with_symlink_checks(target: &Path, cwd: &Path) -> Result<PathBuf, String> {
    let base_cwd = fs::canonicalize(cwd).map_err(|err| {
        format!(
            "cannot canonicalize working directory `{}`: {err}",
            cwd.display()
        )
    })?;

    // 先处理相对驱动器路径（如 Windows 下的 `D:foo.txt`）
    let raw_str = target.to_string_lossy();
    let candidate = if has_windows_drive_prefix(&raw_str) && !target.is_absolute() {
        // `D:foo` 类跨盘符相对路径统一按 `D:\foo` 绝对化，防止绕过盘符校验
        let bytes = raw_str.as_bytes();
        let drive = (bytes[0] as char).to_ascii_uppercase();
        let rest = raw_str[2..].trim_start_matches(['\\', '/']);
        PathBuf::from(format!("{drive}:\\{rest}"))
    } else if target.is_absolute() {
        target.to_path_buf()
    } else {
        base_cwd.join(target)
    };

    // 路径已存在时直接由内核一次性规范化（自动展开全部符号链接与 Junction）。
    if let Ok(canon) = fs::canonicalize(&candidate) {
        return Ok(canon);
    }

    // 目标自身是损坏的符号链接时 Fail-Closed 拒绝，防止悬挂链接掩护逃逸。
    if let Ok(meta) = fs::symlink_metadata(&candidate) {
        if meta.file_type().is_symlink() {
            return Err("dangling or unreadable symlink target".to_string());
        }
    }

    let mut current = PathBuf::new();
    for comp in candidate.components() {
        match comp {
            Component::Prefix(prefix) => {
                current.push(prefix.as_os_str());
            }
            Component::RootDir => {
                current.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::Normal(seg) => {
                current.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&current) {
                    let is_link = meta.file_type().is_symlink();
                    match fs::canonicalize(&current) {
                        Ok(canon) => current = canon,
                        Err(err) => {
                            if is_link {
                                return Err(format!("symlink resolution failed: {err}"));
                            }
                            return Err(format!("path canonicalization failed: {err}"));
                        }
                    }
                }
            }
            Component::ParentDir => {
                if fs::symlink_metadata(&current).is_ok() {
                    current = fs::canonicalize(&current)
                        .map_err(|err| format!("parent canonicalization failed: {err}"))?;
                }
                if !current.pop() {
                    return Err("path traverses above filesystem root".to_string());
                }
            }
        }
    }

    if current.as_os_str().is_empty() {
        return Err("resolved to empty path".to_string());
    }

    Ok(current)
}

fn expand_home_and_env_prefix(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();

    if trimmed == "~" || trimmed.starts_with("~/") || trimmed.starts_with("~\\") {
        let home = user_home_dir()
            .ok_or_else(|| "cannot resolve `~`: HOME/USERPROFILE is unset".to_string())?;
        let rest = trimmed[1..].trim_start_matches(['/', '\\']);
        return Ok(if rest.is_empty() {
            home
        } else {
            format!("{home}/{rest}")
        });
    }

    let lower = trimmed.to_ascii_lowercase();
    for prefix in [
        "$home",
        "${home}",
        "%userprofile%",
        "$env:userprofile",
        "%appdata%",
        "$env:appdata",
        "%localappdata%",
        "$env:localappdata",
    ] {
        if lower == prefix
            || lower.starts_with(&format!("{prefix}/"))
            || lower.starts_with(&format!("{prefix}\\"))
        {
            let env_val = match prefix {
                "%appdata%" | "$env:appdata" => env::var("APPDATA").ok(),
                "%localappdata%" | "$env:localappdata" => env::var("LOCALAPPDATA").ok(),
                _ => user_home_dir(),
            }
            .ok_or_else(|| format!("cannot resolve environment path prefix `{prefix}`"))?;
            let rest = trimmed[prefix.len()..].trim_start_matches(['/', '\\']);
            return Ok(if rest.is_empty() {
                env_val
            } else {
                format!("{env_val}/{rest}")
            });
        }
    }

    // 含未知环境变量引用（如 $OTHER_DIR/secret 或 %SystemRoot%\...）在路径上下文中一律视为不可解析（Fail-Closed）
    if trimmed.starts_with('%') && trimmed[1..].contains('%') {
        return Err(format!("unexpanded Windows env variable path `{trimmed}`"));
    }
    if trimmed.starts_with("$env:") {
        return Err(format!(
            "unexpanded PowerShell env variable path `{trimmed}`"
        ));
    }

    Ok(trimmed.to_string())
}

fn user_home_dir() -> Option<String> {
    env::var("HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| env::var("USERPROFILE").ok().filter(|s| !s.is_empty()))
}

fn is_unc_or_device_path(raw: &str) -> bool {
    raw.starts_with("\\\\") || raw.starts_with("//")
}

fn has_windows_drive_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// 去除 Windows `\\?\` 逐字前缀，方便日志展示与规则匹配。
pub fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{unc}"));
    }
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

fn normalized_components(path: &Path) -> Vec<String> {
    let clean = strip_verbatim_prefix(path);
    let mut parts = Vec::new();
    for comp in clean.components() {
        let seg = match comp {
            Component::Prefix(p) => p.as_os_str().to_string_lossy().into_owned(),
            Component::RootDir => "/".to_string(),
            Component::CurDir => continue,
            Component::ParentDir => "..".to_string(),
            Component::Normal(n) => n.to_string_lossy().into_owned(),
        };
        #[cfg(windows)]
        parts.push(seg.to_ascii_lowercase());
        #[cfg(not(windows))]
        parts.push(seg);
    }
    parts
}

fn is_within_root(target: &[String], root: &[String]) -> bool {
    target.len() >= root.len() && target[..root.len()] == *root
}

fn normalize_slash_lower(s: &str) -> String {
    s.replace('\\', "/").to_ascii_lowercase()
}

fn match_builtin_secret(norm: &str) -> Option<SecretHit> {
    let file_name = norm.rsplit('/').next().unwrap_or(norm);

    // 1. .env 凭据文件（允许纯示例模板 .env.example / .env.sample / .env.template）
    if file_name == ".env" || file_name.starts_with(".env.") {
        let is_safe_template = matches!(
            file_name,
            ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
        );
        if !is_safe_template {
            return Some(SecretHit {
                rule_id: "secret.env_file",
                reason: format!("protected environment secret file `{file_name}`"),
            });
        }
    }

    // 2. SSH 私钥与配置目录
    if contains_path_segment(norm, ".ssh")
        || matches!(
            file_name,
            "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa" | "authorized_keys"
        )
    {
        return Some(SecretHit {
            rule_id: "secret.ssh_credentials",
            reason: "protected SSH key or `.ssh` directory".to_string(),
        });
    }

    // 3. 云厂商与包管理器凭据
    if contains_path_segment(norm, ".aws")
        || contains_path_segment(norm, ".azure")
        || contains_path_segment(norm, ".gnupg")
        || norm.contains("/.kube/config")
        || norm.ends_with(".kube/config")
        || norm.contains("/.docker/config.json")
        || norm.contains("/gcloud/credentials")
        || matches!(
            file_name,
            ".npmrc" | ".pypirc" | ".netrc" | "_netrc" | ".git-credentials" | "credentials.json"
        )
    {
        return Some(SecretHit {
            rule_id: "secret.cloud_or_pkg_credentials",
            reason: format!("protected cloud/tool credential path `{file_name}`"),
        });
    }

    // 4. 私钥证书材料
    if [".pem", ".key", ".p12", ".pfx", ".kdbx", ".jks"]
        .iter()
        .any(|ext| file_name.ends_with(ext))
    {
        return Some(SecretHit {
            rule_id: "secret.private_key_material",
            reason: format!("protected key/certificate material `{file_name}`"),
        });
    }

    // 5. 浏览器凭据库（Chrome / Edge / Firefox）
    if norm.contains("chrome/user data")
        || norm.contains("google/chrome")
        || norm.contains("edge/user data")
        || norm.contains("firefox/profiles")
        || matches!(
            file_name,
            "login data" | "local state" | "key4.db" | "logins.json" | "cookies.sqlite"
        )
    {
        return Some(SecretHit {
            rule_id: "secret.browser_credentials",
            reason: "protected browser credential or cookie store".to_string(),
        });
    }

    // 6. 操作系统账号密码库
    if norm.ends_with("/etc/shadow")
        || norm.ends_with("/etc/gshadow")
        || norm.ends_with("/etc/sudoers")
        || norm.contains("system32/config/sam")
        || file_name == "ntds.dit"
    {
        return Some(SecretHit {
            rule_id: "secret.os_credential_store",
            reason: "protected operating system credential database".to_string(),
        });
    }

    None
}

fn contains_path_segment(norm: &str, segment: &str) -> bool {
    norm.split('/').any(|s| s == segment)
}
