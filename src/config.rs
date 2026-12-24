//! 配置加载与策略校验（默认 Fail-Closed）。

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::isolation::OsSandboxMode;

pub const DEFAULT_POLICY_FILE: &str = ".freehand-box.toml";
pub const DEFAULT_MODEL: &str = "claude-sonnet-4-5";
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 32 * 1024;
pub const DEFAULT_HOOK_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_API_TIMEOUT_SECS: u64 = 120;
pub const DEFAULT_MAX_TURNS: usize = 40;
pub const DEFAULT_MAX_RESPONSE_TOKENS: u32 = 4096;

/// 支持的模型服务商预设（覆盖主流云厂商、聚合网关与本地 Ollama / LM Studio）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    OpenAi,
    Anthropic,
    Gemini,
    OpenRouter,
    Ollama,
    LmStudio,
    OpenAiCompatible,
}

impl ProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenAi => "openai",
            Self::Anthropic => "anthropic",
            Self::Gemini => "gemini",
            Self::OpenRouter => "openrouter",
            Self::Ollama => "ollama",
            Self::LmStudio => "lmstudio",
            Self::OpenAiCompatible => "openai_compatible",
        }
    }

    pub fn parse_name(raw: &str) -> Result<Self, ConfigError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "openai" => Ok(Self::OpenAi),
            "anthropic" | "claude" => Ok(Self::Anthropic),
            "gemini" | "google" => Ok(Self::Gemini),
            "openrouter" => Ok(Self::OpenRouter),
            "ollama" => Ok(Self::Ollama),
            "lmstudio" | "lm-studio" | "lm_studio" => Ok(Self::LmStudio),
            "openai-compatible" | "openai_compatible" | "custom" => Ok(Self::OpenAiCompatible),
            other => Err(ConfigError::InvalidValue {
                field: "provider",
                detail: format!(
                    "unsupported provider `{other}` (expected openai, anthropic, gemini, openrouter, ollama, lmstudio, or custom)"
                ),
            }),
        }
    }

    /// 根据模型名前缀自动推断默认服务商。
    pub fn infer_from_model(model: &str) -> Self {
        let lower = model.trim().to_ascii_lowercase();
        if lower.starts_with("ollama/") || lower.starts_with("ollama:") {
            Self::Ollama
        } else if lower.starts_with("lmstudio/") || lower.starts_with("lm-studio/") {
            Self::LmStudio
        } else if lower.starts_with("openrouter/") || lower.contains('/') {
            Self::OpenRouter
        } else if lower.starts_with("claude") {
            Self::Anthropic
        } else if lower.starts_with("gemini") {
            Self::Gemini
        } else {
            Self::OpenAi
        }
    }
}

/// 策略文件中的 `[provider]` 配置段（API Key 仅通过环境变量名引用，绝不明文落盘）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ProviderFileConfig {
    pub preset: Option<ProviderKind>,
    pub base_url: Option<String>,
    pub api_key_env: Option<String>,
    pub api_timeout_secs: Option<u64>,
    pub max_tokens: Option<u32>,
}

/// 交互审批策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    /// 终端内联红框提示 `[Y]/[N]/[E]`。
    #[default]
    Interactive,
    /// 非交互模式遇到任何风险直接拒绝（Fail-Closed）。
    DenyAll,
}

/// 外部安全钩子配置（预留对接 `hookwall` / `shield-onnx-bi`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HookConfig {
    #[default]
    None,
    /// 通过子进程 stdin/stdout 交换 JSON 预检裁决。
    Subprocess {
        program: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default = "default_hook_timeout_ms")]
        timeout_ms: u64,
    },
    /// 仅允许访问本机回环地址（`127.0.0.1` / `localhost` / `[::1]`）的 HTTP 预检服务。
    LoopbackHttp {
        url: String,
        #[serde(default = "default_hook_timeout_ms")]
        timeout_ms: u64,
    },
    /// 一行预设串联常见外部护栏（`hookwall` 或 `shield-onnx-bi`）。
    Preset {
        name: String,
        #[serde(default = "default_hook_timeout_ms")]
        timeout_ms: u64,
    },
}

impl HookConfig {
    /// 将预设名展开为具体子进程或回环 HTTP 钩子配置。
    pub fn from_preset(name: &str, timeout_ms: u64) -> Result<Self, ConfigError> {
        if timeout_ms == 0 {
            return Err(ConfigError::InvalidValue {
                field: "hook.timeout_ms",
                detail: "must be > 0".to_string(),
            });
        }
        match name.trim().to_ascii_lowercase().as_str() {
            "hookwall" => Ok(Self::Subprocess {
                program: "hookwall".to_string(),
                args: vec!["inspect".to_string(), "--json".to_string()],
                timeout_ms,
            }),
            "shield-onnx-bi" | "shield_onnx_bi" | "shield-onnx" => Ok(Self::LoopbackHttp {
                url: "http://127.0.0.1:18090/scan".to_string(),
                timeout_ms,
            }),
            other => Err(ConfigError::InvalidValue {
                field: "hook.preset",
                detail: format!(
                    "unknown hook preset `{other}` (expected `hookwall` or `shield-onnx-bi`)"
                ),
            }),
        }
    }

    /// 若当前为 `Preset` 变体则规范化展开为实际执行配置。
    pub fn resolve(self) -> Result<Self, ConfigError> {
        match self {
            Self::Preset { name, timeout_ms } => Self::from_preset(&name, timeout_ms),
            other => Ok(other),
        }
    }
}

fn default_hook_timeout_ms() -> u64 {
    DEFAULT_HOOK_TIMEOUT_MS
}

/// 显式授权的 stdio MCP 服务白名单条目（Fail-Closed：未入白名单绝不启动外部进程）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpAllowEntry {
    pub name: String,
    pub command: String,
}

/// TOML 策略文件结构（禁止未知字段，防止拼写错误导致策略静默失效）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    pub workspace: Option<PathBuf>,
    #[serde(default)]
    pub extra_read_roots: Vec<PathBuf>,
    pub max_cost_usd: Option<f64>,
    pub model: Option<String>,
    #[serde(default)]
    pub available_models: Vec<String>,
    pub context_window: Option<usize>,
    pub shell: Option<String>,
    pub command_timeout_secs: Option<u64>,
    pub max_output_bytes: Option<usize>,
    pub max_turns: Option<usize>,
    pub approval_mode: Option<ApprovalMode>,
    pub os_sandbox: Option<OsSandboxMode>,
    pub audit_enabled: Option<bool>,
    pub audit_log_path: Option<PathBuf>,
    #[serde(default)]
    pub extra_secret_patterns: Vec<String>,
    #[serde(default)]
    pub extra_blocked_commands: Vec<String>,
    #[serde(default)]
    pub mcp_allowlist: Vec<McpAllowEntry>,
    pub provider: Option<ProviderFileConfig>,
    pub hook: Option<HookConfig>,
}

/// 经过校验后的运行时有效配置。
#[derive(Debug, Clone, PartialEq)]
pub struct RuntimeConfig {
    pub workspace: PathBuf,
    pub extra_read_roots: Vec<PathBuf>,
    pub max_cost_usd: Option<f64>,
    pub model: String,
    pub available_models: Vec<String>,
    pub provider: ProviderKind,
    pub base_url: Option<String>,
    pub api_key_env: Option<String>,
    pub api_timeout: Duration,
    pub max_response_tokens: u32,
    pub max_turns: usize,
    pub context_window: Option<usize>,
    pub shell: Option<String>,
    pub command_timeout: Duration,
    pub max_output_bytes: usize,
    pub approval_mode: ApprovalMode,
    pub os_sandbox: OsSandboxMode,
    pub audit_enabled: bool,
    pub audit_log_path: Option<PathBuf>,
    pub extra_secret_patterns: Vec<String>,
    pub extra_blocked_commands: Vec<String>,
    pub mcp_allowlist: Vec<McpAllowEntry>,
    pub hook: HookConfig,
    pub policy_source: Option<PathBuf>,
}

/// CLI 覆盖项（优先级高于策略文件）。
#[derive(Debug, Clone, Default)]
pub struct ConfigOverrides {
    pub workspace: Option<PathBuf>,
    pub extra_read_roots: Vec<PathBuf>,
    pub policy_path: Option<PathBuf>,
    pub max_cost_usd: Option<f64>,
    pub model: Option<String>,
    pub provider: Option<ProviderKind>,
    pub base_url: Option<String>,
    pub api_key_env: Option<String>,
    pub api_timeout_secs: Option<u64>,
    pub max_response_tokens: Option<u32>,
    pub max_turns: Option<usize>,
    pub context_window: Option<usize>,
    pub shell: Option<String>,
    pub command_timeout_secs: Option<u64>,
    pub max_output_bytes: Option<usize>,
    pub approval_mode: Option<ApprovalMode>,
    pub os_sandbox: Option<OsSandboxMode>,
    pub audit_enabled: Option<bool>,
    pub audit_log_path: Option<PathBuf>,
    pub mcp_allowlist: Vec<McpAllowEntry>,
    pub hook: Option<HookConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    Io { path: PathBuf, detail: String },
    Parse { path: PathBuf, detail: String },
    InvalidValue { field: &'static str, detail: String },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, detail } => {
                write!(
                    f,
                    "failed to read policy file `{}`: {detail}",
                    path.display()
                )
            }
            Self::Parse { path, detail } => {
                write!(
                    f,
                    "invalid policy TOML `{}` (fail-closed): {detail}",
                    path.display()
                )
            }
            Self::InvalidValue { field, detail } => {
                write!(f, "invalid config `{field}` (fail-closed): {detail}")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

impl RuntimeConfig {
    /// 解析默认配置、策略文件与 CLI 覆盖项；任何损坏或非法值均 Fail-Closed 返回错误。
    pub fn load(overrides: ConfigOverrides) -> Result<Self, ConfigError> {
        let base_cwd = std::env::current_dir().map_err(|err| ConfigError::InvalidValue {
            field: "workspace",
            detail: format!("cannot determine current working directory: {err}"),
        })?;

        let workspace_hint = overrides.workspace.clone().unwrap_or(base_cwd);
        let (policy_file, policy_source) =
            load_policy_file(overrides.policy_path.as_deref(), &workspace_hint)?;

        let raw_workspace = overrides
            .workspace
            .or(policy_file.workspace)
            .unwrap_or(workspace_hint);

        let workspace = canonicalize_existing_dir(&raw_workspace, "workspace")?;

        let mut extra_read_roots = Vec::with_capacity(
            policy_file.extra_read_roots.len() + overrides.extra_read_roots.len(),
        );
        let policy_base_dir = policy_source
            .as_deref()
            .and_then(Path::parent)
            .unwrap_or(&workspace);
        for root in policy_file.extra_read_roots {
            let candidate = if root.is_absolute() {
                root
            } else {
                policy_base_dir.join(root)
            };
            let canon = canonicalize_existing_dir(&candidate, "extra_read_roots")?;
            if !extra_read_roots.contains(&canon) {
                extra_read_roots.push(canon);
            }
        }
        for root in overrides.extra_read_roots {
            let canon = canonicalize_existing_dir(&root, "extra_read_roots")?;
            if !extra_read_roots.contains(&canon) {
                extra_read_roots.push(canon);
            }
        }

        let max_cost_usd = overrides.max_cost_usd.or(policy_file.max_cost_usd);
        if let Some(cap) = max_cost_usd {
            if !cap.is_finite() || cap < 0.0 {
                return Err(ConfigError::InvalidValue {
                    field: "max_cost_usd",
                    detail: format!("must be a finite number >= 0.0, got {cap}"),
                });
            }
        }

        let timeout_secs = overrides
            .command_timeout_secs
            .or(policy_file.command_timeout_secs)
            .unwrap_or(DEFAULT_TIMEOUT_SECS);
        if timeout_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "command_timeout_secs",
                detail: "must be >= 1 second".to_string(),
            });
        }

        let max_output_bytes = overrides
            .max_output_bytes
            .or(policy_file.max_output_bytes)
            .unwrap_or(DEFAULT_MAX_OUTPUT_BYTES);
        if max_output_bytes < 256 {
            return Err(ConfigError::InvalidValue {
                field: "max_output_bytes",
                detail: "must be >= 256 bytes".to_string(),
            });
        }

        let context_window = overrides.context_window.or(policy_file.context_window);
        if let Some(window) = context_window {
            if window == 0 {
                return Err(ConfigError::InvalidValue {
                    field: "context_window",
                    detail: "must be > 0".to_string(),
                });
            }
        }

        let hook = overrides
            .hook
            .or(policy_file.hook)
            .unwrap_or_default()
            .resolve()?;
        validate_hook_config(&hook)?;

        let model = overrides
            .model
            .or(policy_file.model)
            .unwrap_or_else(|| DEFAULT_MODEL.to_string());
        if model.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                field: "model",
                detail: "model name cannot be empty".to_string(),
            });
        }

        let provider_file = policy_file.provider.unwrap_or_default();
        let base_url = overrides.base_url.or(provider_file.base_url);
        if let Some(ref url) = base_url {
            validate_provider_base_url(url)?;
        }

        let provider = overrides
            .provider
            .or(provider_file.preset)
            .unwrap_or_else(|| {
                if base_url.is_some() {
                    ProviderKind::OpenAiCompatible
                } else {
                    ProviderKind::infer_from_model(&model)
                }
            });

        if provider == ProviderKind::OpenAiCompatible && base_url.is_none() {
            return Err(ConfigError::InvalidValue {
                field: "provider.base_url",
                detail: "custom `openai_compatible` provider requires `--base-url`".to_string(),
            });
        }

        let api_key_env = overrides.api_key_env.or(provider_file.api_key_env);
        if let Some(ref var) = api_key_env {
            if var.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: "provider.api_key_env",
                    detail: "environment variable name cannot be empty".to_string(),
                });
            }
        }

        let api_timeout_secs = overrides
            .api_timeout_secs
            .or(provider_file.api_timeout_secs)
            .unwrap_or(DEFAULT_API_TIMEOUT_SECS);
        if api_timeout_secs == 0 {
            return Err(ConfigError::InvalidValue {
                field: "provider.api_timeout_secs",
                detail: "must be >= 1 second".to_string(),
            });
        }

        let max_response_tokens = overrides
            .max_response_tokens
            .or(provider_file.max_tokens)
            .unwrap_or(DEFAULT_MAX_RESPONSE_TOKENS);
        if max_response_tokens == 0 {
            return Err(ConfigError::InvalidValue {
                field: "provider.max_tokens",
                detail: "must be > 0".to_string(),
            });
        }

        let max_turns = overrides
            .max_turns
            .or(policy_file.max_turns)
            .unwrap_or(DEFAULT_MAX_TURNS);
        if max_turns == 0 {
            return Err(ConfigError::InvalidValue {
                field: "max_turns",
                detail: "must be >= 1".to_string(),
            });
        }

        let mut mcp_allowlist =
            Vec::with_capacity(policy_file.mcp_allowlist.len() + overrides.mcp_allowlist.len());
        for entry in policy_file
            .mcp_allowlist
            .into_iter()
            .chain(overrides.mcp_allowlist)
        {
            let name = entry.name.trim().to_string();
            let command = entry.command.trim().to_string();
            if name.is_empty() || command.is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: "mcp_allowlist",
                    detail: "each MCP allowlist entry requires non-empty `name` and `command`"
                        .to_string(),
                });
            }
            let normalized = McpAllowEntry { name, command };
            if !mcp_allowlist.contains(&normalized) {
                mcp_allowlist.push(normalized);
            }
        }

        let available_models: Vec<String> = policy_file
            .available_models
            .into_iter()
            .map(|m| m.trim().to_string())
            .filter(|m| !m.is_empty())
            .collect();

        Ok(Self {
            workspace,
            extra_read_roots,
            max_cost_usd,
            model,
            available_models,
            provider,
            base_url,
            api_key_env,
            api_timeout: Duration::from_secs(api_timeout_secs),
            max_response_tokens,
            max_turns,
            context_window,
            shell: overrides.shell.or(policy_file.shell),
            command_timeout: Duration::from_secs(timeout_secs),
            max_output_bytes,
            approval_mode: overrides
                .approval_mode
                .or(policy_file.approval_mode)
                .unwrap_or_default(),
            os_sandbox: overrides
                .os_sandbox
                .or(policy_file.os_sandbox)
                .unwrap_or_default(),
            audit_enabled: overrides
                .audit_enabled
                .or(policy_file.audit_enabled)
                .unwrap_or(true),
            audit_log_path: overrides.audit_log_path.or(policy_file.audit_log_path),
            extra_secret_patterns: policy_file.extra_secret_patterns,
            extra_blocked_commands: policy_file.extra_blocked_commands,
            mcp_allowlist,
            hook,
            policy_source,
        })
    }

    /// 格式化策略摘要供 `freehand-box policy show` 展示。
    pub fn summary_lines(&self) -> Vec<String> {
        let cap = match self.max_cost_usd {
            Some(v) => format!("${v:.4}"),
            None => "unlimited (set --max-cost to enforce)".to_string(),
        };
        let hook_desc = match &self.hook {
            HookConfig::None => "disabled".to_string(),
            HookConfig::Subprocess {
                program,
                timeout_ms,
                ..
            } => format!("subprocess `{program}` (timeout {timeout_ms}ms, fail-closed)"),
            HookConfig::LoopbackHttp { url, timeout_ms } => {
                format!("loopback-http `{url}` (timeout {timeout_ms}ms, fail-closed)")
            }
            HookConfig::Preset { name, timeout_ms } => {
                format!("preset `{name}` (timeout {timeout_ms}ms, fail-closed)")
            }
        };
        let policy_src = self
            .policy_source
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "built-in defaults".to_string());
        let provider_desc = match &self.base_url {
            Some(url) => format!("{} ({url})", self.provider.as_str()),
            None => self.provider.as_str().to_string(),
        };

        vec![
            format!("Workspace Root : {}", self.workspace.display()),
            format!("Policy Source  : {policy_src}"),
            format!("Approval Mode  : {:?}", self.approval_mode),
            format!(
                "OS Kernel Guard: {} ({})",
                self.os_sandbox,
                crate::isolation::os_sandbox_backend_name()
            ),
            format!(
                "Audit Trail    : {}",
                if !self.audit_enabled {
                    "disabled".to_string()
                } else if let Some(ref p) = self.audit_log_path {
                    format!("JSONL `{}`", p.display())
                } else {
                    "JSONL `.freehand-box/sessions/<id>.jsonl`".to_string()
                }
            ),
            format!("Budget Cap     : {cap}"),
            format!("Provider/Model : {provider_desc} / {}", self.model),
            format!(
                "Loop Limits    : max {} turns, API timeout {}s",
                self.max_turns,
                self.api_timeout.as_secs()
            ),
            format!("Cmd Timeout    : {}s", self.command_timeout.as_secs()),
            format!("Output Limit   : {} bytes", self.max_output_bytes),
            format!("External Hook  : {hook_desc}"),
            format!(
                "Extra Rules    : {} secret patterns, {} blocked commands",
                self.extra_secret_patterns.len(),
                self.extra_blocked_commands.len()
            ),
        ]
    }
}

/// 解析 TOML 策略文本（供单测与策略校验复用）。
pub fn parse_policy_toml(content: &str, source: &Path) -> Result<PolicyFile, ConfigError> {
    basic_toml::from_str::<PolicyFile>(content).map_err(|err| ConfigError::Parse {
        path: source.to_path_buf(),
        detail: err.to_string(),
    })
}

fn load_policy_file(
    explicit_path: Option<&Path>,
    workspace_hint: &Path,
) -> Result<(PolicyFile, Option<PathBuf>), ConfigError> {
    if let Some(path) = explicit_path {
        let raw = fs::read_to_string(path).map_err(|err| ConfigError::Io {
            path: path.to_path_buf(),
            detail: err.to_string(),
        })?;
        let parsed = parse_policy_toml(&raw, path)?;
        return Ok((parsed, Some(path.to_path_buf())));
    }

    let default_path = workspace_hint.join(DEFAULT_POLICY_FILE);
    if default_path.exists() {
        let raw = fs::read_to_string(&default_path).map_err(|err| ConfigError::Io {
            path: default_path.clone(),
            detail: err.to_string(),
        })?;
        let parsed = parse_policy_toml(&raw, &default_path)?;
        return Ok((parsed, Some(default_path)));
    }

    Ok((PolicyFile::default(), None))
}

fn canonicalize_existing_dir(path: &Path, field: &'static str) -> Result<PathBuf, ConfigError> {
    let canonical = fs::canonicalize(path).map_err(|err| ConfigError::InvalidValue {
        field,
        detail: format!("cannot canonicalize `{}`: {err}", path.display()),
    })?;
    if !canonical.is_dir() {
        return Err(ConfigError::InvalidValue {
            field,
            detail: format!("`{}` is not a directory", canonical.display()),
        });
    }
    Ok(strip_windows_verbatim(&canonical))
}

/// 剥离 Windows `fs::canonicalize` 附加的 `\\?\` 逐字前缀，避免 `cmd.exe` 误判为 UNC 路径而回退到 `C:\Windows`。
fn strip_windows_verbatim(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{unc}"));
    }
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

/// 校验外部安全钩子配置，确保超时有效且 HTTP 钩子仅指向本机回环地址。
pub fn validate_hook_config(hook: &HookConfig) -> Result<(), ConfigError> {
    match hook {
        HookConfig::None => Ok(()),
        HookConfig::Subprocess {
            program,
            timeout_ms,
            ..
        } => {
            if program.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    field: "hook.program",
                    detail: "subprocess program cannot be empty".to_string(),
                });
            }
            if *timeout_ms == 0 {
                return Err(ConfigError::InvalidValue {
                    field: "hook.timeout_ms",
                    detail: "must be > 0".to_string(),
                });
            }
            Ok(())
        }
        HookConfig::LoopbackHttp { url, timeout_ms } => {
            if *timeout_ms == 0 {
                return Err(ConfigError::InvalidValue {
                    field: "hook.timeout_ms",
                    detail: "must be > 0".to_string(),
                });
            }
            parse_loopback_http_url(url).map(|_| ())
        }
        HookConfig::Preset { name, timeout_ms } => {
            HookConfig::from_preset(name, *timeout_ms).map(|_| ())
        }
    }
}

fn validate_provider_base_url(url: &str) -> Result<(), ConfigError> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| ConfigError::InvalidValue {
            field: "provider.base_url",
            detail: format!("base URL must start with `http://` or `https://`, got `{trimmed}`"),
        })?;
    let host = rest.split('/').next().unwrap_or("");
    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err(ConfigError::InvalidValue {
            field: "provider.base_url",
            detail: format!("invalid host in base URL `{trimmed}`"),
        });
    }
    Ok(())
}

/// 解析并校验本机回环 HTTP URL，拒绝任何外网地址。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackEndpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
}

pub fn parse_loopback_http_url(url: &str) -> Result<LoopbackEndpoint, ConfigError> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| ConfigError::InvalidValue {
            field: "hook.url",
            detail: "loopback hook URL must start with `http://`".to_string(),
        })?;

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    if authority.is_empty() || authority.contains('@') {
        return Err(ConfigError::InvalidValue {
            field: "hook.url",
            detail: "invalid authority in loopback hook URL".to_string(),
        });
    }

    let (host, port_str) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let close = after_bracket
            .find(']')
            .ok_or_else(|| ConfigError::InvalidValue {
                field: "hook.url",
                detail: "unclosed IPv6 bracket in loopback hook URL".to_string(),
            })?;
        let host = &after_bracket[..close];
        let remainder = &after_bracket[close + 1..];
        let port = match remainder {
            "" => "80",
            r if r.starts_with(':') => &r[1..],
            _ => {
                return Err(ConfigError::InvalidValue {
                    field: "hook.url",
                    detail: "invalid IPv6 port syntax in loopback hook URL".to_string(),
                });
            }
        };
        (host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h, p)
    } else {
        (authority, "80")
    };

    let normalized_host = host.to_ascii_lowercase();
    let is_loopback = matches!(normalized_host.as_str(), "127.0.0.1" | "localhost" | "::1");
    if !is_loopback {
        return Err(ConfigError::InvalidValue {
            field: "hook.url",
            detail: format!(
                "external hook HTTP endpoint must be loopback (127.0.0.1, localhost, or [::1]), got `{host}`"
            ),
        });
    }

    let port = port_str
        .parse::<u16>()
        .map_err(|_| ConfigError::InvalidValue {
            field: "hook.url",
            detail: format!("invalid port `{port_str}`"),
        })?;
    if port == 0 {
        return Err(ConfigError::InvalidValue {
            field: "hook.url",
            detail: "port must be >= 1".to_string(),
        });
    }

    Ok(LoopbackEndpoint {
        host: if normalized_host == "::1" {
            "::1".to_string()
        } else {
            "127.0.0.1".to_string()
        },
        port,
        path: path.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_malformed_or_unknown_policy_fields_fail_closed() {
        let path = Path::new("broken.toml");
        let malformed = parse_policy_toml("max_cost_usd = [", path);
        assert!(matches!(malformed, Err(ConfigError::Parse { .. })));

        // 拼错字段名必须直接拒绝，绝不静默忽略
        let unknown = parse_policy_toml("max_cost_usdd = 1.0", path);
        assert!(matches!(unknown, Err(ConfigError::Parse { .. })));
    }

    #[test]
    fn parses_valid_policy_and_rejects_invalid_budget_or_remote_hook() {
        let toml = r#"
max_cost_usd = 0.50
model = "gpt-4.1"
command_timeout_secs = 30
extra_secret_patterns = ["vault.json"]

[hook]
type = "loopback_http"
url = "http://127.0.0.1:8787/inspect"
timeout_ms = 2000
"#;
        let parsed = parse_policy_toml(toml, Path::new("ok.toml")).expect("valid toml");
        assert_eq!(parsed.max_cost_usd, Some(0.5));
        assert_eq!(parsed.extra_secret_patterns, vec!["vault.json"]);
        assert!(validate_hook_config(parsed.hook.as_ref().unwrap()).is_ok());

        // 外网 HTTP 钩子必须被拒绝
        let remote = HookConfig::LoopbackHttp {
            url: "http://example.com:8080/inspect".to_string(),
            timeout_ms: 1000,
        };
        assert!(matches!(
            validate_hook_config(&remote),
            Err(ConfigError::InvalidValue {
                field: "hook.url",
                ..
            })
        ));

        // 负预算或 NaN 必须被拒绝
        let err = RuntimeConfig::load(ConfigOverrides {
            max_cost_usd: Some(-0.01),
            ..Default::default()
        })
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidValue {
                field: "max_cost_usd",
                ..
            }
        ));

        let nan_err = RuntimeConfig::load(ConfigOverrides {
            max_cost_usd: Some(f64::NAN),
            ..Default::default()
        })
        .unwrap_err();
        assert!(matches!(
            nan_err,
            ConfigError::InvalidValue {
                field: "max_cost_usd",
                ..
            }
        ));
    }

    #[test]
    fn parses_loopback_ipv4_localhost_and_ipv6_urls() {
        let v4 = parse_loopback_http_url("http://127.0.0.1:9000/v1/check").unwrap();
        assert_eq!(v4.host, "127.0.0.1");
        assert_eq!(v4.port, 9000);
        assert_eq!(v4.path, "/v1/check");

        let local = parse_loopback_http_url("http://localhost:8080").unwrap();
        assert_eq!(local.host, "127.0.0.1");
        assert_eq!(local.port, 8080);
        assert_eq!(local.path, "/");

        let v6 = parse_loopback_http_url("http://[::1]:8787/scan").unwrap();
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 8787);
        assert_eq!(v6.path, "/scan");
    }
}
