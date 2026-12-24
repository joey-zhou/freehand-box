//! 统一多模型 HTTP 适配层（`ureq` + `rustls`，零 `tokio`/OpenSSL）。
//!
//! 支持 OpenAI、Anthropic、Gemini、OpenRouter、本地 Ollama / LM Studio 与自定义兼容网关。

mod stream;

use std::env;
use std::fmt;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use ureq::Agent;

use crate::config::{ProviderKind, RuntimeConfig};
use crate::meter::TokenUsage;

const USER_AGENT: &str = concat!("freehand-box/", env!("CARGO_PKG_VERSION"));
const ANTHROPIC_VERSION: &str = "2023-06-01";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireProtocol {
    OpenAiChat,
    AnthropicMessages,
    GeminiGenerateContent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageRole {
    User,
    Assistant,
    Tool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub role: MessageRole,
    pub content: String,
    pub tool_calls: Vec<ToolCall>,
    pub tool_call_id: Option<String>,
    pub tool_name: Option<String>,
}

impl Message {
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: MessageRole::User,
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: None,
            tool_name: None,
        }
    }

    pub fn assistant(content: impl Into<String>, tool_calls: Vec<ToolCall>) -> Self {
        Self {
            role: MessageRole::Assistant,
            content: content.into(),
            tool_calls,
            tool_call_id: None,
            tool_name: None,
        }
    }

    pub fn tool_result(
        tool_call_id: impl Into<String>,
        tool_name: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            role: MessageRole::Tool,
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: Some(tool_call_id.into()),
            tool_name: Some(tool_name.into()),
        }
    }

    /// 粗略统计单条消息文本体量（字节），用于预算预估与上下文修剪决策。
    pub fn byte_len(&self) -> usize {
        let tc_bytes: usize = self
            .tool_calls
            .iter()
            .map(|c| c.name.len() + c.arguments_json.len())
            .sum();
        self.content.len() + tc_bytes
    }
}

#[derive(Debug, Clone)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub parameters_schema: Value,
}

/// 推理强度档位；`Default` 表示不向服务商下发推理强度参数，沿用其默认值。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningEffort {
    #[default]
    Default,
    Low,
    Medium,
    High,
}

impl ReasoningEffort {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    pub fn parse_name(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "default" => Ok(Self::Default),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            other => Err(format!(
                "invalid thought_level `{other}` (expected default, low, medium, or high)"
            )),
        }
    }

    fn thinking_budget_tokens(self) -> Option<u32> {
        match self {
            Self::Default => None,
            Self::Low => Some(1024),
            Self::Medium => Some(4096),
            Self::High => Some(8192),
        }
    }
}

/// 仅对明确支持推理强度调节的模型暴露 `thought_level` 选项。
pub fn supports_reasoning_effort(model: &str) -> bool {
    let lower = model.trim().to_ascii_lowercase();
    if lower.starts_with("ollama/")
        || lower.starts_with("ollama:")
        || lower.starts_with("lmstudio/")
        || lower.starts_with("local/")
    {
        return false;
    }
    let stripped = lower.rsplit('/').next().unwrap_or(&lower);
    stripped.starts_with("o1")
        || stripped.starts_with("o3")
        || stripped.starts_with("o4")
        || stripped.starts_with("gpt-5")
        || stripped.starts_with("claude-opus-4")
        || stripped.starts_with("claude-sonnet-4")
        || stripped.starts_with("claude-3-7-sonnet")
        || stripped.starts_with("gemini-2.5")
        || stripped.starts_with("gemini-3")
}

#[derive(Debug, Clone)]
pub struct ChatRequest {
    pub system_prompt: String,
    pub messages: Vec<Message>,
    pub tools: Vec<ToolSpec>,
    pub max_tokens: u32,
    pub reasoning_effort: ReasoningEffort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatResponse {
    pub text: String,
    pub reasoning_summary: Option<String>,
    pub tool_calls: Vec<ToolCall>,
    pub usage: TokenUsage,
    pub stop_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderError {
    MissingApiKey { env_var: String, provider: String },
    CustomBaseUrlRequiresApiKeyEnv { provider: String, base_url: String },
    RateLimited { status: u16, detail: String },
    HttpStatus { status: u16, detail: String },
    Transport(String),
    MalformedResponse(String),
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingApiKey { env_var, provider } => write!(
                f,
                "missing API key for provider `{provider}`: set environment variable `{env_var}`"
            ),
            Self::CustomBaseUrlRequiresApiKeyEnv { provider, base_url } => write!(
                f,
                "custom base_url `{base_url}` for provider `{provider}` requires explicit `--api-key-env <VAR>` (or `[provider].api_key_env`); refusing to fall back to default provider API key env vars (fail-closed)"
            ),
            Self::RateLimited { status, detail } => {
                write!(f, "provider rate limited (HTTP {status}): {detail}")
            }
            Self::HttpStatus { status, detail } => {
                write!(f, "provider HTTP {status} error: {detail}")
            }
            Self::Transport(msg) => write!(f, "provider transport error: {msg}"),
            Self::MalformedResponse(msg) => write!(f, "malformed provider response: {msg}"),
        }
    }
}

impl std::error::Error for ProviderError {}

/// 解析后的具体模型端点元数据（不包含明文密钥，便于 `doctor` 安全打印）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderEndpoint {
    pub kind: ProviderKind,
    pub protocol: WireProtocol,
    pub base_url: String,
    pub wire_model: String,
    pub api_key_env: Option<String>,
    pub requires_api_key: bool,
    pub timeout: Duration,
}

fn provider_defaults(
    kind: ProviderKind,
) -> (&'static str, WireProtocol, Option<&'static str>, bool) {
    match kind {
        ProviderKind::OpenAi => (
            "https://api.openai.com/v1",
            WireProtocol::OpenAiChat,
            Some("OPENAI_API_KEY"),
            true,
        ),
        ProviderKind::Anthropic => (
            "https://api.anthropic.com/v1",
            WireProtocol::AnthropicMessages,
            Some("ANTHROPIC_API_KEY"),
            true,
        ),
        ProviderKind::Gemini => (
            "https://generativelanguage.googleapis.com/v1beta",
            WireProtocol::GeminiGenerateContent,
            Some("GEMINI_API_KEY"),
            true,
        ),
        ProviderKind::OpenRouter => (
            "https://openrouter.ai/api/v1",
            WireProtocol::OpenAiChat,
            Some("OPENROUTER_API_KEY"),
            true,
        ),
        ProviderKind::Ollama => (
            "http://127.0.0.1:11434/v1",
            WireProtocol::OpenAiChat,
            Some("OLLAMA_API_KEY"),
            false,
        ),
        ProviderKind::LmStudio => (
            "http://127.0.0.1:1234/v1",
            WireProtocol::OpenAiChat,
            Some("LMSTUDIO_API_KEY"),
            false,
        ),
        ProviderKind::OpenAiCompatible => (
            "http://127.0.0.1:8000/v1",
            WireProtocol::OpenAiChat,
            None,
            true,
        ),
    }
}

impl ProviderEndpoint {
    pub fn from_config(cfg: &RuntimeConfig) -> Self {
        let (default_url, protocol, default_env, default_requires_key) =
            provider_defaults(cfg.provider);

        let base_url = cfg
            .base_url
            .clone()
            .unwrap_or_else(|| default_url.to_string())
            .trim()
            .trim_end_matches('/')
            .to_string();

        // 自定义端点严禁静默回落读取默认服务商密钥环境变量，防止凭据外泄。
        let is_custom_base =
            cfg.provider == ProviderKind::OpenAiCompatible || base_url != default_url;
        let explicit_env = cfg
            .api_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let (api_key_env, requires_api_key) = if is_custom_base {
            let requires_key =
                !matches!(cfg.provider, ProviderKind::Ollama | ProviderKind::LmStudio);
            (explicit_env, requires_key)
        } else {
            (
                explicit_env.or_else(|| default_env.map(str::to_string)),
                default_requires_key,
            )
        };

        let wire_model = normalize_wire_model(cfg.provider, &cfg.model);

        Self {
            kind: cfg.provider,
            protocol,
            base_url,
            wire_model,
            api_key_env,
            requires_api_key,
            timeout: cfg.api_timeout,
        }
    }

    /// 检查当前进程环境变量中的 API Key 是否就绪（仅返回状态文案，绝不泄露密钥值）。
    pub fn auth_status_summary(&self) -> String {
        match self.resolve_api_key() {
            Ok(Some(_)) => {
                let var = self.api_key_env.as_deref().unwrap_or("env");
                format!("ready (`{var}` set)")
            }
            Ok(None) => "local/no-key required".to_string(),
            Err(ProviderError::CustomBaseUrlRequiresApiKeyEnv { .. }) => {
                "missing (`--api-key-env` required for custom base_url)".to_string()
            }
            Err(_) => {
                let var = self.api_key_env.as_deref().unwrap_or("API_KEY");
                format!("missing (`{var}` not set)")
            }
        }
    }

    pub fn resolve_api_key(&self) -> Result<Option<String>, ProviderError> {
        let (default_url, ..) = provider_defaults(self.kind);
        let is_custom_base = self.kind == ProviderKind::OpenAiCompatible
            || self.base_url.trim().trim_end_matches('/') != default_url;

        if let Some(var) = &self.api_key_env {
            if let Ok(val) = env::var(var) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Ok(Some(trimmed.to_string()));
                }
            }
            // 仅在官方默认 Gemini 端点兼容 `GOOGLE_API_KEY` 回落，避免自定义网关隐式带出其它密钥。
            if !is_custom_base && self.kind == ProviderKind::Gemini && var == "GEMINI_API_KEY" {
                if let Ok(val) = env::var("GOOGLE_API_KEY") {
                    let trimmed = val.trim();
                    if !trimmed.is_empty() {
                        return Ok(Some(trimmed.to_string()));
                    }
                }
            }
        }

        if self.requires_api_key {
            if is_custom_base && self.api_key_env.is_none() {
                return Err(ProviderError::CustomBaseUrlRequiresApiKeyEnv {
                    provider: self.kind.as_str().to_string(),
                    base_url: self.base_url.clone(),
                });
            }
            Err(ProviderError::MissingApiKey {
                env_var: self
                    .api_key_env
                    .clone()
                    .unwrap_or_else(|| "API_KEY".to_string()),
                provider: self.kind.as_str().to_string(),
            })
        } else {
            Ok(None)
        }
    }
}

/// 剥离本地预设前缀（如 `ollama/qwen2.5-coder` -> `qwen2.5-coder`），适配各服务商原生模型 ID。
fn normalize_wire_model(kind: ProviderKind, model: &str) -> String {
    let trimmed = model.trim();
    match kind {
        ProviderKind::Ollama => trimmed
            .strip_prefix("ollama/")
            .or_else(|| trimmed.strip_prefix("ollama:"))
            .unwrap_or(trimmed)
            .to_string(),
        ProviderKind::LmStudio => trimmed
            .strip_prefix("lmstudio/")
            .or_else(|| trimmed.strip_prefix("lm-studio/"))
            .unwrap_or(trimmed)
            .to_string(),
        ProviderKind::OpenRouter => trimmed
            .strip_prefix("openrouter/")
            .unwrap_or(trimmed)
            .to_string(),
        _ => trimmed.to_string(),
    }
}

/// 增量只供显示；历史与用量仍以成功返回的完整 ChatResponse 为准。
pub enum ChatEvent<'a> {
    TextDelta(&'a str),
    ThoughtSummaryDelta(&'a str),
}

/// 统一模型调用抽象，便于主循环与单测完全解耦网络。
pub trait ModelProvider: Send + Sync {
    fn name(&self) -> &str;
    fn model(&self) -> &str;
    fn complete(&self, request: &ChatRequest) -> Result<ChatResponse, ProviderError>;

    fn complete_with_events(
        &self,
        request: &ChatRequest,
        _emit: &mut dyn FnMut(ChatEvent<'_>),
        _cancel: Option<&AtomicBool>,
    ) -> Result<ChatResponse, ProviderError> {
        self.complete(request)
    }
}

/// 保守估算本次请求输入 Token 数（约 3.5 字节/Token），供请求前硬预算熔断校验使用。
pub fn estimate_request_tokens(request: &ChatRequest) -> u64 {
    let mut bytes = request.system_prompt.len();
    for msg in &request.messages {
        bytes = bytes.saturating_add(msg.byte_len() + 24);
    }
    for tool in &request.tools {
        bytes = bytes.saturating_add(tool.name.len() + tool.description.len() + 64);
    }
    ((bytes as u64).saturating_mul(10)).div_ceil(35).max(1)
}

/// 基于 `ureq` + `rustls` 的轻量阻塞 HTTP 模型客户端。
pub struct HttpProvider {
    endpoint: ProviderEndpoint,
    api_key: Option<String>,
    agent: Agent,
    stream: Option<stream::Options>,
}

impl HttpProvider {
    pub fn from_config(cfg: &RuntimeConfig) -> Result<Self, ProviderError> {
        let endpoint = ProviderEndpoint::from_config(cfg);
        let api_key = endpoint.resolve_api_key()?;
        Ok(Self::with_key(endpoint, api_key))
    }

    pub fn with_key(endpoint: ProviderEndpoint, api_key: Option<String>) -> Self {
        let agent: Agent = Agent::config_builder()
            .timeout_global(Some(endpoint.timeout))
            .http_status_as_error(false)
            // 显式禁用 3xx 自动重定向，防止 SSRF 与凭据泄漏。
            .max_redirects(0)
            .build()
            .into();
        Self {
            endpoint,
            api_key,
            agent,
            stream: None,
        }
    }

    pub fn with_streaming(mut self, cfg: &RuntimeConfig) -> Self {
        self.stream = Some(stream::Options {
            require_usage: cfg.max_cost_usd.is_some(),
        });
        self
    }

    pub fn endpoint(&self) -> &ProviderEndpoint {
        &self.endpoint
    }

    fn post_json(
        &self,
        url: &str,
        extra_headers: &[(&str, &str)],
        payload: &Value,
        stream: Option<(stream::Format, stream::Sink<'_>)>,
    ) -> Result<Value, ProviderError> {
        let body_bytes = serde_json::to_vec(payload)
            .map_err(|err| ProviderError::MalformedResponse(format!("encode request: {err}")))?;

        let mut req = self
            .agent
            .post(url)
            .header("Content-Type", "application/json")
            .header(
                "Accept",
                if stream.is_some() {
                    "text/event-stream, application/json"
                } else {
                    "application/json"
                },
            )
            .header("User-Agent", USER_AGENT);

        for (k, v) in extra_headers {
            req = req.header(*k, *v);
        }

        let mut resp = req
            .send(body_bytes.as_slice())
            .map_err(|err| ProviderError::Transport(err.to_string()))?;

        let status = resp.status().as_u16();
        if let Some((format, sink)) = stream {
            let mime = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(';').next())
                .unwrap_or_default()
                .trim();
            if resp.status().is_success() && mime.eq_ignore_ascii_case("text/event-stream") {
                return match format {
                    stream::Format::OpenAiChat => stream::read(resp.body_mut().as_reader(), sink),
                    stream::Format::AnthropicMessages => {
                        stream::read_anthropic(resp.body_mut().as_reader(), sink)
                    }
                };
            }
        }
        let text = resp
            .body_mut()
            .read_to_string()
            .map_err(|err| ProviderError::Transport(format!("read response body: {err}")))?;

        if !(200..300).contains(&status) {
            if (300..400).contains(&status) {
                return Err(ProviderError::HttpStatus {
                    status,
                    detail:
                        "HTTP redirects are disabled (fail-closed to prevent SSRF/credential leak)"
                            .to_string(),
                });
            }
            let detail = extract_error_detail(&text);
            if status == 429 {
                return Err(ProviderError::RateLimited { status, detail });
            }
            return Err(ProviderError::HttpStatus { status, detail });
        }

        serde_json::from_str::<Value>(&text)
            .map_err(|err| ProviderError::MalformedResponse(format!("invalid JSON: {err}")))
    }

    fn complete_openai(
        &self,
        request: &ChatRequest,
        sink: stream::Sink<'_>,
    ) -> Result<ChatResponse, ProviderError> {
        let url = format!("{}/chat/completions", self.endpoint.base_url);
        let mut payload = build_openai_payload(&self.endpoint.wire_model, request);
        if self.stream.is_some() {
            payload["stream"] = json!(true);
            payload["stream_options"] = json!({"include_usage": true});
        }

        let mut headers: Vec<(&str, &str)> = Vec::new();
        let bearer;
        if let Some(ref key) = self.api_key {
            bearer = format!("Bearer {key}");
            headers.push(("Authorization", bearer.as_str()));
        }
        if self.endpoint.kind == ProviderKind::OpenRouter {
            headers.push(("HTTP-Referer", "https://github.com/joey-zhou/freehand-box"));
            headers.push(("X-Title", "freehand-box"));
        }

        let json = self.post_json(
            &url,
            &headers,
            &payload,
            self.stream
                .as_ref()
                .map(|_| (stream::Format::OpenAiChat, sink)),
        )?;
        if let Some(options) = &self.stream {
            options.check_usage(&json["usage"])?;
        }
        parse_openai_response(&json)
    }

    fn complete_anthropic(
        &self,
        request: &ChatRequest,
        sink: stream::Sink<'_>,
    ) -> Result<ChatResponse, ProviderError> {
        let url = format!("{}/messages", self.endpoint.base_url);
        let mut payload = build_anthropic_payload(&self.endpoint.wire_model, request);
        if self.stream.is_some() {
            payload["stream"] = json!(true);
        }

        let mut headers = vec![("anthropic-version", ANTHROPIC_VERSION)];
        if let Some(ref key) = self.api_key {
            headers.push(("x-api-key", key.as_str()));
        }

        let json = self.post_json(
            &url,
            &headers,
            &payload,
            self.stream
                .as_ref()
                .map(|_| (stream::Format::AnthropicMessages, sink)),
        )?;
        if let Some(options) = &self.stream {
            options.check_anthropic_usage(&json["usage"])?;
        }
        parse_anthropic_response(&json)
    }

    fn complete_gemini(&self, request: &ChatRequest) -> Result<ChatResponse, ProviderError> {
        let url = format!(
            "{}/models/{}:generateContent",
            self.endpoint.base_url, self.endpoint.wire_model
        );
        let payload = build_gemini_payload(&self.endpoint.wire_model, request);

        let mut headers = Vec::new();
        if let Some(ref key) = self.api_key {
            headers.push(("x-goog-api-key", key.as_str()));
        }

        let json = self.post_json(&url, &headers, &payload, None)?;
        parse_gemini_response(&json)
    }
}

impl ModelProvider for HttpProvider {
    fn name(&self) -> &str {
        self.endpoint.kind.as_str()
    }

    fn model(&self) -> &str {
        &self.endpoint.wire_model
    }

    fn complete(&self, request: &ChatRequest) -> Result<ChatResponse, ProviderError> {
        self.complete_with_events(request, &mut |_| {}, None)
    }

    fn complete_with_events(
        &self,
        request: &ChatRequest,
        emit: &mut dyn FnMut(ChatEvent<'_>),
        cancel: Option<&AtomicBool>,
    ) -> Result<ChatResponse, ProviderError> {
        match self.endpoint.protocol {
            WireProtocol::OpenAiChat => {
                self.complete_openai(request, stream::Sink { emit, cancel })
            }
            WireProtocol::AnthropicMessages => {
                self.complete_anthropic(request, stream::Sink { emit, cancel })
            }
            WireProtocol::GeminiGenerateContent => self.complete_gemini(request),
        }
    }
}

fn build_openai_payload(model: &str, request: &ChatRequest) -> Value {
    let mut messages = Vec::with_capacity(request.messages.len() + 1);
    if !request.system_prompt.is_empty() {
        messages.push(json!({
            "role": "system",
            "content": request.system_prompt,
        }));
    }

    for msg in &request.messages {
        match msg.role {
            MessageRole::User => {
                messages.push(json!({ "role": "user", "content": msg.content }));
            }
            MessageRole::Assistant => {
                let mut obj = json!({
                    "role": "assistant",
                    "content": if msg.content.is_empty() && !msg.tool_calls.is_empty() {
                        Value::Null
                    } else {
                        Value::String(msg.content.clone())
                    },
                });
                if !msg.tool_calls.is_empty() {
                    let calls: Vec<Value> = msg
                        .tool_calls
                        .iter()
                        .map(|tc| {
                            json!({
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": tc.arguments_json,
                                }
                            })
                        })
                        .collect();
                    obj["tool_calls"] = Value::Array(calls);
                }
                messages.push(obj);
            }
            MessageRole::Tool => {
                messages.push(json!({
                    "role": "tool",
                    "tool_call_id": msg.tool_call_id.as_deref().unwrap_or("call_0"),
                    "content": msg.content,
                }));
            }
        }
    }

    let mut payload = json!({
        "model": model,
        "messages": messages,
    });

    // OpenAI o3/o4/gpt-5 推理系列要求 `max_completion_tokens`，其余兼容 `max_tokens`。
    let lower_model = model.to_ascii_lowercase();
    let stripped = lower_model.rsplit('/').next().unwrap_or(&lower_model);
    if stripped.starts_with("o1")
        || stripped.starts_with("o3")
        || stripped.starts_with("o4")
        || stripped.starts_with("gpt-5")
    {
        payload["max_completion_tokens"] = json!(request.max_tokens);
    } else {
        payload["max_tokens"] = json!(request.max_tokens);
    }
    if request.reasoning_effort != ReasoningEffort::Default && supports_reasoning_effort(model) {
        payload["reasoning_effort"] = json!(request.reasoning_effort.as_str());
    }

    if !request.tools.is_empty() {
        let tools: Vec<Value> = request
            .tools
            .iter()
            .map(|t| {
                json!({
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters_schema,
                    }
                })
            })
            .collect();
        payload["tools"] = Value::Array(tools);
    }

    payload
}

fn parse_openai_response(json: &Value) -> Result<ChatResponse, ProviderError> {
    let choice = json
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .ok_or_else(|| ProviderError::MalformedResponse("missing `choices[0]`".to_string()))?;

    let message = choice.get("message").ok_or_else(|| {
        ProviderError::MalformedResponse("missing `choices[0].message`".to_string())
    })?;

    let text = match message.get("content") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(parts)) => parts
            .iter()
            .filter_map(|p| p.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    };

    let mut tool_calls = Vec::new();
    if let Some(calls) = message.get("tool_calls").and_then(Value::as_array) {
        for (idx, call) in calls.iter().enumerate() {
            let func = call.get("function").ok_or_else(|| {
                ProviderError::MalformedResponse("tool_call missing `function`".to_string())
            })?;
            let name = func
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ProviderError::MalformedResponse("tool_call missing `name`".to_string())
                })?
                .to_string();
            let arguments_json = match func.get("arguments") {
                Some(Value::String(s)) => s.clone(),
                Some(other) => other.to_string(),
                None => "{}".to_string(),
            };
            let id = call
                .get("id")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("call_{idx}"));
            tool_calls.push(ToolCall {
                id,
                name,
                arguments_json,
            });
        }
    }

    let usage_obj = json.get("usage");
    let prompt_tokens = usage_obj
        .and_then(|u| u.get("prompt_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cached_tokens = usage_obj
        .and_then(|u| u.get("prompt_tokens_details"))
        .and_then(|d| d.get("cached_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let completion_tokens = usage_obj
        .and_then(|u| u.get("completion_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);

    // 仅提取服务商明确返回的面向用户的公开推理摘要，忽略原始推理与加密字段。
    let reasoning_summary = extract_public_reasoning_summary(message.get("reasoning_summary"));

    Ok(ChatResponse {
        text,
        reasoning_summary,
        tool_calls,
        usage: TokenUsage {
            input_tokens: prompt_tokens.saturating_sub(cached_tokens),
            cached_input_tokens: cached_tokens,
            output_tokens: completion_tokens,
        },
        stop_reason: choice
            .get("finish_reason")
            .and_then(Value::as_str)
            .map(str::to_string),
    })
}

fn extract_public_reasoning_summary(val: Option<&Value>) -> Option<String> {
    match val {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
        Some(Value::Array(items)) => {
            let joined: Vec<&str> = items
                .iter()
                .filter_map(|item| {
                    if item.get("type").and_then(Value::as_str) == Some("summary_text")
                        || item.get("type").is_none()
                    {
                        item.get("text").and_then(Value::as_str)
                    } else {
                        None
                    }
                })
                .filter(|t| !t.trim().is_empty())
                .collect();
            if joined.is_empty() {
                None
            } else {
                Some(joined.join("\n"))
            }
        }
        _ => None,
    }
}

fn build_anthropic_payload(model: &str, request: &ChatRequest) -> Value {
    let mut messages: Vec<Value> = Vec::new();
    let mut i = 0;

    while i < request.messages.len() {
        let msg = &request.messages[i];
        match msg.role {
            MessageRole::User => {
                messages.push(json!({ "role": "user", "content": msg.content }));
                i += 1;
            }
            MessageRole::Assistant => {
                let mut blocks = Vec::new();
                if !msg.content.is_empty() {
                    blocks.push(json!({ "type": "text", "text": msg.content }));
                }
                for tc in &msg.tool_calls {
                    let input: Value =
                        serde_json::from_str(&tc.arguments_json).unwrap_or_else(|_| json!({}));
                    blocks.push(json!({
                        "type": "tool_use",
                        "id": tc.id,
                        "name": tc.name,
                        "input": input,
                    }));
                }
                messages.push(json!({ "role": "assistant", "content": blocks }));
                i += 1;
            }
            MessageRole::Tool => {
                // Anthropic 协议要求同一轮的多个 `tool_result` 合并在同一条 `user` 消息内。
                let mut blocks = Vec::new();
                while i < request.messages.len() && request.messages[i].role == MessageRole::Tool {
                    let tm = &request.messages[i];
                    blocks.push(json!({
                        "type": "tool_result",
                        "tool_use_id": tm.tool_call_id.as_deref().unwrap_or("tool_0"),
                        "content": tm.content,
                    }));
                    i += 1;
                }
                messages.push(json!({ "role": "user", "content": blocks }));
            }
        }
    }

    let mut max_tokens = request.max_tokens;
    let thinking_budget = if supports_reasoning_effort(model) {
        request.reasoning_effort.thinking_budget_tokens()
    } else {
        None
    };
    if let Some(budget) = thinking_budget {
        // Anthropic 要求开启 extended thinking 时 max_tokens 必须严格大于 budget_tokens。
        if max_tokens <= budget {
            max_tokens = budget.saturating_add(1024);
        }
    }

    let mut payload = json!({
        "model": model,
        "max_tokens": max_tokens,
        "messages": messages,
    });
    if let Some(budget) = thinking_budget {
        payload["thinking"] = json!({
            "type": "enabled",
            "budget_tokens": budget,
        });
    }
    if !request.system_prompt.is_empty() {
        payload["system"] = json!(request.system_prompt);
    }
    if !request.tools.is_empty() {
        let tools: Vec<Value> = request
            .tools
            .iter()
            .map(|t| {
                json!({
                    "name": t.name,
                    "description": t.description,
                    "input_schema": t.parameters_schema,
                })
            })
            .collect();
        payload["tools"] = Value::Array(tools);
    }
    payload
}

fn parse_anthropic_response(json: &Value) -> Result<ChatResponse, ProviderError> {
    let blocks = json
        .get("content")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ProviderError::MalformedResponse("missing Anthropic `content`".to_string())
        })?;

    let mut text_parts = Vec::new();
    let mut summary_parts = Vec::new();
    let mut tool_calls = Vec::new();

    for (idx, block) in blocks.iter().enumerate() {
        match block.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(t) = block.get("text").and_then(Value::as_str) {
                    text_parts.push(t);
                }
            }
            Some("thinking_summary") => {
                if let Some(s) = block
                    .get("summary")
                    .or_else(|| block.get("text"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                {
                    summary_parts.push(s);
                }
            }
            Some("tool_use") => {
                let name = block
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        ProviderError::MalformedResponse("tool_use missing `name`".to_string())
                    })?
                    .to_string();
                let id = block
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("toolu_{idx}"));
                let input = block.get("input").cloned().unwrap_or_else(|| json!({}));
                tool_calls.push(ToolCall {
                    id,
                    name,
                    arguments_json: input.to_string(),
                });
            }
            _ => {}
        }
    }

    let usage = json.get("usage");
    let input_tokens = usage
        .and_then(|u| u.get("input_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cached_input_tokens = usage
        .and_then(|u| u.get("cache_read_input_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let output_tokens = usage
        .and_then(|u| u.get("output_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);

    Ok(ChatResponse {
        text: text_parts.join("\n"),
        reasoning_summary: (!summary_parts.is_empty()).then(|| summary_parts.join("\n")),
        tool_calls,
        usage: TokenUsage {
            input_tokens,
            cached_input_tokens,
            output_tokens,
        },
        stop_reason: json
            .get("stop_reason")
            .and_then(Value::as_str)
            .map(str::to_string),
    })
}

fn build_gemini_payload(model: &str, request: &ChatRequest) -> Value {
    let mut contents = Vec::new();
    let mut i = 0;

    while i < request.messages.len() {
        let msg = &request.messages[i];
        match msg.role {
            MessageRole::User => {
                contents.push(json!({
                    "role": "user",
                    "parts": [{ "text": msg.content }],
                }));
                i += 1;
            }
            MessageRole::Assistant => {
                let mut parts = Vec::new();
                if !msg.content.is_empty() {
                    parts.push(json!({ "text": msg.content }));
                }
                for tc in &msg.tool_calls {
                    let args: Value =
                        serde_json::from_str(&tc.arguments_json).unwrap_or_else(|_| json!({}));
                    parts.push(json!({
                        "functionCall": {
                            "name": tc.name,
                            "args": args,
                        }
                    }));
                }
                contents.push(json!({ "role": "model", "parts": parts }));
                i += 1;
            }
            MessageRole::Tool => {
                let mut parts = Vec::new();
                while i < request.messages.len() && request.messages[i].role == MessageRole::Tool {
                    let tm = &request.messages[i];
                    parts.push(json!({
                        "functionResponse": {
                            "name": tm.tool_name.as_deref().unwrap_or("shell"),
                            "response": { "output": tm.content },
                        }
                    }));
                    i += 1;
                }
                contents.push(json!({ "role": "user", "parts": parts }));
            }
        }
    }

    let mut gen_cfg = json!({
        "maxOutputTokens": request.max_tokens,
    });
    if supports_reasoning_effort(model) {
        if let Some(budget) = request.reasoning_effort.thinking_budget_tokens() {
            gen_cfg["thinkingConfig"] = json!({ "thinkingBudget": budget });
        }
    }

    let mut payload = json!({
        "contents": contents,
        "generationConfig": gen_cfg,
    });
    if !request.system_prompt.is_empty() {
        payload["systemInstruction"] = json!({
            "parts": [{ "text": request.system_prompt }]
        });
    }
    if !request.tools.is_empty() {
        let decls: Vec<Value> = request
            .tools
            .iter()
            .map(|t| {
                json!({
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters_schema,
                })
            })
            .collect();
        payload["tools"] = json!([{ "functionDeclarations": decls }]);
    }
    payload
}

fn parse_gemini_response(json: &Value) -> Result<ChatResponse, ProviderError> {
    let candidate = json
        .get("candidates")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .ok_or_else(|| {
            ProviderError::MalformedResponse("missing Gemini `candidates[0]`".to_string())
        })?;

    let parts = candidate
        .get("content")
        .and_then(|c| c.get("parts"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut text_parts = Vec::new();
    let mut summary_parts = Vec::new();
    let mut tool_calls = Vec::new();

    for (idx, part) in parts.iter().enumerate() {
        let is_thought_summary = part.get("thought").and_then(Value::as_bool) == Some(true);
        if let Some(text) = part.get("text").and_then(Value::as_str) {
            if is_thought_summary {
                if !text.trim().is_empty() {
                    summary_parts.push(text.to_string());
                }
            } else {
                text_parts.push(text.to_string());
            }
        }
        if let Some(fc) = part.get("functionCall") {
            let name = fc
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ProviderError::MalformedResponse(
                        "Gemini functionCall missing `name`".to_string(),
                    )
                })?
                .to_string();
            let args = fc.get("args").cloned().unwrap_or_else(|| json!({}));
            tool_calls.push(ToolCall {
                id: format!("gemini_call_{idx}"),
                name,
                arguments_json: args.to_string(),
            });
        }
    }

    let usage = json.get("usageMetadata");
    let prompt = usage
        .and_then(|u| u.get("promptTokenCount"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cached = usage
        .and_then(|u| u.get("cachedContentTokenCount"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let output = usage
        .and_then(|u| u.get("candidatesTokenCount"))
        .and_then(Value::as_u64)
        .unwrap_or(0);

    Ok(ChatResponse {
        text: text_parts.join("\n"),
        reasoning_summary: (!summary_parts.is_empty()).then(|| summary_parts.join("\n")),
        tool_calls,
        usage: TokenUsage {
            input_tokens: prompt.saturating_sub(cached),
            cached_input_tokens: cached,
            output_tokens: output,
        },
        stop_reason: candidate
            .get("finishReason")
            .and_then(Value::as_str)
            .map(str::to_string),
    })
}

fn extract_error_detail(body: &str) -> String {
    if let Ok(val) = serde_json::from_str::<Value>(body) {
        if let Some(msg) = val.get("error").and_then(|e| {
            e.get("message")
                .and_then(Value::as_str)
                .or_else(|| e.as_str())
        }) {
            return msg.to_string();
        }
    }
    let trimmed = body.trim();
    if trimmed.len() > 240 {
        format!("{}...", &trimmed[..240])
    } else if trimmed.is_empty() {
        "empty error body".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use crate::config::ConfigOverrides;

    use super::*;

    fn sample_chat_request() -> ChatRequest {
        ChatRequest {
            system_prompt: "You have one shell tool.".to_string(),
            messages: vec![Message::user("List files")],
            tools: vec![ToolSpec {
                name: "shell".to_string(),
                description: "Run a shell command".to_string(),
                parameters_schema: json!({
                    "type": "object",
                    "properties": { "command": { "type": "string" } },
                    "required": ["command"]
                }),
            }],
            max_tokens: 512,
            reasoning_effort: ReasoningEffort::Default,
        }
    }

    fn read_full_http_request(sock: &mut std::net::TcpStream) -> String {
        let mut data = Vec::new();
        let mut buf = [0u8; 4096];
        let mut expected_total: Option<usize> = None;
        loop {
            if let Some(total) = expected_total {
                if data.len() >= total {
                    break;
                }
            }
            match sock.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    data.extend_from_slice(&buf[..n]);
                    if expected_total.is_none() {
                        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                            let body_start = pos + 4;
                            let header_str = String::from_utf8_lossy(&data[..pos]);
                            let content_len = header_str
                                .lines()
                                .skip(1)
                                .find_map(|line| {
                                    let (k, v) = line.split_once(':')?;
                                    k.trim()
                                        .eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            expected_total = Some(body_start + content_len);
                        }
                    }
                }
            }
        }
        String::from_utf8_lossy(&data).into_owned()
    }

    fn spawn_single_http_server(
        status_line: &'static str,
        body: &'static str,
    ) -> (u16, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let received = read_full_http_request(&mut sock);
            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).unwrap();
            let _ = sock.flush();
            let _ = sock.shutdown(std::net::Shutdown::Write);
            received
        });
        (port, handle)
    }

    #[test]
    fn delivers_text_before_the_server_sends_the_second_chunk() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let cfg = RuntimeConfig::load(ConfigOverrides {
            base_url: Some(format!("http://{}/v1", listener.local_addr().unwrap())),
            api_timeout_secs: Some(10),
            ..Default::default()
        })
        .unwrap();
        let provider =
            HttpProvider::with_key(ProviderEndpoint::from_config(&cfg), None).with_streaming(&cfg);
        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let request = read_full_http_request(&mut sock);
            let body: Value =
                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(body["stream"], true);
            assert_eq!(body["stream_options"]["include_usage"], true);
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nConnection: close\r\n\r\n: ping\r\n\r\n").unwrap();
            let first = json!({"choices":[{"index":0,"delta":{"content":"你好"}}]});
            write!(sock, "data: {first}\r\n\r\n").unwrap();
            // 不用 sleep 猜时序：客户端未收到首段时，服务端绝不发送后续内容。
            rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let last =
                json!({"choices":[{"index":0,"delta":{"content":"！"},"finish_reason":"stop"}]});
            write!(sock, "data: {last}\n\ndata: [DONE]\n\n").unwrap();
        });
        let mut parts = Vec::new();
        let result = provider
            .complete_with_events(
                &sample_chat_request(),
                &mut |event| {
                    if let ChatEvent::TextDelta(text) = event {
                        parts.push(text.to_owned());
                        if parts.len() == 1 {
                            tx.send(()).unwrap();
                        }
                    }
                },
                None,
            )
            .unwrap();
        server.join().unwrap();
        assert_eq!(parts, ["你好", "！"]);
        assert_eq!(result.text, "你好！");
    }

    #[test]
    fn infers_provider_presets_and_normalizes_local_model_names() {
        let ollama_cfg = RuntimeConfig::load(ConfigOverrides {
            model: Some("ollama/qwen2.5-coder".to_string()),
            ..Default::default()
        })
        .unwrap();
        let ep = ProviderEndpoint::from_config(&ollama_cfg);
        assert_eq!(ep.kind, ProviderKind::Ollama);
        assert_eq!(ep.wire_model, "qwen2.5-coder");
        assert!(!ep.requires_api_key);
        assert_eq!(ep.base_url, "http://127.0.0.1:11434/v1");

        let claude_cfg = RuntimeConfig::load(ConfigOverrides {
            model: Some("claude-sonnet-4-5".to_string()),
            ..Default::default()
        })
        .unwrap();
        let ep = ProviderEndpoint::from_config(&claude_cfg);
        assert_eq!(ep.kind, ProviderKind::Anthropic);
        assert_eq!(ep.protocol, WireProtocol::AnthropicMessages);
        assert!(ep.requires_api_key);

        let gemini_cfg = RuntimeConfig::load(ConfigOverrides {
            model: Some("gemini-2.5-pro".to_string()),
            ..Default::default()
        })
        .unwrap();
        let ep = ProviderEndpoint::from_config(&gemini_cfg);
        assert_eq!(ep.kind, ProviderKind::Gemini);
        assert_eq!(ep.protocol, WireProtocol::GeminiGenerateContent);
    }

    #[test]
    fn round_trips_openai_anthropic_gemini_wire_protocols_and_rate_limits() {
        // 1. OpenAI tool call + cached token accounting
        let openai_body = r#"{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"shell","arguments":"{\"command\":\"ls\"}"}}]}}],"usage":{"prompt_tokens":1000,"completion_tokens":50,"prompt_tokens_details":{"cached_tokens":200}}}"#;
        let (port, srv) = spawn_single_http_server("200 OK", openai_body);
        let provider = HttpProvider::with_key(
            ProviderEndpoint {
                kind: ProviderKind::OpenAi,
                protocol: WireProtocol::OpenAiChat,
                base_url: format!("http://127.0.0.1:{port}/v1"),
                wire_model: "gpt-4.1".to_string(),
                api_key_env: None,
                requires_api_key: false,
                timeout: Duration::from_secs(5),
            },
            Some("test-key".to_string()),
        );
        let resp = provider.complete(&sample_chat_request()).unwrap();
        assert_eq!(resp.tool_calls.len(), 1);
        assert_eq!(resp.tool_calls[0].name, "shell");
        assert_eq!(resp.usage.input_tokens, 800);
        assert_eq!(resp.usage.cached_input_tokens, 200);
        assert_eq!(resp.usage.output_tokens, 50);
        let req_raw = srv.join().unwrap();
        assert!(req_raw.contains("POST /v1/chat/completions"));
        assert!(
            req_raw.contains("Authorization: Bearer test-key")
                || req_raw.contains("authorization: Bearer test-key")
        );

        // 2. Anthropic tool_use + cache_read_input_tokens
        let anthropic_body = r#"{"content":[{"type":"text","text":"Checking files."},{"type":"tool_use","id":"toolu_1","name":"shell","input":{"command":"dir"}}],"stop_reason":"tool_use","usage":{"input_tokens":400,"cache_read_input_tokens":100,"output_tokens":30}}"#;
        let (port, srv) = spawn_single_http_server("200 OK", anthropic_body);
        let provider = HttpProvider::with_key(
            ProviderEndpoint {
                kind: ProviderKind::Anthropic,
                protocol: WireProtocol::AnthropicMessages,
                base_url: format!("http://127.0.0.1:{port}/v1"),
                wire_model: "claude-sonnet-4-5".to_string(),
                api_key_env: None,
                requires_api_key: false,
                timeout: Duration::from_secs(5),
            },
            Some("sk-ant-test".to_string()),
        );
        let resp = provider.complete(&sample_chat_request()).unwrap();
        assert_eq!(resp.text, "Checking files.");
        assert_eq!(resp.tool_calls[0].id, "toolu_1");
        assert_eq!(resp.usage.input_tokens, 400);
        assert_eq!(resp.usage.cached_input_tokens, 100);
        let req_raw = srv.join().unwrap();
        assert!(req_raw.contains("POST /v1/messages"));

        // 3. Gemini functionCall + usageMetadata
        let gemini_body = r#"{"candidates":[{"finishReason":"STOP","content":{"parts":[{"functionCall":{"name":"shell","args":{"command":"pwd"}}}]}}],"usageMetadata":{"promptTokenCount":300,"cachedContentTokenCount":50,"candidatesTokenCount":20}}"#;
        let (port, srv) = spawn_single_http_server("200 OK", gemini_body);
        let provider = HttpProvider::with_key(
            ProviderEndpoint {
                kind: ProviderKind::Gemini,
                protocol: WireProtocol::GeminiGenerateContent,
                base_url: format!("http://127.0.0.1:{port}/v1beta"),
                wire_model: "gemini-2.5-pro".to_string(),
                api_key_env: None,
                requires_api_key: false,
                timeout: Duration::from_secs(5),
            },
            Some("AIza-test".to_string()),
        );
        let resp = provider.complete(&sample_chat_request()).unwrap();
        assert_eq!(resp.tool_calls[0].name, "shell");
        assert_eq!(resp.usage.input_tokens, 250);
        assert_eq!(resp.usage.cached_input_tokens, 50);
        assert_eq!(resp.usage.output_tokens, 20);
        let req_raw = srv.join().unwrap();
        assert!(req_raw.contains("POST /v1beta/models/gemini-2.5-pro:generateContent"));

        // 4. HTTP 429 限流错误映射
        let (port, srv) = spawn_single_http_server(
            "429 Too Many Requests",
            r#"{"error":{"message":"rate limit exceeded"}}"#,
        );
        let provider = HttpProvider::with_key(
            ProviderEndpoint {
                kind: ProviderKind::OpenAi,
                protocol: WireProtocol::OpenAiChat,
                base_url: format!("http://127.0.0.1:{port}/v1"),
                wire_model: "gpt-4.1".to_string(),
                api_key_env: None,
                requires_api_key: false,
                timeout: Duration::from_secs(5),
            },
            None,
        );
        let err = provider.complete(&sample_chat_request()).unwrap_err();
        assert!(matches!(
            err,
            ProviderError::RateLimited { status: 429, .. }
        ));
        let _ = srv.join();

        // 5. 推理强度默认不透传，显式选择后按模型能力下发；公开推理摘要不泄露原始 CoT
        assert!(supports_reasoning_effort("o4-mini"));
        assert!(supports_reasoning_effort("claude-sonnet-4-5"));
        assert!(supports_reasoning_effort("gemini-2.5-pro"));
        assert!(!supports_reasoning_effort("gpt-4.1"));
        assert!(!supports_reasoning_effort("ollama/qwen2.5-coder"));

        let mut req = sample_chat_request();
        assert!(build_openai_payload("o4-mini", &req)
            .get("reasoning_effort")
            .is_none());
        req.reasoning_effort = ReasoningEffort::High;
        assert_eq!(
            build_openai_payload("o4-mini", &req)["reasoning_effort"],
            "high"
        );
        assert!(build_openai_payload("gpt-4.1", &req)
            .get("reasoning_effort")
            .is_none());

        let raw_only = json!({
            "choices": [{
                "finish_reason": "stop",
                "message": { "content": "answer", "reasoning_content": "private cot" }
            }]
        });
        assert_eq!(
            parse_openai_response(&raw_only).unwrap().reasoning_summary,
            None
        );
        let with_summary = json!({
            "choices": [{
                "finish_reason": "stop",
                "message": { "content": "answer", "reasoning_summary": "Checked workspace." }
            }]
        });
        assert_eq!(
            parse_openai_response(&with_summary)
                .unwrap()
                .reasoning_summary
                .as_deref(),
            Some("Checked workspace.")
        );
    }

    #[test]
    fn blocks_default_key_fallback_on_custom_base_url_and_disables_http_redirects() {
        // 1. 自定义 base_url 未显式指定 api_key_env 时必须 Fail-Closed，严禁回落 OPENAI_API_KEY / ANTHROPIC_API_KEY
        for (provider, url) in [
            (None, "https://proxy.example/v1"),
            (Some(ProviderKind::OpenAi), "https://proxy.example/v1"),
            (Some(ProviderKind::Anthropic), "https://proxy.example/v1"),
            (Some(ProviderKind::Gemini), "https://proxy.example/v1beta"),
            (Some(ProviderKind::OpenRouter), "https://proxy.example/v1"),
            (
                Some(ProviderKind::OpenAiCompatible),
                "http://127.0.0.1:8000/v1",
            ),
        ] {
            let cfg = RuntimeConfig::load(ConfigOverrides {
                provider,
                base_url: Some(url.to_string()),
                ..Default::default()
            })
            .unwrap();
            let ep = ProviderEndpoint::from_config(&cfg);
            assert_eq!(
                ep.api_key_env, None,
                "custom base_url `{url}` must not inherit default env var"
            );
            assert!(matches!(
                ep.resolve_api_key(),
                Err(ProviderError::CustomBaseUrlRequiresApiKeyEnv { .. })
            ));
            assert!(ep.auth_status_summary().contains("--api-key-env"));
        }

        // 显式指定 api_key_env 后允许自定义端点解析指定变量（不回落默认密钥）
        let custom_with_env = RuntimeConfig::load(ConfigOverrides {
            provider: Some(ProviderKind::OpenAi),
            base_url: Some("https://proxy.example/v1".to_string()),
            api_key_env: Some("FREEHAND_BOX_CUSTOM_TEST_KEY".to_string()),
            ..Default::default()
        })
        .unwrap();
        let ep = ProviderEndpoint::from_config(&custom_with_env);
        assert_eq!(
            ep.api_key_env.as_deref(),
            Some("FREEHAND_BOX_CUSTOM_TEST_KEY")
        );
        assert!(matches!(
            ep.resolve_api_key(),
            Err(ProviderError::MissingApiKey { ref env_var, .. }) if env_var == "FREEHAND_BOX_CUSTOM_TEST_KEY"
        ));

        // 2. 官方默认端点（含尾斜杠）保持原有默认环境变量行为
        let default_openai = RuntimeConfig::load(ConfigOverrides {
            provider: Some(ProviderKind::OpenAi),
            base_url: Some("https://api.openai.com/v1/".to_string()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            ProviderEndpoint::from_config(&default_openai)
                .api_key_env
                .as_deref(),
            Some("OPENAI_API_KEY")
        );

        // 本地 Ollama 自定义地址不回落 OLLAMA_API_KEY，且保持无密钥可用
        let local_ollama = RuntimeConfig::load(ConfigOverrides {
            provider: Some(ProviderKind::Ollama),
            base_url: Some("http://127.0.0.1:22434/v1".to_string()),
            ..Default::default()
        })
        .unwrap();
        let ollama_ep = ProviderEndpoint::from_config(&local_ollama);
        assert_eq!(ollama_ep.api_key_env, None);
        assert_eq!(ollama_ep.resolve_api_key(), Ok(None));

        // 3. ureq 客户端必须显式禁用 3xx 自动重定向，绝不向 Location 目标发起二次请求
        let trap = TcpListener::bind("127.0.0.1:0").unwrap();
        let trap_port = trap.local_addr().unwrap().port();
        trap.set_nonblocking(true).unwrap();

        let redirect_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let redirect_port = redirect_listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            let (mut sock, _) = redirect_listener.accept().unwrap();
            let _ = read_full_http_request(&mut sock);
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{trap_port}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).unwrap();
            let _ = sock.flush();
            let _ = sock.shutdown(std::net::Shutdown::Write);
        });

        let provider = HttpProvider::with_key(
            ProviderEndpoint {
                kind: ProviderKind::OpenAi,
                protocol: WireProtocol::OpenAiChat,
                base_url: format!("http://127.0.0.1:{redirect_port}/v1"),
                wire_model: "gpt-4.1".to_string(),
                api_key_env: None,
                requires_api_key: false,
                timeout: Duration::from_secs(5),
            },
            Some("secret-token".to_string()),
        );
        let err = provider.complete(&sample_chat_request()).unwrap_err();
        srv.join().unwrap();
        assert!(matches!(
            err,
            ProviderError::HttpStatus { status: 302, ref detail } if detail.contains("redirect")
        ));
        assert!(
            matches!(trap.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "HTTP client must not follow 3xx redirect to trap server"
        );
    }

    #[test]
    fn streams_anthropic_messages_before_second_delta() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let cfg = RuntimeConfig::load(ConfigOverrides {
            provider: Some(ProviderKind::Anthropic),
            base_url: Some(format!("http://{}/v1", listener.local_addr().unwrap())),
            api_key_env: Some("FREEHAND_BOX_UNUSED_KEY".to_string()),
            api_timeout_secs: Some(10),
            ..Default::default()
        })
        .unwrap();
        let provider =
            HttpProvider::with_key(ProviderEndpoint::from_config(&cfg), Some("k".to_string()))
                .with_streaming(&cfg);
        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let request = read_full_http_request(&mut sock);
            let body: Value =
                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
            assert_eq!(body["stream"], true);
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            sock.write_all(
                b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":5,\"output_tokens\":0}}}\n\n\
event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n\
event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello \"}}\n\n",
            )
            .unwrap();
            sock.flush().unwrap();
            rx.recv_timeout(Duration::from_secs(5)).unwrap();
            sock.write_all(
                b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"world\"}}\n\n\
event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n\
event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
            )
            .unwrap();
            sock.flush().unwrap();
        });
        let mut parts = Vec::new();
        let resp = provider
            .complete_with_events(
                &sample_chat_request(),
                &mut |ev| {
                    if let ChatEvent::TextDelta(t) = ev {
                        parts.push(t.to_owned());
                        if parts.len() == 1 {
                            tx.send(()).unwrap();
                        }
                    }
                },
                None,
            )
            .unwrap();
        server.join().unwrap();
        assert_eq!(parts, ["Hello ", "world"]);
        assert_eq!(resp.text, "Hello world");
    }
}
