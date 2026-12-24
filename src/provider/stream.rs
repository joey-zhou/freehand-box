//! 模型 SSE 流式解析（Chat Completions 与 Anthropic Messages）：正文可立即显示，工具须等整个响应校验通过后才能执行。
use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, BufReader, Read};
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{json, Value};

use super::{ChatEvent, ProviderError};

pub(super) struct Options {
    pub require_usage: bool,
}

impl Options {
    // 有硬预算时不能把缺失的用量当作免费请求，再继续执行工具。
    pub fn check_usage(&self, usage: &Value) -> Result<(), ProviderError> {
        if self.require_usage
            && (!usage["prompt_tokens"].is_u64() || !usage["completion_tokens"].is_u64())
        {
            return Err(ProviderError::MalformedResponse(
                "streaming with --max-cost requires token usage".into(),
            ));
        }
        Ok(())
    }

    pub fn check_anthropic_usage(&self, usage: &Value) -> Result<(), ProviderError> {
        if self.require_usage
            && (!usage["input_tokens"].is_u64() || !usage["output_tokens"].is_u64())
        {
            return Err(ProviderError::MalformedResponse(
                "streaming with --max-cost requires token usage".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Format {
    OpenAiChat,
    AnthropicMessages,
}

pub(super) struct Sink<'a> {
    pub emit: &'a mut dyn FnMut(ChatEvent<'_>),
    pub cancel: Option<&'a AtomicBool>,
}

fn invalid() -> ProviderError {
    ProviderError::MalformedResponse("invalid or incomplete Chat Completions stream".into())
}

#[derive(Default)]
struct PendingCall {
    id: String,
    name: String,
    arguments: String,
}

impl PendingCall {
    fn append(&mut self, part: &Value) -> Result<(), ProviderError> {
        if !part["type"].is_null() && part["type"] != "function" {
            return Err(invalid());
        }
        let function = &part["function"];
        if !function.is_null() && !function.is_object() {
            return Err(invalid());
        }
        for (field, dest) in [
            (&part["id"], &mut self.id),
            (&function["name"], &mut self.name),
            (&function["arguments"], &mut self.arguments),
        ] {
            if !field.is_null() {
                dest.push_str(field.as_str().ok_or_else(invalid)?);
            }
        }
        Ok(())
    }
}

pub(super) fn read(input: impl Read, sink: Sink<'_>) -> Result<Value, ProviderError> {
    let mut text = String::new();
    let mut summary = String::new();
    let mut tools = BTreeMap::<u64, PendingCall>::new();
    let mut finish = None;
    let mut usage = Value::Null;
    let mut data = String::new();
    // 为整个响应设置上限，包括没有换行的情况。EOF 不能替代 [DONE]，但允许 `[DONE]\n` 紧接 EOF。
    let mut lines = BufReader::new(input.take(16 * 1024 * 1024)).lines();
    loop {
        if sink.cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(ProviderError::Transport("stream cancelled".into()));
        }
        let line = match lines.next() {
            Some(res) => res.map_err(|_| invalid())?,
            None => {
                if data.trim() == "[DONE]" {
                    break;
                }
                return Err(invalid());
            }
        };
        if sink.cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(ProviderError::Transport("stream cancelled".into()));
        }
        if let Some(value) = line.strip_prefix("data:") {
            data.push_str(value.strip_prefix(' ').unwrap_or(value));
            data.push('\n');
        }
        if !line.is_empty() || data.is_empty() {
            continue;
        }
        if data.trim() == "[DONE]" {
            break;
        }
        let frame: Value = serde_json::from_str(&data).map_err(|_| invalid())?;
        data.clear();
        if !frame["error"].is_null() {
            return Err(invalid());
        }
        if frame["usage"].is_object() {
            usage = frame["usage"].clone();
        }
        let choices = frame["choices"].as_array().ok_or_else(invalid)?;
        // include_usage 的最后一帧没有 choice。
        let Some(choice) = choices.first() else {
            continue;
        };
        if choices.len() != 1 || choice["index"] != 0 || finish.is_some() {
            return Err(invalid());
        }
        let delta = &choice["delta"];
        if !delta.is_object() || !delta["function_call"].is_null() {
            return Err(invalid());
        }
        // 仅转发服务商显式提供的公开推理摘要，不转发原始推理或加密字段。
        if !delta["reasoning_summary"].is_null() {
            let part = delta["reasoning_summary"].as_str().ok_or_else(invalid)?;
            if !part.is_empty() {
                summary.push_str(part);
                (sink.emit)(ChatEvent::ThoughtSummaryDelta(part));
            }
        }
        if !delta["content"].is_null() {
            let part = delta["content"].as_str().ok_or_else(invalid)?;
            if !part.is_empty() {
                text.push_str(part);
                (sink.emit)(ChatEvent::TextDelta(part));
            }
        }
        if !delta["tool_calls"].is_null() {
            for item in delta["tool_calls"].as_array().ok_or_else(invalid)? {
                let index = item["index"]
                    .as_u64()
                    .filter(|i| *i < 128)
                    .ok_or_else(invalid)?;
                tools.entry(index).or_default().append(item)?;
            }
        }
        if !choice["finish_reason"].is_null() {
            let r = choice["finish_reason"].as_str().ok_or_else(invalid)?;
            if !r.is_empty() {
                finish = Some(r.to_owned());
            }
        }
    }

    let reason = finish.ok_or_else(invalid)?;
    match reason.as_str() {
        "stop" | "length" | "content_filter" if tools.is_empty() => {}
        "tool_calls" if !tools.is_empty() => {}
        _ => return Err(invalid()),
    }
    let mut calls = Vec::new();
    let mut ids = HashSet::new();
    for (index, call) in tools {
        if index != calls.len() as u64
            || call.id.is_empty()
            || !ids.insert(call.id.clone())
            || call.name.is_empty()
            || !serde_json::from_str::<Value>(&call.arguments).is_ok_and(|v| v.is_object())
        {
            return Err(invalid());
        }
        calls.push(json!({"id":call.id,"type":"function",
            "function":{"name":call.name,"arguments":call.arguments}}));
    }
    // 复用非流式解析路径，避免工具和缓存 token 两套计费逻辑。
    let mut message = json!({"content": text, "tool_calls": calls});
    if !summary.is_empty() {
        message["reasoning_summary"] = json!(summary);
    }
    Ok(json!({"choices":[{"finish_reason":reason,"message":message}],"usage":usage}))
}

fn invalid_anthropic() -> ProviderError {
    ProviderError::MalformedResponse("invalid or incomplete Anthropic Messages stream".into())
}

enum AnthropicBlock {
    Text(String),
    Summary(String),
    ToolUse {
        id: String,
        name: String,
        partial_json: String,
        initial_input: Value,
    },
    Ignored,
}

/// 解析 Anthropic Messages SSE，忽略原始 thinking/signature 字段，仅转发公开正文与摘要。
pub(super) fn read_anthropic(input: impl Read, sink: Sink<'_>) -> Result<Value, ProviderError> {
    let mut blocks = BTreeMap::<u64, AnthropicBlock>::new();
    let mut usage = serde_json::Map::new();
    let mut stop_reason: Option<String> = None;
    let mut stopped = false;
    let mut event_name = String::new();
    let mut data = String::new();
    let mut lines = BufReader::new(input.take(16 * 1024 * 1024)).lines();

    loop {
        if sink.cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(ProviderError::Transport("stream cancelled".into()));
        }
        let line = match lines.next() {
            Some(res) => res.map_err(|_| invalid_anthropic())?,
            None => {
                if stopped || event_name == "message_stop" {
                    break;
                }
                if !data.is_empty() {
                    let frame: Value =
                        serde_json::from_str(&data).map_err(|_| invalid_anthropic())?;
                    if frame["type"].as_str() == Some("message_stop") {
                        break;
                    }
                }
                return Err(invalid_anthropic());
            }
        };
        if sink.cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(ProviderError::Transport("stream cancelled".into()));
        }
        if let Some(ev) = line.strip_prefix("event:") {
            event_name = ev.trim().to_owned();
            continue;
        }
        if let Some(value) = line.strip_prefix("data:") {
            data.push_str(value.strip_prefix(' ').unwrap_or(value));
            data.push('\n');
            continue;
        }
        if !line.is_empty() || data.is_empty() {
            continue;
        }

        let frame: Value = serde_json::from_str(&data).map_err(|_| invalid_anthropic())?;
        let ev_type = if event_name.is_empty() {
            frame["type"].as_str().unwrap_or_default().to_owned()
        } else {
            std::mem::take(&mut event_name)
        };
        data.clear();

        match ev_type.as_str() {
            "ping" => {}
            "error" => return Err(invalid_anthropic()),
            "message_start" => {
                if let Some(u) = frame["message"]["usage"].as_object() {
                    for (k, v) in u {
                        usage.insert(k.clone(), v.clone());
                    }
                }
            }
            "content_block_start" => {
                let index = frame["index"]
                    .as_u64()
                    .filter(|i| *i < 128)
                    .ok_or_else(invalid_anthropic)?;
                let cb = &frame["content_block"];
                let block = match cb["type"].as_str() {
                    Some("text") => {
                        let initial = cb["text"].as_str().unwrap_or_default();
                        if !initial.is_empty() {
                            (sink.emit)(ChatEvent::TextDelta(initial));
                        }
                        AnthropicBlock::Text(initial.to_owned())
                    }
                    Some("thinking_summary") => {
                        let initial = cb["summary"]
                            .as_str()
                            .or_else(|| cb["text"].as_str())
                            .unwrap_or_default();
                        if !initial.is_empty() {
                            (sink.emit)(ChatEvent::ThoughtSummaryDelta(initial));
                        }
                        AnthropicBlock::Summary(initial.to_owned())
                    }
                    Some("tool_use") => {
                        let id = cb["id"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .ok_or_else(invalid_anthropic)?
                            .to_owned();
                        let name = cb["name"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .ok_or_else(invalid_anthropic)?
                            .to_owned();
                        let initial_input = if cb["input"].is_object() {
                            cb["input"].clone()
                        } else {
                            json!({})
                        };
                        AnthropicBlock::ToolUse {
                            id,
                            name,
                            partial_json: String::new(),
                            initial_input,
                        }
                    }
                    Some(_) => AnthropicBlock::Ignored,
                    None => return Err(invalid_anthropic()),
                };
                if blocks.insert(index, block).is_some() {
                    return Err(invalid_anthropic());
                }
            }
            "content_block_delta" => {
                let index = frame["index"]
                    .as_u64()
                    .filter(|i| *i < 128)
                    .ok_or_else(invalid_anthropic)?;
                let delta = &frame["delta"];
                let block = blocks.get_mut(&index).ok_or_else(invalid_anthropic)?;
                match (block, delta["type"].as_str()) {
                    (AnthropicBlock::Text(buf), Some("text_delta")) => {
                        let part = delta["text"].as_str().ok_or_else(invalid_anthropic)?;
                        if !part.is_empty() {
                            buf.push_str(part);
                            (sink.emit)(ChatEvent::TextDelta(part));
                        }
                    }
                    (AnthropicBlock::Summary(buf), Some("thinking_summary_delta")) => {
                        let part = delta["summary"]
                            .as_str()
                            .or_else(|| delta["text"].as_str())
                            .ok_or_else(invalid_anthropic)?;
                        if !part.is_empty() {
                            buf.push_str(part);
                            (sink.emit)(ChatEvent::ThoughtSummaryDelta(part));
                        }
                    }
                    (AnthropicBlock::ToolUse { partial_json, .. }, Some("input_json_delta")) => {
                        let part = delta["partial_json"]
                            .as_str()
                            .ok_or_else(invalid_anthropic)?;
                        partial_json.push_str(part);
                    }
                    (AnthropicBlock::Ignored, _) => {}
                    _ => return Err(invalid_anthropic()),
                }
            }
            "content_block_stop" => {}
            "message_delta" => {
                if let Some(reason) = frame["delta"]["stop_reason"].as_str() {
                    if !reason.is_empty() {
                        stop_reason = Some(reason.to_owned());
                    }
                }
                if let Some(u) = frame["usage"].as_object() {
                    for (k, v) in u {
                        usage.insert(k.clone(), v.clone());
                    }
                }
            }
            "message_stop" => {
                stopped = true;
                break;
            }
            _ => {}
        }
    }

    if !stopped {
        return Err(invalid_anthropic());
    }
    let reason = stop_reason.ok_or_else(invalid_anthropic)?;
    let mut content = Vec::new();
    let mut ids = HashSet::new();
    for (_, block) in blocks {
        match block {
            AnthropicBlock::Text(text) => content.push(json!({"type": "text", "text": text})),
            AnthropicBlock::Summary(summary) => {
                content.push(json!({"type": "thinking_summary", "summary": summary}))
            }
            AnthropicBlock::ToolUse {
                id,
                name,
                partial_json,
                initial_input,
            } => {
                if !ids.insert(id.clone()) {
                    return Err(invalid_anthropic());
                }
                let input = if partial_json.trim().is_empty() {
                    initial_input
                } else {
                    serde_json::from_str::<Value>(&partial_json)
                        .ok()
                        .filter(Value::is_object)
                        .ok_or_else(invalid_anthropic)?
                };
                content.push(json!({"type": "tool_use", "id": id, "name": name, "input": input}));
            }
            AnthropicBlock::Ignored => {}
        }
    }

    Ok(json!({
        "content": content,
        "stop_reason": reason,
        "usage": Value::Object(usage),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(data: &str) -> Result<Value, ProviderError> {
        read(
            data.as_bytes(),
            Sink {
                emit: &mut |_| {},
                cancel: None,
            },
        )
    }

    const TOOL: &str = concat!(
        r#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"a","type":"function","function":{"name":"sh","arguments":"{\"command\":"}}]}}]}"#,
        "\n\n",
        r#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"ell","arguments":"\"echo ok\"}"}}]},"finish_reason":"tool_calls"}]}"#,
        "\n\n"
    );

    #[test]
    fn assembles_tool_arguments_and_counts_final_usage_once() {
        let data = format!(
            "{TOOL}{}\n\ndata: [DONE]\n\n",
            r#"data: {"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":4,"prompt_tokens_details":{"cached_tokens":3}}}"#
        );
        let response = crate::provider::parse_openai_response(&parse(&data).unwrap()).unwrap();
        assert_eq!(response.tool_calls.len(), 1);
        let call = &response.tool_calls[0];
        assert_eq!(call.name, "shell");
        assert_eq!(call.arguments_json, r#"{"command":"echo ok"}"#);
        assert_eq!(response.usage.input_tokens, 8);
        assert_eq!(response.usage.cached_input_tokens, 3);
        assert_eq!(response.usage.output_tokens, 4);

        // 兼容 `data: [DONE]\n` 紧接 EOF、空串中间 finish_reason 及公开 reasoning_summary
        let eof_stream = concat!(
            r#"data: {"choices":[{"index":0,"delta":{"reasoning_summary":"Plan step.","reasoning_content":"raw hidden","content":"ok"},"finish_reason":""}]}"#,
            "\n\n",
            r#"data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#,
            "\n\n",
            "data: [DONE]\n"
        );
        let parsed_eof =
            crate::provider::parse_openai_response(&parse(eof_stream).unwrap()).unwrap();
        assert_eq!(parsed_eof.text, "ok");
        assert_eq!(parsed_eof.reasoning_summary.as_deref(), Some("Plan step."));
    }

    #[test]
    fn rejects_truncated_or_invalid_tool_streams() {
        assert!(parse(TOOL).is_err()); // 已收到 finish_reason，但没有 [DONE]
        let full = format!("{TOOL}data: [DONE]\n\n");
        assert!(parse(&full.replace("tool_calls\"}]", "length\"}]")).is_err());
        assert!(parse(&full.replace("ok\\\"}", "ok\\\"")).is_err());
        assert!(
            parse(&full.replace("data: [DONE]", "data: {\"error\":{}}\n\ndata: [DONE]")).is_err()
        );
        assert!(parse("data: [DONE]\n\n").is_err());
    }

    #[test]
    fn budget_requires_usage_even_when_the_endpoint_ignores_stream_options() {
        let capped = Options {
            require_usage: true,
        };
        assert!(capped.check_usage(&Value::Null).is_err());
        assert!(capped.check_usage(&json!({"prompt_tokens":1})).is_err());
        assert!(capped
            .check_usage(&json!({"prompt_tokens":1,"completion_tokens":0}))
            .is_ok());
        assert!(capped.check_anthropic_usage(&Value::Null).is_err());
        assert!(capped
            .check_anthropic_usage(&json!({"input_tokens":5}))
            .is_err());
        assert!(capped
            .check_anthropic_usage(&json!({"input_tokens":5,"output_tokens":2}))
            .is_ok());
    }

    #[test]
    fn parses_anthropic_sse_with_tools_public_summary_and_rejects_truncation() {
        let sse = concat!(
            "event: message_start\n",
            r#"data: {"type":"message_start","message":{"usage":{"input_tokens":12,"cache_read_input_tokens":4,"output_tokens":0}}}"#,
            "\n\n",
            "event: content_block_start\n",
            r#"data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"secret"}}"#,
            "\n\n",
            "event: content_block_delta\n",
            r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"hidden"}}"#,
            "\n\n",
            "event: content_block_start\n",
            r#"data: {"type":"content_block_start","index":1,"content_block":{"type":"thinking_summary","summary":""}}"#,
            "\n\n",
            "event: content_block_delta\n",
            r#"data: {"type":"content_block_delta","index":1,"delta":{"type":"thinking_summary_delta","summary":"Plan."}}"#,
            "\n\n",
            "event: content_block_start\n",
            r#"data: {"type":"content_block_start","index":2,"content_block":{"type":"text","text":""}}"#,
            "\n\n",
            "event: content_block_delta\n",
            r#"data: {"type":"content_block_delta","index":2,"delta":{"type":"text_delta","text":"Hi "}}"#,
            "\n\n",
            "event: content_block_delta\n",
            r#"data: {"type":"content_block_delta","index":2,"delta":{"type":"text_delta","text":"there"}}"#,
            "\n\n",
            "event: content_block_start\n",
            r#"data: {"type":"content_block_start","index":3,"content_block":{"type":"tool_use","id":"toolu_1","name":"shell","input":{}}}"#,
            "\n\n",
            "event: content_block_delta\n",
            r#"data: {"type":"content_block_delta","index":3,"delta":{"type":"input_json_delta","partial_json":"{\"command\":\"pwd\"}"}}"#,
            "\n\n",
            "event: message_delta\n",
            r#"data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":9}}"#,
            "\n\n",
            "event: message_stop\n",
            r#"data: {"type":"message_stop"}"#,
            "\n\n"
        );
        let mut texts = Vec::new();
        let mut summaries = Vec::new();
        let raw = read_anthropic(
            sse.as_bytes(),
            Sink {
                emit: &mut |ev| match ev {
                    ChatEvent::TextDelta(t) => texts.push(t.to_owned()),
                    ChatEvent::ThoughtSummaryDelta(s) => summaries.push(s.to_owned()),
                },
                cancel: None,
            },
        )
        .unwrap();
        let resp = crate::provider::parse_anthropic_response(&raw).unwrap();
        assert_eq!(texts, ["Hi ", "there"]);
        assert_eq!(summaries, ["Plan."]);
        assert_eq!(resp.text, "Hi there");
        assert_eq!(resp.reasoning_summary.as_deref(), Some("Plan."));
        assert_eq!(resp.tool_calls[0].id, "toolu_1");
        assert_eq!(resp.tool_calls[0].arguments_json, r#"{"command":"pwd"}"#);
        assert_eq!(resp.usage.input_tokens, 12);
        assert_eq!(resp.usage.cached_input_tokens, 4);
        assert_eq!(resp.usage.output_tokens, 9);

        // 缺少 message_stop 必须报错
        let truncated = sse.split("event: message_stop").next().unwrap();
        assert!(read_anthropic(
            truncated.as_bytes(),
            Sink {
                emit: &mut |_| {},
                cancel: None,
            },
        )
        .is_err());

        // 已触发取消信号必须中止流读取
        let cancel = AtomicBool::new(true);
        let cancelled = read(
            b"data: [DONE]\n\n".as_slice(),
            Sink {
                emit: &mut |_| {},
                cancel: Some(&cancel),
            },
        );
        assert!(matches!(cancelled, Err(ProviderError::Transport(_))));
    }
}
