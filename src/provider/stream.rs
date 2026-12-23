//! Chat Completions SSE：正文可立即显示，工具须等整个响应校验通过后才能执行。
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
    }
}
