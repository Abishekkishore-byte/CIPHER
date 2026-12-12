//! The OpenAI chat-completions wire format, which several providers speak.
//!
//! One adapter serves OpenAI, DeepSeek, Together, Groq, vLLM and anything else that
//! implements `/v1/chat/completions` — only the base URL and the key differ. That is worth
//! noticing: "support more models" is mostly a configuration problem, not an engineering one,
//! and the harness should not pretend otherwise by growing a class per vendor.
//!
//! The one real trap in this format: **tool arguments arrive as a JSON string, not an
//! object.** A model that emits slightly malformed JSON there produces a parse failure rather
//! than a call, and treating that as a crash would end a run over a recoverable mistake.

use cipher_core::model::{Message, ModelError, ModelProvider, ModelRequest, ModelResponse};
use cipher_core::tool::ToolCall;
use serde_json::{json, Value};

pub struct OpenAiCompatible {
    base: String,
    model: String,
    key: String,
    provider: String,
    local: bool,
}

impl OpenAiCompatible {
    pub fn new(base: String, model: String, key: String) -> Self {
        Self { base, model, key, provider: "openai-compatible".into(), local: false }
    }

    /// The preset this endpoint came from, for the name shown in receipts and the console.
    pub fn provider(mut self, provider: &str) -> Self {
        self.provider = provider.to_string();
        self
    }

    /// Whether this endpoint runs on this machine. Only a local preset on a loopback address
    /// is; the caller decides, from [`crate::Choice`].
    pub fn local(mut self, local: bool) -> Self {
        self.local = local;
        self
    }
}

/// Google's documented stand-in for a signature it did not issue (history from another model).
const SKIP_SIGNATURE: &str = "skip_thought_signature_validator";

fn wire_messages(request: &ModelRequest, provider: &str) -> Vec<Value> {
    wire_messages_with(request, provider, false)
}

/// `force`: Google refused a signature anyway (stale, from another model, lost on the way), so
/// every call is sent with its documented placeholder instead of whatever it carried.
fn wire_messages_with(request: &ModelRequest, provider: &str, force: bool) -> Vec<Value> {
    let mut out = vec![json!({"role": "system", "content": request.system})];
    for message in &request.messages {
        out.push(match message {
            Message::User { content } => json!({"role": "user", "content": content}),
            Message::Assistant { content, calls } => {
                let mut m = json!({"role": "assistant", "content": content});
                if !calls.is_empty() {
                    m["tool_calls"] = Value::Array(
                        calls
                            .iter()
                            .enumerate()
                            .map(|(i, c)| {
                                let mut item = json!({
                                    "id": c.id.clone().unwrap_or_else(|| format!("call_{i}")),
                                    "type": "function",
                                    "function": {
                                        "name": c.tool,
                                        // Back out to a string, the way this format wants it.
                                        "arguments": c.arguments.to_string(),
                                    }
                                });
                                let own = c.provider_data.as_ref().filter(|d| d["provider"] == provider && !force);
                                if let Some(extra) = own.and_then(|d| d.get("extra_content")) {
                                    item["extra_content"] = extra.clone();
                                } else if provider == "gemini" {
                                    // Any call without its own signature gets Google's placeholder:
                                    // history from another model, or one whose signature was lost.
                                    let _ = i;
                                    item["extra_content"] = json!({"google": {"thought_signature": SKIP_SIGNATURE}});
                                }
                                item
                            })
                            .collect(),
                    );
                }
                m
            }
            Message::Tool { id, content, .. } => {
                json!({"role": "tool", "tool_call_id": id, "content": content})
            }
        });
    }
    out
}

impl ModelProvider for OpenAiCompatible {
    fn name(&self) -> String {
        format!("{}/{}", self.provider, self.model)
    }

    fn is_local(&self) -> bool {
        self.local
    }

    fn complete(&self, request: &ModelRequest) -> Result<ModelResponse, ModelError> {
        let mut body = json!({
            "model": self.model,
            "messages": wire_messages(request, &self.provider),
            "temperature": request.temperature,
        });
        if !request.tools.is_empty() {
            body["tools"] = Value::Array(
                request
                    .tools
                    .iter()
                    .map(|t| {
                        json!({
                            "type": "function",
                            "function": {
                                "name": t.name,
                                "description": t.description,
                                "parameters": t.parameters,
                            }
                        })
                    })
                    .collect(),
            );
        }

        let url = format!("{}/chat/completions", self.base.trim_end_matches('/'));
        // A local server needs no key; sending an empty bearer token confuses some of them.
        let auth = format!("Bearer {}", self.key);
        let mut headers: Vec<(&str, &str)> = Vec::new();
        if !self.key.is_empty() {
            headers.push(("authorization", &auth));
        }
        // OpenRouter attributes requests to the app that sends them; it is the app's name, not
        // anything about the owner or the project.
        if self.provider == "openrouter" {
            headers.push(("x-title", "CIPHER"));
        }
        let response = match crate::http::post(&url, &headers, &body, 300) {
            // Google refused a tool call's signature: send the history once more with its
            // documented placeholder on every call, rather than end the owner's turn on it.
            Err(ModelError::Protocol(e)) if self.provider == "gemini" && e.contains("thought_signature") => {
                body["messages"] = Value::Array(wire_messages_with(request, &self.provider, true));
                crate::http::post(&url, &headers, &body, 300)?
            }
            other => other?,
        };
        let mut reply = parse(&response)?;
        for call in &mut reply.calls {
            if let Some(data) = call.provider_data.as_mut() {
                data["provider"] = json!(self.provider);
            }
        }
        Ok(reply)
    }
}

fn parse(response: &Value) -> Result<ModelResponse, ModelError> {
    let message = response
        .pointer("/choices/0/message")
        .ok_or_else(|| ModelError::Protocol("no choices in the reply".into()))?;

    let text = message.get("content").and_then(Value::as_str).unwrap_or("").to_string();
    let mut calls = Vec::new();
    if let Some(items) = message.get("tool_calls").and_then(Value::as_array) {
        for item in items {
            let Some(function) = item.get("function") else { continue };
            let Some(name) = function.get("name").and_then(Value::as_str) else { continue };
            let raw = function.get("arguments").and_then(Value::as_str).unwrap_or("{}");
            // A model that emits not-quite-JSON here should get a chance to correct itself,
            // so the whole response is not failed over one bad call.
            let arguments = crate::lenient_json(raw).unwrap_or_else(|| {
                json!({"_unparsed_arguments": raw})
            });
            let mut call = ToolCall::new(name, arguments);
            call.provider_data = item.get("extra_content").map(|extra| json!({"extra_content": extra}));
            if let Some(id) = item.get("id").and_then(Value::as_str) {
                call = call.with_id(id);
            }
            calls.push(call);
        }
    }
    Ok(ModelResponse { text, calls })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cipher_core::policy::Target;

    #[test]
    fn a_plain_reply_is_read() {
        let response = json!({"choices": [{"message": {"content": "All done."}}]});
        assert_eq!(parse(&response).unwrap().text, "All done.");
    }

    #[test]
    fn tool_arguments_arrive_as_a_string_and_are_parsed_into_an_object() {
        let response = json!({"choices": [{"message": {
            "content": null,
            "tool_calls": [{
                "id": "call_abc",
                "type": "function",
                "function": {"name": "read_file", "arguments": "{\"path\": \"src/a.rs\"}"}
            }]
        }}]});
        let parsed = parse(&response).unwrap();
        assert_eq!(parsed.calls[0].arguments["path"], "src/a.rs");
        assert_eq!(parsed.calls[0].id.as_deref(), Some("call_abc"));
    }

    #[test]
    fn malformed_arguments_are_preserved_rather_than_failing_the_reply() {
        let response = json!({"choices": [{"message": {
            "tool_calls": [{
                "id": "c1",
                "function": {"name": "read_file", "arguments": "{path: broken"}
            }]
        }}]});
        let parsed = parse(&response).unwrap();
        assert_eq!(parsed.calls.len(), 1, "the model should get a chance to correct itself");
        assert!(parsed.calls[0].arguments.get("_unparsed_arguments").is_some());
    }

    #[test]
    fn an_empty_reply_is_a_protocol_error() {
        assert!(parse(&json!({"choices": []})).is_err());
    }

    #[test]
    fn a_tool_result_is_matched_by_the_call_id_this_format_requires() {
        let mut request = ModelRequest::new("s", Target::RemoteModel);
        request.push(Message::Tool {
            id: "call_abc".into(),
            tool: "read_file".into(),
            content: "text".into(),
        });
        let wire = wire_messages(&request, "openai");
        assert_eq!(wire[1]["tool_call_id"], "call_abc");
    }

    #[test]
    fn assistant_tool_calls_are_serialized_back_as_strings() {
        let mut request = ModelRequest::new("s", Target::RemoteModel);
        request.push(Message::Assistant {
            content: String::new(),
            calls: vec![ToolCall::new("read_file", json!({"path": "a"}))],
        });
        let wire = wire_messages(&request, "openai");
        let arguments = wire[1]["tool_calls"][0]["function"]["arguments"].as_str().unwrap();
        assert_eq!(serde_json::from_str::<Value>(arguments).unwrap()["path"], "a");
    }

    #[test]
    fn a_thought_signature_goes_back_to_the_provider_that_issued_it_and_no_other() {
        let response = json!({"choices": [{"message": {"tool_calls": [{
            "id": "c1", "type": "function", "extra_content": {"google": {"thought_signature": "SIG123"}},
            "function": {"name": "read_file", "arguments": "{}"}
        }]}}]});
        let mut call = parse(&response).unwrap().calls.remove(0);
        call.provider_data.as_mut().unwrap()["provider"] = json!("gemini");
        let mut request = ModelRequest::new("s", Target::RemoteModel);
        request.push(Message::Assistant { content: String::new(), calls: vec![call] });
        let back = wire_messages(&request, "gemini");
        assert_eq!(back[1]["tool_calls"][0]["extra_content"]["google"]["thought_signature"], "SIG123");
        assert!(wire_messages(&request, "openai")[1]["tool_calls"][0].get("extra_content").is_none());
    }

    #[test]
    fn every_unsigned_call_and_every_call_when_forced_gets_the_placeholder_on_gemini() {
        let mut request = ModelRequest::new("s", Target::RemoteModel);
        let mut signed = ToolCall::new("read_file", json!({"path": "a"}));
        signed.provider_data = Some(json!({"provider": "gemini", "extra_content": {"google": {"thought_signature": "OLD"}}}));
        request.push(Message::Assistant {
            content: String::new(),
            calls: vec![signed, ToolCall::new("list_directory", json!({"path": "."}))],
        });
        let normal = wire_messages(&request, "gemini");
        assert_eq!(normal[1]["tool_calls"][0]["extra_content"]["google"]["thought_signature"], "OLD");
        assert_eq!(normal[1]["tool_calls"][1]["extra_content"]["google"]["thought_signature"], SKIP_SIGNATURE);
        let forced = wire_messages_with(&request, "gemini", true);
        assert_eq!(forced[1]["tool_calls"][0]["extra_content"]["google"]["thought_signature"], SKIP_SIGNATURE);
    }

    #[test]
    fn history_from_another_model_gets_googles_skip_marker_only_on_gemini() {
        let mut request = ModelRequest::new("s", Target::RemoteModel);
        request.push(Message::Assistant {
            content: String::new(),
            calls: vec![ToolCall::new("read_file", json!({"path": "a"}))],
        });
        assert_eq!(wire_messages(&request, "gemini")[1]["tool_calls"][0]["extra_content"]["google"]["thought_signature"], SKIP_SIGNATURE);
        assert!(wire_messages(&request, "groq")[1]["tool_calls"][0].get("extra_content").is_none());
    }

    #[test]
    fn a_remote_provider_is_never_declared_local() {
        let provider = OpenAiCompatible::new("https://x/v1".into(), "m".into(), "k".into());
        assert!(!provider.is_local());
    }
}
