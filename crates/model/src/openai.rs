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
/// replayed Gemini calls get the documented placeholder during the recovery request.
fn wire_messages_with(request: &ModelRequest, provider: &str, force: bool) -> Vec<Value> {
    let mut out = vec![json!({"role": "system", "content": request.system})];
    for message in &request.messages {
        out.push(match message {
            Message::User { content, images, .. } if !images.is_empty() => {
                let mut parts: Vec<Value> = vec![json!({"type": "text", "text": content})];
                parts.extend(images.iter().map(|i| json!({"type": "image_url", "image_url": {"url": i.data_url()}})));
                json!({"role": "user", "content": parts})
            }
            Message::User { content, .. } => json!({"role": "user", "content": content}),
            Message::Assistant { content, calls } => {
                let mut m = json!({"role": "assistant", "content": content});
                if !calls.is_empty() {
                    // Google signs the first call in a parallel tool-call message; sibling
                    // calls are intentionally unsigned. A fallback signature belongs only on
                    // the first call when the whole message has no signature at all.
                    let has_google_signature = calls.iter().any(|call| {
                        call.provider_data.as_ref().is_some_and(|data| {
                            data["provider"] == provider
                                && data.pointer("/extra_content/google/thought_signature").is_some()
                        })
                    });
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
                                let own = c.provider_data.as_ref().filter(|d| d["provider"] == provider);
                                if !force {
                                    if let Some(extra) = own.and_then(|d| d.get("extra_content")) {
                                        item["extra_content"] = extra.clone();
                                    } else if provider == "gemini" && i == 0 && !has_google_signature {
                                        // This assistant tool-call message has no Google signature
                                        // (for example, it came from another model's history).
                                        item["extra_content"] = json!({"google": {"thought_signature": SKIP_SIGNATURE}});
                                    }
                                } else if provider == "gemini" {
                                    // Google refused the preserved history. On the recovery
                                    // request, mark every replayed function call with the
                                    // documented escape hatch. This also handles compatibility
                                    // responses that omitted a signature on a later call.
                                    item["extra_content"] = json!({"google": {"thought_signature": SKIP_SIGNATURE}});
                                }
                                item
                            })
                            .collect(),
                    );
                }
                m
            }
            Message::Tool { id, tool, content } => {
                // Google uses the function name as well as the call id when rebuilding the
                // functionCall/functionResponse parts. `name` is optional in generic OpenAI
                // Chat Completions, but required by Gemini's compatibility translation.
                json!({"role": "tool", "tool_call_id": id, "name": tool, "content": content})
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
            Err(ModelError::Protocol(e))
                if self.provider == "gemini" && has_thought_signature_error(&e) =>
            {
                body["messages"] = Value::Array(wire_messages_with(request, &self.provider, true));
                crate::http::post(&url, &headers, &body, 300)?
            }
            other => other?,
        };
        parse(&response, &self.provider)
    }
}

fn has_thought_signature_error(error: &str) -> bool {
    let normalized: String = error
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect();
    normalized.contains("thoughtsignature")
}

fn parse(response: &Value, provider: &str) -> Result<ModelResponse, ModelError> {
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
            call.provider_data = item
                .get("extra_content")
                .map(|extra| json!({"provider": provider, "extra_content": extra}));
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

    fn with_picture() -> ModelRequest {
        let mut r = ModelRequest::new("s", Target::RemoteModel);
        r.messages.push(Message::User {
            content: "what is this?".into(),
            images: vec![cipher_core::model::Image { name: "a.png".into(), mime: "image/png".into(), data: "AAAA".into() }],
            files: Vec::new(),
        });
        r
    }

    #[test]
    fn a_picture_is_sent_as_an_image_url_part() {
        let wire = wire_messages(&with_picture(), "gemini");
        let parts = wire[1]["content"].as_array().unwrap();
        assert_eq!(parts[0], json!({"type": "text", "text": "what is this?"}));
        assert_eq!(parts[1]["image_url"]["url"], "data:image/png;base64,AAAA");
        // Without a picture the content stays a plain string, as every server accepts.
        let mut plain = ModelRequest::new("s", Target::RemoteModel);
        plain.messages.push(Message::user("hi"));
        assert_eq!(wire_messages(&plain, "gemini")[1]["content"], "hi");
    }

    #[test]
    fn a_plain_reply_is_read() {
        let response = json!({"choices": [{"message": {"content": "All done."}}]});
        assert_eq!(parse(&response, "openai").unwrap().text, "All done.");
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
        let parsed = parse(&response, "openai").unwrap();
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
        let parsed = parse(&response, "openai").unwrap();
        assert_eq!(parsed.calls.len(), 1, "the model should get a chance to correct itself");
        assert!(parsed.calls[0].arguments.get("_unparsed_arguments").is_some());
    }

    #[test]
    fn an_empty_reply_is_a_protocol_error() {
        assert!(parse(&json!({"choices": []}), "openai").is_err());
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
        let call = parse(&response, "gemini").unwrap().calls.remove(0);
        assert_eq!(call.provider_data.as_ref().unwrap()["provider"], "gemini");
        let mut request = ModelRequest::new("s", Target::RemoteModel);
        request.push(Message::Assistant { content: String::new(), calls: vec![call] });
        let back = wire_messages(&request, "gemini");
        assert_eq!(back[1]["tool_calls"][0]["extra_content"]["google"]["thought_signature"], "SIG123");
        assert!(wire_messages(&request, "openai")[1]["tool_calls"][0].get("extra_content").is_none());
    }

    #[test]
    fn parallel_calls_preserve_only_the_signature_google_returned_on_the_first_call() {
        let mut request = ModelRequest::new("s", Target::RemoteModel);
        let mut signed = ToolCall::new("read_file", json!({"path": "a"}));
        signed.provider_data = Some(json!({"provider": "gemini", "extra_content": {"google": {"thought_signature": "OLD"}}}));
        request.push(Message::Assistant {
            content: String::new(),
            calls: vec![signed, ToolCall::new("list_directory", json!({"path": "."}))],
        });
        let normal = wire_messages(&request, "gemini");
        assert_eq!(normal[1]["tool_calls"][0]["extra_content"]["google"]["thought_signature"], "OLD");
        assert!(normal[1]["tool_calls"][1].get("extra_content").is_none());
        let forced = wire_messages_with(&request, "gemini", true);
        assert_eq!(forced[1]["tool_calls"][0]["extra_content"]["google"]["thought_signature"], SKIP_SIGNATURE);
        assert_eq!(forced[1]["tool_calls"][1]["extra_content"]["google"]["thought_signature"], SKIP_SIGNATURE);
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

    #[test]
    fn tool_results_include_name_for_gemini_compatibility() {
        let mut request = ModelRequest::new("s", Target::RemoteModel);
        request.push(Message::Tool {
            id: "call_abc".into(),
            tool: "list_directory".into(),
            content: "src".into(),
        });
        let wire = wire_messages(&request, "gemini");
        assert_eq!(wire[1]["name"], "list_directory");
        assert_eq!(wire[1]["tool_call_id"], "call_abc");
    }

    #[test]
    fn thought_signature_error_matching_handles_google_casing_and_punctuation() {
        assert!(has_thought_signature_error("missing a thought_signature"));
        assert!(has_thought_signature_error("missing a thoughtSignature"));
        assert!(!has_thought_signature_error("invalid API key"));
    }
}
