//! The Anthropic Messages format.
//!
//! Structurally different from the other two in a way that shows up in the code: a turn is a
//! list of **content blocks**, the system prompt is a top-level field rather than a message,
//! and a tool result goes back as a *user* message containing a `tool_result` block. So the
//! flat `Message` list the core keeps has to be folded — consecutive tool results become one
//! user turn — rather than mapped one to one.

use cipher_core::model::{Message, ModelError, ModelProvider, ModelRequest, ModelResponse};
use cipher_core::tool::ToolCall;
use serde_json::{json, Value};

pub(crate) const VERSION: &str = "2023-06-01";
const MAX_TOKENS: u32 = 8192;

pub struct Anthropic {
    model: String,
    key: String,
    endpoint: String,
}

impl Anthropic {
    pub fn new(model: String, key: String) -> Self {
        Self { model, key, endpoint: "https://api.anthropic.com/v1/messages".into() }
    }

    /// Point at a different Messages endpoint — a proxy, a gateway, or a local test server.
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }
}

/// Fold the core's flat message list into alternating user/assistant turns of content blocks.
fn wire_messages(request: &ModelRequest) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    // Tool results that must be merged into a single user turn before the next assistant turn.
    let mut pending: Vec<Value> = Vec::new();

    let flush = |pending: &mut Vec<Value>, out: &mut Vec<Value>| {
        if !pending.is_empty() {
            out.push(json!({"role": "user", "content": std::mem::take(pending)}));
        }
    };

    for message in &request.messages {
        match message {
            Message::User { content, images, .. } => {
                flush(&mut pending, &mut out);
                let mut blocks: Vec<Value> = images
                    .iter()
                    .map(|i| json!({"type": "image", "source": {"type": "base64", "media_type": i.mime, "data": i.data}}))
                    .collect();
                blocks.push(json!({"type": "text", "text": content}));
                out.push(json!({"role": "user", "content": blocks}));
            }
            Message::Assistant { content, calls } => {
                flush(&mut pending, &mut out);
                let mut blocks: Vec<Value> = Vec::new();
                if !content.is_empty() {
                    blocks.push(json!({"type": "text", "text": content}));
                }
                for (i, call) in calls.iter().enumerate() {
                    blocks.push(json!({
                        "type": "tool_use",
                        "id": call.id.clone().unwrap_or_else(|| format!("call_{i}")),
                        "name": call.tool,
                        "input": call.arguments,
                    }));
                }
                // An assistant turn with no blocks at all is rejected by the API.
                if blocks.is_empty() {
                    blocks.push(json!({"type": "text", "text": "(no output)"}));
                }
                out.push(json!({"role": "assistant", "content": blocks}));
            }
            Message::Tool { id, content, .. } => {
                pending.push(json!({
                    "type": "tool_result",
                    "tool_use_id": id,
                    "content": content,
                }));
            }
        }
    }
    flush(&mut pending, &mut out);
    out
}

impl ModelProvider for Anthropic {
    fn name(&self) -> String {
        format!("anthropic/{}", self.model)
    }

    fn is_local(&self) -> bool {
        false
    }

    fn complete(&self, request: &ModelRequest) -> Result<ModelResponse, ModelError> {
        let mut body = json!({
            "model": self.model,
            "max_tokens": MAX_TOKENS,
            "system": request.system,
            "messages": wire_messages(request),
            "temperature": request.temperature,
        });
        if !request.tools.is_empty() {
            body["tools"] = Value::Array(
                request
                    .tools
                    .iter()
                    .map(|t| {
                        json!({
                            "name": t.name,
                            "description": t.description,
                            // Named `input_schema` here, `parameters` elsewhere.
                            "input_schema": t.parameters,
                        })
                    })
                    .collect(),
            );
        }

        let response = crate::http::post(
            &self.endpoint,
            &[("x-api-key", &self.key), ("anthropic-version", VERSION)],
            &body,
            300,
        )?;
        parse(&response)
    }
}

fn parse(response: &Value) -> Result<ModelResponse, ModelError> {
    let blocks = response
        .get("content")
        .and_then(Value::as_array)
        .ok_or_else(|| ModelError::Protocol("no content blocks in the reply".into()))?;

    let mut text = String::new();
    let mut calls = Vec::new();
    for block in blocks {
        match block.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(t) = block.get("text").and_then(Value::as_str) {
                    if !text.is_empty() {
                        text.push('\n');
                    }
                    text.push_str(t);
                }
            }
            Some("tool_use") => {
                let Some(name) = block.get("name").and_then(Value::as_str) else { continue };
                let input = block.get("input").cloned().unwrap_or(json!({}));
                let mut call = ToolCall::new(name, input);
                if let Some(id) = block.get("id").and_then(Value::as_str) {
                    call = call.with_id(id);
                }
                calls.push(call);
            }
            _ => {}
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
    fn a_picture_is_sent_as_an_image_block_before_the_text() {
        let wire = wire_messages(&with_picture());
        let blocks = wire[0]["content"].as_array().unwrap();
        assert_eq!(blocks[0], json!({"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}}));
        assert_eq!(blocks[1]["text"], "what is this?");
    }

    #[test]
    fn text_blocks_are_joined() {
        let response = json!({"content": [
            {"type": "text", "text": "First."},
            {"type": "text", "text": "Second."}
        ]});
        assert_eq!(parse(&response).unwrap().text, "First.\nSecond.");
    }

    #[test]
    fn a_tool_use_block_becomes_a_call_with_its_input_intact() {
        let response = json!({"content": [
            {"type": "text", "text": "Looking."},
            {"type": "tool_use", "id": "toolu_1", "name": "read_file",
             "input": {"path": "src/a.rs"}}
        ]});
        let parsed = parse(&response).unwrap();
        assert_eq!(parsed.text, "Looking.");
        assert_eq!(parsed.calls[0].tool, "read_file");
        assert_eq!(parsed.calls[0].arguments["path"], "src/a.rs");
        assert_eq!(parsed.calls[0].id.as_deref(), Some("toolu_1"));
    }

    #[test]
    fn consecutive_tool_results_are_folded_into_one_user_turn() {
        let mut request = ModelRequest::new("s", Target::RemoteModel);
        request.push(Message::user("go"));
        request.push(Message::Assistant {
            content: String::new(),
            calls: vec![
                ToolCall::new("a", json!({})).with_id("t1"),
                ToolCall::new("b", json!({})).with_id("t2"),
            ],
        });
        request.push(Message::Tool { id: "t1".into(), tool: "a".into(), content: "r1".into() });
        request.push(Message::Tool { id: "t2".into(), tool: "b".into(), content: "r2".into() });

        let wire = wire_messages(&request);
        assert_eq!(wire.len(), 3, "user, assistant, then ONE user turn: {wire:#?}");
        assert_eq!(wire[2]["role"], "user");
        assert_eq!(wire[2]["content"].as_array().unwrap().len(), 2);
        assert_eq!(wire[2]["content"][0]["tool_use_id"], "t1");
    }

    #[test]
    fn an_assistant_turn_is_never_sent_empty() {
        let mut request = ModelRequest::new("s", Target::RemoteModel);
        request.push(Message::Assistant { content: String::new(), calls: Vec::new() });
        let wire = wire_messages(&request);
        assert!(!wire[0]["content"].as_array().unwrap().is_empty());
    }

    #[test]
    fn the_system_prompt_is_not_a_message_in_this_format() {
        let mut request = ModelRequest::new("be careful", Target::RemoteModel);
        request.push(Message::user("hello"));
        let wire = wire_messages(&request);
        assert_eq!(wire.len(), 1);
        assert_eq!(wire[0]["role"], "user");
    }

    #[test]
    fn a_reply_without_content_is_a_protocol_error() {
        assert!(parse(&json!({"id": "msg_1"})).is_err());
    }
}
