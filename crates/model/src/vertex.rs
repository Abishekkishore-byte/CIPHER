//! Google Vertex AI: Gemini models on Google Cloud, through the native `generateContent` format.
//!
//! Vertex is not the same service as the Gemini API in Google AI Studio, and a Vertex key is
//! refused there (`API_KEY_SERVICE_BLOCKED`), which is why it is its own provider. This adapter
//! uses Vertex's API-key ("express") access: `POST {base}/{model}:generateContent` with the key in
//! the `x-goog-api-key` header — never in the URL, where it would end up in logs.
//!
//! The format differs from the others in three ways that show up here:
//! * a turn is a list of **parts** (`text`, `functionCall`, `functionResponse`), and the roles are
//!   `user` and `model`;
//! * a tool's result goes back as a `functionResponse` part, keyed by the tool's *name*, in a
//!   user turn; consecutive results are folded into one turn, as Gemini expects one response per
//!   call of the previous turn;
//! * tool parameters are an OpenAPI subset, so JSON-Schema keywords it does not take
//!   (`additionalProperties`, `$schema`, …) are stripped rather than sent and refused.

use cipher_core::model::{Message, ModelError, ModelProvider, ModelRequest, ModelResponse};
use cipher_core::tool::ToolCall;
use serde_json::{json, Map, Value};

/// API-key (express) access, global endpoint. A regional or project path can be given instead
/// with `--base-url`.
pub const DEFAULT_BASE: &str = "https://aiplatform.googleapis.com/v1/publishers/google/models";

pub struct Vertex {
    base: String,
    model: String,
    key: String,
}

impl Vertex {
    pub fn new(base: String, model: String, key: String) -> Self {
        Self { base, model, key }
    }

    fn url(&self) -> String {
        format!("{}/{}:generateContent", self.base.trim_end_matches('/'), self.model)
    }
}

/// Keep only the parts of a JSON Schema that Vertex's function declarations accept.
fn schema(value: &Value) -> Value {
    const KEEP: &[&str] = &["type", "format", "description", "nullable", "enum", "items", "properties", "required", "minimum", "maximum", "minItems", "maxItems", "anyOf"];
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if !KEEP.contains(&k.as_str()) {
                    continue;
                }
                let v = match k.as_str() {
                    "properties" => Value::Object(
                        v.as_object().map(|p| p.iter().map(|(name, s)| (name.clone(), schema(s))).collect()).unwrap_or_default(),
                    ),
                    "items" => schema(v),
                    "anyOf" => Value::Array(v.as_array().map(|a| a.iter().map(schema).collect()).unwrap_or_default()),
                    _ => v.clone(),
                };
                out.insert(k.clone(), v);
            }
            // An object with no properties is refused; an empty-object tool takes none.
            if out.get("type").and_then(Value::as_str) == Some("object") && !out.contains_key("properties") {
                out.insert("properties".into(), json!({}));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// The core's flat messages as Gemini contents, consecutive same-role turns merged.
fn contents(request: &ModelRequest) -> Vec<Value> {
    contents_with(request, false)
}

/// `force`: send Google's placeholder on every call (see the OpenAI-format adapter).
fn contents_with(request: &ModelRequest, force: bool) -> Vec<Value> {
    let mut out: Vec<(String, Vec<Value>)> = Vec::new();
    let mut push = |role: &str, parts: Vec<Value>| {
        if parts.is_empty() {
            return;
        }
        match out.last_mut() {
            Some((r, existing)) if r == role => existing.extend(parts),
            _ => out.push((role.to_string(), parts)),
        }
    };
    for message in &request.messages {
        match message {
            Message::User { content, images, .. } => {
                let mut parts: Vec<Value> = images
                    .iter()
                    .map(|i| json!({"inline_data": {"mime_type": i.mime, "data": i.data}}))
                    .collect();
                parts.push(json!({"text": content}));
                push("user", parts)
            }
            Message::Assistant { content, calls } => {
                let mut parts = Vec::new();
                if !content.is_empty() {
                    parts.push(json!({"text": content}));
                }
                for call in calls {
                    let mut part = json!({"functionCall": {"name": call.tool, "args": call.arguments}});
                    let signature = call.provider_data.as_ref().and_then(|d| d.get("thoughtSignature")).filter(|_| !force);
                    // Google's documented stand-in, for any call without a signature of its own.
                    part["thoughtSignature"] = signature.cloned().unwrap_or_else(|| json!("skip_thought_signature_validator"));
                    parts.push(part);
                }
                if parts.is_empty() {
                    parts.push(json!({"text": "(no output)"}));
                }
                push("model", parts);
            }
            Message::Tool { tool, content, .. } => {
                push("user", vec![json!({"functionResponse": {"name": tool, "response": {"content": content}}})]);
            }
        }
    }
    out.into_iter().map(|(role, parts)| json!({"role": role, "parts": parts})).collect()
}

impl ModelProvider for Vertex {
    fn name(&self) -> String {
        format!("vertex/{}", self.model)
    }

    fn is_local(&self) -> bool {
        false
    }

    fn complete(&self, request: &ModelRequest) -> Result<ModelResponse, ModelError> {
        let mut body = json!({
            "systemInstruction": {"parts": [{"text": request.system}]},
            "contents": contents(request),
            "generationConfig": {"temperature": request.temperature},
        });
        if !request.tools.is_empty() {
            let declarations: Vec<Value> = request
                .tools
                .iter()
                .map(|t| json!({"name": t.name, "description": t.description, "parameters": schema(&t.parameters)}))
                .collect();
            body["tools"] = json!([{"functionDeclarations": declarations}]);
        }
        let response = match crate::http::post(&self.url(), &[("x-goog-api-key", &self.key)], &body, 300) {
            Err(ModelError::Protocol(e)) if e.contains("thought_signature") || e.contains("thoughtSignature") => {
                body["contents"] = Value::Array(contents_with(request, true));
                crate::http::post(&self.url(), &[("x-goog-api-key", &self.key)], &body, 300)?
            }
            other => other?,
        };
        parse(&response)
    }
}

fn parse(response: &Value) -> Result<ModelResponse, ModelError> {
    if let Some(reason) = response.pointer("/promptFeedback/blockReason").and_then(Value::as_str) {
        return Err(ModelError::Protocol(format!("Vertex refused the request: {reason}")));
    }
    let candidate = response
        .pointer("/candidates/0")
        .ok_or_else(|| ModelError::Protocol("no candidates in the reply".into()))?;
    let parts = candidate.pointer("/content/parts").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut text = String::new();
    let mut calls = Vec::new();
    for part in &parts {
        if let Some(t) = part.get("text").and_then(Value::as_str) {
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(t);
        }
        if let Some(call) = part.get("functionCall") {
            let name = call.get("name").and_then(Value::as_str).unwrap_or_default();
            let mut tc = ToolCall::new(name, call.get("args").cloned().unwrap_or_else(|| json!({})));
            tc.id = call.get("id").and_then(Value::as_str).map(str::to_string);
            tc.provider_data = part.get("thoughtSignature").map(|s| json!({"thoughtSignature": s}));
            calls.push(tc);
        }
    }
    if parts.is_empty() {
        let finish = candidate.get("finishReason").and_then(Value::as_str).unwrap_or("unknown");
        return Err(ModelError::Protocol(format!("Vertex returned no content (finish reason: {finish})")));
    }
    Ok(ModelResponse { text, calls })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cipher_core::policy::Target;
    use cipher_core::tool::ToolSpec;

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
    fn a_picture_is_sent_as_inline_data() {
        let wire = contents(&with_picture());
        assert_eq!(wire[0]["parts"][0]["inline_data"], json!({"mime_type": "image/png", "data": "AAAA"}));
        assert_eq!(wire[0]["parts"][1]["text"], "what is this?");
    }

    #[test]
    fn tool_turns_become_parts_and_results_are_folded() {
        let mut r = ModelRequest::new("sys", Target::RemoteModel);
        r.messages.push(Message::user("fix it"));
        r.messages.push(Message::Assistant {
            content: String::new(),
            calls: vec![ToolCall::new("read_file", json!({"path": "a"})), ToolCall::new("read_file", json!({"path": "b"}))],
        });
        r.messages.push(Message::Tool { id: "1".into(), tool: "read_file".into(), content: "A".into() });
        r.messages.push(Message::Tool { id: "2".into(), tool: "read_file".into(), content: "B".into() });
        let c = contents(&r);
        assert_eq!(c.len(), 3, "{c:?}");
        assert_eq!(c[1]["role"], "model");
        assert_eq!(c[1]["parts"].as_array().unwrap().len(), 2);
        assert_eq!(c[2]["role"], "user");
        assert_eq!(c[2]["parts"][1]["functionResponse"]["response"]["content"], "B");
    }

    #[test]
    fn json_schema_keywords_vertex_refuses_are_stripped() {
        let spec = ToolSpec::reader("t", "d", json!({"type": "object", "additionalProperties": false, "$schema": "x",
            "properties": {"p": {"type": "string", "default": "z"}}, "required": ["p"]}));
        let s = schema(&spec.parameters);
        assert!(s.get("additionalProperties").is_none() && s.get("$schema").is_none());
        assert!(s["properties"]["p"].get("default").is_none());
        assert_eq!(s["required"][0], "p");
        assert_eq!(schema(&json!({"type": "object"}))["properties"], json!({}));
    }

    #[test]
    fn a_reply_with_calls_and_text_is_read_and_a_blocked_one_is_explained() {
        let reply = json!({"candidates": [{"content": {"role": "model", "parts": [
            {"text": "Reading."}, {"functionCall": {"name": "read_file", "args": {"path": "config.py"}}}]}}]});
        let r = parse(&reply).unwrap();
        assert_eq!(r.text, "Reading.");
        assert_eq!(r.calls[0].tool, "read_file");
        assert_eq!(r.calls[0].arguments["path"], "config.py");
        let blocked = json!({"promptFeedback": {"blockReason": "SAFETY"}});
        assert!(parse(&blocked).unwrap_err().to_string().contains("SAFETY"));
    }
}
