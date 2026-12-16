//! Ollama — a model running on this machine.
//!
//! The local provider matters more here than it would in most harnesses. A model on-device is
//! inside the trust boundary, so [`cipher_core::policy::Target::LocalModel`] lets it see raw
//! values and the run needs no pseudonymization at all. Everything in CIPHER still works
//! offline, and the privacy machinery is not load-bearing in that configuration — which is
//! the honest way round: the protection exists for when you *do* reach for a remote model.

use cipher_core::model::{Message, ModelError, ModelProvider, ModelRequest, ModelResponse};
use cipher_core::tool::ToolCall;
use serde_json::{json, Value};

pub struct Ollama {
    host: String,
    model: String,
}

impl Ollama {
    pub fn new(host: String, model: String) -> Self {
        Self { host, model }
    }
}

/// Ollama takes a flat `{role, content}` list. Tool results are a `tool` role.
fn wire_messages(request: &ModelRequest) -> Vec<Value> {
    let mut out = vec![json!({"role": "system", "content": request.system})];
    for message in &request.messages {
        out.push(match message {
            Message::User { content, images, .. } => {
                let mut m = json!({"role": "user", "content": content});
                if !images.is_empty() {
                    m["images"] = images.iter().map(|i| Value::String(i.data.clone())).collect();
                }
                m
            }
            Message::Assistant { content, calls } => {
                let mut m = json!({"role": "assistant", "content": content});
                if !calls.is_empty() {
                    m["tool_calls"] = Value::Array(
                        calls
                            .iter()
                            .map(|c| {
                                json!({"function": {"name": c.tool, "arguments": c.arguments}})
                            })
                            .collect(),
                    );
                }
                m
            }
            Message::Tool { tool, content, .. } => {
                json!({"role": "tool", "name": tool, "content": content})
            }
        });
    }
    out
}

fn wire_tools(request: &ModelRequest) -> Vec<Value> {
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
        .collect()
}

impl ModelProvider for Ollama {
    fn name(&self) -> String {
        format!("ollama/{}", self.model)
    }

    /// Local only when the host really is this machine. With `OLLAMA_HOST` pointing at another
    /// box, the model is off-device, and treating it as local would exempt it from the
    /// last-gate leak check and trust it with raw values — on the strength of the brand name.
    fn is_local(&self) -> bool {
        is_loopback(&self.host)
    }

    fn complete(&self, request: &ModelRequest) -> Result<ModelResponse, ModelError> {
        let mut body = json!({
            "model": self.model,
            "messages": wire_messages(request),
            "stream": false,
            "options": {"temperature": request.temperature},
        });
        if !request.tools.is_empty() {
            body["tools"] = Value::Array(wire_tools(request));
        }

        let url = format!("{}/api/chat", self.host.trim_end_matches('/'));
        let response = crate::http::post(&url, &[], &body, 600).map_err(|e| match e {
            // The overwhelmingly likely cause, and the fix is one command.
            ModelError::Unreachable(detail) => ModelError::Unreachable(format!(
                "{detail} — is Ollama running? Start it with `ollama serve`, and pull the \
                 model with `ollama pull {}`.",
                self.model
            )),
            other => other,
        })?;

        parse(&response)
    }
}

/// Whether a URL's host is this machine: `localhost`, `127.0.0.0/8` or `[::1]`.
pub fn is_loopback(url: &str) -> bool {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = rest.split('/').next().unwrap_or("");
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        authority.rsplit_once(':').map(|(h, _)| h).unwrap_or(authority)
    };
    let host = host.to_ascii_lowercase();
    host == "localhost"
        || host == "::1"
        || host.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
}

/// Ollama gives tool arguments as an object already, so no second parse is needed — unlike
/// the OpenAI wire format, where they arrive as a JSON string.
fn parse(response: &Value) -> Result<ModelResponse, ModelError> {
    let message = response
        .get("message")
        .ok_or_else(|| ModelError::Protocol("no 'message' in the reply".into()))?;

    let text = message.get("content").and_then(Value::as_str).unwrap_or("").to_string();
    let calls = message
        .get("tool_calls")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let function = item.get("function")?;
                    let name = function.get("name")?.as_str()?;
                    let arguments = function.get("arguments").cloned().unwrap_or(json!({}));
                    Some(ToolCall::new(name, arguments))
                })
                .collect()
        })
        .unwrap_or_default();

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
    fn a_picture_is_sent_in_the_images_list() {
        let wire = wire_messages(&with_picture());
        assert_eq!(wire[1]["images"], json!(["AAAA"]));
        assert_eq!(wire[1]["content"], "what is this?");
    }

    #[test]
    fn a_plain_reply_is_read() {
        let response = json!({"message": {"role": "assistant", "content": "Done."}});
        let parsed = parse(&response).unwrap();
        assert_eq!(parsed.text, "Done.");
        assert!(parsed.calls.is_empty());
    }

    #[test]
    fn tool_calls_are_read_with_their_arguments_as_an_object() {
        let response = json!({"message": {
            "content": "",
            "tool_calls": [{"function": {"name": "read_file", "arguments": {"path": "a.rs"}}}]
        }});
        let parsed = parse(&response).unwrap();
        assert_eq!(parsed.calls.len(), 1);
        assert_eq!(parsed.calls[0].tool, "read_file");
        assert_eq!(parsed.calls[0].arguments["path"], "a.rs");
    }

    #[test]
    fn a_malformed_reply_is_an_error_not_a_panic() {
        assert!(parse(&json!({"unexpected": true})).is_err());
    }

    #[test]
    fn a_tool_call_missing_its_name_is_skipped_rather_than_crashing() {
        let response = json!({"message": {
            "content": "",
            "tool_calls": [{"function": {"arguments": {}}}, {"function": {"name": "ok"}}]
        }});
        let parsed = parse(&response).unwrap();
        assert_eq!(parsed.calls.len(), 1);
        assert_eq!(parsed.calls[0].tool, "ok");
    }

    #[test]
    fn the_system_prompt_leads_the_message_list() {
        let request = ModelRequest::new("be careful", Target::LocalModel);
        let wire = wire_messages(&request);
        assert_eq!(wire[0]["role"], "system");
        assert_eq!(wire[0]["content"], "be careful");
    }

    #[test]
    fn a_tool_result_is_sent_back_under_the_tool_role() {
        let mut request = ModelRequest::new("s", Target::LocalModel);
        request.push(Message::Tool {
            id: "1".into(),
            tool: "read_file".into(),
            content: "contents".into(),
        });
        let wire = wire_messages(&request);
        assert_eq!(wire[1]["role"], "tool");
        assert_eq!(wire[1]["name"], "read_file");
    }

    #[test]
    fn tool_schemas_are_forwarded_in_the_shape_ollama_expects() {
        let request = ModelRequest::new("s", Target::LocalModel).with_tools(vec![
            ToolSpec::reader("read_file", "Read a file.", json!({"type": "object"})),
        ]);
        let wire = wire_tools(&request);
        assert_eq!(wire[0]["type"], "function");
        assert_eq!(wire[0]["function"]["name"], "read_file");
    }

    #[test]
    fn only_a_loopback_host_counts_as_this_device() {
        for local in ["http://localhost:11434", "http://127.0.0.1:1", "http://[::1]:11434", "127.0.0.5:9"] {
            assert!(is_loopback(local), "{local}");
        }
        for remote in [
            "http://192.168.1.20:11434",
            "http://pi.tailnet.ts.net:11434",
            "https://ollama.example.com",
            "http://localhost.evil.com:11434",
            "http://127.0.0.1.nip.io",
        ] {
            assert!(!is_loopback(remote), "{remote}");
        }
    }

    #[test]
    fn an_ollama_on_another_machine_is_governed_as_remote() {
        let provider = Ollama::new("http://192.168.1.20:11434".into(), "m".into());
        assert!(!provider.is_local());
    }

    #[test]
    fn a_local_model_is_declared_local() {
        let provider = Ollama::new("http://localhost:11434".into(), "m".into());
        assert!(provider.is_local());
        assert_eq!(provider.name(), "ollama/m");
    }
}
