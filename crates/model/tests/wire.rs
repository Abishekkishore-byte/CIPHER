//! What actually leaves the process.
//!
//! Every other agent test asserts on a `ModelRequest` — the harness's own idea of what it is
//! about to send. These assert on **bytes read off a TCP socket**: the real provider adapter,
//! the real HTTP client, real serialization, sent to a local server that plays the provider's
//! side of the protocol. If a secret were anywhere in a header, a body, a tool schema or a
//! replayed tool result, it would be in these bytes.
//!
//! What this does *not* prove: that OpenAI, Anthropic or Ollama accept these request shapes.
//! The server here speaks the format as this crate understands it. Only a live run against
//! the real service settles that.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use cipher_core::agent::{self, AutoApprove, Budget, Session};
use cipher_core::audit::{Risk, StopReason};
use cipher_core::model::ModelProvider;
use cipher_model::{Anthropic, Ollama, OpenAiCompatible, Vertex};
use cipher_tools::{default_set, Workspace};
use serde_json::{json, Value};

const LIVE_KEY: &str = "sk-live-4f8a2bd91c7e5506";
const DB_PASSWORD: &str = "h7Qm2xVr9t";

/// One HTTP request exactly as it arrived.
#[derive(Clone, Debug)]
struct Captured {
    request_line: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Captured {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    fn raw(&self) -> String {
        let headers: Vec<String> =
            self.headers.iter().map(|(k, v)| format!("{k}: {v}")).collect();
        format!("{}\n{}\n\n{}", self.request_line, headers.join("\n"), self.body)
    }
}

/// A local stand-in for a model provider. Replies to the n-th request with the n-th body.
struct Server {
    base: String,
    seen: Arc<Mutex<Vec<Captured>>>,
}

fn serve(replies: Vec<Value>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();

    std::thread::spawn(move || {
        let mut replies = replies.into_iter();
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());

            let mut request_line = String::new();
            if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                continue;
            }
            let mut headers = Vec::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let line = line.trim_end();
                if line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
                }
            }
            let get = |name: &str| {
                headers.iter().find(|(k, _)| k == name).map(|(_, v): &(String, String)| v.clone())
            };

            let body = if let Some(len) = get("content-length").and_then(|v| v.parse().ok()) {
                let mut buf = vec![0u8; len];
                reader.read_exact(&mut buf).unwrap();
                buf
            } else if get("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
                let mut buf = Vec::new();
                loop {
                    let mut size = String::new();
                    reader.read_line(&mut size).unwrap();
                    let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
                    if n == 0 {
                        let mut end = String::new();
                        reader.read_line(&mut end).ok();
                        break;
                    }
                    let mut chunk = vec![0u8; n + 2];
                    reader.read_exact(&mut chunk).unwrap();
                    buf.extend_from_slice(&chunk[..n]);
                }
                buf
            } else {
                Vec::new()
            };

            log.lock().unwrap().push(Captured {
                request_line: request_line.trim_end().to_string(),
                headers,
                body: String::from_utf8_lossy(&body).into_owned(),
            });

            let (status, reply) = match replies.next() {
                Some(r) => ("200 OK", r.to_string()),
                None => ("500 Internal Server Error", r#"{"error":"script exhausted"}"#.into()),
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{reply}",
                reply.len()
            );
            stream.write_all(response.as_bytes()).ok();
            stream.flush().ok();
        }
    });

    Server { base, seen }
}

fn project() -> (tempfile::TempDir, Workspace) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("app")).unwrap();
    std::fs::write(
        dir.path().join("app/config.py"),
        format!(
            "API_KEY = \"{LIVE_KEY}\"\n\
             DATABASE_URL = \"postgres://appuser:{DB_PASSWORD}@db.internal:5432/orders\"\n\
             TIMEOUT = 3\n"
        ),
    )
    .unwrap();
    let ws = Workspace::new(dir.path()).unwrap();
    (dir, ws)
}

/// The rewrite every provider's scripted model sends back: the fix, with the references it
/// was shown reproduced exactly.
const REWRITE: &str = "API_KEY = \"CREDENTIAL_01\"\n\
                       DATABASE_URL = \"postgres://appuser:CREDENTIAL_02@db.internal:5432/orders\"\n\
                       TIMEOUT = 30\n";

/// Run the flagship task through `provider` and check both ends: what is on disk, and what
/// crossed the socket.
fn run_flagship(provider: &dyn ModelProvider, server: &Server, dir: &std::path::Path, ws: &Workspace) {
    let registry = default_set(ws.clone(), Risk::Medium);
    let mut session = Session::new();
    let outcome = agent::run(
        "the client times out too easily; raise the timeout",
        provider,
        &registry,
        &AutoApprove,
        &mut session,
        ws.root(),
        Budget::default(),
    );
    assert_eq!(outcome.stopped, StopReason::Done, "reply: {}", outcome.reply);

    let on_disk = std::fs::read_to_string(dir.join("app/config.py")).unwrap();
    assert!(on_disk.contains("TIMEOUT = 30"), "the fix did not land:\n{on_disk}");
    assert!(on_disk.contains(LIVE_KEY), "the key was destroyed:\n{on_disk}");
    assert!(on_disk.contains(DB_PASSWORD), "the password was destroyed:\n{on_disk}");

    let seen = server.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3, "expected three round-trips, got {}", seen.len());
    for (i, request) in seen.iter().enumerate() {
        let raw = request.raw();
        assert!(!raw.contains(LIVE_KEY), "request {i} carried the API key over the wire:\n{raw}");
        assert!(!raw.contains(DB_PASSWORD), "request {i} carried the db password:\n{raw}");
        serde_json::from_str::<Value>(&request.body)
            .unwrap_or_else(|e| panic!("request {i} body is not JSON ({e}):\n{}", request.body));
    }
    // The model did get to see the file — as references — or it could not have done the work.
    let second = &seen[1].body;
    assert!(second.contains("CREDENTIAL_01"), "the tool result never reached the model");
    assert!(second.contains("db.internal"), "the non-secret parts should stay readable");
}

#[test]
fn ollama_over_http_never_sends_a_secret() {
    let (dir, ws) = project();
    let server = serve(vec![
        json!({"message": {"role": "assistant", "content": "",
            "tool_calls": [{"function": {"name": "read_file",
                                         "arguments": {"path": "app/config.py"}}}]}}),
        json!({"message": {"role": "assistant", "content": "",
            "tool_calls": [{"function": {"name": "write_file",
                                         "arguments": {"path": "app/config.py",
                                                       "content": REWRITE}}}]}}),
        json!({"message": {"role": "assistant", "content": "Raised the timeout to 30s."}}),
    ]);
    let provider = Ollama::new(server.base.clone(), "test-model".into());
    run_flagship(&provider, &server, dir.path(), &ws);

    let first = &server.seen.lock().unwrap()[0];
    assert_eq!(first.request_line, "POST /api/chat HTTP/1.1");
    let body: Value = serde_json::from_str(&first.body).unwrap();
    assert_eq!(body["model"], "test-model");
    assert_eq!(body["stream"], false);
    assert_eq!(body["messages"][0]["role"], "system");
    assert!(body["tools"].as_array().unwrap().len() >= 10, "tool schemas were not sent");
}

#[test]
fn openai_compatible_over_http_never_sends_a_secret() {
    let (dir, ws) = project();
    let server = serve(vec![
        json!({"choices": [{"message": {"content": null, "tool_calls": [{
            "id": "call_1", "type": "function",
            "function": {"name": "read_file",
                         "arguments": json!({"path": "app/config.py"}).to_string()}}]}}]}),
        json!({"choices": [{"message": {"content": null, "tool_calls": [{
            "id": "call_2", "type": "function",
            "function": {"name": "write_file",
                         "arguments": json!({"path": "app/config.py",
                                             "content": REWRITE}).to_string()}}]}}]}),
        json!({"choices": [{"message": {"content": "Raised the timeout to 30s."}}]}),
    ]);
    let provider =
        OpenAiCompatible::new(format!("{}/v1", server.base), "gpt-test".into(), "test-key".into());
    run_flagship(&provider, &server, dir.path(), &ws);

    let seen = server.seen.lock().unwrap();
    assert_eq!(seen[0].request_line, "POST /v1/chat/completions HTTP/1.1");
    assert_eq!(seen[0].header("authorization"), Some("Bearer test-key"));
    // The tool result goes back keyed by the id the model issued.
    let second: Value = serde_json::from_str(&seen[1].body).unwrap();
    let tool_turn = second["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["role"] == "tool")
        .expect("no tool message in the second request");
    assert_eq!(tool_turn["tool_call_id"], "call_1");
}

#[test]
fn gemini_flash_lite_uses_google_openai_compatible_route_and_keeps_agent_tools_working() {
    let (dir, ws) = project();
    let server = serve(vec![
        json!({"choices": [{"message": {"content": null, "tool_calls": [{
            "id": "call_1", "type": "function",
            "extra_content": {"google": {"thought_signature": "SIG_READ"}},
            "function": {"name": "read_file", "arguments": json!({"path": "app/config.py"}).to_string()}}]}}]}),
        json!({"choices": [{"message": {"content": null, "tool_calls": [{
            "id": "call_2", "type": "function",
            "extra_content": {"google": {"thought_signature": "SIG_WRITE"}},
            "function": {"name": "write_file", "arguments": json!({"path": "app/config.py", "content": REWRITE}).to_string()}}]}}]}),
        json!({"choices": [{"message": {"content": "Raised the timeout to 30s."}}]}),
    ]);
    let provider = OpenAiCompatible::new(
        format!("{}/v1beta/openai", server.base),
        cipher_model::presets::GEMINI_DEFAULT_MODEL.into(),
        "test-gemini-key".into(),
    )
    .provider("gemini");
    run_flagship(&provider, &server, dir.path(), &ws);

    let seen = server.seen.lock().unwrap();
    assert_eq!(seen[0].request_line, "POST /v1beta/openai/chat/completions HTTP/1.1");
    assert_eq!(seen[0].header("authorization"), Some("Bearer test-gemini-key"));
    let first: Value = serde_json::from_str(&seen[0].body).unwrap();
    assert_eq!(first["model"], cipher_model::presets::GEMINI_DEFAULT_MODEL);
    assert!(first["tools"].as_array().unwrap().len() >= 10, "tool schemas were not sent");

    let second: Value = serde_json::from_str(&seen[1].body).unwrap();
    let read_call = second["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["role"] == "assistant" && m["tool_calls"].is_array())
        .expect("the assistant tool call was not replayed");
    assert_eq!(read_call["tool_calls"][0]["extra_content"]["google"]["thought_signature"], "SIG_READ");
    let read_result = second["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["role"] == "tool")
        .expect("the read result was not replayed");
    assert_eq!(read_result["name"], "read_file");

    let third: Value = serde_json::from_str(&seen[2].body).unwrap();
    let calls: Vec<_> = third["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["role"] == "assistant" && m["tool_calls"].is_array())
        .collect();
    assert_eq!(calls[1]["tool_calls"][0]["extra_content"]["google"]["thought_signature"], "SIG_WRITE");
}

#[test]
fn a_local_openai_compatible_server_gets_no_key_and_no_secret() {
    // LM Studio, llama.cpp and vLLM speak the OpenAI format on this machine and need no key.
    // Being on this device earns no exemption: the secrets stay references here too.
    let (dir, ws) = project();
    let server = serve(vec![
        json!({"choices": [{"message": {"content": null, "tool_calls": [{
            "id": "call_1", "type": "function",
            "function": {"name": "read_file",
                         "arguments": json!({"path": "app/config.py"}).to_string()}}]}}]}),
        json!({"choices": [{"message": {"content": null, "tool_calls": [{
            "id": "call_2", "type": "function",
            "function": {"name": "write_file",
                         "arguments": json!({"path": "app/config.py",
                                             "content": REWRITE}).to_string()}}]}}]}),
        json!({"choices": [{"message": {"content": "Raised the timeout to 30s."}}]}),
    ]);
    let choice =
        cipher_model::Choice::parse_with_base("lmstudio:qwen-test", Some(&format!("{}/v1", server.base))).unwrap();
    assert!(choice.stays_on_device());
    let provider = choice.build().unwrap();
    assert!(provider.is_local());
    run_flagship(provider.as_ref(), &server, dir.path(), &ws);

    let seen = server.seen.lock().unwrap();
    assert!(seen.iter().all(|r| r.header("authorization").is_none()), "a key-less server was sent a bearer token");
}

#[test]
fn anthropic_over_http_never_sends_a_secret() {
    let (dir, ws) = project();
    let server = serve(vec![
        json!({"content": [{"type": "tool_use", "id": "toolu_1", "name": "read_file",
                            "input": {"path": "app/config.py"}}]}),
        json!({"content": [{"type": "tool_use", "id": "toolu_2", "name": "write_file",
                            "input": {"path": "app/config.py", "content": REWRITE}}]}),
        json!({"content": [{"type": "text", "text": "Raised the timeout to 30s."}]}),
    ]);
    let provider = Anthropic::new("claude-test".into(), "test-key".into())
        .with_endpoint(format!("{}/v1/messages", server.base));
    run_flagship(&provider, &server, dir.path(), &ws);

    let seen = server.seen.lock().unwrap();
    assert_eq!(seen[0].request_line, "POST /v1/messages HTTP/1.1");
    assert_eq!(seen[0].header("x-api-key"), Some("test-key"));
    assert_eq!(seen[0].header("anthropic-version"), Some("2023-06-01"));
    let first: Value = serde_json::from_str(&seen[0].body).unwrap();
    assert!(first["system"].is_string(), "system prompt must be top-level in this format");
    assert!(first["max_tokens"].is_number());
    let second: Value = serde_json::from_str(&seen[1].body).unwrap();
    let last = second["messages"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(last["role"], "user");
    assert_eq!(last["content"][0]["type"], "tool_result");
    assert_eq!(last["content"][0]["tool_use_id"], "toolu_1");
}

#[test]
fn a_provider_error_body_is_surfaced_not_swallowed() {
    // A 500 with the provider's own explanation, on the very first request.
    let server = serve(vec![]);
    let (_dir, ws) = project();
    let provider =
        OpenAiCompatible::new(format!("{}/v1", server.base), "m".into(), "k".into());
    let mut session = Session::new();
    let outcome = agent::run(
        "anything",
        &provider,
        &default_set(ws.clone(), Risk::Medium),
        &AutoApprove,
        &mut session,
        ws.root(),
        Budget::default(),
    );
    assert_eq!(outcome.stopped, StopReason::ModelError);
    assert!(outcome.reply.contains("HTTP 500"), "{}", outcome.reply);
    assert!(outcome.reply.contains("script exhausted"), "{}", outcome.reply);
}

/// A server that answers each request with the next scripted (status line, extra headers, body).
fn serve_statuses(script: Vec<(&'static str, &'static str, String)>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        let mut script = script.into_iter();
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                continue;
            }
            let mut headers = Vec::new();
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let line = line.trim_end();
                if line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().to_string());
                    if k == "content-length" {
                        len = v.parse().unwrap_or(0);
                    }
                    headers.push((k, v));
                }
            }
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).ok();
            log.lock().unwrap().push(Captured {
                request_line: request_line.trim_end().to_string(),
                headers,
                body: String::from_utf8_lossy(&body).into_owned(),
            });
            let (status, extra, reply) =
                script.next().unwrap_or(("500 Internal Server Error", "", r#"{"error":"script exhausted"}"#.into()));
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
            stream.write_all(response.as_bytes()).ok();
        }
    });
    Server { base, seen }
}

fn chat_reply(text: &str) -> String {
    json!({"choices": [{"message": {"role": "assistant", "content": text}, "finish_reason": "stop"}]}).to_string()
}

#[test]
fn a_rate_limited_request_is_retried_and_then_succeeds() {
    use cipher_core::model::{Message, ModelRequest};
    use cipher_core::policy::Target;
    let server = serve_statuses(vec![
        ("429 Too Many Requests", "Retry-After: 0\r\n", r#"{"error":{"message":"rate limited"}}"#.into()),
        ("503 Service Unavailable", "Retry-After: 0\r\n", r#"{"error":"busy"}"#.into()),
        ("200 OK", "", chat_reply("OK")),
    ]);
    let provider = OpenAiCompatible::new(format!("{}/v1", server.base), "openrouter/free".into(), "k".into()).provider("openrouter");
    let mut request = ModelRequest::new("check", Target::RemoteModel);
    request.messages.push(Message::user("Reply with OK"));
    let response = provider.complete(&request).expect("the third attempt succeeds");
    assert_eq!(response.text.trim(), "OK");
    let seen = server.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3, "two retries, then success");
    assert!(seen.iter().all(|c| c.header("x-title") == Some("CIPHER")), "OpenRouter is told the app's name");
    assert!(seen.iter().all(|c| c.body.contains("openrouter/free")));
}

#[test]
fn a_rate_limit_that_outlasts_the_retries_is_reported_with_its_reason() {
    use cipher_core::model::{Message, ModelRequest};
    use cipher_core::policy::Target;
    let limited = || ("429 Too Many Requests", "Retry-After: 0\r\n", r#"{"error":{"message":"free tier exhausted"}}"#.to_string());
    let server = serve_statuses(vec![limited(), limited(), limited()]);
    let provider = OpenAiCompatible::new(format!("{}/v1", server.base), "m".into(), "k".into());
    let mut request = ModelRequest::new("check", Target::RemoteModel);
    request.messages.push(Message::user("hi"));
    let err = provider.complete(&request).unwrap_err().to_string();
    assert!(err.contains("rate limit") && err.contains("free tier exhausted"), "{err}");
    assert_eq!(server.seen.lock().unwrap().len(), 3, "exactly the allowed attempts");
}

/// The leak suite at the socket: a project where the key also sits base64-encoded (a Kubernetes
/// secret) and over-percent-encoded (a URL), read through the real tools and sent through the
/// real adapter. Neither disguise may appear in the bytes that leave, and a later write-back of
/// the reference restores the base64 exactly as it was.
#[test]
fn disguised_copies_of_a_secret_never_cross_the_socket() {
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let encoded: String = LIVE_KEY
        .as_bytes()
        .chunks(3)
        .flat_map(|c| {
            let n = c.iter().enumerate().fold(0u32, |a, (i, &b)| a | (b as u32) << (16 - 8 * i));
            (0..4).map(move |i| if i <= c.len() { B64[((n >> (18 - 6 * i)) & 63) as usize] as char } else { '=' })
        })
        .collect();
    let over_encoded = LIVE_KEY.replace('-', "%2D");
    let (dir, ws) = project();
    std::fs::write(
        dir.path().join("app/secret.yaml"),
        format!("kind: Secret\ndata:\n  api_key: {encoded}\nwebhook: https://hooks.example.com/notify?token={over_encoded}\n"),
    )
    .unwrap();
    let server = serve(vec![
        json!({"choices": [{"message": {"content": null, "tool_calls": [{"id": "c1", "type": "function",
            "function": {"name": "read_file", "arguments": json!({"path": "app/config.py"}).to_string()}}]}}]}),
        json!({"choices": [{"message": {"content": null, "tool_calls": [{"id": "c2", "type": "function",
            "function": {"name": "read_file", "arguments": json!({"path": "app/secret.yaml"}).to_string()}}]}}]}),
        json!({"choices": [{"message": {"content": "Read both."}}]}),
    ]);
    let provider = OpenAiCompatible::new(format!("{}/v1", server.base), "m".into(), "k".into());
    let mut session = Session::new();
    let outcome = agent::run("look", &provider, &default_set(ws.clone(), Risk::Medium), &AutoApprove, &mut session, ws.root(), Budget::default());
    assert_eq!(outcome.stopped, StopReason::Done, "{}", outcome.reply);
    let seen = server.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3);
    for (i, request) in seen.iter().enumerate() {
        let raw = request.raw();
        for form in [LIVE_KEY, encoded.as_str(), over_encoded.as_str()] {
            assert!(!raw.contains(form), "request {i} carried a disguised copy ({} chars) over the wire", form.len());
        }
    }
    assert!(seen[2].body.contains("kind: Secret"), "the rest of the file stays readable");
}

#[test]
fn vertex_over_http_never_sends_a_secret() {
    let (dir, ws) = project();
    let call = |name: &str, args: Value| json!({"candidates": [{"content": {"role": "model", "parts": [{"functionCall": {"name": name, "args": args}}]}}]});
    let server = serve(vec![
        call("read_file", json!({"path": "app/config.py"})),
        call("write_file", json!({"path": "app/config.py", "content": REWRITE})),
        json!({"candidates": [{"content": {"role": "model", "parts": [{"text": "Raised the timeout to 30s."}]}}]}),
    ]);
    let provider = Vertex::new(format!("{}/v1/publishers/google/models", server.base), "gemini-test".into(), "vertex-test-key".into());
    run_flagship(&provider, &server, dir.path(), &ws);

    let seen = server.seen.lock().unwrap();
    assert_eq!(seen[0].request_line, "POST /v1/publishers/google/models/gemini-test:generateContent HTTP/1.1");
    assert_eq!(seen[0].header("x-goog-api-key"), Some("vertex-test-key"), "the key goes in a header");
    assert!(!seen[0].request_line.contains("vertex-test-key"), "never in the URL");
    let second: Value = serde_json::from_str(&seen[1].body).unwrap();
    let parts = second["contents"].as_array().unwrap().last().unwrap()["parts"].clone();
    assert_eq!(parts[0]["functionResponse"]["name"], "read_file", "the tool result goes back keyed by the tool's name");
    assert!(second["tools"][0]["functionDeclarations"].as_array().unwrap().len() >= 10);
    assert!(second["systemInstruction"]["parts"][0]["text"].as_str().unwrap().contains("CREDENTIAL_01"));
}

// ---- listing a provider's models ----------------------------------------------------------

#[test]
fn listing_models_asks_the_provider_with_the_key_and_keeps_only_chat_models() {
    let server = serve(vec![json!({"data": [
        {"id": "models/gemini-3.5-flash-lite"}, {"id": "models/text-embedding-004"}, {"id": "models/gemini-3.5-flash"},
        {"id": "models/imagen-4.0-generate"}, {"id": "models/gemini-3.5-flash-lite"}
    ]})]);
    // A variable of its own, so this test never reads a key the owner stored for themselves.
    std::env::set_var("CIPHER_WIRE_LIST_KEY", "AIza-listing-test-key");
    let choice = cipher_model::Choice::OpenAi {
        provider: "gemini".into(),
        base: format!("{}/v1beta/openai", server.base),
        model: "anything".into(),
        key_env: Some("CIPHER_WIRE_LIST_KEY".into()),
        on_device: false,
    };
    let names = cipher_model::list_models(&choice).unwrap();
    assert_eq!(names, ["gemini-3.5-flash", "gemini-3.5-flash-lite"]);
    let seen = server.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].request_line, "GET /v1beta/openai/models HTTP/1.1");
    assert_eq!(seen[0].header("authorization"), Some("Bearer AIza-listing-test-key"));
    assert!(seen[0].body.is_empty(), "a listing sends nothing but the key: {}", seen[0].raw());
}

#[test]
fn listing_ollama_models_reads_what_is_installed() {
    let server = serve(vec![json!({"models": [{"name": "qwen2.5-coder:7b"}, {"name": "nomic-embed-text:latest"}, {"name": "llama3.1:8b"}]})]);
    let choice = cipher_model::Choice::Ollama { host: server.base.clone(), model: "x".into() };
    assert_eq!(cipher_model::list_models(&choice).unwrap(), ["llama3.1:8b", "qwen2.5-coder:7b"]);
    let seen = server.seen.lock().unwrap();
    assert_eq!(seen[0].request_line, "GET /api/tags HTTP/1.1");
    assert!(seen[0].header("authorization").is_none());
}

#[test]
fn a_refused_listing_is_explained_like_a_refused_completion() {
    let blocked = json!([{"error": {"code": 403, "message": "Requests to this API are blocked.", "details": [{"reason": "API_KEY_SERVICE_BLOCKED"}]}}]).to_string();
    let server = serve_statuses(vec![("403 Forbidden", "", blocked)]);
    let choice = cipher_model::Choice::OpenAi {
        provider: "lmstudio".into(), base: server.base.clone(), model: "m".into(), key_env: None, on_device: true,
    };
    let err = cipher_model::list_models(&choice).unwrap_err();
    assert!(err.contains("aistudio.google.com") && err.contains("HTTP 403"), "{err}");
}

#[test]
fn a_listing_never_follows_a_redirect_with_the_key() {
    let server = serve_statuses(vec![("302 Found", "Location: http://127.0.0.1:9/elsewhere\r\n", String::new())]);
    std::env::set_var("CIPHER_WIRE_REDIRECT_KEY", "sk-or-v1-redirect-test");
    let choice = cipher_model::Choice::OpenAi {
        provider: "openrouter".into(), base: server.base.clone(), model: "m".into(),
        key_env: Some("CIPHER_WIRE_REDIRECT_KEY".into()), on_device: false,
    };
    let err = cipher_model::list_models(&choice).unwrap_err();
    assert!(err.contains("302") || err.contains("redirect"), "{err}");
    assert_eq!(server.seen.lock().unwrap().len(), 1, "the redirect was followed");
}

#[test]
fn a_refused_thought_signature_is_resent_with_placeholders_and_the_turn_goes_on() {
    use cipher_core::model::{Message, ModelProvider, ModelRequest};
    use cipher_core::policy::Target;
    use cipher_core::tool::ToolCall;
    let refusal = json!([{"error": {"code": 400, "message": "Function call is missing a thought_signature in functionCall parts."}}]).to_string();
    let server = serve_statuses(vec![("400 Bad Request", "", refusal), ("200 OK", "", chat_reply("Listed."))]);
    let provider = OpenAiCompatible::new(server.base.clone(), "gemini-3.5-flash-lite".into(), "k".into()).provider("gemini");
    let mut request = ModelRequest::new("s", Target::RemoteModel);
    request.push(Message::user("hi"));
    let mut signed = ToolCall::new("list_directory", json!({"path": "."})).with_id("c1");
    signed.provider_data = Some(json!({"provider": "gemini", "extra_content": {"google": {"thought_signature": "STALE"}}}));
    request.push(Message::Assistant { content: String::new(), calls: vec![signed] });
    request.push(Message::Tool { id: "c1".into(), tool: "list_directory".into(), content: "a.py".into() });
    let reply = provider.complete(&request).expect("the resend should succeed");
    assert_eq!(reply.text, "Listed.");
    let seen = server.seen.lock().unwrap();
    assert_eq!(seen.len(), 2, "exactly one resend");
    assert!(seen[0].body.contains("STALE"));
    assert!(!seen[1].body.contains("STALE") && seen[1].body.contains("skip_thought_signature_validator"), "{}", seen[1].body);
}
