//! The API over real HTTP: a real listener on a real port, a real client, and raw TCP for the
//! requests an ordinary client will not forge.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use cipher_api::{new_token, start, Harness, Running, Tokens};
use cipher_core::agent::Scripted;
use cipher_core::audit::Risk;
use cipher_core::model::{ModelError, ModelProvider, ModelRequest, ModelResponse};
use cipher_core::tool::ToolCall;
use serde_json::{json, Value};

const KEY: &str = "sk-live-4f8a2bd91c7e5506";

struct Api {
    running: Option<Running>,
    tokens: Tokens,
    _dir: tempfile::TempDir,
}

impl Api {
    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.running.as_ref().unwrap().port)
    }
    fn port(&self) -> u16 {
        self.running.as_ref().unwrap().port
    }
}

impl Drop for Api {
    fn drop(&mut self) {
        if let Some(r) = self.running.take() {
            r.stop();
        }
    }
}

fn serve_with(provider: Box<dyn ModelProvider>) -> Api {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.py"), format!("API_KEY = \"{KEY}\"\nTIMEOUT = 3\n")).unwrap();
    let ws = cipher_tools::Workspace::new(dir.path()).unwrap();
    let tokens = Tokens { operator: new_token(), viewer: new_token() };
    let harness = Harness {
        provider,
        registry: cipher_tools::default_set(ws.clone(), Risk::Medium),
        patterns: vec![],
        store: None,
        workspace: ws.root().to_path_buf(),
        roles: Vec::new(),
        max_tasks: 8,
    };
    let running = start(0, tokens.clone(), harness).unwrap();
    Api { running: Some(running), tokens, _dir: dir }
}

fn serve(turns: Vec<ModelResponse>) -> Api {
    serve_with(Box::new(Scripted::new(turns)))
}

fn call(tool: &str, arguments: Value) -> ModelResponse {
    ModelResponse { text: String::new(), calls: vec![ToolCall::new(tool, arguments)] }
}

fn reply(text: &str) -> ModelResponse {
    ModelResponse { text: text.into(), calls: vec![] }
}

/// (status, body) for any request, success or not.
fn send(method: &str, url: &str, token: Option<&str>, body: Option<Value>) -> (u16, Value) {
    let mut req = ureq::request(method, url);
    if let Some(t) = token {
        req = req.set("Authorization", &format!("Bearer {t}"));
    }
    let result = match body {
        Some(b) => req.send_json(b),
        None => req.call(),
    };
    let response = match result {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => panic!("transport error: {e}"),
    };
    let status = response.status();
    let text = response.into_string().unwrap();
    (status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
}

/// A request written by hand, for headers a normal client will not let you forge.
fn raw(port: u16, request: &str) -> u16 {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut buf = String::new();
    let _ = stream.read_to_string(&mut buf);
    buf.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0)
}

fn create(api: &Api) -> String {
    let (status, body) = send("POST", &api.url("/sessions"), Some(&api.tokens.operator), Some(json!({})));
    assert_eq!(status, 201, "{body}");
    body["id"].as_str().unwrap().to_string()
}

#[test]
fn health_needs_no_token_and_says_nothing_else() {
    let api = serve(vec![]);
    let (status, body) = send("GET", &api.url("/health"), None, None);
    assert_eq!((status, body), (200, json!({"ok": true})));
}

#[test]
fn every_other_endpoint_needs_a_valid_token() {
    let api = serve(vec![]);
    assert_eq!(send("GET", &api.url("/sessions"), None, None).0, 401);
    assert_eq!(send("GET", &api.url("/sessions"), Some("not-the-token"), None).0, 401);
    assert_eq!(send("GET", &api.url("/sessions"), Some(&api.tokens.viewer), None).0, 200);
}

#[test]
fn the_viewer_token_cannot_run_anything() {
    let api = serve(vec![]);
    let (status, _) = send("POST", &api.url("/sessions"), Some(&api.tokens.viewer), Some(json!({})));
    assert_eq!(status, 403);
    let id = create(&api);
    let (status, _) = send(
        "POST",
        &api.url(&format!("/sessions/{id}/run")),
        Some(&api.tokens.viewer),
        Some(json!({"goal": "anything"})),
    );
    assert_eq!(status, 403);
}

#[test]
fn a_request_for_another_host_name_is_refused() {
    // What a DNS-rebinding page would send: the right address, the attacker's host name.
    let api = serve(vec![]);
    let status = raw(
        api.port(),
        "GET /health HTTP/1.1\r\nHost: attacker.example:80\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 403);
}

#[test]
fn a_browser_request_is_refused_even_with_the_token() {
    let api = serve(vec![]);
    let response = ureq::get(&api.url("/sessions"))
        .set("Authorization", &format!("Bearer {}", api.tokens.operator))
        .set("Origin", "https://evil.example")
        .call();
    let status = match response {
        Ok(r) => r.status(),
        Err(ureq::Error::Status(code, _)) => code,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(status, 403);
}

#[test]
fn bodies_must_be_json_bounded_and_well_formed() {
    let api = serve(vec![]);
    let auth = format!("Bearer {}", api.tokens.operator);
    let status = |r: Result<ureq::Response, ureq::Error>| match r {
        Ok(r) => r.status(),
        Err(ureq::Error::Status(code, _)) => code,
        Err(e) => panic!("{e}"),
    };
    let form = ureq::post(&api.url("/sessions"))
        .set("Authorization", &auth)
        .set("Content-Type", "application/x-www-form-urlencoded")
        .send_string("resume=latest");
    assert_eq!(status(form), 415, "a plain HTML form must not be able to post here");

    let broken = ureq::post(&api.url("/sessions"))
        .set("Authorization", &auth)
        .set("Content-Type", "application/json")
        .send_string("{not json");
    assert_eq!(status(broken), 400);

    let huge = ureq::post(&api.url("/sessions"))
        .set("Authorization", &auth)
        .set("Content-Type", "application/json")
        .send_string(&format!("{{\"x\": \"{}\"}}", "a".repeat(cipher_api::MAX_BODY + 10)));
    assert_eq!(status(huge), 413);
}

#[test]
fn a_run_returns_references_unless_real_values_are_asked_for() {
    let api = serve(vec![
        call("read_file", json!({"path": "config.py"})),
        reply("The key is CREDENTIAL_01 and the timeout is 3."),
        call("read_file", json!({"path": "config.py"})),
        reply("The key is CREDENTIAL_01."),
    ]);
    let id = create(&api);
    let run = api.url(&format!("/sessions/{id}/run"));

    let (status, body) = send("POST", &run, Some(&api.tokens.operator), Some(json!({"goal": "read the config"})));
    assert_eq!(status, 200, "{body}");
    let text = body.to_string();
    assert!(!text.contains(KEY), "the key came back over the API:\n{text}");
    assert!(body["reply"].as_str().unwrap().contains("CREDENTIAL_01"));
    assert_eq!(body["rehydrated"], false);
    assert!(body["steps"][0]["observed"].as_str().unwrap().contains("CREDENTIAL_01"));

    let (_, body) = send(
        "POST",
        &run,
        Some(&api.tokens.operator),
        Some(json!({"goal": "again", "rehydrate": true})),
    );
    assert!(body["reply"].as_str().unwrap().contains(KEY), "{body}");
    assert_eq!(body["rehydrated"], true);
}

#[test]
fn unattended_means_a_tool_needing_approval_is_refused_unless_named() {
    let api = serve(vec![
        call("run_command", json!({"command": "git status"})),
        reply("could not run it"),
        call("run_command", json!({"command": "git status"})),
        reply("ran it"),
    ]);
    let id = create(&api);
    let run = api.url(&format!("/sessions/{id}/run"));

    let (_, body) = send("POST", &run, Some(&api.tokens.operator), Some(json!({"goal": "status"})));
    assert_eq!(body["steps"][0]["permitted"], false);
    assert!(body["steps"][0]["denial_reason"].as_str().unwrap().contains("did not approve"));

    let (_, body) = send(
        "POST",
        &run,
        Some(&api.tokens.operator),
        Some(json!({"goal": "status", "approve": ["run_command"]})),
    );
    assert_eq!(body["steps"][0]["permitted"], true, "{body}");
}

#[test]
fn a_direct_tool_call_is_protected_and_stays_out_of_the_conversation() {
    let api = serve(vec![]);
    let id = create(&api);
    let (status, body) = send(
        "POST",
        &api.url(&format!("/sessions/{id}/tool")),
        Some(&api.tokens.operator),
        Some(json!({"tool": "read_file", "arguments": {"path": "config.py"}})),
    );
    assert_eq!(status, 200, "{body}");
    let observed = body["observed"].as_str().unwrap();
    assert!(observed.contains("CREDENTIAL_01") && !observed.contains(KEY), "{observed}");

    let (_, info) = send("GET", &api.url(&format!("/sessions/{id}")), Some(&api.tokens.viewer), None);
    assert_eq!(info["messages"], 0, "a direct call became model context");
    assert_eq!(info["protected_values"], 1);
}

#[test]
fn the_viewer_can_read_the_trail_and_traces_and_no_value_is_in_them() {
    let api = serve(vec![call("read_file", json!({"path": "config.py"})), reply("done")]);
    let id = create(&api);
    send(
        "POST",
        &api.url(&format!("/sessions/{id}/run")),
        Some(&api.tokens.operator),
        Some(json!({"goal": "read it"})),
    );

    let (status, audit) = send("GET", &api.url(&format!("/sessions/{id}/audit")), Some(&api.tokens.viewer), None);
    assert_eq!(status, 200);
    assert!(!audit.to_string().contains(KEY));
    assert!(audit["records"].as_array().unwrap().len() > 3);

    let (status, privacy) =
        send("GET", &api.url(&format!("/sessions/{id}/privacy")), Some(&api.tokens.viewer), None);
    assert_eq!(status, 200);
    assert!(!privacy.to_string().contains(KEY));
    assert!(privacy["traces"]["CREDENTIAL_01"].as_array().unwrap().len() >= 2, "{privacy}");
    assert_eq!(privacy["summary"]["raw_values_exposed"], 0);
}

#[test]
fn unknown_sessions_and_wrong_methods_are_reported_plainly() {
    let api = serve(vec![]);
    let op = Some(api.tokens.operator.as_str());
    assert_eq!(send("GET", &api.url("/sessions/nope"), op, None).0, 404);
    assert_eq!(send("POST", &api.url("/sessions/nope/run"), op, Some(json!({"goal": "x"}))).0, 404);
    assert_eq!(send("PUT", &api.url("/sessions"), op, Some(json!({}))).0, 405);
    assert_eq!(send("GET", &api.url("/nowhere"), op, None).0, 404);
    let id = create(&api);
    assert_eq!(send("DELETE", &api.url(&format!("/sessions/{id}")), op, None).0, 200);
    assert_eq!(send("GET", &api.url(&format!("/sessions/{id}")), op, None).0, 404);
}

/// A model that takes its time, so two requests can overlap.
struct Slow;
impl ModelProvider for Slow {
    fn name(&self) -> String {
        "slow".into()
    }
    fn is_local(&self) -> bool {
        true
    }
    fn complete(&self, _r: &ModelRequest) -> Result<ModelResponse, ModelError> {
        std::thread::sleep(Duration::from_millis(800));
        Ok(ModelResponse { text: "done".into(), calls: vec![] })
    }
}

#[test]
fn a_second_turn_on_a_busy_session_is_refused_not_interleaved() {
    let api = serve_with(Box::new(Slow));
    let id = create(&api);
    let url = api.url(&format!("/sessions/{id}/run"));
    let token = api.tokens.operator.clone();
    let first = {
        let (url, token) = (url.clone(), token.clone());
        std::thread::spawn(move || send("POST", &url, Some(&token), Some(json!({"goal": "one"}))).0)
    };
    std::thread::sleep(Duration::from_millis(250));
    let second = send("POST", &url, Some(&token), Some(json!({"goal": "two"}))).0;
    assert_eq!(second, 409);
    assert_eq!(first.join().unwrap(), 200);
    // Reads were never blocked out: once the turn ends, the session is readable again.
    assert_eq!(send("GET", &api.url(&format!("/sessions/{id}")), Some(&token), None).0, 200);
}

#[test]
fn a_crew_run_over_the_api_returns_the_planners_reports_without_values() {
    let api = serve(vec![
        call("assign", json!({"role": "researcher", "task": "Report what config.py sets."})),
        call("read_file", json!({"path": "config.py"})),
        reply("It sets TIMEOUT = 3 and API_KEY to CREDENTIAL_01."),
        reply("config.py sets a 3 second timeout."),
    ]);
    let id = create(&api);
    let (status, body) = send(
        "POST",
        &api.url(&format!("/sessions/{id}/run")),
        Some(&api.tokens.operator),
        Some(json!({"goal": "what is in config.py?", "crew": true})),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["steps"][0]["tool"], "assign");
    assert!(body["steps"][0]["observed"].as_str().unwrap().contains("researcher finished"));
    assert!(!body.to_string().contains(KEY), "{body}");
}

#[test]
fn an_unattended_write_has_to_be_named_in_approve() {
    // Found by writing a client: `approve: []` reads as an allowlist, but only the tools that
    // set `requires_confirmation` ever consulted the approver, so a write went through unasked
    // and truncated a real file. Over HTTP there is nobody watching the step go by.
    let api = serve(vec![]);
    let id = create(&api);
    let target = api._dir.path().join("config.py");
    let before = std::fs::read_to_string(&target).unwrap();

    let (status, body) = send(
        "POST",
        &api.url(&format!("/sessions/{id}/tool")),
        Some(&api.tokens.operator),
        Some(json!({"tool": "write_file", "arguments": {"path": "config.py", "content": "x"}})),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["permitted"], false, "{body}");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), before, "the file was written anyway");

    let (status, body) = send(
        "POST",
        &api.url(&format!("/sessions/{id}/tool")),
        Some(&api.tokens.operator),
        Some(json!({
            "tool": "write_file",
            "arguments": {"path": "config.py", "content": "x"},
            "approve": ["write_file"],
        })),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["permitted"], true, "{body}");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "x", "naming it should let it run");
}

#[test]
fn a_read_still_needs_no_approval() {
    // The floor is about changing things. A harness that asked before every read would be
    // unusable, and a read is where the privacy engine does its work anyway.
    let api = serve(vec![]);
    let id = create(&api);
    let (status, body) = send(
        "POST",
        &api.url(&format!("/sessions/{id}/tool")),
        Some(&api.tokens.operator),
        Some(json!({"tool": "read_file", "arguments": {"path": "config.py"}})),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["permitted"], true, "{body}");
}

#[test]
fn asking_for_the_real_value_is_recorded_as_an_exposure() {
    // Also found by writing a client: `rehydrate: true` handed the value back and the trail
    // said nothing, so the one operation that takes a secret out of the vault and puts it on a
    // socket was the one with no record of having happened.
    let api = serve(vec![]);
    let id = create(&api);
    let body = json!({"tool": "read_file", "arguments": {"path": "config.py"}, "approve": ["read_file"]});

    let (_, protected) = send("POST", &api.url(&format!("/sessions/{id}/tool")), Some(&api.tokens.operator), Some(body.clone()));
    assert!(!protected["observed"].as_str().unwrap().contains(KEY));
    let (_, trail) = send("GET", &api.url(&format!("/sessions/{id}/audit")), Some(&api.tokens.viewer), None);
    let rehydrations = |t: &Value| {
        t["records"].as_array().unwrap().iter().filter(|r| r["event"]["event"] == "rehydrated").count()
    };
    assert_eq!(rehydrations(&trail), 0, "nothing was exposed yet");

    let mut asked = body;
    asked["rehydrate"] = json!(true);
    let (_, real) = send("POST", &api.url(&format!("/sessions/{id}/tool")), Some(&api.tokens.operator), Some(asked));
    assert!(real["observed"].as_str().unwrap().contains(KEY), "rehydrate must return the value");

    let (_, trail) = send("GET", &api.url(&format!("/sessions/{id}/audit")), Some(&api.tokens.viewer), None);
    assert_eq!(rehydrations(&trail), 1, "{trail}");
    let (_, privacy) = send("GET", &api.url(&format!("/sessions/{id}/privacy")), Some(&api.tokens.viewer), None);
    assert_eq!(privacy["summary"]["rehydrations"], 1, "{privacy}");
}
