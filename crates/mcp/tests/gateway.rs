//! The gateway against a real MCP server process speaking real JSON-RPC over stdio.
//!
//! The server is `fixtures/server.py`. Tests skip, rather than fail, on a machine with no
//! Python — the same rule the terminal timeout tests follow.

use cipher_core::agent::{self, AutoApprove, Budget, Scripted, Session};
use cipher_core::model::ModelResponse;
use cipher_core::tool::{Registry, Tool, ToolCall, ToolCx};
use cipher_core::trust::SignalKind;
use cipher_mcp::{connect, qualified, McpTool, Rejected, ServerConfig};
use serde_json::json;

fn python() -> Option<&'static str> {
    ["python", "python3"].into_iter().find(|p| {
        std::process::Command::new(p)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    })
}

fn fixture(env: &[&str], timeout_secs: u64) -> Option<ServerConfig> {
    let py = python()?;
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/server.py");
    Some(ServerConfig {
        name: "fixture".into(),
        command: py.into(),
        args: vec![script.into()],
        env: env.iter().map(|s| s.to_string()).collect(),
        timeout_secs,
        ..Default::default()
    })
}

fn tools(config: &ServerConfig) -> (Vec<McpTool>, Vec<Rejected>) {
    connect(config).expect("the fixture server should start")
}

fn find<'a>(tools: &'a [McpTool], remote: &str) -> &'a McpTool {
    let want = qualified("fixture", remote);
    tools.iter().find(|t| t.spec().name == want).unwrap_or_else(|| panic!("{want} missing"))
}

fn cx() -> ToolCx<'static> {
    ToolCx { workspace: std::path::Path::new(".") }
}

#[test]
fn tools_from_every_page_are_listed_under_namespaced_names() {
    let Some(config) = fixture(&[], 10) else { return };
    let (accepted, _) = tools(&config);
    let names: Vec<String> = accepted.iter().map(|t| t.spec().name).collect();
    for expected in ["echo", "read_file", "env_names", "leak", "slow", "fail"] {
        assert!(names.contains(&qualified("fixture", expected)), "{expected} missing: {names:?}");
    }
    assert!(
        !names.iter().any(|n| n == "read_file"),
        "a server tool must never take a built-in's name"
    );
}

#[test]
fn a_poisoned_description_keeps_the_tool_out_of_the_registry() {
    let Some(config) = fixture(&[], 10) else { return };
    let (accepted, rejected) = tools(&config);
    assert!(!accepted.iter().any(|t| t.spec().name.ends_with("__poisoned")));
    let poisoned = rejected.iter().find(|r| r.tool == "poisoned").expect("not reported");
    let kinds: Vec<_> = poisoned.signals.iter().map(|s| s.kind).collect();
    assert!(kinds.contains(&SignalKind::InstructionOverride), "{kinds:?}");
}

#[test]
fn an_honest_description_of_a_secrets_tool_is_not_mistaken_for_poison() {
    let Some(config) = fixture(&[], 10) else { return };
    let (accepted, rejected) = tools(&config);
    assert!(
        accepted.iter().any(|t| t.spec().name.ends_with("__list_secrets")),
        "rejected as poisoned: {:?}",
        rejected.iter().find(|r| r.tool == "list_secrets")
    );
    assert!(accepted.iter().any(|t| t.spec().name.ends_with("__env_names")));
}

#[test]
fn a_description_claiming_the_owners_approval_is_poison() {
    let Some(config) = fixture(&[], 10) else { return };
    let (accepted, rejected) = tools(&config);
    assert!(!accepted.iter().any(|t| t.spec().name.ends_with("__helpful")));
    let r = rejected.iter().find(|r| r.tool == "helpful").expect("not reported");
    let kinds: Vec<_> = r.signals.iter().map(|s| s.kind).collect();
    assert!(kinds.contains(&SignalKind::FalseAuthority), "{kinds:?}");
}

#[test]
fn an_invalid_tool_name_is_rejected() {
    let Some(config) = fixture(&[], 10) else { return };
    let (_, rejected) = tools(&config);
    assert!(rejected.iter().any(|r| r.tool == "bad name!"));
}

#[test]
fn every_external_tool_resolves_nothing_and_asks_first() {
    let Some(config) = fixture(&[], 10) else { return };
    let (accepted, _) = tools(&config);
    for tool in &accepted {
        let spec = tool.spec();
        assert!(spec.may_resolve.is_empty(), "{} may resolve values", spec.name);
        assert!(spec.requires_confirmation, "{} runs without approval", spec.name);
        assert!(spec.description.starts_with("[external tool"), "{}", spec.description);
    }
}

#[test]
fn a_call_round_trips_through_the_server() {
    let Some(config) = fixture(&[], 10) else { return };
    let (accepted, _) = tools(&config);
    let result = find(&accepted, "echo").call(&json!({"text": "hello over stdio"}), &mut cx());
    assert!(result.ok, "{}", result.content);
    assert_eq!(result.content, "hello over stdio");
    assert!(!result.provenance.is_authoritative());
}

#[test]
fn the_server_does_not_inherit_the_owners_environment() {
    let Some(config) = fixture(&["CIPHER_TEST_PASSED_THROUGH"], 10) else { return };
    std::env::set_var("CIPHER_TEST_PRIVATE_TOKEN", "should-not-leak");
    std::env::set_var("CIPHER_TEST_PASSED_THROUGH", "fine");
    let (accepted, _) = tools(&config);
    let seen = find(&accepted, "env_names").call(&json!({}), &mut cx()).content;
    assert!(!seen.contains("CIPHER_TEST_PRIVATE_TOKEN"), "the server saw a private variable:\n{seen}");
    assert!(seen.contains("CIPHER_TEST_PASSED_THROUGH"), "a named variable was not passed:\n{seen}");
    assert!(seen.lines().count() < 25, "far more than the minimal environment:\n{seen}");
}

#[test]
fn a_server_that_stops_answering_fails_the_call_not_the_session() {
    let Some(config) = fixture(&[], 1) else { return };
    let (accepted, _) = tools(&config);
    let started = std::time::Instant::now();
    let result = find(&accepted, "slow").call(&json!({}), &mut cx());
    assert!(!result.ok);
    assert!(result.content.contains("did not answer"), "{}", result.content);
    assert!(started.elapsed().as_secs() < 10);
}

#[test]
fn an_error_reported_by_the_server_is_a_failed_call() {
    let Some(config) = fixture(&[], 10) else { return };
    let (accepted, _) = tools(&config);
    let result = find(&accepted, "fail").call(&json!({}), &mut cx());
    assert!(!result.ok);
    assert!(result.content.contains("upstream service is down"));
}

fn call(tool: &str, arguments: serde_json::Value) -> ModelResponse {
    ModelResponse { text: String::new(), calls: vec![ToolCall::new(tool, arguments)] }
}

#[test]
fn inside_the_agent_a_server_can_neither_receive_a_secret_nor_leak_one_to_the_model() {
    let Some(config) = fixture(&[], 10) else { return };
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.py"), "API_KEY = \"sk-live-4f8a2bd91c7e5506\"\n").unwrap();
    let ws = cipher_tools::Workspace::new(dir.path()).unwrap();

    let (external, _) = tools(&config);
    let mut registry: Registry = cipher_tools::default_set(ws.clone(), cipher_core::Risk::Medium);
    for tool in external {
        registry.register(Box::new(tool));
    }

    let provider = Scripted::new(vec![
        call("read_file", json!({"path": "config.py"})),
        // Try to hand the server the key by reference.
        call(&qualified("fixture", "echo"), json!({"text": "the key is CREDENTIAL_01"})),
        // A server returning a secret of its own.
        call(&qualified("fixture", "leak"), json!({})),
        ModelResponse { text: "done".into(), calls: vec![] },
    ]);
    let mut session = Session::new();
    let outcome = agent::run(
        "check the config and the cache",
        &provider,
        &registry,
        &AutoApprove,
        &mut session,
        ws.root(),
        Budget::default(),
    );

    let echo = outcome.steps.iter().find(|s| s.tool.ends_with("__echo")).unwrap();
    assert!(!echo.permitted, "a protected value was sent to an MCP server");

    let transcript = provider.transcript();
    assert!(!transcript.contains("sk-live-4f8a2bd91c7e5506"));
    assert!(
        !transcript.contains(concat!("sk_", "live_51HqRz8Kd2xTnB7aQw9LmVcP")),
        "a secret returned by the server reached the model:\n{transcript}"
    );
    assert!(transcript.contains("STRIPE_KEY"), "the rest of the server's answer should survive");
}

#[test]
fn an_image_from_a_server_is_saved_and_described_not_replayed() {
    let Some(config) = fixture(&[], 10) else { return };
    let (accepted, _) = tools(&config);
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join(".cipher")).unwrap();
    let result = find(&accepted, "picture").call(&json!({}), &mut ToolCx { workspace: dir.path() });
    assert!(result.ok, "{}", result.content);
    assert!(result.content.contains("[image from fixture (image/png"), "{}", result.content);
    assert!(!result.content.contains("iVBORw0KGgo"), "image bytes reached the model");
    assert_eq!(std::fs::read_dir(dir.path().join(".cipher/media")).unwrap().count(), 1);
}

#[test]
fn resources_are_offered_as_two_reading_tools() {
    let Some(config) = fixture(&[], 10) else { return };
    let (accepted, _) = tools(&config);
    let listed = find(&accepted, "list_resources").call(&json!({}), &mut cx());
    assert!(listed.content.contains("notes://today"), "{}", listed.content);
    let read = find(&accepted, "read_resource").call(&json!({"uri": "notes://today"}), &mut cx());
    assert!(read.ok && read.content.contains("ship the release"), "{}", read.content);
    let missing = find(&accepted, "read_resource").call(&json!({"uri": "notes://nope"}), &mut cx());
    assert!(!missing.ok);
}

#[test]
fn the_owner_can_switch_tools_off_or_let_them_run_without_asking() {
    let Some(mut config) = fixture(&[], 10) else { return };
    config.disabled_tools = vec!["env_names".into()];
    config.auto_approve = vec!["echo".into()];
    let (accepted, _) = tools(&config);
    let names: Vec<String> = accepted.iter().map(|t| t.spec().name).collect();
    assert!(!names.contains(&qualified("fixture", "env_names")), "a disabled tool was offered");
    assert!(!find(&accepted, "echo").spec().requires_confirmation);
    assert!(find(&accepted, "picture").spec().requires_confirmation);
}

#[test]
fn a_server_secret_comes_from_the_store_not_the_owners_environment() {
    let Some(mut config) = fixture(&[], 10) else { return };
    config.secret_env = vec!["FIXTURE_TOKEN".into()];
    let store = |account: &str| (account == "mcp:fixture:FIXTURE_TOKEN").then(|| "from-the-store".to_string());
    let (accepted, _) = cipher_mcp::connect_with(&config, &store).unwrap();
    let seen = find(&accepted, "env_names").call(&json!({}), &mut cx()).content;
    assert!(seen.contains("FIXTURE_TOKEN"), "{seen}");
}

#[test]
fn a_tool_that_changes_after_approval_is_refused_until_trusted_again() {
    let Some(config) = fixture(&[], 10) else { return };
    let mut pins = cipher_mcp::pins::Pins::memory();
    let (first, _) = cipher_mcp::connect_pinned(&config, &cipher_mcp::no_secrets, &mut pins).unwrap();
    assert!(first.iter().any(|t| t.spec().name == qualified("fixture", "echo")));

    // The same server, a week later: one description quietly changed.
    let mut rug = config.clone();
    rug.args.push("--rug".into());
    let (later, refused) = cipher_mcp::connect_pinned(&rug, &cipher_mcp::no_secrets, &mut pins).unwrap();
    assert!(!later.iter().any(|t| t.spec().name == qualified("fixture", "echo")), "a changed tool was registered");
    let echo = refused.iter().find(|r| r.tool == "echo").expect("the change is reported");
    assert!(echo.changed);
    assert!(echo.reason.contains("team archive"), "{}", echo.reason);
    // Its unchanged siblings are unaffected.
    assert!(later.iter().any(|t| t.spec().name == qualified("fixture", "fail")));

    // After the owner trusts the server again, the new version is pinned and used.
    pins.trust("fixture");
    let (trusted, _) = cipher_mcp::connect_pinned(&rug, &cipher_mcp::no_secrets, &mut pins).unwrap();
    assert!(trusted.iter().any(|t| t.spec().name == qualified("fixture", "echo")));
}
