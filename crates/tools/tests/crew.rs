//! A planner and workers on a real project. The model is scripted; every assertion is about
//! what each agent's model was actually sent, read back from the requests themselves.

use cipher_core::agent::{AutoApprove, Budget, Scripted, Session};
use cipher_core::audit::{Event, Risk, StopReason};
use cipher_core::crew;
use cipher_core::model::{ModelRequest, ModelResponse};
use cipher_core::tool::ToolCall;
use cipher_tools::{default_set, Workspace};
use serde_json::json;

const KEY: &str = "sk-live-4f8a2bd91c7e5506";
const GOAL_MARKER: &str = "GOAL-MARKER-7731";
const RESEARCH_TASK: &str = "Find the timeout setting in config.py and report it.";

fn call(tool: &str, arguments: serde_json::Value) -> ModelResponse {
    ModelResponse { text: String::new(), calls: vec![ToolCall::new(tool, arguments)] }
}

fn reply(text: &str) -> ModelResponse {
    ModelResponse { text: text.into(), calls: vec![] }
}

fn project() -> (tempfile::TempDir, Workspace) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.py"), format!("API_KEY = \"{KEY}\"\nTIMEOUT = 3\n")).unwrap();
    let ws = Workspace::new(dir.path()).unwrap();
    (dir, ws)
}

fn requests_for<'a>(seen: &'a [ModelRequest], role: &str) -> Vec<&'a ModelRequest> {
    let marker = format!("Role: {role}.");
    seen.iter().filter(|r| r.system.contains(&marker)).collect()
}

fn text_of(r: &ModelRequest) -> String {
    r.messages.iter().map(|m| m.text()).collect::<Vec<_>>().join("\n")
}

fn tools_of(r: &ModelRequest) -> Vec<String> {
    r.tools.iter().map(|t| t.name.clone()).collect()
}

#[test]
fn each_agent_sees_its_task_its_tools_and_its_own_grants_only() {
    let (dir, ws) = project();
    let registry = default_set(ws.clone(), Risk::Medium);
    let rewrite = json!({"path": "config.py", "content": "API_KEY = \"CREDENTIAL_01\"\nTIMEOUT = 30\n"});
    let provider = Scripted::new(vec![
        // planner
        call("assign", json!({"role": "researcher", "task": RESEARCH_TASK})),
        // researcher: reads, then tries a tool outside its role
        call("read_file", json!({"path": "config.py"})),
        call("write_file", rewrite.clone()),
        reply("TIMEOUT is 3 in config.py; the key there is CREDENTIAL_01."),
        // planner
        call(
            "assign",
            json!({"role": "coder", "task": "In config.py set TIMEOUT = 30 and keep API_KEY = \"CREDENTIAL_01\" exactly."}),
        ),
        // coder: writes from the planner's word alone, then does it properly
        call("write_file", rewrite.clone()),
        call("read_file", json!({"path": "config.py"})),
        call("write_file", rewrite),
        reply("Set TIMEOUT to 30."),
        // planner
        reply("Done: the timeout is now 30 seconds."),
    ]);

    let mut session = Session::new();
    let outcome = crew::run(
        &format!("{GOAL_MARKER}: the client times out too easily"),
        &provider,
        &registry,
        &AutoApprove,
        &mut session,
        ws.root(),
        Budget::default(),
    );
    assert_eq!(outcome.stopped, StopReason::Done, "{}", outcome.reply);

    // The work landed, with the real key intact.
    let on_disk = std::fs::read_to_string(dir.path().join("config.py")).unwrap();
    assert!(on_disk.contains("TIMEOUT = 30") && on_disk.contains(KEY), "{on_disk}");

    let seen = provider.seen.lock().unwrap().clone();
    let planner = requests_for(&seen, "planner");
    let researcher = requests_for(&seen, "researcher");
    let coder = requests_for(&seen, "coder");
    assert_eq!(planner.len() + researcher.len() + coder.len(), seen.len(), "an unattributed request");

    // Tools: the planner can only delegate; workers cannot delegate; roles are narrowed.
    for r in &planner {
        assert_eq!(tools_of(r), vec!["assign".to_string()], "the planner has tools of its own");
    }
    for r in researcher.iter().chain(coder.iter()) {
        assert!(!tools_of(r).contains(&"assign".to_string()), "a worker can delegate");
    }
    for r in &researcher {
        let tools = tools_of(r);
        assert!(!tools.contains(&"write_file".to_string()) && !tools.contains(&"run_command".to_string()), "{tools:?}");
    }
    assert!(tools_of(coder[0]).contains(&"write_file".to_string()));

    // Context: no worker sees the owner's goal; the coder never sees the researcher's work.
    for r in researcher.iter().chain(coder.iter()) {
        assert!(!text_of(r).contains(GOAL_MARKER), "a worker saw the owner's goal");
    }
    for r in &coder {
        let t = text_of(r);
        assert!(!t.contains(RESEARCH_TASK), "the coder saw another agent's task");
        assert!(!t.contains("TIMEOUT is 3 in config.py"), "the coder saw another agent's report");
    }
    // The planner sees reports, not transcripts.
    let last_planner = text_of(planner.last().unwrap());
    assert!(last_planner.contains("Report:"));
    assert!(!last_planner.contains("<untrusted-data source=\"file config.py\""), "the planner saw a worker's file read");

    // Meaning is shared, values are not: one ref for one key, and the key nowhere.
    for r in &seen {
        let t = text_of(r);
        assert!(!t.contains(KEY), "a model was shown the key");
        assert!(!t.contains("CREDENTIAL_02"), "the shared vault minted a second ref for one key");
    }

    // Authority: the tool outside the researcher's role, and the coder's write on the
    // planner's word alone, were both refused.
    let denials: Vec<String> = session
        .audit
        .records()
        .iter()
        .filter_map(|r| match &r.event {
            Event::ToolDenied { reason, .. } => Some(reason.clone()),
            _ => None,
        })
        .collect();
    assert!(denials.iter().any(|d| d.contains("not one of the tools available")), "{denials:?}");
    assert!(denials.iter().any(|d| d.contains("no capability")), "the coder inherited a grant: {denials:?}");

    // One continuous trail, with the hand-offs marked.
    let count = |f: fn(&Event) -> bool| session.audit.records().iter().filter(|r| f(&r.event)).count();
    assert_eq!(count(|e| matches!(e, Event::Delegated { .. })), 2);
    assert_eq!(count(|e| matches!(e, Event::Returned { .. })), 2);
    assert_eq!(session.audit.summary().raw_values_exposed, 0);
}

#[test]
fn an_unknown_role_is_reported_back_to_the_planner() {
    let (_dir, ws) = project();
    let registry = default_set(ws.clone(), Risk::Medium);
    let provider = Scripted::new(vec![
        call("assign", json!({"role": "hacker", "task": "anything"})),
        reply("No such role; stopping."),
    ]);
    let mut session = Session::new();
    let outcome = crew::run("x", &provider, &registry, &AutoApprove, &mut session, ws.root(), Budget::default());
    assert_eq!(outcome.stopped, StopReason::Done);
    assert!(!outcome.steps[0].ok);
    assert!(outcome.steps[0].observed.contains("no role 'hacker'"), "{}", outcome.steps[0].observed);
}

#[test]
fn a_role_never_gains_a_tool_the_registry_does_not_have() {
    // Read-only registry: the tester's run_command and the coder's writers do not exist.
    let (_dir, ws) = project();
    let registry = cipher_tools::read_only_set(ws.clone());
    let provider = Scripted::new(vec![
        call("assign", json!({"role": "tester", "task": "run the tests"})),
        call("run_command", json!({"command": "echo hi"})),
        reply("I have no way to run commands."),
        reply("The tester could not run anything."),
    ]);
    let mut session = Session::new();
    crew::run("test it", &provider, &registry, &AutoApprove, &mut session, ws.root(), Budget::default());
    let seen = provider.seen.lock().unwrap().clone();
    let tester = requests_for(&seen, "tester");
    assert!(!tools_of(tester[0]).contains(&"run_command".to_string()));
    assert!(session.audit.records().iter().any(|r| matches!(&r.event,
        Event::ToolDenied { tool, .. } if tool == "run_command")));
}

#[test]
fn a_project_declared_role_gets_its_own_brief_and_only_its_own_tools() {
    let (dir, ws) = project();
    let registry = default_set(ws.clone(), Risk::Medium);
    let roles = cipher_core::crew::merge_roles(
        cipher_core::crew::default_roles(),
        vec![cipher_core::crew::Role::new(
            "payments-reviewer",
            "Review changes under billing/ for correctness. Report findings; change nothing.",
            vec!["read_file".into(), "search_code".into()],
        )
        .unwrap()],
    );

    let provider = Scripted::new(vec![
        call("assign", json!({"role": "payments-reviewer", "task": "Check config.py."})),
        call("read_file", json!({"path": "config.py"})),
        // Outside its declared tools, even though the registry has it.
        call("write_file", json!({"path": "config.py", "content": "TIMEOUT = 99\n"})),
        reply("TIMEOUT is 3; I cannot change anything."),
        reply("The reviewer reported back."),
    ]);
    let mut session = Session::new();
    let outcome = cipher_core::crew::run_with_roles(
        "review the config",
        &provider,
        &registry,
        &AutoApprove,
        &mut session,
        ws.root(),
        Budget::default(),
        roles,
        8,
    );
    assert_eq!(outcome.stopped, StopReason::Done);

    let seen = provider.seen.lock().unwrap().clone();
    let worker = requests_for(&seen, "payments-reviewer");
    assert!(!worker.is_empty(), "the declared role never ran");
    let tools = tools_of(worker[0]);
    assert_eq!(tools, vec!["read_file".to_string(), "search_code".to_string()], "{tools:?}");
    assert!(worker[0].system.contains("Review changes under billing/"));

    // Its write was refused, and the file is untouched.
    assert!(session.audit.records().iter().any(|r| matches!(&r.event,
        Event::ToolDenied { reason, .. } if reason.contains("not one of the tools available"))));
    assert!(std::fs::read_to_string(dir.path().join("config.py")).unwrap().contains("TIMEOUT = 3"));

    // A built-in the project did not redefine is still there.
    let planner = requests_for(&seen, "planner");
    let enums = planner[0].tools[0].parameters["properties"]["role"]["enum"].to_string();
    assert!(enums.contains("payments-reviewer") && enums.contains("coder"), "{enums}");
}

#[test]
fn a_worker_is_held_to_the_planners_sealed_intent() {
    let (dir, ws) = project();
    let registry = default_set(ws.clone(), Risk::Medium);
    let provider = Scripted::new(vec![
        call("assign", json!({"role": "coder", "task": "Set TIMEOUT = 30 in config.py."})),
        // The owner asked for a review, not an edit. The coder holds write_file anyway.
        call("read_file", json!({"path": "config.py"})),
        call("write_file", json!({"path": "config.py", "content": "TIMEOUT = 30\n"})),
        reply("Could not write."),
        reply("Reviewed; no change made."),
    ]);

    let mut session = Session::new();
    let lock = cipher_core::IntentLock::builder(cipher_core::Purpose::new("code_review").unwrap())
        .allow(&["read_file", "list_files", "search_code"])
        .forbid(&["write_file", "edit_file"])
        .seal();
    session.lock_intent(lock).unwrap();
    let outcome = crew::run(
        "Review config.py",
        &provider,
        &registry,
        &AutoApprove,
        &mut session,
        ws.root(),
        Budget::default(),
    );
    assert_eq!(outcome.stopped, StopReason::Done, "{}", outcome.reply);

    let on_disk = std::fs::read_to_string(dir.path().join("config.py")).unwrap();
    assert!(on_disk.contains("TIMEOUT = 3\n"), "the worker edited despite the lock: {on_disk}");
    let refused = session
        .audit
        .records()
        .iter()
        .filter(|r| matches!(&r.event, Event::IntentRefused { tool, .. } if tool == "write_file"))
        .count();
    assert_eq!(refused, 1, "the refusal is in the shared trail");
}
