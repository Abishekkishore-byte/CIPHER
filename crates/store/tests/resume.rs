//! Resuming a session end to end: real files, real tools, a scripted model, and a session
//! that goes to disk encrypted and comes back in what stands in for a new process.

use cipher_core::agent::{self, AutoApprove, Budget, Scripted, Session};
use cipher_core::audit::{Risk, StopReason};
use cipher_core::model::ModelResponse;
use cipher_core::tool::ToolCall;
use cipher_store::{Key, Store};
use serde_json::json;

const KEY: &str = "sk-live-4f8a2bd91c7e5506";

fn call(tool: &str, arguments: serde_json::Value) -> ModelResponse {
    ModelResponse { text: String::new(), calls: vec![ToolCall::new(tool, arguments)] }
}

fn reply(text: &str) -> ModelResponse {
    ModelResponse { text: text.into(), calls: vec![] }
}

#[test]
fn a_resumed_session_remembers_its_values_but_not_its_grants() {
    let project = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("config.py"), format!("API_KEY = \"{KEY}\"\nTIMEOUT = 3\n"))
        .unwrap();
    let ws = cipher_tools::Workspace::new(project.path()).unwrap();
    let registry = cipher_tools::default_set(ws.clone(), Risk::Medium);
    let store = || {
        Store::new(
            project.path().join(".cipher/sessions"),
            Key::load_or_create(home.path()).unwrap(),
            7,
        )
    };

    // ---- first run: read the config, then stop ----------------------------------------
    let first = Scripted::new(vec![
        call("read_file", json!({"path": "config.py"})),
        reply("It has a 3 second timeout."),
    ]);
    let mut session = Session::new();
    agent::run("what is in config.py?", &first, &registry, &AutoApprove, &mut session, ws.root(), Budget::default());
    store().save("s1", "scripted", &session.messages, &session.vault).unwrap();
    drop(session);

    // The file on disk is sealed.
    let raw = std::fs::read_to_string(project.path().join(".cipher/sessions/s1.session")).unwrap();
    assert!(!raw.contains(KEY));

    // ---- second run: a new process, resumed from disk ---------------------------------
    let loaded = store().load("s1").unwrap();
    let mut session = Session::new();
    session.vault = loaded.vault;
    session.messages = loaded.messages;

    let rewrite = json!({"path": "config.py", "content": "API_KEY = \"CREDENTIAL_01\"\nTIMEOUT = 30\n"});
    let second = Scripted::new(vec![
        // Straight away, from memory of the old conversation: no grant survived the restart.
        call("write_file", rewrite.clone()),
        // Re-read, which re-grants through the ordinary path…
        call("read_file", json!({"path": "config.py"})),
        // …and now the same write is allowed.
        call("write_file", rewrite),
        reply("Raised the timeout."),
    ]);
    let outcome = agent::run(
        "now raise the timeout to 30",
        &second,
        &registry,
        &AutoApprove,
        &mut session,
        ws.root(),
        Budget::default(),
    );
    assert_eq!(outcome.stopped, StopReason::Done);

    let writes: Vec<_> = outcome.steps.iter().filter(|s| s.tool == "write_file").collect();
    assert!(!writes[0].permitted, "a grant from the previous run was still live after resuming");
    assert!(writes[1].permitted && writes[1].ok, "{:?}", writes[1]);

    // The same ref still means the same value — the history the model remembers is still true.
    let transcript = second.transcript();
    assert!(transcript.contains("CREDENTIAL_01"));
    assert!(!transcript.contains("CREDENTIAL_02"), "the resumed vault minted a second ref for the same key");
    assert!(!transcript.contains(KEY), "the model saw the key after resuming");

    let on_disk = std::fs::read_to_string(project.path().join("config.py")).unwrap();
    assert!(on_disk.contains(KEY) && on_disk.contains("TIMEOUT = 30"), "{on_disk}");
}

#[test]
fn a_revocation_survives_a_resume_and_a_reread() {
    let project = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("config.py"), format!("API_KEY = \"{KEY}\"\nTIMEOUT = 3\n"))
        .unwrap();
    let ws = cipher_tools::Workspace::new(project.path()).unwrap();
    let registry = cipher_tools::default_set(ws.clone(), Risk::Medium);
    let store = || {
        Store::new(
            project.path().join(".cipher/sessions"),
            Key::load_or_create(home.path()).unwrap(),
            7,
        )
    };

    let first = Scripted::new(vec![call("read_file", json!({"path": "config.py"})), reply("Read it.")]);
    let mut session = Session::new();
    agent::run("read config.py", &first, &registry, &AutoApprove, &mut session, ws.root(), Budget::default());
    let key = cipher_core::EntityRef("CREDENTIAL_01".into());
    session.revoke(&key);
    store().save_session("s1", "scripted", &session).unwrap();
    drop(session);

    let loaded = store().load("s1").unwrap();
    assert_eq!(loaded.revoked, vec![key.clone()]);
    let mut session = Session::new();
    session.vault = loaded.vault;
    session.messages = loaded.messages;
    session.passports.restore_revoked(loaded.revoked);

    let rewrite = json!({"path": "config.py", "content": "API_KEY = \"CREDENTIAL_01\"\nTIMEOUT = 30\n"});
    let second = Scripted::new(vec![
        // Re-reading would re-grant a value that was merely forgotten; not one that was revoked.
        call("read_file", json!({"path": "config.py"})),
        call("write_file", rewrite),
        reply("Could not."),
    ]);
    let outcome = agent::run("raise the timeout", &second, &registry, &AutoApprove, &mut session, ws.root(), Budget::default());
    let write = outcome.steps.iter().find(|s| s.tool == "write_file").unwrap();
    assert!(!write.permitted, "a revoked value was written back after a resume");
    let on_disk = std::fs::read_to_string(project.path().join("config.py")).unwrap();
    assert!(on_disk.contains("TIMEOUT = 3\n") && on_disk.contains(KEY));
}

/// A passport's spent acts survive a resume: restarting must not buy more actions on a value.
#[test]
fn spent_acts_and_the_basis_survive_a_resume() {
    use cipher_core::rights::{PassportPolicy, PassportRule};
    let project = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("config.py"), format!("API_KEY = \"{KEY}\"\nTIMEOUT = 3\n")).unwrap();
    let ws = cipher_tools::Workspace::new(project.path()).unwrap();
    let registry = cipher_tools::default_set(ws.clone(), Risk::Medium);
    let store = || Store::new(project.path().join(".cipher/sessions"), Key::load_or_create(home.path()).unwrap(), 7);
    let policy: Vec<PassportRule> = serde_json::from_value(json!([{
        "kinds": ["credential"], "purposes": ["coding"], "act": ["write_file"], "acts": 1, "ttl_secs": 3600,
        "basis": "contract:SO-1182"
    }]))
    .unwrap();

    let rewrite = |t: u32| json!({"path": "config.py", "content": format!("API_KEY = \"CREDENTIAL_01\"\nTIMEOUT = {t}\n")});
    let first = Scripted::new(vec![
        call("read_file", json!({"path": "config.py"})),
        call("write_file", rewrite(30)),
        reply("Raised."),
    ]);
    let mut session = Session::new();
    session.passport_policy = PassportPolicy::new(policy.clone()).unwrap();
    agent::run("raise the timeout", &first, &registry, &AutoApprove, &mut session, ws.root(), Budget::default());
    assert!(std::fs::read_to_string(project.path().join("config.py")).unwrap().contains("TIMEOUT = 30"));
    store().save_session("s1", "scripted", &session).unwrap();
    drop(session);

    let loaded = store().load("s1").unwrap();
    assert_eq!(loaded.passports.len(), 1);
    assert_eq!(loaded.passports[0].acts, 1, "the act that was spent is saved");
    assert_eq!(loaded.passports[0].basis.as_deref(), Some("contract:SO-1182"));
    let mut session = Session::new();
    session.vault = loaded.vault;
    session.messages = loaded.messages;
    session.passport_policy = PassportPolicy::new(policy).unwrap();
    session.passports.restore_revoked(loaded.revoked);
    session.passports.restore(loaded.passports).unwrap();

    // Reading again and writing again: the one act was spent before the restart.
    let second = Scripted::new(vec![
        call("read_file", json!({"path": "config.py"})),
        call("write_file", rewrite(60)),
        reply("Could not."),
    ]);
    let outcome = agent::run("raise it again", &second, &registry, &AutoApprove, &mut session, ws.root(), Budget::default());
    let write = outcome.steps.iter().find(|s| s.tool == "write_file").unwrap();
    assert!(!write.permitted, "a resume handed out a fresh act: {:?}", write.denial_reason);
    assert!(std::fs::read_to_string(project.path().join("config.py")).unwrap().contains("TIMEOUT = 30"));
}

/// Erasure: the value is gone from the vault and from the sealed copy on disk.
#[test]
fn an_erased_value_is_gone_from_the_saved_session() {
    let project = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("config.py"), format!("API_KEY = \"{KEY}\"\n")).unwrap();
    let ws = cipher_tools::Workspace::new(project.path()).unwrap();
    let registry = cipher_tools::default_set(ws.clone(), Risk::Medium);
    let store = || Store::new(project.path().join(".cipher/sessions"), Key::load_or_create(home.path()).unwrap(), 7);
    let first = Scripted::new(vec![call("read_file", json!({"path": "config.py"})), reply("Read it.")]);
    let mut session = Session::new();
    agent::run("read config.py", &first, &registry, &AutoApprove, &mut session, ws.root(), Budget::default());
    let key = cipher_core::EntityRef("CREDENTIAL_01".into());
    assert!(session.erase(&key));
    assert!(session.vault.resolve(&key).is_none());
    assert!(!session.erase(&key), "nothing left to erase");
    store().save_session("s1", "scripted", &session).unwrap();

    let loaded = store().load("s1").unwrap();
    assert!(loaded.vault.resolve(&key).is_none());
    assert!(loaded.vault.known_values().iter().all(|(_, v)| v != KEY), "the value is not in the saved vault");
    assert!(loaded.revoked.contains(&key), "and it can never be granted again");
}

/// Checkpoints: an edit the agent made is sealed with the session, and can be undone after a
/// resume, from what stands in for a new process.
#[test]
fn a_change_made_before_a_restart_can_be_undone_after_it() {
    let project = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("config.py"), "TIMEOUT = 3\n").unwrap();
    let ws = cipher_tools::Workspace::new(project.path()).unwrap();
    let registry = cipher_tools::default_set(ws.clone(), Risk::Medium);
    let store = || Store::new(project.path().join(".cipher/sessions"), Key::load_or_create(home.path()).unwrap(), 7);

    let first = Scripted::new(vec![
        call("edit_file", json!({"path": "config.py", "old": "TIMEOUT = 3", "new": "TIMEOUT = 30"})),
        call("write_file", json!({"path": "notes.txt", "content": "raised the timeout\n"})),
        reply("Done."),
    ]);
    let mut session = Session::new();
    agent::run("raise the timeout", &first, &registry, &AutoApprove, &mut session, ws.root(), Budget::default());
    assert_eq!(session.checkpoints.list().len(), 2);
    store().save_session("s1", "scripted", &session).unwrap();
    drop(session);

    let loaded = store().load("s1").unwrap();
    let mut journal = loaded.checkpoints;
    let root = project.path();
    assert_eq!(journal.undo(root).unwrap().path, "notes.txt");
    assert!(!root.join("notes.txt").exists(), "a created file is removed");
    assert_eq!(journal.undo(root).unwrap().path, "config.py");
    assert_eq!(std::fs::read_to_string(root.join("config.py")).unwrap(), "TIMEOUT = 3\n");
    // The sealed file holds the old contents; the plaintext on disk never had a journal in it.
    let raw = std::fs::read(project.path().join(".cipher/sessions/s1.session")).unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains("raised the timeout"));
}
