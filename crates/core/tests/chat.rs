//! A chat session: a conversation, not a task in a project. Same engine, same protection.

use cipher_core::agent::{self, AutoApprove, Budget, Scripted, Session};
use cipher_core::model::ModelResponse;
use cipher_core::tool::{Registry, ToolCall};
use serde_json::json;

fn reply(text: &str) -> ModelResponse {
    ModelResponse { text: text.into(), calls: Vec::new() }
}

fn chat() -> Session {
    let mut s = Session::new();
    s.info.kind = "chat".into();
    s
}

#[test]
fn a_chat_is_prompted_as_a_conversation_with_no_tools() {
    let provider = Scripted::new(vec![reply("Hello.")]);
    let mut session = chat();
    session.tools = Some(Vec::new());
    agent::run("hi", &provider, &Registry::new(), &AutoApprove, &mut session, &std::env::temp_dir(), Budget::default());
    let system = provider.seen.lock().unwrap()[0].system.clone();
    assert!(system.contains("in a conversation with the owner"), "{system}");
    assert!(system.contains("You have no tools"), "{system}");
    assert!(!system.contains("software engineer"), "a chat is not prompted as a coding agent");
    assert!(provider.seen.lock().unwrap()[0].tools.is_empty(), "no tools are offered");
}

#[test]
fn a_tool_a_chat_was_not_given_is_refused_even_if_the_model_asks() {
    let provider = Scripted::new(vec![
        ModelResponse { text: String::new(), calls: vec![ToolCall::new("run_command", json!({"command": "whoami"}))] },
        reply("I cannot run commands here."),
    ]);
    let mut session = chat();
    session.tools = Some(Vec::new());
    let outcome = agent::run("run whoami", &provider, &Registry::new(), &AutoApprove, &mut session, &std::env::temp_dir(), Budget::default());
    assert!(outcome.steps.iter().all(|s| !s.permitted), "the call must be refused");
}

#[test]
fn the_owners_instructions_reach_the_model_and_a_key_in_them_stays_a_reference() {
    let provider = Scripted::new(vec![reply("Understood.")]);
    let mut session = chat();
    session.info.instructions = Some("Answer in French. Our staging key is sk-live-4f8a2bd91c7e5506.".into());
    agent::run("bonjour", &provider, &Registry::new(), &AutoApprove, &mut session, &std::env::temp_dir(), Budget::default());
    let system = provider.seen.lock().unwrap()[0].system.clone();
    assert!(system.contains("Answer in French"), "{system}");
    assert!(!system.contains("sk-live-4f8a2bd91c7e5506"), "the key reached the model: {system}");
    assert!(system.contains("CREDENTIAL_01"), "{system}");
}

#[test]
fn a_lab_session_keeps_the_engineering_prompt() {
    let provider = Scripted::new(vec![reply("Done.")]);
    let mut session = Session::new();
    agent::run("fix it", &provider, &Registry::new(), &AutoApprove, &mut session, &std::env::temp_dir(), Budget::default());
    assert!(provider.seen.lock().unwrap()[0].system.contains("software engineer"));
}

#[test]
fn approved_memories_reach_the_model_protected_and_only_for_that_turn() {
    let provider = Scripted::new(vec![reply("Noted.")]);
    let mut session = chat();
    session.memory = Some("- Always use pytest.\n- The deploy key is sk-live-4f8a2bd91c7e5506.".into());
    agent::run("hello", &provider, &Registry::new(), &AutoApprove, &mut session, &std::env::temp_dir(), Budget::default());
    let system = provider.seen.lock().unwrap()[0].system.clone();
    assert!(system.contains("<owner-memory>") && system.contains("Always use pytest"), "{system}");
    assert!(!system.contains("sk-live-4f8a2bd91c7e5506"), "a secret in memory still reaches the model only as a reference");
}
