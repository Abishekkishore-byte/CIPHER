//! The memory manager: what the owner has approved CIPHER to remember in this project.
//!
//! * **Nothing is remembered on its own.** After a turn, a statement meant to last ("always use
//!   pytest", "remember that our staging host is …") becomes a *suggestion*, switched off until
//!   the owner approves it. A turn holding a secret or a sensitive identifier is never
//!   suggested at all (`cipher_core::memory`), and nothing secret can be saved by hand either.
//! * **Sealed.** Memories live in `.cipher/sessions/memory.sealed`, encrypted with the project's
//!   vault key like the sessions beside them.
//! * **Scoped.** A memory belongs to the project, or to one agent; it applies in Chat, Lab or
//!   both. Every one can be read, searched, edited, switched off and deleted.
//! * **Used protected.** Enabled memories that apply to a turn are added to its system prompt,
//!   through the same protection as everything else bound for a model.

use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::gateway::coded;
use crate::State;

const FILE: &str = "memory";
const MAX_MEMORIES: usize = 500;
const MAX_TEXT: usize = 600;

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub(crate) struct Memory {
    pub id: String,
    pub text: String,
    /// `project`, or `agent:<id>`.
    pub scope: String,
    /// Where it applies: `chat`, `lab`.
    pub spaces: Vec<String>,
    pub enabled: bool,
    /// `owner` (written by hand) or `suggested` (from a turn, approved or not yet).
    pub source: String,
    /// The session a suggestion came from.
    pub session: Option<String>,
    pub created: u64,
    pub updated: u64,
    /// Turns it was sent with.
    pub used: u64,
}

#[derive(Default)]
pub(crate) struct Memories(Mutex<()>);

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn new_id() -> String {
    let mut b = [0u8; 6];
    let _ = getrandom::getrandom(&mut b);
    format!("mem_{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

/// A memory's text may not carry a secret or a sensitive identifier: the same rule that keeps
/// them out of suggestions keeps them out of hand-written memories.
fn check_text(text: &str) -> Result<String, String> {
    let t: String = text.chars().filter(|c| !c.is_control() || *c == '\n').collect::<String>().trim().to_string();
    if t.is_empty() || t.chars().count() > MAX_TEXT {
        return Err(format!("a memory is 1 to {MAX_TEXT} characters"));
    }
    if let cipher_core::memory::MemoryDecision::Discard { reason } = cipher_core::memory::evaluate(&t) {
        if reason != "nothing durable to remember" {
            return Err(format!("not saved: it {reason}. Secrets belong in the vault, not in memory."));
        }
    }
    if !cipher_core::secrets::scan_with(&t, &[]).is_empty() {
        return Err("not saved: it contains something that looks secret".into());
    }
    Ok(t)
}

impl Memories {
    fn read(state: &State) -> Result<Vec<Memory>, (u16, Value)> {
        let Some(store) = &state.harness.store else { return Err(coded(409, "conflict", "memory needs a project with saved sessions (run `cipher init` in it)")) };
        match store.open_file(FILE) {
            Ok(Some(bytes)) => serde_json::from_slice(&bytes).map_err(|e| coded(500, "storage_error", format!("the memory file could not be read: {e}"))),
            Ok(None) => Ok(Vec::new()),
            Err(e) => Err(coded(500, "storage_error", e.to_string())),
        }
    }

    fn write(state: &State, all: &[Memory]) -> Result<(), (u16, Value)> {
        let store = state.harness.store.as_ref().ok_or_else(|| coded(409, "conflict", "memory needs saved sessions"))?;
        let bytes = serde_json::to_vec(all).map_err(|e| coded(500, "storage_error", e.to_string()))?;
        store.seal_file(FILE, &bytes).map_err(|e| coded(500, "storage_error", e.to_string()))
    }

    pub(crate) fn list(&self, state: &State) -> (u16, Value) {
        let _g = self.0.lock().unwrap();
        if state.harness.store.is_none() {
            return (200, json!({"enabled": false, "memories": []}));
        }
        match Self::read(state) {
            Ok(mut all) => {
                all.sort_by(|a, b| (a.source == "suggested" && !a.enabled).cmp(&(b.source == "suggested" && !b.enabled)).reverse().then(b.updated.cmp(&a.updated)));
                (200, json!({"enabled": true, "memories": all}))
            }
            Err(e) => e,
        }
    }

    pub(crate) fn add(&self, state: &State, body: &Value) -> (u16, Value) {
        let _g = self.0.lock().unwrap();
        let text = match check_text(body.get("text").and_then(Value::as_str).unwrap_or("")) {
            Ok(t) => t,
            Err(e) => return coded(400, "invalid_request", e),
        };
        let scope = body.get("scope").and_then(Value::as_str).unwrap_or("project").to_string();
        if scope != "project" && !(scope.starts_with("agent:") && crate::agents::resolve(state, &scope[6..]).is_some()) {
            return coded(400, "invalid_request", "\"scope\" is project or agent:<id> of an existing agent");
        }
        let spaces = match spaces_of(body) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let mut all = match Self::read(state) {
            Ok(a) => a,
            Err(e) => return e,
        };
        if all.len() >= MAX_MEMORIES {
            return coded(409, "conflict", format!("at most {MAX_MEMORIES} memories; delete some first"));
        }
        let m = Memory { id: new_id(), text, scope, spaces, enabled: true, source: "owner".into(), created: now(), updated: now(), ..Default::default() };
        all.push(m.clone());
        match Self::write(state, &all) {
            Ok(()) => (200, serde_json::to_value(m).unwrap_or(Value::Null)),
            Err(e) => e,
        }
    }

    pub(crate) fn change(&self, state: &State, id: &str, body: &Value) -> (u16, Value) {
        let _g = self.0.lock().unwrap();
        let mut all = match Self::read(state) {
            Ok(a) => a,
            Err(e) => return e,
        };
        let Some(m) = all.iter_mut().find(|m| m.id == id) else { return coded(404, "not_found", "no such memory") };
        if let Some(t) = body.get("text").and_then(Value::as_str) {
            match check_text(t) {
                Ok(t) => m.text = t,
                Err(e) => return coded(400, "invalid_request", e),
            }
        }
        if let Some(on) = body.get("enabled").and_then(Value::as_bool) {
            m.enabled = on;
        }
        if body.get("spaces").is_some() {
            match spaces_of(body) {
                Ok(s) => m.spaces = s,
                Err(e) => return e,
            }
        }
        m.updated = now();
        let out = m.clone();
        match Self::write(state, &all) {
            Ok(()) => (200, serde_json::to_value(out).unwrap_or(Value::Null)),
            Err(e) => e,
        }
    }

    pub(crate) fn delete(&self, state: &State, id: &str) -> (u16, Value) {
        let _g = self.0.lock().unwrap();
        let mut all = match Self::read(state) {
            Ok(a) => a,
            Err(e) => return e,
        };
        let before = all.len();
        all.retain(|m| m.id != id);
        if all.len() == before {
            return coded(404, "not_found", "no such memory");
        }
        match Self::write(state, &all) {
            Ok(()) => (200, json!({"deleted": id})),
            Err(e) => e,
        }
    }

    /// After a turn: if the owner said something meant to last, keep it as a suggestion
    /// (switched off). Never twice, never with a secret.
    pub(crate) fn suggest_from(&self, state: &State, session: &str, goal: &str) {
        let Some(text) = cipher_core::memory::suggest(goal) else { return };
        let _g = self.0.lock().unwrap();
        let Ok(mut all) = Self::read(state) else { return };
        if all.len() >= MAX_MEMORIES || all.iter().any(|m| m.text.eq_ignore_ascii_case(&text)) {
            return;
        }
        all.push(Memory {
            id: new_id(), text, scope: "project".into(), spaces: vec!["chat".into(), "lab".into()], enabled: false,
            source: "suggested".into(), session: Some(session.to_string()), created: now(), updated: now(), used: 0,
        });
        let _ = Self::write(state, &all);
    }

    /// The enabled memories for a turn, as one block of text, or `None`.
    pub(crate) fn for_turn(&self, state: &State, space: &str, agent: Option<&str>) -> Option<String> {
        state.harness.store.as_ref()?;
        let _g = self.0.lock().unwrap();
        let mut all = Self::read(state).ok()?;
        let mut lines = Vec::new();
        for m in all.iter_mut().filter(|m| m.enabled && m.spaces.iter().any(|s| s == space)) {
            let applies = m.scope == "project" || agent.is_some_and(|a| m.scope == format!("agent:{a}"));
            if applies {
                lines.push(format!("- {}", m.text));
                m.used += 1;
            }
        }
        if lines.is_empty() {
            return None;
        }
        let _ = Self::write(state, &all);
        Some(lines.join("\n"))
    }
}

fn spaces_of(body: &Value) -> Result<Vec<String>, (u16, Value)> {
    let Some(v) = body.get("spaces") else { return Ok(vec!["chat".into(), "lab".into()]) };
    let spaces: Vec<String> = v.as_array().map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
    if spaces.is_empty() || spaces.iter().any(|s| s != "chat" && s != "lab") {
        return Err(coded(400, "invalid_request", "\"spaces\" lists chat and/or lab"));
    }
    Ok(spaces)
}
