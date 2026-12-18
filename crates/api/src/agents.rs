//! Agent Studio over HTTP. Agents live in the owner's CIPHER profile (`$CIPHER_HOME/agents`),
//! never in a project, so a repository cannot ship an agent with permissions the owner did not
//! give it. Each save keeps the version before it, so a change can be undone.
//!
//! GET    /agents                  the owner's agents, with the tools each one gets here
//! GET    /agents/templates        ready-to-edit starting points
//! POST   /agents                  operator  create or update {profile}
//! POST   /agents/test             operator  run a draft on one message, changing nothing
//! POST   /agents/import           operator  {cipher_agent: 1, profile}
//! POST   /agents/{id}/duplicate   operator
//! GET    /agents/{id}/versions
//! POST   /agents/{id}/restore     operator  {version}
//! GET    /agents/{id}/export      the profile without anything that looks secret
//! DELETE /agents/{id}             operator

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cipher_core::agent::{self, Approver, Budget, Decision, Session};
use cipher_core::model::ModelProvider;
use cipher_core::studio::{self, AgentProfile, APPROVALS, CAPABILITIES, ICONS};
use cipher_core::tool::{ToolCall, ToolSpec};
use serde_json::{json, Value};

use crate::{error, State};

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 48 && id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn dir(state: &State) -> Result<&Path, (u16, Value)> {
    state.harness.agents.as_deref().ok_or_else(|| error(404, "agents are not kept on this engine"))
}

fn path(dir: &Path, id: &str) -> Option<PathBuf> {
    valid_id(id).then(|| dir.join(format!("{id}.json")))
}

fn versions_dir(dir: &Path, id: &str) -> PathBuf {
    dir.join(".versions").join(id)
}

fn read(path: &Path) -> Option<AgentProfile> {
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

fn write(path: &Path, profile: &AgentProfile) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(profile).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

/// An agent by id, as saved.
pub(crate) fn load(state: &State, id: &str) -> Option<AgentProfile> {
    read(&path(state.harness.agents.as_deref()?, id)?)
}

/// A saved agent, or a built-in template used as it is (`code-reviewer`, …). A saved agent with
/// the same id wins.
pub(crate) fn resolve(state: &State, id: &str) -> Option<AgentProfile> {
    load(state, id).or_else(|| {
        studio::templates().into_iter().find(|t| t.id == id).and_then(|mut t| {
            t.normalize().ok()?;
            Some(t)
        })
    })
}

fn all(dir: &Path) -> Vec<AgentProfile> {
    let mut out: Vec<AgentProfile> = fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
                .filter_map(|e| read(&e.path()))
                .collect()
        })
        .unwrap_or_default();
    out.sort_by(|a, b| b.favorite.cmp(&a.favorite).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    out
}

/// A profile as the console shows it: the tools it actually gets on this engine, and the
/// capabilities nothing here provides (an app that is not connected).
fn shown(state: &State, p: &AgentProfile) -> Value {
    let specs = state.harness.registry.specs();
    let mut v = serde_json::to_value(p).unwrap_or(Value::Null);
    v["tools"] = json!(p.tool_names(&specs));
    v["missing"] = json!(p.missing(&specs));
    v
}

pub(crate) fn list(state: &State) -> (u16, Value) {
    let Some(d) = state.harness.agents.as_deref() else { return (200, json!({"enabled": false, "agents": []})) };
    let agents: Vec<Value> = all(d).iter().map(|p| shown(state, p)).collect();
    (200, json!({
        "enabled": true,
        "agents": agents,
        "capabilities": CAPABILITIES.iter().map(|(id, label)| json!({"id": id, "label": label})).collect::<Vec<_>>(),
        "approvals": APPROVALS.iter().map(|(id, label)| json!({"id": id, "label": label})).collect::<Vec<_>>(),
        "icons": ICONS,
    }))
}

pub(crate) fn templates(state: &State) -> (u16, Value) {
    (200, json!({"templates": studio::templates().iter().map(|t| shown(state, t)).collect::<Vec<_>>()}))
}

fn unique_id(dir: &Path, base: &str) -> String {
    if !dir.join(format!("{base}.json")).exists() {
        return base.to_string();
    }
    (2..1000).map(|n| format!("{}-{n}", base.chars().take(44).collect::<String>())).find(|id| !dir.join(format!("{id}.json")).exists()).unwrap_or_else(|| format!("agent-{}", now()))
}

fn profile_of(body: &Value) -> Result<AgentProfile, (u16, Value)> {
    let raw = body.get("profile").cloned().unwrap_or_else(|| body.clone());
    let mut p: AgentProfile = serde_json::from_value(raw).map_err(|e| error(400, format!("not an agent profile: {e}")))?;
    p.normalize().map_err(|e| error(400, e))?;
    Ok(p)
}

/// Save a profile. An existing one is versioned: the old file is kept under `.versions`.
/// `"create": true` never overwrites — a new id is found instead.
pub(crate) fn save(state: &State, body: &Value) -> (u16, Value) {
    let d = match dir(state) { Ok(d) => d, Err(e) => return e };
    let mut p = match profile_of(body) { Ok(p) => p, Err(e) => return e };
    if body.get("create").and_then(Value::as_bool).unwrap_or(false) {
        p.id = unique_id(d, &p.id);
        p.version = 0;
    }
    let Some(file) = path(d, &p.id) else { return error(400, "bad id") };
    if let Some(old) = read(&file) {
        if let Err(e) = write(&versions_dir(d, &p.id).join(format!("{}.json", old.version)), &old) {
            return error(500, format!("the previous version could not be kept, so nothing was saved: {e}"));
        }
        p.version = old.version + 1;
    } else {
        p.version = p.version.max(1);
    }
    p.updated = now();
    match write(&file, &p) {
        Ok(()) => (200, shown(state, &p)),
        Err(e) => error(500, e),
    }
}

pub(crate) fn remove(state: &State, id: &str) -> (u16, Value) {
    let d = match dir(state) { Ok(d) => d, Err(e) => return e };
    let Some(file) = path(d, id).filter(|f| f.exists()) else { return error(404, "no such agent") };
    if let Err(e) = fs::remove_file(&file) {
        return error(500, e.to_string());
    }
    let _ = fs::remove_dir_all(versions_dir(d, id));
    (200, json!({"deleted": id}))
}

pub(crate) fn duplicate(state: &State, id: &str) -> (u16, Value) {
    let d = match dir(state) { Ok(d) => d, Err(e) => return e };
    let Some(mut p) = path(d, id).and_then(|f| read(&f)) else { return error(404, "no such agent") };
    p.name = format!("{} copy", p.name).chars().take(60).collect();
    p.id = unique_id(d, id);
    p.favorite = false;
    p.version = 0;
    save(state, &json!({"profile": p, "create": true}))
}

pub(crate) fn versions(state: &State, id: &str) -> (u16, Value) {
    let d = match dir(state) { Ok(d) => d, Err(e) => return e };
    if !valid_id(id) {
        return error(400, "bad id");
    }
    let mut list: Vec<Value> = fs::read_dir(versions_dir(d, id))
        .map(|entries| entries.filter_map(Result::ok).filter_map(|e| read(&e.path())).map(|p| json!({"version": p.version, "updated": p.updated, "name": p.name})).collect())
        .unwrap_or_default();
    list.sort_by(|a, b| b["version"].as_u64().cmp(&a["version"].as_u64()));
    (200, json!({"id": id, "current": path(d, id).and_then(|f| read(&f)).map(|p| p.version), "versions": list}))
}

/// Bring back an earlier version — as a new version, so the current one is kept too.
pub(crate) fn restore(state: &State, id: &str, body: &Value) -> (u16, Value) {
    let d = match dir(state) { Ok(d) => d, Err(e) => return e };
    let Some(version) = body.get("version").and_then(Value::as_u64) else { return error(400, "\"version\" is required") };
    if !valid_id(id) {
        return error(400, "bad id");
    }
    let Some(old) = read(&versions_dir(d, id).join(format!("{version}.json"))) else { return error(404, "no such version") };
    save(state, &json!({"profile": old}))
}

/// The profile to share. Anything in its text that looks like a secret is replaced by a
/// reference first, and the owner-only fields (favourite, version history) are left out.
pub(crate) fn export(state: &State, id: &str) -> (u16, Value) {
    let Some(mut p) = load(state, id) else { return error(404, "no such agent") };
    let mut vault = cipher_core::vault::Vault::new();
    let patterns = &state.harness.patterns;
    for field in [&mut p.description, &mut p.objective, &mut p.instructions, &mut p.style, &mut p.output_format] {
        *field = cipher_core::output::protect_with(field, &mut vault, patterns).text;
    }
    p.favorite = false;
    p.version = 0;
    p.updated = 0;
    (200, json!({"cipher_agent": 1, "profile": p, "removed": vault.len()}))
}

pub(crate) fn import(state: &State, body: &Value) -> (u16, Value) {
    if body.get("cipher_agent").and_then(Value::as_u64) != Some(1) {
        return error(400, "not a CIPHER-H agent export");
    }
    save(state, &json!({"profile": body.get("profile").cloned().unwrap_or(Value::Null), "create": true}))
}

/// The model a profile asks for, if it can be built here; otherwise why not.
pub(crate) fn model_for(state: &State, p: &AgentProfile) -> (Arc<dyn ModelProvider>, Option<String>) {
    let current = state.provider();
    let same = |spec: &str| spec.replacen(':', "/", 1) == current.name();
    let Some(models) = state.harness.models.as_ref() else { return (current, None) };
    let mut notes = Vec::new();
    for spec in [p.model.as_deref(), p.fallback_model.as_deref()].into_iter().flatten() {
        if same(spec) {
            return (current, None);
        }
        match models.build(spec, None) {
            Ok(provider) => return (Arc::from(provider), (!notes.is_empty()).then(|| notes.join("; "))),
            Err(e) => notes.push(format!("{spec}: {e}")),
        }
    }
    let note = (!notes.is_empty()).then(|| format!("ran on {} because the agent's model is not available here ({})", current.name(), notes.join("; ")));
    (current, note)
}

/// In a test, tools that only look run; anything that would change something is shown to the
/// owner as asked for, and refused.
struct TestApprover;
impl Approver for TestApprover {
    fn approve(&self, _call: &ToolCall, spec: &ToolSpec) -> Decision {
        if studio::is_read_only(spec) { Decision::Once } else { Decision::Deny }
    }
}

/// Run a draft profile on one message in a throwaway session: nothing is saved and nothing in
/// the project changes. Reports what a real run would face: tools it was given that nothing
/// here provides, a model that cannot be reached.
pub(crate) fn test(state: &State, body: &Value) -> (u16, Value) {
    let p = match profile_of(body) { Ok(p) => p, Err(e) => return e };
    let Some(message) = body.get("message").and_then(Value::as_str).filter(|m| !m.trim().is_empty() && m.len() <= 4000) else {
        return error(400, "a test needs a \"message\" (at most 4000 characters)");
    };
    let space = body.get("space").and_then(Value::as_str).filter(|s| p.spaces.iter().any(|x| x == s)).map(str::to_string).unwrap_or_else(|| p.spaces[0].clone());
    let specs = state.harness.registry.specs();
    let mut diagnostics: Vec<String> = p.missing(&specs).iter().map(|c| format!("'{c}' is ticked, but nothing on this computer provides it (connect an app first)")).collect();
    let (provider, note) = model_for(state, &p);
    diagnostics.extend(note);
    let mut tools = p.tool_names(&specs);
    if space == "chat" {
        // A chat agent gets what a chat gets: read-only file tools at most.
        tools.retain(|n| specs.iter().any(|s| &s.name == n && s.operation == "read"));
    }
    let mut session = Session::new();
    session.patterns = state.harness.patterns.clone();
    session.info.kind = space.clone();
    session.persona = Some(p.prompt());
    session.tools = Some(tools.clone());
    session.confirm_from = Some(cipher_core::audit::Risk::Medium);
    let steps = if p.max_steps > 0 { p.max_steps.min(8) } else { 8 };
    let outcome = agent::run(message, &*provider, &state.harness.registry, &TestApprover, &mut session, &state.harness.workspace, Budget { steps, ..Budget::default() });
    let refused = outcome.steps.iter().filter(|s| !s.permitted).count();
    if refused > 0 {
        diagnostics.push(format!("{refused} action(s) that would change something were asked for and not run: a test never changes the project"));
    }
    (200, json!({
        "reply": outcome.reply_protected,
        "stopped": outcome.stopped,
        "model": provider.name(),
        "space": space,
        "tools": tools,
        "steps": outcome.steps.iter().map(crate::step_json_protected).collect::<Vec<_>>(),
        "diagnostics": diagnostics,
    }))
}
