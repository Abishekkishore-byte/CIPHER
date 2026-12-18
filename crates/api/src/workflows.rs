//! Workflows and agent teams: one execution engine for both.
//!
//! A workflow is a list of steps, run in order:
//!
//! * `agent` — one agent works on a goal. The goal may use `{{input}}` (what the run was started
//!   with), `{{prev}}` (the previous step's result) and `{{step:N}}` (step N's result). The
//!   agent is one of the owner's saved agents or a built-in template, and runs in a real session
//!   through the normal path: its profile narrows the tools, protection and the gate apply, and
//!   the session can be opened afterwards to see exactly what it did.
//! * `parallel` — several agent steps at once (a team working side by side); their results are
//!   joined, each under its name.
//! * `approval` — the run waits until the owner continues or stops it.
//! * `condition` — the run ends (successfully) unless the previous result contains some text.
//!
//! What passes between steps is each step's reply as its model wrote it: references, never
//! values. A reference from one session means nothing in another, so nothing is restored that
//! the receiving agent was not given itself.
//!
//! Unattended means deny, as everywhere on the API: a step may only use the tools its agent's
//! policy lets through on its own (file edits for an "edits" agent) plus any the owner listed
//! in the step's `allow`. Runs are capped (steps, parallel width, wall-clock time), cancellable,
//! and kept — protected — in `$CIPHER_HOME/workflow-runs`.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::gateway::coded;
use crate::State;

const MAX_STEPS: usize = 20;
const MAX_PARALLEL: usize = 4;
const MAX_RUNS: usize = 2;
const RUN_LIMIT: Duration = Duration::from_secs(30 * 60);
const APPROVAL_LIMIT: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Step {
    Agent {
        #[serde(default)]
        name: String,
        /// A saved agent's id, or a built-in template's (`code-reviewer`, …). Empty: the default.
        #[serde(default)]
        agent: String,
        goal: String,
        /// Tools the owner lets this step use without asking (unattended runs deny the rest).
        #[serde(default)]
        allow: Vec<String>,
        /// `lab` (default) or `chat`.
        #[serde(default)]
        space: String,
    },
    Parallel {
        #[serde(default)]
        name: String,
        steps: Vec<Step>,
    },
    Approval {
        #[serde(default)]
        name: String,
        #[serde(default)]
        message: String,
    },
    Condition {
        #[serde(default)]
        name: String,
        contains: String,
        #[serde(default)]
        negate: bool,
    },
}

impl Step {
    fn name(&self) -> String {
        match self {
            Step::Agent { name, agent, .. } => if name.is_empty() { if agent.is_empty() { "Agent".into() } else { agent.clone() } } else { name.clone() },
            Step::Parallel { name, .. } => if name.is_empty() { "Together".into() } else { name.clone() },
            Step::Approval { name, .. } => if name.is_empty() { "Your approval".into() } else { name.clone() },
            Step::Condition { name, contains, .. } => if name.is_empty() { format!("Continue if it says \"{contains}\"") } else { name.clone() },
        }
    }
    fn kind(&self) -> &'static str {
        match self {
            Step::Agent { .. } => "agent",
            Step::Parallel { .. } => "parallel",
            Step::Approval { .. } => "approval",
            Step::Condition { .. } => "condition",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub(crate) struct Workflow {
    pub id: String,
    pub name: String,
    pub description: String,
    /// "team" when it is a group of agents; "workflow" otherwise. Only how it is shown.
    pub kind: String,
    pub steps: Vec<Step>,
    pub version: u32,
    pub updated: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub(crate) struct StepRun {
    pub index: usize,
    pub name: String,
    pub kind: String,
    /// pending, running, waiting, done, failed, skipped, cancelled
    pub status: String,
    pub output: String,
    pub sessions: Vec<String>,
    pub error: Option<String>,
    pub seconds: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub(crate) struct Run {
    pub id: String,
    pub workflow: String,
    pub name: String,
    pub input: String,
    /// running, waiting, done, failed, cancelled
    pub status: String,
    pub note: Option<String>,
    pub steps: Vec<StepRun>,
    pub started: u64,
    pub ended: Option<u64>,
}

struct Live {
    run: Mutex<Run>,
    changed: Condvar,
    cancel: AtomicBool,
    decision: Mutex<Option<bool>>,
}

#[derive(Default)]
pub(crate) struct Runs(Mutex<HashMap<String, Arc<Live>>>);

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn new_id(prefix: &str) -> String {
    let mut b = [0u8; 6];
    let _ = getrandom::getrandom(&mut b);
    format!("{prefix}{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

fn home() -> Option<PathBuf> {
    cipher_store::Key::default_dir()
}

fn dir(sub: &str) -> Option<PathBuf> {
    home().map(|h| h.join(sub))
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 48 && id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

fn slug(name: &str) -> String {
    let mut s = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            s.push(c.to_ascii_lowercase());
        } else if !s.ends_with('-') && !s.is_empty() {
            s.push('-');
        }
    }
    s.trim_end_matches('-').chars().take(40).collect()
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<(), String> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn validate(w: &mut Workflow, state: &State) -> Result<(), String> {
    w.name = w.name.trim().chars().filter(|c| !c.is_control()).take(80).collect();
    if w.name.is_empty() {
        return Err("a workflow needs a name".into());
    }
    if w.id.is_empty() {
        w.id = slug(&w.name);
    }
    if !valid_id(&w.id) {
        return Err("the id is lowercase letters, digits and dashes".into());
    }
    w.description = w.description.chars().take(400).collect();
    if w.steps.is_empty() || w.steps.len() > MAX_STEPS {
        return Err(format!("a workflow has 1 to {MAX_STEPS} steps"));
    }
    let tools: Vec<String> = state.harness.registry.specs().into_iter().map(|s| s.name).collect();
    let check_agent = |agent: &str, goal: &str, allow: &[String], space: &str| -> Result<(), String> {
        if goal.trim().is_empty() || goal.len() > 8000 {
            return Err("every agent step needs a goal (at most 8000 characters)".into());
        }
        if !agent.is_empty() && crate::agents::load(state, agent).is_none() && !cipher_core::studio::templates().iter().any(|t| t.id == agent) {
            return Err(format!("there is no agent or template '{agent}'"));
        }
        if let Some(t) = allow.iter().find(|t| !tools.contains(t)) {
            return Err(format!("'{t}' is not a tool here"));
        }
        if !matches!(space, "" | "lab" | "chat") {
            return Err("a step's space is lab or chat".into());
        }
        Ok(())
    };
    for step in &w.steps {
        match step {
            Step::Agent { agent, goal, allow, space, .. } => check_agent(agent, goal, allow, space)?,
            Step::Parallel { steps, .. } => {
                if steps.is_empty() || steps.len() > MAX_PARALLEL {
                    return Err(format!("a parallel step has 1 to {MAX_PARALLEL} agents"));
                }
                for s in steps {
                    match s {
                        Step::Agent { agent, goal, allow, space, .. } => check_agent(agent, goal, allow, space)?,
                        _ => return Err("a parallel step holds agent steps only".into()),
                    }
                }
            }
            Step::Condition { contains, .. } if contains.trim().is_empty() => return Err("a condition needs text to look for".into()),
            _ => {}
        }
    }
    if w.kind.is_empty() {
        w.kind = if w.steps.iter().all(|s| matches!(s, Step::Agent { .. } | Step::Parallel { .. })) { "team".into() } else { "workflow".into() };
    }
    Ok(())
}

fn render(goal: &str, input: &str, outputs: &[String]) -> String {
    let mut text = goal.replace("{{input}}", input).replace("{{prev}}", outputs.last().map(String::as_str).unwrap_or(""));
    for (i, out) in outputs.iter().enumerate() {
        text = text.replace(&format!("{{{{step:{}}}}}", i + 1), out);
    }
    text
}

// ---- storage --------------------------------------------------------------------------------

fn all(state: &State) -> Vec<Workflow> {
    let _ = state;
    let Some(d) = dir("workflows") else { return Vec::new() };
    let mut out: Vec<Workflow> = fs::read_dir(d)
        .map(|e| e.flatten().filter(|e| e.path().extension().is_some_and(|x| x == "json")).filter_map(|e| serde_json::from_slice(&fs::read(e.path()).ok()?).ok()).collect())
        .unwrap_or_default();
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    out
}

fn load(id: &str) -> Option<Workflow> {
    valid_id(id).then(|| ())?;
    serde_json::from_slice(&fs::read(dir("workflows")?.join(format!("{id}.json"))).ok()?).ok()
}

pub(crate) fn list(state: &State) -> (u16, Value) {
    (200, json!({"workflows": all(state), "limits": {"steps": MAX_STEPS, "parallel": MAX_PARALLEL, "runs": MAX_RUNS, "minutes": RUN_LIMIT.as_secs() / 60}}))
}

pub(crate) fn templates() -> (u16, Value) {
    let agent = |name: &str, agent: &str, goal: &str, allow: &[&str]| Step::Agent { name: name.into(), agent: agent.into(), goal: goal.into(), allow: allow.iter().map(|s| s.to_string()).collect(), space: "lab".into() };
    // The research agents are conversation agents: they run as chats (no tools).
    let chat = |name: &str, agent: &str, goal: &str| Step::Agent { name: name.into(), agent: agent.into(), goal: goal.into(), allow: Vec::new(), space: "chat".into() };
    let list = vec![
        Workflow { id: "review-then-fix".into(), name: "Review, then fix".into(), kind: "workflow".into(),
            description: "A read-only reviewer finds problems in the current changes; you approve; an engineer fixes them.".into(),
            steps: vec![
                agent("Review", "code-reviewer", "Review the uncommitted changes in this project. {{input}}", &[]),
                Step::Approval { name: "Check the review".into(), message: "Read the review. Continue to have the engineer fix what it found.".into() },
                agent("Fix", "software-engineer", "Fix the problems this review found. Change only what is needed, and say what you changed.\n\n{{step:1}}", &["write_file", "edit_file"]),
            ], ..Default::default() },
        Workflow { id: "research-team".into(), name: "Research team".into(), kind: "team".into(),
            description: "An analyst and a planner look at a question side by side; a writer turns both into one brief.".into(),
            steps: vec![
                Step::Parallel { name: "Investigate".into(), steps: vec![
                    chat("Analyst", "research-analyst", "Analyse this question carefully, separating facts from assumptions: {{input}}"),
                    chat("Planner", "project-planner", "Turn this goal into a realistic, ordered plan: {{input}}"),
                ] },
                chat("Writer", "technical-writer", "Combine these into one clear brief for a busy reader.\n\n{{prev}}"),
            ], ..Default::default() },
        Workflow { id: "security-gate".into(), name: "Security gate".into(), kind: "workflow".into(),
            description: "A security audit that stops the run unless it finds nothing serious, then documents the result.".into(),
            steps: vec![
                agent("Audit", "security-auditor", "Audit this project for exploitable weaknesses. End your reply with exactly NO SERIOUS ISSUES if you found none. {{input}}", &[]),
                Step::Condition { name: "Only if clean".into(), contains: "NO SERIOUS ISSUES".into(), negate: false },
                agent("Write it up", "technical-writer", "Write a short security note for the README from this audit.\n\n{{step:1}}", &[]),
            ], ..Default::default() },
    ];
    (200, json!({"templates": list}))
}

pub(crate) fn save(state: &State, body: &Value) -> (u16, Value) {
    let Some(d) = dir("workflows") else { return coded(404, "not_found", "workflows are not kept on this engine") };
    let raw = body.get("workflow").cloned().unwrap_or_else(|| body.clone());
    let mut w: Workflow = match serde_json::from_value(raw) {
        Ok(w) => w,
        Err(e) => return coded(400, "invalid_request", format!("not a workflow: {e}")),
    };
    if let Err(e) = validate(&mut w, state) {
        return coded(400, "invalid_request", e);
    }
    let path = d.join(format!("{}.json", w.id));
    if body.get("create").and_then(Value::as_bool).unwrap_or(false) && path.exists() {
        let base = w.id.clone();
        w.id = (2..1000).map(|n| format!("{}-{n}", base.chars().take(44).collect::<String>())).find(|id| !d.join(format!("{id}.json")).exists()).unwrap_or_else(|| new_id("wf-"));
    }
    let path = d.join(format!("{}.json", w.id));
    let previous: Option<Workflow> = fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok());
    if let Some(old) = &previous {
        let _ = write_json(&d.join(".versions").join(&w.id).join(format!("{}.json", old.version)), old);
    }
    w.version = previous.map(|p| p.version + 1).unwrap_or(1);
    w.updated = now();
    match write_json(&path, &w) {
        Ok(()) => (200, serde_json::to_value(&w).unwrap_or(Value::Null)),
        Err(e) => coded(500, "storage_error", e),
    }
}

pub(crate) fn remove(id: &str) -> (u16, Value) {
    let Some(d) = dir("workflows") else { return coded(404, "not_found", "no such workflow") };
    if !valid_id(id) || fs::remove_file(d.join(format!("{id}.json"))).is_err() {
        return coded(404, "not_found", "no such workflow");
    }
    (200, json!({"deleted": id}))
}

// ---- running --------------------------------------------------------------------------------

impl Runs {
    fn persist(live: &Live) {
        let run = live.run.lock().unwrap().clone();
        if let Some(d) = dir("workflow-runs") {
            let _ = write_json(&d.join(format!("{}.json", run.id)), &run);
        }
        live.changed.notify_all();
    }

    pub(crate) fn list(&self) -> (u16, Value) {
        let mut runs: Vec<Run> = self.0.lock().unwrap().values().map(|l| l.run.lock().unwrap().clone()).collect();
        let known: Vec<String> = runs.iter().map(|r| r.id.clone()).collect();
        if let Some(d) = dir("workflow-runs") {
            if let Ok(entries) = fs::read_dir(d) {
                for e in entries.flatten() {
                    if let Some(r) = fs::read(e.path()).ok().and_then(|b| serde_json::from_slice::<Run>(&b).ok()) {
                        if !known.contains(&r.id) {
                            runs.push(r);
                        }
                    }
                }
            }
        }
        runs.sort_by(|a, b| b.started.cmp(&a.started));
        runs.truncate(100);
        (200, json!({"runs": runs}))
    }

    pub(crate) fn get(&self, id: &str) -> (u16, Value) {
        if let Some(l) = self.0.lock().unwrap().get(id) {
            return (200, serde_json::to_value(&*l.run.lock().unwrap()).unwrap_or(Value::Null));
        }
        let saved = valid_id(id).then(|| ()).and_then(|_| dir("workflow-runs")).and_then(|d| fs::read(d.join(format!("{id}.json"))).ok()).and_then(|b| serde_json::from_slice::<Run>(&b).ok());
        match saved {
            Some(r) => (200, serde_json::to_value(r).unwrap_or(Value::Null)),
            None => coded(404, "not_found", "no such run"),
        }
    }

    pub(crate) fn decide(&self, id: &str, body: &Value) -> (u16, Value) {
        let Some(live) = self.0.lock().unwrap().get(id).cloned() else { return coded(404, "not_found", "no such run") };
        let go = match body.get("decision").and_then(Value::as_str) {
            Some("continue") => true,
            Some("stop") => false,
            _ => return coded(400, "invalid_request", "\"decision\" is continue or stop"),
        };
        if live.run.lock().unwrap().status != "waiting" {
            return coded(409, "conflict", "this run is not waiting for you");
        }
        *live.decision.lock().unwrap() = Some(go);
        live.changed.notify_all();
        (200, json!({"id": id, "decision": if go { "continue" } else { "stop" }}))
    }

    pub(crate) fn cancel(&self, state: &State, id: &str) -> (u16, Value) {
        let Some(live) = self.0.lock().unwrap().get(id).cloned() else { return coded(404, "not_found", "no such run") };
        live.cancel.store(true, Ordering::SeqCst);
        live.changed.notify_all();
        // Stop the agents working for it now, not at their next step.
        for sid in live.run.lock().unwrap().steps.iter().flat_map(|s| s.sessions.clone()) {
            if let Some(l) = state.live.lock().unwrap().get(&sid) {
                l.cancel_now();
            }
            if let Some(s) = crate::get(state, &sid) {
                if let Ok(s) = s.try_lock() {
                    if let Some(c) = &s.cancel {
                        c.store(true, Ordering::SeqCst);
                    }
                }
            }
        }
        (200, json!({"id": id, "cancelled": true}))
    }

    pub(crate) fn start(&self, state: &Arc<State>, workflow_id: &str, body: &Value) -> (u16, Value) {
        let Some(w) = load(workflow_id) else { return coded(404, "not_found", "no such workflow") };
        let input = body.get("input").and_then(Value::as_str).unwrap_or("").to_string();
        if input.len() > 8000 {
            return coded(413, "payload_too_large", "the input is at most 8000 characters");
        }
        {
            let runs = self.0.lock().unwrap();
            if runs.values().filter(|l| matches!(l.run.lock().unwrap().status.as_str(), "running" | "waiting")).count() >= MAX_RUNS {
                return coded(409, "conflict", format!("{MAX_RUNS} runs are already going; wait for one to finish"));
            }
        }
        let run = Run {
            id: new_id("run_"),
            workflow: w.id.clone(),
            name: w.name.clone(),
            input: input.clone(),
            status: "running".into(),
            steps: w.steps.iter().enumerate().map(|(i, s)| StepRun { index: i + 1, name: s.name(), kind: s.kind().into(), status: "pending".into(), ..Default::default() }).collect(),
            started: now(),
            ..Default::default()
        };
        let live = Arc::new(Live { run: Mutex::new(run.clone()), changed: Condvar::new(), cancel: AtomicBool::new(false), decision: Mutex::new(None) });
        self.0.lock().unwrap().insert(run.id.clone(), live.clone());
        Self::persist(&live);
        let state = state.clone();
        std::thread::spawn(move || execute(&state, &w, &input, &live));
        (202, serde_json::to_value(run).unwrap_or(Value::Null))
    }
}

/// One agent step: a real session, bound to the agent, run through the normal path.
fn run_agent(state: &Arc<State>, step: &Step, input: &str, outputs: &[String]) -> Result<(String, String), (String, Option<String>)> {
    let Step::Agent { agent, goal, allow, space, name } = step else { return Err(("not an agent step".into(), None)) };
    let mut create = json!({"kind": if space == "chat" { "chat" } else { "lab" }});
    if !agent.is_empty() {
        create["agent"] = json!(agent);
    }
    let (status, info) = crate::create(state, &create);
    let Some(sid) = info.get("id").and_then(Value::as_str).map(str::to_string).filter(|_| status == 201) else {
        return Err((info.get("error").and_then(Value::as_str).unwrap_or("could not start the agent").to_string(), None));
    };
    let Some(session) = crate::get(state, &sid) else { return Err(("the session vanished".into(), Some(sid))) };
    let mut s = session.lock().unwrap_or_else(|p| p.into_inner());
    s.info.title = Some(format!("Workflow · {}", if name.is_empty() { "agent" } else { name }));
    let body = json!({"approve": allow});
    let goal = render(goal, input, outputs);
    let result = crate::run_turn(state, &sid, &mut s, &goal, &body, &crate::Named(allow.clone()));
    drop(s);
    if let Some(e) = result.get("error").and_then(Value::as_str) {
        return Err((e.to_string(), Some(sid)));
    }
    let reply = result.get("reply").and_then(Value::as_str).unwrap_or("").to_string();
    match result.get("stopped").and_then(Value::as_str) {
        Some("done") => Ok((reply, sid)),
        Some("cancelled") => Err(("cancelled".into(), Some(sid))),
        Some(other) => Ok((format!("{reply}\n\n(stopped: {})", other.replace('_', " ")), sid)),
        None => Ok((reply, sid)),
    }
}

fn execute(state: &Arc<State>, w: &Workflow, input: &str, live: &Arc<Live>) {
    let started = Instant::now();
    let mut outputs: Vec<String> = Vec::new();
    let set = |i: usize, f: &dyn Fn(&mut StepRun)| {
        f(&mut live.run.lock().unwrap().steps[i]);
        Runs::persist(live);
    };
    let finish = |status: &str, note: Option<String>| {
        {
            let mut r = live.run.lock().unwrap();
            r.status = status.into();
            r.note = note;
            r.ended = Some(now());
            for s in r.steps.iter_mut().filter(|s| s.status == "pending") {
                s.status = if status == "done" { "skipped".into() } else { status.into() };
            }
        }
        Runs::persist(live);
    };
    for (i, step) in w.steps.iter().enumerate() {
        if live.cancel.load(Ordering::SeqCst) {
            return finish("cancelled", Some("cancelled by the owner".into()));
        }
        if started.elapsed() > RUN_LIMIT {
            return finish("failed", Some(format!("stopped after {} minutes", RUN_LIMIT.as_secs() / 60)));
        }
        let t0 = Instant::now();
        set(i, &|s| s.status = "running".into());
        let result: Result<(String, Vec<String>), (String, Vec<String>)> = match step {
            Step::Agent { .. } => run_agent(state, step, input, &outputs).map(|(o, s)| (o, vec![s])).map_err(|(e, s)| (e, s.into_iter().collect())),
            Step::Parallel { steps, .. } => {
                let handles: Vec<_> = steps
                    .iter()
                    .cloned()
                    .map(|sub| {
                        let (state, input, outputs) = (state.clone(), input.to_string(), outputs.clone());
                        std::thread::spawn(move || (sub.name(), run_agent(&state, &sub, &input, &outputs)))
                    })
                    .collect();
                let mut joined = String::new();
                let mut sessions = Vec::new();
                let mut failed = None;
                for h in handles {
                    match h.join() {
                        Ok((n, Ok((out, sid)))) => {
                            joined.push_str(&format!("### {n}\n\n{out}\n\n"));
                            sessions.push(sid);
                        }
                        Ok((n, Err((e, sid)))) => {
                            sessions.extend(sid);
                            failed.get_or_insert(format!("{n}: {e}"));
                        }
                        Err(_) => {
                            failed.get_or_insert("an agent crashed".to_string());
                        }
                    }
                }
                match failed {
                    Some(e) => Err((e, sessions)),
                    None => Ok((joined.trim_end().to_string(), sessions)),
                }
            }
            Step::Approval { message, .. } => {
                set(i, &|s| {
                    s.status = "waiting".into();
                    s.output = message.clone();
                });
                live.run.lock().unwrap().status = "waiting".into();
                Runs::persist(live);
                let deadline = Instant::now() + APPROVAL_LIMIT;
                let mut decided = None;
                let mut guard = live.decision.lock().unwrap();
                while decided.is_none() && !live.cancel.load(Ordering::SeqCst) && Instant::now() < deadline {
                    decided = guard.take();
                    if decided.is_none() {
                        guard = live.changed.wait_timeout(guard, Duration::from_millis(500)).unwrap().0;
                    }
                }
                drop(guard);
                live.run.lock().unwrap().status = "running".into();
                match decided {
                    Some(true) => Ok((outputs.last().cloned().unwrap_or_default(), Vec::new())),
                    Some(false) => {
                        set(i, &|s| s.status = "done".into());
                        return finish("done", Some("stopped at your approval step".into()));
                    }
                    None if live.cancel.load(Ordering::SeqCst) => Err(("cancelled".into(), Vec::new())),
                    None => Err(("nobody answered within a day".into(), Vec::new())),
                }
            }
            Step::Condition { contains, negate, .. } => {
                let prev = outputs.last().cloned().unwrap_or_default();
                let holds = prev.to_lowercase().contains(&contains.to_lowercase()) != *negate;
                if !holds {
                    set(i, &|s| {
                        s.status = "done".into();
                        s.output = format!("the previous result does not {}contain \"{contains}\": the run ends here", if *negate { "not " } else { "" });
                    });
                    return finish("done", Some(format!("ended by the condition at step {}", i + 1)));
                }
                Ok((prev, Vec::new()))
            }
        };
        let secs = t0.elapsed().as_secs();
        match result {
            Ok((out, sessions)) => {
                set(i, &|s| {
                    s.status = "done".into();
                    if s.kind != "approval" && s.kind != "condition" {
                        s.output = out.clone();
                    }
                    s.sessions = sessions.clone();
                    s.seconds = secs;
                });
                outputs.push(out);
            }
            Err((e, sessions)) => {
                let cancelled = e == "cancelled" || live.cancel.load(Ordering::SeqCst);
                set(i, &|s| {
                    s.status = if cancelled { "cancelled".into() } else { "failed".into() };
                    s.error = Some(e.clone());
                    s.sessions = sessions.clone();
                    s.seconds = secs;
                });
                return finish(if cancelled { "cancelled" } else { "failed" }, Some(format!("step {} ({}): {e}", i + 1, step.name())));
            }
        }
    }
    finish("done", None);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn goals_are_filled_from_the_input_and_earlier_steps() {
        let outs = vec!["first".to_string(), "second".to_string()];
        assert_eq!(render("{{input}} / {{prev}} / {{step:1}}", "in", &outs), "in / second / first");
        assert_eq!(render("no placeholders", "in", &[]), "no placeholders");
    }

    #[test]
    fn steps_read_and_write_as_tagged_json() {
        let steps: Vec<Step> = serde_json::from_value(json!([
            {"kind": "agent", "agent": "code-reviewer", "goal": "review {{input}}"},
            {"kind": "parallel", "steps": [{"kind": "agent", "goal": "a"}, {"kind": "agent", "goal": "b"}]},
            {"kind": "approval", "message": "ok?"},
            {"kind": "condition", "contains": "LGTM"}
        ])).unwrap();
        assert_eq!(steps.iter().map(Step::kind).collect::<Vec<_>>(), vec!["agent", "parallel", "approval", "condition"]);
        assert!(serde_json::from_value::<Step>(json!({"kind": "shell", "command": "rm -rf /"})).is_err(), "no other kinds");
    }
}
