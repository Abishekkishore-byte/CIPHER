//! One settings service, with one order of precedence.
//!
//! Every setting is declared once, here: its type, its default, what it does. A value comes from
//! the first of these that has it:
//!
//! 1. the session or agent (a chat's instructions, an agent's model — set where they live);
//! 2. this project: `.cipher/settings.json`;
//! 3. the owner: `$CIPHER_HOME/settings.json`;
//! 4. the default below.
//!
//! Writes are validated against the declaration before anything is saved (an unknown key, a
//! wrong type or an out-of-range value is refused, and nothing is half-written), files are
//! replaced atomically, and the API reports each value together with where it came from.
//! Credentials are never settings: keys stay in the OS credential store.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::{json, Map, Value};

use crate::gateway::coded;

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Bool,
    Choice(&'static [&'static str]),
    Int(i64, i64),
    Text(usize),
    /// A list of model specs (`provider:model`).
    Models,
}

pub(crate) struct Def {
    pub key: &'static str,
    pub section: &'static str,
    pub label: &'static str,
    pub help: &'static str,
    pub kind: Kind,
    pub default: fn() -> Value,
    /// Read when the engine starts, so a change applies after a restart.
    pub restart: bool,
}

pub(crate) fn defs() -> Vec<Def> {
    vec![
        Def { key: "appearance.theme", section: "Appearance", label: "Theme", help: "Light, dark, or follow Windows.", kind: Kind::Choice(&["system", "light", "dark"]), default: || json!("system"), restart: false },
        Def { key: "lab.default_mode", section: "Lab", label: "Permission mode for new sessions", help: "Ask first, accept file edits, or plan only.", kind: Kind::Choice(&["ask", "auto_edits", "plan"]), default: || json!("ask"), restart: false },
        Def { key: "agents.default_lab", section: "Lab", label: "Agent for new Lab sessions", help: "An agent's id, or empty for the default assistant.", kind: Kind::Text(48), default: || json!(""), restart: false },
        Def { key: "chat.project_context", section: "Chat", label: "New chats may read the project", help: "Off: a new chat has no tools. On: it starts with read-only access to this project.", kind: Kind::Bool, default: || json!(false), restart: false },
        Def { key: "agents.default_chat", section: "Chat", label: "Agent for new chats", help: "An agent's id, or empty for the default assistant.", kind: Kind::Text(48), default: || json!(""), restart: false },
        Def { key: "memory.suggestions", section: "Memory", label: "Suggest memories", help: "Offer to remember lasting statements (they stay off until you keep them).", kind: Kind::Bool, default: || json!(true), restart: false },
        Def { key: "terminal.shell", section: "Terminal", label: "Shell", help: "Windows PowerShell, PowerShell 7 (pwsh, if installed) or Command Prompt.", kind: Kind::Choice(&["powershell", "pwsh", "cmd"]), default: || json!("powershell"), restart: false },
        Def { key: "preview.default_command", section: "Preview", label: "Dev server command", help: "Filled in when you open Preview, e.g. npm run dev.", kind: Kind::Text(300), default: || json!(""), restart: false },
        Def { key: "routing.fallback_policy", section: "Models", label: "When the model fails", help: "off: report the failure. same_privacy: try the next fallback that runs where this one does (cloud for cloud, this computer for this computer). any: try any fallback. Only a failure before anything ran is retried, so nothing happens twice.", kind: Kind::Choice(&["off", "same_privacy", "any"]), default: || json!("off"), restart: false },
        Def { key: "routing.fallback_models", section: "Models", label: "Fallback models", help: "Tried in order, as provider:model (e.g. groq:llama-3.3-70b-versatile).", kind: Kind::Models, default: || json!([]), restart: false },
        Def { key: "api.requests_per_minute", section: "API", label: "Requests per minute, per token", help: "The local API's limit for ordinary requests.", kind: Kind::Int(60, 100_000), default: || json!(1200), restart: true },
        Def { key: "api.heavy_per_minute", section: "API", label: "Model and tool calls per minute, per token", help: "The limit for requests that call a model or run tools.", kind: Kind::Int(5, 100_000), default: || json!(120), restart: true },
    ]
}

pub(crate) struct Settings {
    user: Option<PathBuf>,
    project: PathBuf,
    lock: Mutex<()>,
}

fn read_map(path: &Path) -> Map<String, Value> {
    fs::read(path).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).and_then(|v| v.as_object().cloned()).unwrap_or_default()
}

fn write_map(path: &Path, map: &Map<String, Value>) -> Result<(), String> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(map).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn check(def: &Def, v: &Value) -> Result<Value, String> {
    let bad = |what: &str| Err(format!("{} must be {what}", def.key));
    match def.kind {
        Kind::Bool => v.as_bool().map(Value::Bool).map_or_else(|| bad("true or false"), Ok),
        Kind::Choice(options) => match v.as_str() {
            Some(s) if options.contains(&s) => Ok(json!(s)),
            _ => bad(&format!("one of {}", options.join(", "))),
        },
        Kind::Int(min, max) => match v.as_i64() {
            Some(n) if (min..=max).contains(&n) => Ok(json!(n)),
            _ => bad(&format!("a whole number from {min} to {max}")),
        },
        Kind::Text(max) => match v.as_str() {
            Some(s) if s.chars().count() <= max && !s.chars().any(|c| c.is_control()) => Ok(json!(s.trim())),
            _ => bad(&format!("text of at most {max} characters")),
        },
        Kind::Models => match v.as_array() {
            Some(list) if list.len() <= 8 && list.iter().all(|m| m.as_str().is_some_and(|s| (s.contains(':') || s == "demo") && s.len() <= 120 && !s.chars().any(char::is_whitespace))) => Ok(v.clone()),
            _ => bad("a list of up to 8 models written provider:model"),
        },
    }
}

impl Settings {
    pub(crate) fn new(project: &Path) -> Self {
        Self { user: cipher_store::Key::default_dir().map(|d| d.join("settings.json")), project: project.join(".cipher").join("settings.json"), lock: Mutex::new(()) }
    }

    /// The value in force for `key`: project, then user, then the default.
    pub(crate) fn get(&self, key: &str) -> Value {
        let Some(def) = defs().into_iter().find(|d| d.key == key) else { return Value::Null };
        let project = read_map(&self.project);
        let user = self.user.as_deref().map(read_map).unwrap_or_default();
        for v in [project.get(key), user.get(key)].into_iter().flatten() {
            if let Ok(ok) = check(&def, v) {
                return ok;
            }
        }
        (def.default)()
    }

    pub(crate) fn get_bool(&self, key: &str) -> bool {
        self.get(key).as_bool().unwrap_or(false)
    }

    pub(crate) fn get_str(&self, key: &str) -> String {
        self.get(key).as_str().unwrap_or("").to_string()
    }

    /// Every setting: its value, where that came from, and its declaration.
    pub(crate) fn all(&self) -> (u16, Value) {
        let project = read_map(&self.project);
        let user = self.user.as_deref().map(read_map).unwrap_or_default();
        let list: Vec<Value> = defs()
            .iter()
            .map(|d| {
                let (value, source) = match (project.get(d.key).filter(|v| check(d, v).is_ok()), user.get(d.key).filter(|v| check(d, v).is_ok())) {
                    (Some(v), _) => (v.clone(), "project"),
                    (None, Some(v)) => (v.clone(), "user"),
                    _ => ((d.default)(), "default"),
                };
                let kind = match d.kind {
                    Kind::Bool => json!({"type": "bool"}),
                    Kind::Choice(o) => json!({"type": "choice", "options": o}),
                    Kind::Int(a, b) => json!({"type": "int", "min": a, "max": b}),
                    Kind::Text(n) => json!({"type": "text", "max": n}),
                    Kind::Models => json!({"type": "models"}),
                };
                json!({"key": d.key, "section": d.section, "label": d.label, "help": d.help, "kind": kind, "value": value,
                       "source": source, "default": (d.default)(), "restart": d.restart,
                       "user": user.get(d.key), "project": project.get(d.key)})
            })
            .collect();
        (200, json!({"settings": list, "files": {"user": self.user.as_ref().map(|_| "$CIPHER_HOME/settings.json"), "project": ".cipher/settings.json"}}))
    }

    /// `{"scope": "user" | "project", "values": {key: value | null}}`: null removes the value at
    /// that scope (the next one down applies). Everything is checked before anything is written.
    pub(crate) fn set(&self, body: &Value) -> (u16, Value) {
        let _g = self.lock.lock().unwrap();
        let path = match body.get("scope").and_then(Value::as_str) {
            Some("project") => self.project.clone(),
            Some("user") => match &self.user {
                Some(p) => p.clone(),
                None => return coded(409, "conflict", "there is no CIPHER profile folder for user settings"),
            },
            _ => return coded(400, "invalid_request", "\"scope\" is user or project"),
        };
        let Some(values) = body.get("values").and_then(Value::as_object) else { return coded(400, "invalid_request", "\"values\" is an object of settings") };
        let defs = defs();
        let mut map = read_map(&path);
        for (key, v) in values {
            let Some(def) = defs.iter().find(|d| d.key == key) else { return coded(400, "invalid_request", format!("'{key}' is not a setting")) };
            if v.is_null() {
                map.remove(key);
                continue;
            }
            match check(def, v) {
                Ok(ok) => {
                    map.insert(key.clone(), ok);
                }
                Err(e) => return coded(400, "invalid_request", e),
            }
        }
        if let Err(e) = write_map(&path, &map) {
            return coded(500, "storage_error", e);
        }
        let restart: Vec<&str> = defs.iter().filter(|d| d.restart && values.contains_key(d.key)).map(|d| d.key).collect();
        let (_, mut all) = self.all();
        all["restart_needed"] = json!(restart);
        (200, all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(dir: &Path) -> Settings {
        Settings { user: Some(dir.join("home/settings.json")), project: dir.join("proj/.cipher/settings.json"), lock: Mutex::new(()) }
    }

    #[test]
    fn project_beats_user_beats_default_and_sources_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        let s = settings(dir.path());
        assert_eq!(s.get("terminal.shell"), json!("powershell"));
        assert_eq!(s.set(&json!({"scope": "user", "values": {"terminal.shell": "cmd", "memory.suggestions": false}})).0, 200);
        assert_eq!(s.get("terminal.shell"), json!("cmd"));
        assert_eq!(s.set(&json!({"scope": "project", "values": {"terminal.shell": "pwsh"}})).0, 200);
        assert_eq!(s.get("terminal.shell"), json!("pwsh"));
        let (_, all) = s.all();
        let row = |k: &str| all["settings"].as_array().unwrap().iter().find(|r| r["key"] == k).unwrap().clone();
        assert_eq!(row("terminal.shell")["source"], "project");
        assert_eq!(row("memory.suggestions")["source"], "user");
        assert_eq!(row("lab.default_mode")["source"], "default");
        assert_eq!(s.set(&json!({"scope": "project", "values": {"terminal.shell": null}})).0, 200);
        assert_eq!(s.get("terminal.shell"), json!("cmd"), "removing the project value lets the user's apply");
    }

    #[test]
    fn a_bad_write_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let s = settings(dir.path());
        s.set(&json!({"scope": "user", "values": {"lab.default_mode": "plan"}}));
        for bad in [json!({"lab.default_mode": "yolo"}), json!({"nope": 1}), json!({"api.requests_per_minute": 5}), json!({"routing.fallback_models": ["not a model"]}),
                    json!({"lab.default_mode": "ask", "terminal.shell": "bash"})] {
            assert_eq!(s.set(&json!({"scope": "user", "values": bad})).0, 400, "{bad}");
        }
        assert_eq!(s.get("lab.default_mode"), json!("plan"), "the half-valid write did not apply its valid half");
        assert_eq!(s.get("terminal.shell"), json!("powershell"));
    }

    #[test]
    fn a_hand_edited_file_with_a_bad_value_falls_back_instead_of_breaking() {
        let dir = tempfile::tempdir().unwrap();
        let s = settings(dir.path());
        fs::create_dir_all(dir.path().join("proj/.cipher")).unwrap();
        fs::write(dir.path().join("proj/.cipher/settings.json"), r#"{"terminal.shell": "zsh", "lab.default_mode": "plan"}"#).unwrap();
        assert_eq!(s.get("terminal.shell"), json!("powershell"));
        assert_eq!(s.get("lab.default_mode"), json!("plan"));
        fs::write(dir.path().join("proj/.cipher/settings.json"), "{ not json").unwrap();
        assert_eq!(s.get("lab.default_mode"), json!("ask"), "a corrupt file means defaults, not a crash");
    }
}
