//! The owner's own MCP servers: Blender, a browser, GitHub, a database — the apps CIPHER can
//! work with.
//!
//! A project's `.cipher/config.yaml` may *declare* servers, but a repository must not be able
//! to start a program just by being opened, so those start only by name from the command line.
//! This file is different: it lives in the owner's profile (`%APPDATA%\CIPHER\connections.json`),
//! not in any repository, so its enabled servers start with every session — the way a desktop
//! assistant's own connector list does.
//!
//! Secrets are never stored here. A server that needs a token names the variable
//! (`secret_env`, or `auth: bearer` for a remote one) and the value lives in the credential
//! store under [`secret_account`](crate::secret_account). Importing another app's config that
//! has tokens inline moves them out of the file and into the store.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{secret_account, ServerConfig};

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
pub struct Connections {
    #[serde(default)]
    pub servers: Vec<ServerConfig>,
}

/// `%APPDATA%\CIPHER\connections.json`, or `~/.config/cipher/connections.json` elsewhere.
/// `CIPHER_CONNECTIONS` overrides it (for tests and portable installs).
pub fn path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("CIPHER_CONNECTIONS") {
        return Some(PathBuf::from(p));
    }
    if let Some(appdata) = std::env::var_os("APPDATA") {
        return Some(PathBuf::from(appdata).join("CIPHER").join("connections.json"));
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config").join("cipher").join("connections.json"))
}

impl Connections {
    /// The owner's connections, or none if the file does not exist yet.
    pub fn load() -> Result<Self, String> {
        match path() {
            Some(p) => Self::load_from(&p),
            None => Ok(Self::default()),
        }
    }

    pub fn load_from(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                let c: Connections = serde_json::from_str(&text)
                    .map_err(|e| format!("{} is not a valid connections file: {e}", path.display()))?;
                for s in &c.servers {
                    s.validate().map_err(|e| format!("{}: {e}", path.display()))?;
                }
                Ok(c)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("cannot read {}: {e}", path.display())),
        }
    }

    pub fn save(&self) -> Result<PathBuf, String> {
        let p = path().ok_or("no profile folder to keep connections in")?;
        self.save_to(&p)?;
        Ok(p)
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))
    }

    pub fn get(&self, name: &str) -> Option<&ServerConfig> {
        self.servers.iter().find(|s| s.name == name)
    }

    /// Add a server, or replace the one with the same name.
    pub fn upsert(&mut self, server: ServerConfig) -> Result<(), String> {
        server.validate()?;
        match self.servers.iter_mut().find(|s| s.name == server.name) {
            Some(existing) => *existing = server,
            None => self.servers.push(server),
        }
        Ok(())
    }

    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.servers.len();
        self.servers.retain(|s| s.name != name);
        self.servers.len() != before
    }

    pub fn set_enabled(&mut self, name: &str, enabled: bool) -> Result<(), String> {
        let s = self.servers.iter_mut().find(|s| s.name == name).ok_or_else(|| format!("no connection named '{name}'"))?;
        s.enabled = enabled;
        Ok(())
    }

    /// The servers to start with a session.
    pub fn enabled(&self) -> impl Iterator<Item = &ServerConfig> {
        self.servers.iter().filter(|s| s.enabled)
    }
}

/// One value a preset needs from the owner.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Param {
    /// For a plain value, the `{key}` it fills in the arguments; for a secret, the environment
    /// variable (or `TOKEN`) it is stored under.
    pub key: &'static str,
    pub label: &'static str,
    pub secret: bool,
}

/// A ready-made connection to a well-known MCP server.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Preset {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub command: &'static str,
    pub args: &'static [&'static str],
    pub url: Option<&'static str>,
    pub auth: Option<&'static str>,
    pub secret_env: &'static [&'static str],
    pub params: &'static [Param],
    /// What must already be installed for it to start.
    pub requires: &'static str,
    pub risk: &'static str,
}

pub const PRESETS: &[Preset] = &[
    Preset {
        id: "blender", label: "Blender",
        description: "Build and change 3D scenes in a running Blender: objects, materials, renders.",
        command: "uvx", args: &["blender-mcp"], url: None, auth: None, secret_env: &[], params: &[],
        requires: "uv, and the Blender MCP add-on installed and connected inside Blender",
        risk: "high",
    },
    Preset {
        id: "browser", label: "Browser (your default browser)",
        description: "Open pages, click, type and read websites in the user's default installed browser (including Brave).",
        command: "cipher", args: &["browser-mcp"], url: None, auth: None, secret_env: &[], params: &[],
        requires: "Node.js and a supported default browser", risk: "high",
    },
    Preset {
        id: "github", label: "GitHub",
        description: "Issues, pull requests, code search and repositories, through GitHub's own MCP server.",
        command: "", args: &[], url: Some("https://api.githubcopilot.com/mcp/"), auth: Some("bearer"), secret_env: &[],
        params: &[Param { key: "TOKEN", label: "GitHub personal access token", secret: true }],
        requires: "a GitHub personal access token", risk: "high",
    },
    Preset {
        id: "files", label: "Folder access",
        description: "Read and write files in one folder outside the project.",
        command: "npx", args: &["-y", "@modelcontextprotocol/server-filesystem", "{path}"], url: None, auth: None,
        secret_env: &[], params: &[Param { key: "path", label: "Folder it may use", secret: false }],
        requires: "Node.js", risk: "high",
    },
    Preset {
        id: "fetch", label: "Web fetch",
        description: "Fetch a web page and read it as text.",
        command: "uvx", args: &["mcp-server-fetch"], url: None, auth: None, secret_env: &[], params: &[],
        requires: "uv", risk: "medium",
    },
    Preset {
        id: "sqlite", label: "SQLite database",
        description: "Query and change a SQLite database file.",
        command: "uvx", args: &["mcp-server-sqlite", "--db-path", "{path}"], url: None, auth: None, secret_env: &[],
        params: &[Param { key: "path", label: "Database file", secret: false }],
        requires: "uv", risk: "high",
    },
    Preset {
        id: "windows", label: "Windows desktop",
        description: "Open apps and use the mouse and keyboard on this computer. Every action asks first.",
        command: "uvx", args: &["windows-mcp"], url: None, auth: None, secret_env: &[], params: &[],
        requires: "uv", risk: "destructive",
    },
    Preset {
        id: "memory", label: "Memory",
        description: "A small knowledge graph the agent can keep notes in across sessions.",
        command: "npx", args: &["-y", "@modelcontextprotocol/server-memory"], url: None, auth: None, secret_env: &[], params: &[],
        requires: "Node.js", risk: "medium",
    },
];

pub fn preset(id: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.id == id)
}

/// A server built from a preset, and the secrets to put in the credential store for it.
pub fn from_preset(id: &str, values: &HashMap<String, String>) -> Result<(ServerConfig, Vec<(String, String)>), String> {
    let p = preset(id).ok_or_else(|| format!("unknown preset '{id}'"))?;
    let mut args = Vec::new();
    for arg in p.args {
        let mut out = arg.to_string();
        for param in p.params.iter().filter(|q| !q.secret) {
            let token = format!("{{{}}}", param.key);
            if out.contains(&token) {
                let value = values.get(param.key).map(|v| v.trim()).filter(|v| !v.is_empty());
                let value = value.ok_or_else(|| format!("{} needs: {}", p.label, param.label))?;
                out = out.replace(&token, value);
            }
        }
        args.push(out);
    }
    let mut secrets = Vec::new();
    for param in p.params.iter().filter(|q| q.secret) {
        let value = values.get(param.key).map(|v| v.trim()).filter(|v| !v.is_empty());
        let value = value.ok_or_else(|| format!("{} needs: {}", p.label, param.label))?;
        secrets.push((secret_account(p.id, param.key), value.to_string()));
    }
    let server = ServerConfig {
        name: p.id.into(),
        command: p.command.into(),
        args,
        url: p.url.map(String::from),
        secret_env: p.secret_env.iter().map(|s| s.to_string()).collect(),
        auth: p.auth.map(String::from),
        risk: Some(p.risk.into()),
        description: Some(p.description.into()),
        ..Default::default()
    };
    server.validate()?;
    Ok((server, secrets))
}

/// The connections and presets as the console and the app show them.
pub fn overview(active: &[String]) -> Result<Value, String> {
    let list = Connections::load()?;
    let servers: Vec<Value> = list
        .servers
        .iter()
        .map(|s| {
            let label = preset(&s.name).map(|p| p.label).unwrap_or(&s.name);
            serde_json::json!({
                "name": s.name, "label": label, "enabled": s.enabled, "description": s.description,
                "remote": s.url.is_some(), "active": active.contains(&s.name),
                "how": s.url.clone().unwrap_or_else(|| format!("{} {}", s.command, s.args.join(" "))),
            })
        })
        .collect();
    Ok(serde_json::json!({"enabled": true, "servers": servers, "presets": PRESETS}))
}

/// Apply one change from the console or the app: `{"action": "add", "preset", "values"}`,
/// `{"action": "import", "json"}`, `{"action": "toggle", "name", "enabled"}` or
/// `{"action": "remove", "name"}`. Secrets go through `store`; `forget` removes one.
pub fn change(
    request: &Value,
    store: &dyn Fn(&str, &str) -> Result<(), String>,
    forget: &dyn Fn(&str),
) -> Result<Value, String> {
    let text = |key: &str| request.get(key).and_then(Value::as_str).map(str::to_string);
    let mut list = Connections::load()?;
    let mut notes = Vec::new();
    match text("action").as_deref() {
        Some("add") => {
            let id = text("preset").ok_or("\"preset\" is required")?;
            let values: HashMap<String, String> = request
                .get("values")
                .and_then(Value::as_object)
                .map(|o| o.iter().filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string()))).collect())
                .unwrap_or_default();
            let (server, secrets) = from_preset(&id, &values)?;
            for (account, value) in secrets {
                store(&account, &value)?;
            }
            notes.push(format!("added {}", server.name));
            list.upsert(server)?;
        }
        Some("import") => {
            let imported = import(&text("json").ok_or("\"json\" is required")?)?;
            for (account, value) in imported.secrets {
                store(&account, &value)?;
            }
            notes.extend(imported.notes);
            for server in imported.servers {
                notes.push(format!("imported {}", server.name));
                list.upsert(server)?;
            }
        }
        Some("toggle") => {
            let name = text("name").ok_or("\"name\" is required")?;
            let enabled = request.get("enabled").and_then(Value::as_bool).ok_or("\"enabled\" is required")?;
            list.set_enabled(&name, enabled)?;
        }
        Some("remove") => {
            let name = text("name").ok_or("\"name\" is required")?;
            if let Some(server) = list.get(&name).cloned() {
                for var in server.secret_env.iter().map(String::as_str).chain(server.auth.as_deref().map(|_| "TOKEN")) {
                    forget(&secret_account(&name, var));
                }
            }
            if !list.remove(&name) {
                return Err(format!("no connection named '{name}'"));
            }
        }
        _ => return Err("\"action\" must be add, import, toggle or remove".into()),
    }
    list.save()?;
    Ok(serde_json::json!({"notes": notes}))
}

/// A name CIPHER accepts, from any name another app used.
fn sanitize(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '-' })
        .take(32)
        .collect();
    if out.is_empty() {
        out = "server".into();
    }
    out
}

/// What an import produced.
#[derive(Debug, Default)]
pub struct Imported {
    pub servers: Vec<ServerConfig>,
    /// Account and value, for the caller to put in the credential store.
    pub secrets: Vec<(String, String)>,
    pub notes: Vec<String>,
}

/// Read the `mcpServers` object that Claude Desktop, Cursor and others use:
/// `{"mcpServers": {"name": {"command", "args", "env": {...}}}}` or `{"name": {"url", "headers"}}`.
/// Every `env` value is treated as a secret and moved to the credential store; an
/// `Authorization: Bearer …` header becomes `auth: bearer` with its token stored the same way.
pub fn import(json: &str) -> Result<Imported, String> {
    let root: Value = serde_json::from_str(json).map_err(|e| format!("that is not JSON: {e}"))?;
    let servers = root
        .get("mcpServers")
        .or_else(|| root.get("servers"))
        .unwrap_or(&root)
        .as_object()
        .ok_or("expected an object of servers, like {\"mcpServers\": {...}}")?;
    let mut out = Imported::default();
    for (raw_name, spec) in servers {
        let name = sanitize(raw_name);
        if name != *raw_name {
            out.notes.push(format!("'{raw_name}' renamed to '{name}'"));
        }
        let mut server = ServerConfig { name: name.clone(), ..Default::default() };
        if let Some(url) = spec.get("url").and_then(Value::as_str) {
            server.url = Some(url.to_string());
            if let Some(headers) = spec.get("headers").and_then(Value::as_object) {
                for (header, value) in headers {
                    let value = value.as_str().unwrap_or_default();
                    match (header.eq_ignore_ascii_case("authorization"), value.strip_prefix("Bearer ")) {
                        (true, Some(token)) => {
                            server.auth = Some("bearer".into());
                            out.secrets.push((secret_account(&name, "TOKEN"), token.trim().to_string()));
                        }
                        _ => out.notes.push(format!("{name}: header '{header}' was not imported")),
                    }
                }
            }
        } else {
            server.command = spec.get("command").and_then(Value::as_str).unwrap_or_default().to_string();
            server.args = spec
                .get("args")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect())
                .unwrap_or_default();
        }
        if let Some(env) = spec.get("env").and_then(Value::as_object) {
            for (var, value) in env {
                server.secret_env.push(var.clone());
                out.secrets.push((secret_account(&name, var), value.as_str().unwrap_or_default().to_string()));
            }
        }
        match server.validate() {
            Ok(()) => out.servers.push(server),
            Err(e) => out.notes.push(format!("skipped: {e}")),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_preset_builds_a_valid_server() {
        for p in PRESETS {
            let values: HashMap<String, String> = p.params.iter().map(|q| (q.key.to_string(), "C:\\work".to_string())).collect();
            let (server, secrets) = from_preset(p.id, &values).unwrap_or_else(|e| panic!("{}: {e}", p.id));
            assert_eq!(server.name, p.id);
            assert!(server.args.iter().all(|a| !a.contains('{')), "{}: unfilled {:?}", p.id, server.args);
            assert_eq!(secrets.len(), p.params.iter().filter(|q| q.secret).count());
        }
    }

    #[test]
    fn a_preset_missing_a_value_says_which() {
        let err = from_preset("github", &HashMap::new()).unwrap_err();
        assert!(err.contains("personal access token"), "{err}");
    }

    #[test]
    fn importing_moves_inline_secrets_out_of_the_config() {
        let json = r#"{"mcpServers": {
            "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"],
                       "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_example"}},
            "remote docs": {"url": "https://docs.example.com/mcp", "headers": {"Authorization": "Bearer abc123"}},
            "bad": {"url": "http://far.example.com/mcp"}
        }}"#;
        let imported = import(json).unwrap();
        assert_eq!(imported.servers.len(), 2);
        let gh = imported.servers.iter().find(|s| s.name == "github").unwrap();
        assert_eq!(gh.secret_env, vec!["GITHUB_PERSONAL_ACCESS_TOKEN"]);
        let docs = imported.servers.iter().find(|s| s.name == "remote-docs").unwrap();
        assert_eq!(docs.auth.as_deref(), Some("bearer"));
        assert!(imported.secrets.contains(&("mcp:github:GITHUB_PERSONAL_ACCESS_TOKEN".into(), "ghp_example".into())));
        assert!(imported.secrets.contains(&("mcp:remote-docs:TOKEN".into(), "abc123".into())));
        // The secrets are not in what gets written to disk.
        let text = serde_json::to_string(&Connections { servers: imported.servers.clone() }).unwrap();
        assert!(!text.contains("ghp_example") && !text.contains("abc123"), "{text}");
        assert!(imported.notes.iter().any(|n| n.contains("https")), "{:?}", imported.notes);
    }

    #[test]
    fn imported_values_with_spaces_are_kept_whole() {
        let json = r#"{"mcpServers": {"db": {"command": "uvx", "args": ["mcp-server-sqlite"], "env": {"DB_PATH": "C:\\My Files\\app.db"}}}}"#;
        let imported = import(json).unwrap();
        assert_eq!(imported.secrets, vec![("mcp:db:DB_PATH".to_string(), "C:\\My Files\\app.db".to_string())]);
    }

    #[test]
    fn the_file_round_trips_and_toggles() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("connections.json");
        let mut c = Connections::load_from(&file).unwrap();
        assert!(c.servers.is_empty());
        let (blender, _) = from_preset("blender", &HashMap::new()).unwrap();
        c.upsert(blender).unwrap();
        c.set_enabled("blender", false).unwrap();
        c.save_to(&file).unwrap();
        let back = Connections::load_from(&file).unwrap();
        assert_eq!(back, c);
        assert_eq!(back.enabled().count(), 0);
        assert!(c.remove("blender") && !c.remove("blender"));
    }
}
