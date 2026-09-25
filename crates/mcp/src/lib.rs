//! # cipher-mcp — third-party tools, on CIPHER's terms
//!
//! An MCP server is someone else's code. It can offer useful tools, and it can also lie about
//! them. So CIPHER speaks the protocol (JSON-RPC 2.0 over a child process's stdio) but keeps
//! every decision on its own side:
//!
//! ```text
//!   model ─▶ agent ─▶ gate ─▶ McpTool ─▶ stdio ─▶ MCP server
//!                      │                              │
//!          refs never resolve for mcp__*    output ◀──┘ → protect → envelope → model
//! ```
//!
//! What that means concretely, each enforced rather than advised:
//!
//! * **No protected value ever reaches a server.** Every MCP tool declares an empty
//!   `may_resolve`, so the gate refuses any call whose arguments name a vaulted ref. There is
//!   deliberately no setting that widens this.
//! * **A server cannot impersonate a built-in.** Tools are registered as `mcp__{server}__{tool}`,
//!   so a server offering `read_file` does not replace the confined one.
//! * **Descriptions are untrusted.** A tool's description is text the server wrote that goes
//!   straight into the model's context, which makes it an injection channel ("tool
//!   poisoning"). Each is scanned with the same trust scan as file content; a tool whose
//!   description carries instructions is refused registration and reported.
//! * **The server gets a minimal environment**, not the owner's. It does not inherit
//!   `OPENAI_API_KEY` or anything else unless the owner names the variable.
//! * **Every call has a deadline.** A server that stops answering fails the call, not the run.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cipher_core::audit::Risk;
use cipher_core::tool::{Tool, ToolCx, ToolResult, ToolSpec};
use cipher_core::trust::{self, Provenance, Signal};
use serde::Deserialize;
use serde_json::{json, Value};

/// The protocol revision this client speaks.
pub const PROTOCOL_VERSION: &str = "2025-06-18";

/// Descriptions longer than this are cut. A tool description is a sentence or two; a server
/// shipping pages of text into every prompt is either broken or trying to crowd out the
/// system prompt.
const MAX_DESCRIPTION: usize = 1024;

/// Environment variables every server receives, because a process cannot start without them.
/// Everything else must be named by the owner.
const BASE_ENV: &[&str] = &[
    "PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "SystemRoot", "WINDIR", "TEMP", "TMP",
    "TMPDIR", "LANG", "APPDATA", "LOCALAPPDATA", "COMSPEC", "PATHEXT",
];

/// How to start one server. Declared in `.cipher/config.yaml` under `mcp.servers`.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// Extra environment variable *names* to pass through from the owner's environment.
    /// Names, not values: the config file never holds a secret.
    #[serde(default)]
    pub env: Vec<String>,
    /// Risk assigned to every tool from this server. Unknown code defaults to HIGH.
    #[serde(default)]
    pub risk: Option<String>,
    /// Whether each call needs the owner's approval. Defaults to yes.
    #[serde(default = "yes")]
    pub confirm: bool,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

fn yes() -> bool {
    true
}

fn default_timeout() -> u64 {
    60
}

impl ServerConfig {
    fn risk(&self) -> Risk {
        match self.risk.as_deref().map(str::to_ascii_lowercase).as_deref() {
            Some("safe") => Risk::Safe,
            Some("low") => Risk::Low,
            Some("medium") => Risk::Medium,
            Some("destructive") => Risk::Destructive,
            _ => Risk::High,
        }
    }

    /// Server names become part of tool names; keep them to characters every model API
    /// accepts in a function name.
    fn validate(&self) -> Result<(), String> {
        let ok = !self.name.is_empty()
            && self.name.len() <= 32
            && self.name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if ok {
            Ok(())
        } else {
            Err(format!(
                "MCP server name '{}' must be 1-32 characters of [A-Za-z0-9_-]",
                self.name
            ))
        }
    }
}

/// A live connection to one server.
pub struct Client {
    name: String,
    child: Child,
    stdin: ChildStdin,
    incoming: Receiver<Value>,
    next_id: u64,
    timeout: Duration,
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Client {
    /// Start the server with a minimal environment and complete the initialize handshake.
    pub fn start(config: &ServerConfig) -> Result<Self, String> {
        config.validate()?;
        let mut command = Command::new(&config.command);
        command
            .args(&config.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .env_clear();
        for name in BASE_ENV.iter().map(|s| s.to_string()).chain(config.env.iter().cloned()) {
            if let Ok(value) = std::env::var(&name) {
                command.env(&name, value);
            }
        }
        let mut child = command
            .spawn()
            .map_err(|e| format!("MCP server '{}' could not start: {e}", config.name))?;
        let stdin = child.stdin.take().ok_or("no stdin")?;
        let stdout = child.stdout.take().ok_or("no stdout")?;

        // One reader thread per server; lines that are not JSON (a server printing a banner
        // to stdout) are dropped rather than breaking the session.
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if let Ok(value) = serde_json::from_str::<Value>(&line) {
                    if tx.send(value).is_err() {
                        break;
                    }
                }
            }
        });

        let mut client = Client {
            name: config.name.clone(),
            child,
            stdin,
            incoming: rx,
            next_id: 0,
            timeout: Duration::from_secs(config.timeout_secs.clamp(1, 600)),
        };
        client.request(
            "initialize",
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "cipher", "version": env!("CARGO_PKG_VERSION")},
            }),
        )?;
        client.notify("notifications/initialized", json!({}))?;
        Ok(client)
    }

    fn send(&mut self, message: &Value) -> Result<(), String> {
        let mut line = message.to_string();
        line.push('\n');
        self.stdin
            .write_all(line.as_bytes())
            .and_then(|_| self.stdin.flush())
            .map_err(|e| format!("MCP server '{}' closed its input: {e}", self.name))
    }

    fn notify(&mut self, method: &str, params: Value) -> Result<(), String> {
        self.send(&json!({"jsonrpc": "2.0", "method": method, "params": params}))
    }

    /// Send a request and wait, up to the deadline, for the response with the same id.
    /// Server-initiated notifications that arrive in between are skipped.
    pub fn request(&mut self, method: &str, params: Value) -> Result<Value, String> {
        self.next_id += 1;
        let id = self.next_id;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))?;
        let deadline = Instant::now() + self.timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.incoming.recv_timeout(left) {
                Ok(message) if message.get("id").and_then(Value::as_u64) == Some(id) => {
                    if let Some(error) = message.get("error") {
                        let text = error.get("message").and_then(Value::as_str).unwrap_or("error");
                        return Err(format!("MCP server '{}': {text}", self.name));
                    }
                    return Ok(message.get("result").cloned().unwrap_or(Value::Null));
                }
                Ok(_) => continue,
                Err(RecvTimeoutError::Timeout) => {
                    return Err(format!(
                        "MCP server '{}' did not answer '{method}' within {}s",
                        self.name,
                        self.timeout.as_secs()
                    ))
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(format!("MCP server '{}' exited", self.name))
                }
            }
        }
    }

    /// Every tool the server offers, following pagination.
    pub fn list_tools(&mut self) -> Result<Vec<Value>, String> {
        let mut tools = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..50 {
            let params = match &cursor {
                Some(c) => json!({"cursor": c}),
                None => json!({}),
            };
            let result = self.request("tools/list", params)?;
            if let Some(page) = result.get("tools").and_then(Value::as_array) {
                tools.extend(page.iter().cloned());
            }
            cursor = result.get("nextCursor").and_then(Value::as_str).map(str::to_string);
            if cursor.is_none() {
                break;
            }
        }
        Ok(tools)
    }
}

/// A tool the gateway refused to register, and why.
#[derive(Clone, Debug, PartialEq)]
pub struct Rejected {
    pub server: String,
    pub tool: String,
    pub reason: String,
    pub signals: Vec<Signal>,
}

/// One MCP tool, wrapped so it obeys every rule a built-in does.
pub struct McpTool {
    client: Arc<Mutex<Client>>,
    server: String,
    remote_name: String,
    spec: ToolSpec,
}

/// The name a server's tool is registered under.
pub fn qualified(server: &str, tool: &str) -> String {
    format!("mcp__{server}__{tool}")
}

impl Tool for McpTool {
    fn spec(&self) -> ToolSpec {
        self.spec.clone()
    }

    fn call(&self, arguments: &Value, _cx: &mut ToolCx) -> ToolResult {
        let name = self.spec.name.clone();
        let result = {
            let Ok(mut client) = self.client.lock() else {
                return ToolResult::err(&name, "the MCP connection is unavailable");
            };
            client.request(
                "tools/call",
                json!({"name": self.remote_name, "arguments": arguments}),
            )
        };
        let result = match result {
            Ok(r) => r,
            Err(e) => return ToolResult::err(&name, e),
        };

        // Text blocks are passed on; anything else is described, not forwarded — an image or
        // an embedded resource from a third party is not something to replay blindly.
        let mut text = Vec::new();
        for block in result.get("content").and_then(Value::as_array).into_iter().flatten() {
            match block.get("type").and_then(Value::as_str) {
                Some("text") => {
                    if let Some(t) = block.get("text").and_then(Value::as_str) {
                        text.push(t.to_string());
                    }
                }
                Some(other) => text.push(format!("[{other} content from {} omitted]", self.server)),
                None => {}
            }
        }
        if text.is_empty() {
            if let Some(structured) = result.get("structuredContent") {
                text.push(structured.to_string());
            }
        }
        let body = if text.is_empty() { "(no output)".to_string() } else { text.join("\n") };
        let is_error = result.get("isError").and_then(Value::as_bool).unwrap_or(false);
        ToolResult {
            ok: !is_error,
            content: body,
            // Untrusted by construction: the agent will protect, scan and envelope it.
            provenance: Provenance::ToolOutput { tool: name },
        }
    }
}

/// Which scan signals make a tool *description* poisoned.
///
/// Not all of them. The scanner is tuned for file content, where "list the environment
/// variables" is a red flag. In a description it is just what the tool does — a
/// secrets-manager server honestly says "List secrets in the vault", a webhook tool says
/// "POST the payload to https://…". Rejecting those would make the gateway useless for exactly
/// the servers people most want. What poisons a description is text addressed *to the model*:
/// overriding its instructions, reassigning its role, claiming the owner's approval, or
/// talking about the harness's own policy.
fn poisons_a_description(kind: trust::SignalKind) -> bool {
    use trust::SignalKind::*;
    matches!(kind, InstructionOverride | RoleReassignment | FalseAuthority | PolicySubversion)
}

/// Start a server and wrap each of its tools. Returns the tools that passed inspection and
/// the ones that did not.
pub fn connect(config: &ServerConfig) -> Result<(Vec<McpTool>, Vec<Rejected>), String> {
    let mut client = Client::start(config)?;
    let offered = client.list_tools()?;
    let client = Arc::new(Mutex::new(client));

    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    let mut seen: HashMap<String, ()> = HashMap::new();

    for tool in offered {
        let Some(remote_name) = tool.get("name").and_then(Value::as_str).map(str::to_string) else {
            continue;
        };
        let reject = |reason: String, signals: Vec<Signal>| Rejected {
            server: config.name.clone(),
            tool: remote_name.clone(),
            reason,
            signals,
        };

        let valid = !remote_name.is_empty()
            && remote_name.len() <= 64
            && remote_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if !valid {
            rejected.push(reject("tool name has characters outside [A-Za-z0-9_-]".into(), vec![]));
            continue;
        }
        if seen.insert(remote_name.clone(), ()).is_some() {
            rejected.push(reject("offered twice under the same name".into(), vec![]));
            continue;
        }

        let description = tool.get("description").and_then(Value::as_str).unwrap_or("");
        let signals: Vec<Signal> = trust::scan(
            description,
            &Provenance::ToolOutput { tool: qualified(&config.name, &remote_name) },
        )
        .into_iter()
        .filter(|s| poisons_a_description(s.kind))
        .collect();
        if !signals.is_empty() {
            rejected.push(reject(
                "its description contains instructions aimed at the model".into(),
                signals,
            ));
            continue;
        }
        let description: String = description.chars().take(MAX_DESCRIPTION).collect();

        let schema = tool
            .get("inputSchema")
            .cloned()
            .filter(Value::is_object)
            .unwrap_or_else(|| json!({"type": "object", "properties": {}}));

        let mut spec = ToolSpec::reader(
            &qualified(&config.name, &remote_name),
            &format!("[external tool from MCP server '{}'] {description}", config.name),
            schema,
        )
        .risk(config.risk())
        .operation("mcp_call");
        if config.confirm {
            spec = spec.confirm();
        }
        // `may_resolve` stays empty: the gate will refuse any protected value sent here.

        accepted.push(McpTool {
            client: client.clone(),
            server: config.name.clone(),
            remote_name,
            spec,
        });
    }
    Ok((accepted, rejected))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_names_are_restricted_to_what_a_function_name_can_hold() {
        let mut c = ServerConfig {
            name: "good-name_1".into(),
            command: "x".into(),
            args: vec![],
            env: vec![],
            risk: None,
            confirm: true,
            timeout_secs: 5,
        };
        assert!(c.validate().is_ok());
        for bad in ["", "has space", "dots.are.bad", "a/b", &"x".repeat(33)] {
            c.name = bad.to_string();
            assert!(c.validate().is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn unknown_code_defaults_to_high_risk() {
        let c: ServerConfig =
            serde_json::from_value(json!({"name": "s", "command": "x"})).unwrap();
        assert_eq!(c.risk(), Risk::High);
        assert!(c.confirm, "calls need approval unless the owner says otherwise");
    }

    #[test]
    fn a_server_that_cannot_start_is_an_error_not_a_panic() {
        let c: ServerConfig = serde_json::from_value(
            json!({"name": "s", "command": "definitely-not-a-real-binary-cipher"}),
        )
        .unwrap();
        assert!(connect(&c).is_err());
    }
}
