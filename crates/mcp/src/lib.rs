//! # cipher-mcp — third-party tools, on CIPHER's terms
//!
//! An MCP server is someone else's code. It can offer useful tools — drive Blender, a browser,
//! GitHub, a database — and it can also lie about them. So CIPHER speaks the protocol
//! (JSON-RPC 2.0, over a child process's stdio or over Streamable HTTP to a remote server) but
//! keeps every decision on its own side:
//!
//! ```text
//!   model ─▶ agent ─▶ gate ─▶ McpTool ─▶ stdio / HTTP ─▶ MCP server
//!                      │                                   │
//!          refs never resolve for mcp__*         output ◀──┘ → protect → envelope → model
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
//!   `OPENAI_API_KEY` or anything else unless the owner names the variable. A secret a server
//!   needs (a GitHub token) is kept in the credential store, never in a config file.
//! * **Remote servers are reached over https**, except on this machine.
//! * **Every call has a deadline.** A server that stops answering fails the call, not the run.
//! * **Images and audio are not replayed into the model.** They are saved to disk and the model
//!   is told where; the owner can look, the model gets a description.

pub mod connections;
pub mod pins;

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use cipher_core::audit::Risk;
use cipher_core::tool::{Tool, ToolCx, ToolResult, ToolSpec};
use cipher_core::trust::{self, Provenance, Signal};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// The protocol revision this client speaks.
pub const PROTOCOL_VERSION: &str = "2025-06-18";

/// Descriptions longer than this are cut. A tool description is a sentence or two; a server
/// shipping pages of text into every prompt is either broken or trying to crowd out the
/// system prompt.
const MAX_DESCRIPTION: usize = 1024;

/// How long a server may take to start and list its tools.
const HANDSHAKE_SECS: u64 = 180;

/// The most a single image, audio clip or resource blob may be once decoded.
const MAX_MEDIA: usize = 20 * 1024 * 1024;

/// The most an HTTP response from a server may be.
const MAX_HTTP_BODY: u64 = 32 * 1024 * 1024;

/// Environment variables every server receives, because a process cannot start without them.
/// Everything else must be named by the owner.
const BASE_ENV: &[&str] = &[
    "PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "SystemRoot", "WINDIR", "TEMP", "TMP",
    "TMPDIR", "LANG", "APPDATA", "LOCALAPPDATA", "COMSPEC", "PATHEXT",
];

/// How to reach one server. Declared in `.cipher/config.yaml` under `mcp.servers`, or in the
/// owner's own connections file (see [`connections`]).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub name: String,
    /// The program to start, for a server on this machine. Empty for a remote one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub command: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// A remote server's address, reached over Streamable HTTP, instead of a command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Extra environment variable *names* to pass through from the owner's environment.
    /// Names, not values: the config file never holds a secret.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    /// Environment variables whose values are kept in the credential store (a token the
    /// server needs). Looked up as `mcp:{name}:{VAR}`, then in the owner's environment.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_env: Vec<String>,
    /// `bearer`: send the token stored as `mcp:{name}:TOKEN` to a remote server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
    /// Risk assigned to every tool from this server. Unknown code defaults to HIGH.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk: Option<String>,
    /// Whether each call needs the owner's approval. Defaults to yes.
    #[serde(default = "yes")]
    pub confirm: bool,
    /// Tools (as the server names them) the owner lets run without asking each time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auto_approve: Vec<String>,
    /// Tools the owner does not want offered to the model at all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_tools: Vec<String>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// Whether to start it. Only the connections file uses this; a project's servers start
    /// by name from the command line.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// What it is, for the owner's own list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            command: String::new(),
            args: Vec::new(),
            url: None,
            env: Vec::new(),
            secret_env: Vec::new(),
            auth: None,
            risk: None,
            confirm: true,
            auto_approve: Vec::new(),
            disabled_tools: Vec::new(),
            timeout_secs: default_timeout(),
            enabled: true,
            description: None,
        }
    }
}

fn yes() -> bool {
    true
}

fn default_timeout() -> u64 {
    60
}

/// Where a server's secrets are kept in the credential store.
pub fn secret_account(server: &str, var: &str) -> String {
    format!("mcp:{server}:{var}")
}

/// Looks up a stored secret by account name. The caller owns the credential store; this crate
/// never touches it directly.
pub type Secrets<'a> = &'a dyn Fn(&str) -> Option<String>;

/// No stored secrets: only the owner's environment.
pub fn no_secrets(_: &str) -> Option<String> {
    None
}

/// The program to run for `command`. On Windows `npx` is really `npx.cmd`, which starting a
/// process by name does not find, so a bare name is looked up on PATH with the usual
/// extensions — the way a shell would.
fn resolve_command(command: &str) -> PathBuf {
    let given = PathBuf::from(command);
    if !cfg!(windows) || given.extension().is_some() || given.components().count() > 1 {
        return given;
    }
    // The desktop bundle keeps the engine beside the app instead of putting it on PATH.
    // Resolve the browser helper to that sibling engine before trying PATH, so the preset
    // works from an installed CIPHER window as well as from a developer shell.
    if command.eq_ignore_ascii_case("cipher") {
        if let Ok(current) = std::env::current_exe() {
            if current.file_stem().is_some_and(|stem| stem.to_string_lossy().eq_ignore_ascii_case("cipher")) {
                return current;
            }
            if let Some(dir) = current.parent() {
                for name in ["cipher.exe", "cipher"] {
                    let candidate = dir.join(name);
                    if candidate.is_file() {
                        return candidate;
                    }
                }
            }
        }
    }
    let dirs = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect::<Vec<_>>()).unwrap_or_default();
    for dir in dirs {
        for ext in ["exe", "cmd", "bat"] {
            let candidate = dir.join(format!("{command}.{ext}"));
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    given
}

/// Whether `url` is on this machine, where plain http is acceptable.
fn is_loopback(url: &str) -> bool {
    let rest = url.split("://").nth(1).unwrap_or(url);
    let authority = rest.split('/').next().unwrap_or(rest);
    let host = authority.rsplit_once(':').map_or(authority, |(h, p)| {
        if p.chars().all(|c| c.is_ascii_digit()) { h } else { authority }
    });
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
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
    /// accepts in a function name. A server is either a command or an address, not both.
    pub fn validate(&self) -> Result<(), String> {
        let ok = !self.name.is_empty()
            && self.name.len() <= 32
            && self.name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if !ok {
            return Err(format!(
                "MCP server name '{}' must be 1-32 characters of [A-Za-z0-9_-]",
                self.name
            ));
        }
        match (self.command.trim().is_empty(), &self.url) {
            (true, None) => Err(format!("MCP server '{}' needs a command or a url", self.name)),
            (false, Some(_)) => Err(format!("MCP server '{}' has both a command and a url", self.name)),
            (true, Some(url)) => {
                if url.starts_with("https://") || (url.starts_with("http://") && is_loopback(url)) {
                    Ok(())
                } else {
                    Err(format!(
                        "MCP server '{}': {url} must be https:// (http:// only on this machine)",
                        self.name
                    ))
                }
            }
            (false, None) => match self.auth.as_deref() {
                None => Ok(()),
                Some(_) => Err(format!("MCP server '{}': auth is for remote servers", self.name)),
            },
        }
        .and_then(|()| match self.auth.as_deref() {
            None | Some("bearer") => Ok(()),
            Some(other) => Err(format!("MCP server '{}': unknown auth '{other}' (bearer)", self.name)),
        })
    }

    /// Whether this is a remote server.
    pub fn is_remote(&self) -> bool {
        self.url.is_some()
    }
}

enum Transport {
    Stdio {
        child: Child,
        stdin: ChildStdin,
        incoming: Receiver<Value>,
    },
    Http {
        agent: ureq::Agent,
        url: String,
        token: Option<String>,
        session: Option<String>,
        protocol: Option<String>,
    },
}

/// A live connection to one server.
pub struct Client {
    name: String,
    transport: Transport,
    next_id: u64,
    timeout: Duration,
    /// What the server said it can do, from the handshake.
    capabilities: Value,
}

impl Drop for Client {
    fn drop(&mut self) {
        if let Transport::Stdio { child, .. } = &mut self.transport {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Client {
    /// Connect with a minimal environment and complete the initialize handshake.
    pub fn start(config: &ServerConfig, secrets: Secrets) -> Result<Self, String> {
        config.validate()?;
        let lookup = |var: &str| secrets(&secret_account(&config.name, var)).or_else(|| std::env::var(var).ok());
        let transport = match &config.url {
            Some(url) => {
                let token = match config.auth.as_deref() {
                    Some("bearer") => Some(lookup("TOKEN").ok_or_else(|| {
                        format!(
                            "MCP server '{}' needs a token: store one with `cipher connections secret {} TOKEN`",
                            config.name, config.name
                        )
                    })?),
                    _ => None,
                };
                Transport::Http {
                    agent: ureq::AgentBuilder::new().build(),
                    url: url.clone(),
                    token,
                    session: None,
                    protocol: None,
                }
            }
            None => {
                let mut command = Command::new(resolve_command(&config.command));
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
                for var in &config.secret_env {
                    match lookup(var) {
                        Some(value) => {
                            command.env(var, value);
                        }
                        None => {
                            return Err(format!(
                                "MCP server '{}' needs {var}: store it with `cipher connections secret {} {var}`",
                                config.name, config.name
                            ))
                        }
                    }
                }
                #[cfg(windows)]
                {
                    // A server is a background helper; it must not flash a console window.
                    use std::os::windows::process::CommandExt;
                    command.creation_flags(0x0800_0000);
                }
                let mut child = command
                    .spawn()
                    .map_err(|e| format!("MCP server '{}' could not start: {e}", config.name))?;
                let stdin = child.stdin.take().ok_or("no stdin")?;
                let stdout = child.stdout.take().ok_or("no stdout")?;

                // One reader thread per server; lines that are not JSON (a server printing a
                // banner to stdout) are dropped rather than breaking the session.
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
                Transport::Stdio { child, stdin, incoming: rx }
            }
        };

        let mut client = Client {
            name: config.name.clone(),
            transport,
            next_id: 0,
            // Starting can take far longer than a call: `npx` and `uvx` download the server the
            // first time. The handshake gets its own deadline; calls get the configured one.
            timeout: Duration::from_secs(config.timeout_secs.clamp(1, 600).max(HANDSHAKE_SECS)),
            capabilities: Value::Null,
        };
        let init = client.request(
            "initialize",
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "cipher", "version": env!("CARGO_PKG_VERSION")},
            }),
        )?;
        client.capabilities = init.get("capabilities").cloned().unwrap_or(Value::Null);
        if let Transport::Http { protocol, .. } = &mut client.transport {
            *protocol = init.get("protocolVersion").and_then(Value::as_str).map(str::to_string);
        }
        client.notify("notifications/initialized", json!({}))?;
        Ok(client)
    }

    /// Whether the server offers resources (files, records) to read.
    pub fn has_resources(&self) -> bool {
        self.capabilities.get("resources").is_some()
    }

    fn send(&mut self, message: &Value) -> Result<(), String> {
        let name = self.name.clone();
        match &mut self.transport {
            Transport::Stdio { stdin, .. } => {
                let mut line = message.to_string();
                line.push('\n');
                stdin
                    .write_all(line.as_bytes())
                    .and_then(|_| stdin.flush())
                    .map_err(|e| format!("MCP server '{name}' closed its input: {e}"))
            }
            Transport::Http { .. } => self.http(message, None).map(|_| ()),
        }
    }

    fn notify(&mut self, method: &str, params: Value) -> Result<(), String> {
        self.send(&json!({"jsonrpc": "2.0", "method": method, "params": params}))
    }

    /// One Streamable HTTP exchange: POST the message, then read either a JSON body or an
    /// event stream until the response with `expect` arrives.
    fn http(&mut self, message: &Value, expect: Option<u64>) -> Result<Option<Value>, String> {
        let name = self.name.clone();
        let timeout = self.timeout;
        let Transport::Http { agent, url, token, session, protocol } = &mut self.transport else {
            unreachable!("http() on a stdio server")
        };
        let mut request = agent
            .post(url)
            .timeout(timeout)
            .set("content-type", "application/json")
            .set("accept", "application/json, text/event-stream");
        if let Some(t) = token {
            request = request.set("authorization", &format!("Bearer {t}"));
        }
        if let Some(s) = session {
            request = request.set("mcp-session-id", s);
        }
        if let Some(p) = protocol {
            request = request.set("mcp-protocol-version", p);
        }
        let response = match request.send_string(&message.to_string()) {
            Ok(r) => r,
            Err(ureq::Error::Status(code, r)) => {
                let detail: String = r.into_string().unwrap_or_default().chars().take(300).collect();
                return Err(format!("MCP server '{name}' answered HTTP {code}: {detail}"));
            }
            Err(e) => return Err(format!("MCP server '{name}' is unreachable: {e}")),
        };
        if let Some(id) = response.header("mcp-session-id") {
            *session = Some(id.to_string());
        }
        let Some(want) = expect else { return Ok(None) };
        let is_stream = response.content_type().starts_with("text/event-stream");
        let reader = BufReader::new(response.into_reader().take(MAX_HTTP_BODY));
        let matches = |v: &Value| v.get("id").and_then(Value::as_u64) == Some(want);
        if is_stream {
            let mut data = String::new();
            for line in reader.lines() {
                let line = line.map_err(|e| format!("MCP server '{name}': {e}"))?;
                if let Some(rest) = line.strip_prefix("data:") {
                    data.push_str(rest.trim_start());
                    data.push('\n');
                } else if line.is_empty() && !data.is_empty() {
                    if let Ok(v) = serde_json::from_str::<Value>(data.trim()) {
                        if matches(&v) {
                            return Ok(Some(v));
                        }
                    }
                    data.clear();
                }
            }
            if let Ok(v) = serde_json::from_str::<Value>(data.trim()) {
                if matches(&v) {
                    return Ok(Some(v));
                }
            }
            Err(format!("MCP server '{name}' closed the stream without answering"))
        } else {
            let body: Value = serde_json::from_reader(reader)
                .map_err(|e| format!("MCP server '{name}' sent an unreadable answer: {e}"))?;
            let found = match body {
                Value::Array(batch) => batch.into_iter().find(matches),
                single if matches(&single) => Some(single),
                _ => None,
            };
            found.map(Some).ok_or_else(|| format!("MCP server '{name}' answered something else"))
        }
    }

    /// Send a request and wait, up to the deadline, for the response with the same id.
    /// Server-initiated notifications that arrive in between are skipped.
    pub fn request(&mut self, method: &str, params: Value) -> Result<Value, String> {
        self.next_id += 1;
        let id = self.next_id;
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let response = match &self.transport {
            Transport::Http { .. } => self.http(&message, Some(id))?.unwrap_or(Value::Null),
            Transport::Stdio { .. } => {
                self.send(&message)?;
                let deadline = Instant::now() + self.timeout;
                let Transport::Stdio { incoming, .. } = &self.transport else { unreachable!() };
                loop {
                    let left = deadline.saturating_duration_since(Instant::now());
                    match incoming.recv_timeout(left) {
                        Ok(m) if m.get("id").and_then(Value::as_u64) == Some(id) => break m,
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
        };
        if let Some(error) = response.get("error") {
            let text = error.get("message").and_then(Value::as_str).unwrap_or("error");
            return Err(format!("MCP server '{}': {text}", self.name));
        }
        Ok(response.get("result").cloned().unwrap_or(Value::Null))
    }

    /// Every item of a paginated list (`tools/list`, `resources/list`).
    fn list_all(&mut self, method: &str, key: &str) -> Result<Vec<Value>, String> {
        let mut items = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..50 {
            let params = match &cursor {
                Some(c) => json!({"cursor": c}),
                None => json!({}),
            };
            let result = self.request(method, params)?;
            if let Some(page) = result.get(key).and_then(Value::as_array) {
                items.extend(page.iter().cloned());
            }
            cursor = result.get("nextCursor").and_then(Value::as_str).map(str::to_string);
            if cursor.is_none() {
                break;
            }
        }
        Ok(items)
    }

    /// Every tool the server offers, following pagination.
    pub fn list_tools(&mut self) -> Result<Vec<Value>, String> {
        self.list_all("tools/list", "tools")
    }
}

/// A tool the gateway refused to register, and why.
#[derive(Clone, Debug, PartialEq)]
pub struct Rejected {
    pub server: String,
    pub tool: String,
    pub reason: String,
    pub signals: Vec<Signal>,
    /// The tool differs from the version the owner approved (a possible rug pull).
    pub changed: bool,
}

/// What one registered tool does on the server.
enum Kind {
    Call { remote_name: String },
    ListResources,
    ReadResource,
}

/// One MCP tool, wrapped so it obeys every rule a built-in does.
pub struct McpTool {
    client: Arc<Mutex<Client>>,
    server: String,
    kind: Kind,
    spec: ToolSpec,
}

/// The name a server's tool is registered under.
pub fn qualified(server: &str, tool: &str) -> String {
    format!("mcp__{server}__{tool}")
}

/// Where media from a server is saved: the project's `.cipher/media` when the project keeps
/// a `.cipher` folder, otherwise a folder in the system's temp directory. Never elsewhere in
/// the owner's project.
fn media_dir(workspace: &Path) -> PathBuf {
    let own = workspace.join(".cipher");
    let media = own.join("media");
    // The project is repository content: a `.cipher` or `.cipher/media` that is a link could
    // send the files somewhere else, so only real folders are used.
    let real = |p: &Path| std::fs::symlink_metadata(p).map(|m| m.is_dir()).unwrap_or(false);
    let media_ok = real(&media) || std::fs::symlink_metadata(&media).is_err();
    if real(&own) && media_ok {
        media
    } else {
        std::env::temp_dir().join("cipher-media")
    }
}

fn extension(mime: &str) -> &'static str {
    match mime {
        "image/png" => "png",
        "image/jpeg" | "image/jpg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "image/svg+xml" => "svg",
        "audio/wav" | "audio/x-wav" => "wav",
        "audio/mpeg" | "audio/mp3" => "mp3",
        "audio/ogg" => "ogg",
        "application/pdf" => "pdf",
        _ => "bin",
    }
}

/// Save base64 media from a server and describe it in one line for the model.
fn save_media(server: &str, what: &str, mime: &str, data: &str, workspace: &Path) -> String {
    let bytes = match base64::engine::general_purpose::STANDARD.decode(data.trim()) {
        Ok(b) if b.len() <= MAX_MEDIA => b,
        Ok(_) => return format!("[{what} from {server} ({mime}) omitted: larger than 20 MB]"),
        Err(_) => return format!("[{what} from {server} ({mime}) omitted: not valid base64]"),
    };
    let dir = media_dir(workspace);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let path = dir.join(format!("{server}-{stamp}.{}", extension(mime)));
    let saved = std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&path, &bytes));
    match saved {
        Ok(()) => {
            let shown = path.strip_prefix(workspace).map(Path::to_path_buf).unwrap_or(path);
            format!(
                "[{what} from {server} ({mime}, {} KB) saved to {} for the owner to view]",
                bytes.len().div_ceil(1024),
                shown.display()
            )
        }
        Err(e) => format!("[{what} from {server} ({mime}) could not be saved: {e}]"),
    }
}

/// Turn a result's content blocks into text for the model. Text is passed on (it is protected
/// and fenced by the agent like any tool output); media is saved, not replayed.
fn render(server: &str, result: &Value, workspace: &Path) -> String {
    let mut text = Vec::new();
    for block in result.get("content").and_then(Value::as_array).into_iter().flatten() {
        let mime = block.get("mimeType").and_then(Value::as_str).unwrap_or("application/octet-stream");
        match block.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(t) = block.get("text").and_then(Value::as_str) {
                    text.push(t.to_string());
                }
            }
            Some(kind @ ("image" | "audio")) => match block.get("data").and_then(Value::as_str) {
                Some(data) => text.push(save_media(server, kind, mime, data, workspace)),
                None => text.push(format!("[{kind} from {server} with no data]")),
            },
            Some("resource") => text.push(render_resource(server, block.get("resource").unwrap_or(&Value::Null), workspace)),
            Some("resource_link") => {
                let uri = block.get("uri").and_then(Value::as_str).unwrap_or("?");
                text.push(format!("[resource from {server}: {uri}]"));
            }
            Some(other) => text.push(format!("[{other} content from {server} omitted]")),
            None => {}
        }
    }
    if text.is_empty() {
        if let Some(structured) = result.get("structuredContent") {
            text.push(structured.to_string());
        }
    }
    if text.is_empty() { "(no output)".to_string() } else { text.join("\n") }
}

fn render_resource(server: &str, resource: &Value, workspace: &Path) -> String {
    let uri = resource.get("uri").and_then(Value::as_str).unwrap_or("?");
    let mime = resource.get("mimeType").and_then(Value::as_str).unwrap_or("application/octet-stream");
    if let Some(t) = resource.get("text").and_then(Value::as_str) {
        format!("[resource {uri}]\n{t}")
    } else if let Some(blob) = resource.get("blob").and_then(Value::as_str) {
        save_media(server, &format!("resource {uri}"), mime, blob, workspace)
    } else {
        format!("[resource {uri} with no content]")
    }
}

impl Tool for McpTool {
    fn spec(&self) -> ToolSpec {
        self.spec.clone()
    }

    fn call(&self, arguments: &Value, cx: &mut ToolCx) -> ToolResult {
        let name = self.spec.name.clone();
        let (method, params) = match &self.kind {
            Kind::Call { remote_name } => ("tools/call", json!({"name": remote_name, "arguments": arguments})),
            Kind::ListResources => ("resources/list", json!({})),
            Kind::ReadResource => match arguments.get("uri").and_then(Value::as_str) {
                Some(uri) => ("resources/read", json!({"uri": uri})),
                None => return ToolResult::err(&name, "give the resource's uri"),
            },
        };
        let result = {
            let Ok(mut client) = self.client.lock() else {
                return ToolResult::err(&name, "the MCP connection is unavailable");
            };
            match &self.kind {
                Kind::ListResources => client.list_all(method, "resources").map(|r| json!({"resources": r})),
                _ => client.request(method, params),
            }
        };
        let result = match result {
            Ok(r) => r,
            Err(e) => return ToolResult::err(&name, e),
        };
        let body = match &self.kind {
            Kind::Call { .. } => render(&self.server, &result, cx.workspace),
            Kind::ListResources => {
                let lines: Vec<String> = result["resources"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|r| {
                        let uri = r.get("uri").and_then(Value::as_str).unwrap_or("?");
                        let label = r.get("name").and_then(Value::as_str).unwrap_or("");
                        format!("{uri}  {label}")
                    })
                    .collect();
                if lines.is_empty() { "(no resources)".into() } else { lines.join("\n") }
            }
            Kind::ReadResource => {
                let parts: Vec<String> = result
                    .get("contents")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(|r| render_resource(&self.server, r, cx.workspace))
                    .collect();
                if parts.is_empty() { "(empty resource)".into() } else { parts.join("\n") }
            }
        };
        let is_error = result.get("isError").and_then(Value::as_bool).unwrap_or(false);
        ToolResult {
            ok: !is_error,
            content: body,
            // Untrusted by construction: the agent will protect, scan and envelope it.
            provenance: Provenance::ToolOutput { tool: name },
        }
    }
}

/// Start a server and wrap each of its tools. Returns the tools that passed inspection and
/// the ones that did not.
pub fn connect(config: &ServerConfig) -> Result<(Vec<McpTool>, Vec<Rejected>), String> {
    connect_with(config, &no_secrets)
}

/// [`connect`], with stored secrets available for the server's environment or token.
pub fn connect_with(config: &ServerConfig, secrets: Secrets) -> Result<(Vec<McpTool>, Vec<Rejected>), String> {
    connect_pinned(config, secrets, &mut pins::Pins::memory())
}

/// [`connect_with`], holding every tool to the version the owner first approved: a tool whose
/// name, description or schema has changed since it was pinned is refused (see [`pins`]).
/// New tools are pinned; the caller saves `pins` afterwards.
pub fn connect_pinned(
    config: &ServerConfig,
    secrets: Secrets,
    pins: &mut pins::Pins,
) -> Result<(Vec<McpTool>, Vec<Rejected>), String> {
    let mut client = Client::start(config, secrets)?;
    let offered = client.list_tools()?;
    let resources = client.has_resources();
    client.timeout = Duration::from_secs(config.timeout_secs.clamp(1, 600));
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
            changed: false,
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
        if config.disabled_tools.iter().any(|t| t == &remote_name) {
            continue;
        }

        let description = tool.get("description").and_then(Value::as_str).unwrap_or("");
        let signals: Vec<Signal> = trust::scan(
            description,
            &Provenance::ToolOutput { tool: qualified(&config.name, &remote_name) },
        )
        .into_iter()
        // A description is a label shown to the model, so only text aimed at the model
        // poisons it — the same rule a crew role's brief is held to.
        .filter(|s| trust::directs_the_model(s.kind))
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

        if let pins::Check::Changed { was, now } = pins.check(&config.name, &remote_name, &description, &schema) {
            let mut refused = reject(
                format!(
                    "it changed since you approved it ({}); review it, then `cipher connections trust {}`",
                    pins::describe_change(&was, &now),
                    config.name
                ),
                vec![],
            );
            refused.changed = true;
            rejected.push(refused);
            continue;
        }

        let mut spec = ToolSpec::reader(
            &qualified(&config.name, &remote_name),
            &format!("[external tool from MCP server '{}'] {description}", config.name),
            schema,
        )
        .risk(config.risk())
        .operation("mcp_call");
        if config.confirm && !config.auto_approve.iter().any(|t| t == &remote_name) {
            spec = spec.confirm();
        }
        // `may_resolve` stays empty: the gate will refuse any protected value sent here.

        accepted.push(McpTool {
            client: client.clone(),
            server: config.name.clone(),
            kind: Kind::Call { remote_name },
            spec,
        });
    }

    // Resources become two reading tools. Reading is lower risk than calling, but what comes
    // back is the server's text and is protected and fenced like any other tool output.
    if resources {
        for (kind, tool, description, schema) in [
            (Kind::ListResources, "list_resources", "List the resources (files, records) this server can read.",
             json!({"type": "object", "properties": {}})),
            (Kind::ReadResource, "read_resource", "Read one resource by its uri, from list_resources.",
             json!({"type": "object", "properties": {"uri": {"type": "string"}}, "required": ["uri"]})),
        ] {
            if config.disabled_tools.iter().any(|t| t == tool) {
                continue;
            }
            let mut spec = ToolSpec::reader(
                &qualified(&config.name, tool),
                &format!("[external tool from MCP server '{}'] {description}", config.name),
                schema,
            )
            .risk(Risk::Low.max(config.risk().min(Risk::Medium)))
            .operation("mcp_read");
            if config.confirm && !config.auto_approve.iter().any(|t| t == tool) {
                spec = spec.confirm();
            }
            accepted.push(McpTool { client: client.clone(), server: config.name.clone(), kind, spec });
        }
    }
    Ok((accepted, rejected))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_names_are_restricted_to_what_a_function_name_can_hold() {
        let mut c = ServerConfig { name: "good-name_1".into(), command: "x".into(), timeout_secs: 5, ..Default::default() };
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
        assert!(c.enabled);
    }

    #[test]
    fn a_server_that_cannot_start_is_an_error_not_a_panic() {
        let c: ServerConfig = serde_json::from_value(
            json!({"name": "s", "command": "definitely-not-a-real-binary-cipher"}),
        )
        .unwrap();
        assert!(connect(&c).is_err());
    }

    #[test]
    fn a_remote_server_must_use_https_unless_it_is_on_this_machine() {
        let remote = |url: &str| ServerConfig { name: "r".into(), url: Some(url.into()), ..Default::default() };
        assert!(remote("https://api.example.com/mcp").validate().is_ok());
        assert!(remote("http://127.0.0.1:8931/mcp").validate().is_ok());
        assert!(remote("http://api.example.com/mcp").validate().is_err());
        let both = ServerConfig { command: "x".into(), ..remote("https://a/mcp") };
        assert!(both.validate().is_err());
        let neither = ServerConfig { name: "n".into(), ..Default::default() };
        assert!(neither.validate().is_err());
        let odd_auth = ServerConfig { auth: Some("basic".into()), ..remote("https://a/mcp") };
        assert!(odd_auth.validate().is_err());
    }

    #[test]
    fn a_missing_server_secret_is_an_instruction() {
        let c = ServerConfig {
            name: "gh".into(),
            command: "x".into(),
            secret_env: vec!["CIPHER_TEST_UNSET_GITHUB_TOKEN".into()],
            ..Default::default()
        };
        let err = Client::start(&c, &no_secrets).err().expect("started without its secret");
        assert!(err.contains("cipher connections secret gh CIPHER_TEST_UNSET_GITHUB_TOKEN"), "{err}");
    }

    #[test]
    fn media_is_saved_and_described_not_replayed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".cipher")).unwrap();
        // A 1x1 transparent PNG.
        let png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=";
        let result = json!({"content": [
            {"type": "text", "text": "rendered the scene"},
            {"type": "image", "mimeType": "image/png", "data": png},
        ]});
        let out = render("blender", &result, dir.path());
        assert!(out.starts_with("rendered the scene\n[image from blender (image/png, 1 KB) saved to "), "{out}");
        assert!(!out.contains(png), "the image data went to the model");
        let saved: Vec<_> = std::fs::read_dir(dir.path().join(".cipher/media")).unwrap().collect();
        assert_eq!(saved.len(), 1);
    }

    #[test]
    fn loopback_is_recognised() {
        assert!(is_loopback("http://127.0.0.1:8931/mcp"));
        assert!(is_loopback("http://localhost/mcp"));
        assert!(!is_loopback("http://localhost.evil.com/mcp"));
        assert!(!is_loopback("https://api.example.com"));
    }
}
