//! The owner's terminals: real shell processes in the project, driven from the console or any
//! API client.
//!
//! A terminal is PowerShell on Windows (`sh` elsewhere) started in the project folder, with
//! its input and output piped through the engine. Output is kept in numbered chunks so a page
//! can poll for what is new (`?after=`) or follow it as server-sent events, and a dropped
//! connection loses nothing. Stopping a terminal ends its whole process tree.
//!
//! This is the owner's own shell, not the agent's: the agent runs commands through
//! `run_command`, under its risk classification and approvals. Two rules still hold here:
//! secrets in the output are masked before they reach a client (the same rule the file viewer
//! keeps), and every command entered is written to `.cipher/activity.log`, masked too.

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use cipher_core::secrets::Custom;
use serde_json::{json, Value};

use crate::gateway::coded;

const MAX_TERMINALS: usize = 8;
/// Output kept per terminal; older chunks are dropped (and the client told).
const MAX_CHUNKS: usize = 4000;
const MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_INPUT: usize = 16 * 1024;

pub(crate) struct Terminal {
    pub(crate) id: String,
    shell: String,
    cwd: String,
    started: Instant,
    child: Mutex<Option<Child>>,
    stdin: Mutex<Option<ChildStdin>>,
    out: Mutex<Output>,
    changed: Condvar,
    patterns: Vec<Custom>,
}

#[derive(Default)]
struct Output {
    chunks: VecDeque<(u64, String)>,
    next: u64,
    bytes: usize,
    exit: Option<i32>,
    running: bool,
    history: Vec<String>,
}

#[derive(Default)]
pub(crate) struct Terminals(Mutex<HashMap<String, Arc<Terminal>>>);

fn new_id() -> String {
    let mut b = [0u8; 6];
    let _ = getrandom::getrandom(&mut b);
    format!("term_{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

/// Text with every detected secret replaced by «kind».
fn masked(text: &str, patterns: &[Custom]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for found in cipher_core::secrets::scan_with(text, patterns) {
        if found.start < at {
            continue;
        }
        out.push_str(&text[at..found.start]);
        out.push_str(&format!("«{}»", found.kind.tag().to_lowercase()));
        at = found.end;
    }
    out.push_str(&text[at..]);
    out
}

fn log(root: &Path, op: &str, detail: Value) {
    let dir = root.join(".cipher");
    if std::fs::create_dir_all(&dir).is_ok() {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("activity.log")) {
            let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let _ = writeln!(f, "{}", json!({"at": at, "op": op, "by": "owner (terminal)", "detail": detail}));
        }
    }
}

impl Terminal {
    fn push(&self, text: String) {
        if text.is_empty() {
            return;
        }
        let text = masked(&text, &self.patterns);
        let mut o = self.out.lock().unwrap();
        o.next += 1;
        let seq = o.next;
        o.bytes += text.len();
        o.chunks.push_back((seq, text));
        while o.chunks.len() > MAX_CHUNKS || o.bytes > MAX_BYTES {
            if let Some((_, old)) = o.chunks.pop_front() {
                o.bytes -= old.len();
            } else {
                break;
            }
        }
        drop(o);
        self.changed.notify_all();
    }

    fn view(&self) -> Value {
        let o = self.out.lock().unwrap();
        json!({"id": self.id, "shell": self.shell, "cwd": self.cwd, "running": o.running, "exit_code": o.exit,
               "seconds": self.started.elapsed().as_secs(), "output_seq": o.next, "history": o.history.iter().rev().take(50).collect::<Vec<_>>()})
    }

    /// Chunks after `after`, waiting up to `wait` for something new.
    pub(crate) fn since(&self, after: u64, wait: Duration) -> (Vec<(u64, String)>, bool, Option<i32>, bool) {
        let deadline = Instant::now() + wait;
        let mut o = self.out.lock().unwrap();
        loop {
            let fresh: Vec<(u64, String)> = o.chunks.iter().filter(|(s, _)| *s > after).cloned().collect();
            let dropped = o.chunks.front().is_some_and(|(s, _)| *s > after + 1) && after > 0;
            let now = Instant::now();
            if !fresh.is_empty() || !o.running || now >= deadline {
                return (fresh, o.running, o.exit, dropped);
            }
            o = self.changed.wait_timeout(o, deadline - now).unwrap().0;
        }
    }

    fn kill(&self) {
        if let Some(child) = self.child.lock().unwrap().as_mut() {
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                let _ = Command::new("taskkill").args(["/F", "/T", "/PID", &child.id().to_string()]).creation_flags(0x0800_0000).output();
            }
            let _ = child.kill();
        }
        *self.stdin.lock().unwrap() = None;
    }
}

fn reader(term: Arc<Terminal>, mut pipe: impl Read + Send + 'static) {
    std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => term.push(String::from_utf8_lossy(&buf[..n]).into_owned()),
            }
        }
    });
}

impl Terminals {
    pub(crate) fn get(&self, id: &str) -> Option<Arc<Terminal>> {
        self.0.lock().unwrap().get(id).cloned()
    }

    pub(crate) fn list(&self) -> (u16, Value) {
        let all = self.0.lock().unwrap();
        let mut list: Vec<Value> = all.values().map(|t| t.view()).collect();
        list.sort_by(|a, b| b["seconds"].as_u64().cmp(&a["seconds"].as_u64()));
        (200, json!({"terminals": list, "limit": MAX_TERMINALS}))
    }

    pub(crate) fn create(&self, root: &Path, patterns: &[Custom], body: &Value) -> (u16, Value) {
        let mut all = self.0.lock().unwrap();
        all.retain(|_, t| t.out.lock().unwrap().running || t.started.elapsed() < Duration::from_secs(3600));
        if all.len() >= MAX_TERMINALS {
            return coded(409, "conflict", format!("at most {MAX_TERMINALS} terminals; close one first"));
        }
        // A folder inside the project, or the project itself.
        let cwd = match body.get("cwd").and_then(Value::as_str).filter(|c| !c.trim().is_empty() && *c != ".") {
            None => root.to_path_buf(),
            Some(rel) => match cipher_tools::Workspace::new(root).ok().and_then(|ws| ws.resolve(rel).ok()) {
                Some(p) if p.is_dir() => p,
                _ => return coded(400, "invalid_request", format!("'{rel}' is not a folder in the project")),
            },
        };
        #[cfg(windows)]
        let (shell, mut cmd) = {
            use std::os::windows::process::CommandExt;
            let choice = body.get("shell").and_then(Value::as_str).unwrap_or("powershell");
            let mut c = match choice {
                "cmd" => {
                    let mut c = Command::new("cmd");
                    c.args(["/Q", "/K", "chcp 65001 >nul"]);
                    c
                }
                other => {
                    let mut c = Command::new(if other == "pwsh" { "pwsh" } else { "powershell" });
                    c.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "-"]);
                    c
                }
            };
            c.creation_flags(0x0800_0000);
            (match choice { "cmd" => "Command Prompt", "pwsh" => "PowerShell 7", _ => "PowerShell" }.to_string(), c)
        };
        #[cfg(not(windows))]
        let (shell, mut cmd) = ("sh".to_string(), {
            let mut c = Command::new("sh");
            c.arg("-s");
            c
        });
        cmd.current_dir(&cwd).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        // Tools that buffer when they are not writing to a screen (Python, so most dev servers
        // written in it) print at once instead, so their output — and their address — shows.
        cmd.env("PYTHONUNBUFFERED", "1");
        // The engine's own tokens never reach a shell the owner types into.
        for var in ["CIPHER_API_TOKEN", "CIPHER_OPERATOR_TOKEN"] {
            cmd.env_remove(var);
        }
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return coded(500, "process_error", format!("could not start {shell}: {e}")),
        };
        // Piped PowerShell writes in the console's old code page: switch it to UTF-8 first, so
        // names and output in any language arrive intact. Not echoed: it is not the owner's.
        #[cfg(windows)]
        if let (Some(stdin), false) = (child.stdin.as_mut(), shell == "Command Prompt") {
            let _ = stdin.write_all(b"[Console]::OutputEncoding = [Text.Encoding]::UTF8; $OutputEncoding = [Text.Encoding]::UTF8\n");
        }
        let id = new_id();
        let term = Arc::new(Terminal {
            id: id.clone(),
            shell: shell.clone(),
            cwd: cipher_tools::Workspace::new(root).map(|ws| ws.display(&cwd)).unwrap_or_default(),
            started: Instant::now(),
            stdin: Mutex::new(child.stdin.take()),
            out: Mutex::new(Output { running: true, ..Default::default() }),
            changed: Condvar::new(),
            patterns: patterns.to_vec(),
            child: Mutex::new(None),
        });
        if let Some(out) = child.stdout.take() {
            reader(term.clone(), out);
        }
        if let Some(err) = child.stderr.take() {
            reader(term.clone(), err);
        }
        *term.child.lock().unwrap() = Some(child);
        // Notice the exit without holding the child's lock while waiting.
        let watcher = term.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(150));
            let status = watcher.child.lock().unwrap().as_mut().and_then(|c| c.try_wait().ok().flatten());
            if let Some(status) = status {
                std::thread::sleep(Duration::from_millis(150)); // let the readers drain
                let mut o = watcher.out.lock().unwrap();
                o.running = false;
                o.exit = Some(status.code().unwrap_or(-1));
                drop(o);
                watcher.changed.notify_all();
                break;
            }
        });
        log(root, "terminal_open", json!({"id": id, "cwd": term.cwd}));
        all.insert(id.clone(), term.clone());
        (200, term.view())
    }

    pub(crate) fn input(&self, root: &Path, id: &str, body: &Value) -> (u16, Value) {
        let Some(term) = self.get(id) else { return coded(404, "not_found", "no such terminal") };
        let Some(data) = body.get("data").and_then(Value::as_str) else { return coded(400, "invalid_request", "\"data\" is required") };
        if data.len() > MAX_INPUT {
            return coded(413, "payload_too_large", "at most 16 KB of input at a time");
        }
        if !term.out.lock().unwrap().running {
            return coded(409, "conflict", "this terminal has exited");
        }
        let line = data.trim_end_matches(['\r', '\n']);
        // Echo the command, as a terminal would, so the output reads as a session.
        term.push(format!("PS {}> {line}\n", if term.cwd.is_empty() { "." } else { &term.cwd }));
        let mut stdin = term.stdin.lock().unwrap();
        let Some(pipe) = stdin.as_mut() else { return coded(409, "conflict", "this terminal's input is closed") };
        if pipe.write_all(format!("{line}\n").as_bytes()).and_then(|_| pipe.flush()).is_err() {
            return coded(409, "process_error", "the shell is not accepting input");
        }
        drop(stdin);
        let shown = masked(line, &term.patterns);
        {
            let mut o = term.out.lock().unwrap();
            o.history.push(shown.clone());
            if o.history.len() > 200 {
                o.history.remove(0);
            }
        }
        log(root, "terminal_command", json!({"id": id, "command": shown}));
        (200, json!({"accepted": true}))
    }

    pub(crate) fn output(&self, id: &str, after: u64, wait_ms: u64) -> (u16, Value) {
        let Some(term) = self.get(id) else { return coded(404, "not_found", "no such terminal") };
        let (chunks, running, exit, dropped) = term.since(after, Duration::from_millis(wait_ms.min(25_000)));
        let next = chunks.last().map(|(s, _)| *s).unwrap_or(after);
        (200, json!({"id": id, "chunks": chunks.iter().map(|(s, t)| json!({"seq": s, "text": t})).collect::<Vec<_>>(),
                     "next": next, "running": running, "exit_code": exit, "dropped": dropped}))
    }

    pub(crate) fn stop(&self, root: &Path, id: &str) -> (u16, Value) {
        let Some(term) = self.get(id) else { return coded(404, "not_found", "no such terminal") };
        term.kill();
        log(root, "terminal_stop", json!({"id": id}));
        (200, json!({"id": id, "stopped": true}))
    }

    pub(crate) fn close(&self, root: &Path, id: &str) -> (u16, Value) {
        let Some(term) = self.0.lock().unwrap().remove(id) else { return coded(404, "not_found", "no such terminal") };
        term.kill();
        log(root, "terminal_close", json!({"id": id}));
        (200, json!({"closed": id}))
    }

    /// Stop every terminal (engine shutdown).
    pub(crate) fn stop_all(&self) {
        for t in self.0.lock().unwrap().values() {
            t.kill();
        }
    }
}

impl Drop for Terminals {
    /// Nothing a terminal started outlives the engine that owns it.
    fn drop(&mut self) {
        self.stop_all();
    }
}

/// Follow a terminal's output as server-sent events (`output`, then `exit`), resumable by id.
pub(crate) fn stream(term: Arc<Terminal>, request: tiny_http::Request, after: u64, request_id: &str) {
    let mut w = request.into_writer();
    let head = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Request-Id: {request_id}\r\nTransfer-Encoding: chunked\r\n\r\n");
    let chunk = |w: &mut Box<dyn Write + Send>, data: &str| -> std::io::Result<()> {
        write!(w, "{:x}\r\n{}\r\n", data.len(), data)?;
        w.flush()
    };
    if w.write_all(head.as_bytes()).and_then(|_| w.flush()).is_err() {
        return;
    }
    let mut seen = after;
    loop {
        let (chunks, running, exit, _) = term.since(seen, Duration::from_secs(15));
        let mut wrote = false;
        for (seq, text) in &chunks {
            seen = *seq;
            wrote = true;
            if chunk(&mut w, &format!("id: {seq}\nevent: output\ndata: {}\n\n", json!({"text": text}))).is_err() {
                return;
            }
        }
        if !running {
            let _ = chunk(&mut w, &format!("id: exit\nevent: exit\ndata: {}\n\n", json!({"exit_code": exit})));
            break;
        }
        if !wrote && chunk(&mut w, ": keep-alive\n\n").is_err() {
            return;
        }
    }
    let _ = w.write_all(b"0\r\n\r\n").and_then(|_| w.flush());
}

#[allow(dead_code)]
fn _assert_bufread<T: BufRead>() {}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait_exit(t: &Terminals, id: &str) -> Value {
        for _ in 0..100 {
            let (_, v) = t.output(id, u64::MAX - 1, 200);
            if !v["running"].as_bool().unwrap() {
                return v;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("the shell did not exit");
    }

    fn wait_for(t: &Terminals, id: &str, needle: &str) -> String {
        let mut all = String::new();
        let mut after = 0;
        for _ in 0..80 {
            let (_, v) = t.output(id, after, 500);
            for c in v["chunks"].as_array().unwrap() {
                all.push_str(c["text"].as_str().unwrap());
            }
            after = v["next"].as_u64().unwrap();
            if all.contains(needle) || !v["running"].as_bool().unwrap() {
                break;
            }
        }
        all
    }

    #[test]
    fn a_terminal_runs_commands_in_the_project_and_masks_secrets() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("marker.txt"), "API_KEY=sk-live-4f8a2bd91c7e5506\n").unwrap();
        let t = Terminals::default();
        let (s, v) = t.create(dir.path(), &[], &json!({}));
        assert_eq!(s, 200, "{v}");
        let id = v["id"].as_str().unwrap().to_string();
        #[cfg(windows)]
        let cmd = "Get-Content marker.txt; Write-Output done-$((2+3))";
        #[cfg(not(windows))]
        let cmd = "cat marker.txt; echo done-$((2+3))";
        assert_eq!(t.input(dir.path(), &id, &json!({"data": cmd})).0, 200);
        let out = wait_for(&t, &id, "done-5");
        assert!(out.contains("done-5"), "{out}");
        assert!(!out.contains("sk-live-4f8a2bd91c7e5506") && out.contains("«credential»"), "the key is masked: {out}");
        let log = std::fs::read_to_string(dir.path().join(".cipher/activity.log")).unwrap();
        assert!(log.contains("terminal_command") && !log.contains("sk-live"), "{log}");
        assert_eq!(t.stop(dir.path(), &id).0, 200);
        assert_eq!(wait_exit(&t, &id)["running"], false);
        assert_eq!(t.input(dir.path(), &id, &json!({"data": "echo again"})).0, 409);
        assert_eq!(t.close(dir.path(), &id).0, 200);
        assert_eq!(t.output(&id, 0, 0).0, 404);
    }

    #[test]
    fn an_exit_code_is_reported_and_cwd_stays_in_the_project() {
        let dir = tempfile::tempdir().unwrap();
        let t = Terminals::default();
        assert_eq!(t.create(dir.path(), &[], &json!({"cwd": "../.."})).0, 400);
        let (_, v) = t.create(dir.path(), &[], &json!({}));
        let id = v["id"].as_str().unwrap().to_string();
        t.input(dir.path(), &id, &json!({"data": "exit 3"}));
        assert_eq!(wait_exit(&t, &id)["exit_code"], 3);
    }
}
