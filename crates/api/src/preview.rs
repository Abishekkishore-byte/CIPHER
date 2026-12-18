//! Previews: a project's dev server, started, watched and shown.
//!
//! A preview is a command (`npm run dev`, `python -m http.server 8000`, …) run in one of the
//! owner's [terminals](crate::terminal), so its output, its process tree and its stopping are
//! the terminal's. The preview adds what a dev server needs on top: it finds the local address
//! in the output (or uses the port it was given), checks that the server actually answers, and
//! can take a screenshot with the system's Edge in headless mode.
//!
//! Only this machine's own addresses are ever previewed or captured: a preview cannot be
//! pointed at someone else's site to fetch it from here.

use std::collections::HashMap;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::gateway::coded;
use crate::terminal::Terminals;

const MAX_PREVIEWS: usize = 4;

pub(crate) struct Preview {
    id: String,
    terminal: String,
    command: String,
    port: Option<u16>,
    started: Instant,
}

#[derive(Default)]
pub(crate) struct Previews(Mutex<HashMap<String, Preview>>);

fn new_id() -> String {
    let mut b = [0u8; 6];
    let _ = getrandom::getrandom(&mut b);
    format!("prev_{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

/// The first local address a dev server printed: `http://localhost:5173/`, `127.0.0.1:8000` …
fn port_in(output: &str) -> Option<u16> {
    for marker in ["localhost:", "127.0.0.1:", "0.0.0.0:", "[::1]:", "[::]:"] {
        for (at, _) in output.match_indices(marker) {
            let digits: String = output[at + marker.len()..].chars().take_while(char::is_ascii_digit).collect();
            if let Ok(p) = digits.parse::<u16>() {
                if p > 0 {
                    return Some(p);
                }
            }
        }
    }
    // `Serving HTTP on :: port 8000` (Python's http.server)
    if let Some(at) = output.find(" port ") {
        let digits: String = output[at + 6..].chars().take_while(char::is_ascii_digit).collect();
        return digits.parse().ok().filter(|p: &u16| *p > 0);
    }
    None
}

fn answers(port: u16) -> bool {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok()
}

fn edge() -> Option<PathBuf> {
    let candidates = [
        std::env::var("ProgramFiles(x86)").ok().map(|p| PathBuf::from(p).join("Microsoft/Edge/Application/msedge.exe")),
        std::env::var("ProgramFiles").ok().map(|p| PathBuf::from(p).join("Microsoft/Edge/Application/msedge.exe")),
        std::env::var("LOCALAPPDATA").ok().map(|p| PathBuf::from(p).join("Microsoft/Edge/Application/msedge.exe")),
    ];
    candidates.into_iter().flatten().find(|p| p.is_file())
}

fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

impl Previews {
    fn view(&self, p: &Preview, terms: &Terminals) -> Value {
        let term = terms.get(&p.terminal);
        let (output, running, exit) = match &term {
            Some(t) => {
                let (chunks, running, exit, _) = t.since(0, Duration::ZERO);
                (chunks.into_iter().map(|(_, s)| s).collect::<String>(), running, exit)
            }
            None => (String::new(), false, None),
        };
        let port = p.port.or_else(|| port_in(&output));
        let ready = running && port.is_some_and(answers);
        let status = if !running {
            if exit == Some(0) || term.is_none() { "stopped" } else { "failed" }
        } else if ready {
            "ready"
        } else if p.started.elapsed() > Duration::from_secs(120) {
            "not_answering"
        } else {
            "starting"
        };
        let tail: Vec<&str> = output.lines().rev().take(40).collect::<Vec<_>>().into_iter().rev().collect();
        json!({
            "id": p.id, "command": p.command, "terminal": p.terminal, "status": status,
            "port": port, "url": port.map(|p| format!("http://127.0.0.1:{p}/")),
            "seconds": p.started.elapsed().as_secs(), "exit_code": exit, "log": tail.join("\n"),
        })
    }

    pub(crate) fn list(&self, terms: &Terminals) -> (u16, Value) {
        let all = self.0.lock().unwrap();
        (200, json!({"previews": all.values().map(|p| self.view(p, terms)).collect::<Vec<_>>()}))
    }

    pub(crate) fn get(&self, terms: &Terminals, id: &str) -> (u16, Value) {
        match self.0.lock().unwrap().get(id) {
            Some(p) => (200, self.view(p, terms)),
            None => coded(404, "not_found", "no such preview"),
        }
    }

    /// Start a dev server: `{"command", "port"?, "cwd"?}`.
    pub(crate) fn start(&self, terms: &Terminals, root: &Path, patterns: &[cipher_core::secrets::Custom], body: &Value) -> (u16, Value) {
        let Some(command) = body.get("command").and_then(Value::as_str).map(str::trim).filter(|c| !c.is_empty() && c.len() <= 2000) else {
            return coded(400, "invalid_request", "\"command\" is the command that starts the dev server");
        };
        let port = match body.get("port") {
            None | Some(Value::Null) => None,
            Some(v) => match v.as_u64().filter(|p| (1..=65535).contains(p)) {
                Some(p) => Some(p as u16),
                None => return coded(400, "invalid_request", "\"port\" is a number from 1 to 65535"),
            },
        };
        if self.0.lock().unwrap().len() >= MAX_PREVIEWS {
            return coded(409, "conflict", format!("at most {MAX_PREVIEWS} previews; stop one first"));
        }
        let (s, term) = terms.create(root, patterns, &json!({"cwd": body.get("cwd")}));
        if s != 200 {
            return (s, term);
        }
        let terminal = term["id"].as_str().unwrap_or_default().to_string();
        let (s, r) = terms.input(root, &terminal, &json!({"data": command}));
        if s != 200 {
            return (s, r);
        }
        let id = new_id();
        let preview = Preview { id: id.clone(), terminal, command: command.to_string(), port, started: Instant::now() };
        let view = self.view(&preview, terms);
        self.0.lock().unwrap().insert(id, preview);
        (200, view)
    }

    pub(crate) fn stop(&self, terms: &Terminals, root: &Path, id: &str, forget: bool) -> (u16, Value) {
        let mut all = self.0.lock().unwrap();
        let Some(p) = all.get(id) else { return coded(404, "not_found", "no such preview") };
        let terminal = p.terminal.clone();
        let _ = terms.stop(root, &terminal);
        if forget {
            all.remove(id);
            let _ = terms.close(root, &terminal);
            return (200, json!({"closed": id}));
        }
        (200, json!({"id": id, "stopped": true}))
    }

    /// A PNG of the preview, taken by Edge in headless mode, as a data URL.
    pub(crate) fn screenshot(&self, terms: &Terminals, id: &str, body: &Value) -> (u16, Value) {
        let url = {
            let all = self.0.lock().unwrap();
            let Some(p) = all.get(id) else { return coded(404, "not_found", "no such preview") };
            let v = self.view(p, terms);
            if v["status"] != "ready" {
                return coded(409, "conflict", format!("the preview is {}, not ready", v["status"].as_str().unwrap_or("?")));
            }
            v["url"].as_str().unwrap_or_default().to_string()
        };
        // Only this machine's preview address, plus an optional path on it.
        let path = body.get("path").and_then(Value::as_str).unwrap_or("").trim_start_matches('/');
        if path.contains("://") || path.contains('\\') || path.starts_with('/') {
            return coded(400, "invalid_request", "\"path\" is a path on the preview, like docs/index.html");
        }
        let target = format!("{url}{path}");
        let Some(browser) = edge() else { return coded(501, "not_available", "Microsoft Edge was not found, so no screenshot can be taken") };
        let work = std::env::temp_dir().join(format!("cipher-shot-{}", new_id()));
        let _ = std::fs::create_dir_all(&work);
        let file = work.join("shot.png");
        let width = body.get("width").and_then(Value::as_u64).unwrap_or(1280).clamp(320, 2560);
        let height = body.get("height").and_then(Value::as_u64).unwrap_or(800).clamp(240, 2000);
        let mut cmd = std::process::Command::new(browser);
        cmd.args([
            "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run", "--no-default-browser-check",
            &format!("--user-data-dir={}", work.join("profile").display()),
            &format!("--window-size={width},{height}"),
            &format!("--screenshot={}", file.display()),
            &target,
        ]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let started = Instant::now();
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return coded(500, "process_error", format!("could not start Edge: {e}")),
        };
        while started.elapsed() < Duration::from_secs(30) {
            if child.try_wait().ok().flatten().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        let _ = child.kill();
        let png = std::fs::read(&file).ok();
        let _ = std::fs::remove_dir_all(&work);
        match png {
            Some(bytes) if bytes.starts_with(b"\x89PNG") => (200, json!({
                "url": target, "width": width, "height": height, "bytes": bytes.len(),
                "image": format!("data:image/png;base64,{}", base64(&bytes)),
            })),
            _ => coded(502, "screenshot_failed", "Edge did not produce a screenshot in 30 s"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_addresses_are_found_in_dev_server_output() {
        assert_eq!(port_in("  VITE v5  ready\n  ➜  Local:   http://localhost:5173/\n"), Some(5173));
        assert_eq!(port_in("Serving HTTP on :: port 8000 (http://[::]:8000/) ..."), Some(8000));
        assert_eq!(port_in("Listening on http://127.0.0.1:3000"), Some(3000));
        assert_eq!(port_in("compiling…"), None);
    }

    #[test]
    fn base64_matches_the_standard() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn a_python_server_is_started_found_and_stopped() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("index.html"), "<h1>hello preview</h1>").unwrap();
        let terms = Terminals::default();
        let previews = Previews::default();
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let (s, v) = previews.start(&terms, dir.path(), &[], &json!({"command": format!("python -m http.server {port} --bind 127.0.0.1")}));
        assert_eq!(s, 200, "{v}");
        let id = v["id"].as_str().unwrap().to_string();
        let mut ready = Value::Null;
        for _ in 0..100 {
            let (_, v) = previews.get(&terms, &id);
            if v["status"] == "ready" {
                ready = v;
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        assert_eq!(ready["port"], port, "{ready}");
        assert_eq!(ready["url"], format!("http://127.0.0.1:{port}/"));
        assert_eq!(previews.stop(&terms, dir.path(), &id, false).0, 200);
        for _ in 0..50 {
            let (_, v) = previews.get(&terms, &id);
            if v["status"] != "ready" && v["status"] != "starting" {
                assert!(!answers(port), "the server is gone");
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        panic!("the preview did not stop");
    }
}
