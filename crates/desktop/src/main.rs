//! CIPHER as a desktop app: its own window, its own icon, no terminal.
//!
//! The window is a thin native shell. The console it shows is the same one `cipher ui` serves,
//! run here as a hidden child process — the **engine** — so the desktop app and the browser
//! console are one product with one set of checks, not two implementations that can drift:
//!
//! ```text
//!   CIPHER Desktop (this binary)          cipher.exe ui --hosted   (the engine)
//!   ├─ welcome screen  ── IPC ──▶ open ─▶ spawn, read the sign-in link from its stdout
//!   ├─ native menus, folder picker        serves the console on 127.0.0.1
//!   └─ webview ── navigates to ───────────▶ http://127.0.0.1:PORT/?host=app#code=…
//! ```
//!
//! What the shell adds is only what a window needs: picking a folder, remembering recent
//! projects, choosing the model, and keeping the webview on exactly two places — its own welcome
//! screen and its own engine's console. Anything else a page tries to open goes to the system
//! browser instead. The console has no IPC access: Tauri grants it only to the app's own pages.
//!
//! The engine exits when this process does (`--hosted` ends it when its stdin closes), so a
//! crash here cannot leave a server running behind it.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::menu::{CheckMenuItem, CheckMenuItemBuilder, MenuBuilder, MenuItemBuilder, SubmenuBuilder};
use tauri::{AppHandle, Manager, RunEvent, Url, WebviewUrl, WebviewWindowBuilder, Wry};

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The models the app offers, in menu order: id (as `--model` takes it), label, and the
/// environment variable that must hold a key for it.
const MODELS: [(&str, &str, Option<&str>); 4] = [
    ("demo", "Demo — scripted, no AI", None),
    ("ollama", "Ollama — on this device", None),
    ("openai", "OpenAI", Some("OPENAI_API_KEY")),
    ("anthropic", "Anthropic", Some("ANTHROPIC_API_KEY")),
];

fn model_label(id: &str) -> &'static str {
    MODELS.iter().find(|m| m.0 == id).map(|m| m.1).unwrap_or("model")
}

// ---- preferences ------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Recent {
    path: String,
    model: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Prefs {
    #[serde(default)]
    recent: Vec<Recent>,
    last: Option<String>,
}

fn prefs_path() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("CIPHER").join("desktop.json"))
}

fn load_prefs() -> Prefs {
    prefs_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save_prefs(prefs: &Prefs) {
    if let Some(p) = prefs_path() {
        if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Ok(text) = serde_json::to_string_pretty(prefs) {
            let _ = std::fs::write(p, text);
        }
    }
}

fn demo_dir() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("cipher-demo")
}

fn ollama_running() -> bool {
    std::net::TcpStream::connect_timeout(&([127, 0, 0, 1], 11434).into(), Duration::from_millis(250)).is_ok()
}

// ---- the engine -------------------------------------------------------------------------

/// `cipher.exe`, beside this executable.
fn engine_exe() -> Result<PathBuf, String> {
    let here = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = here.parent().ok_or("the app has no folder")?;
    for candidate in [dir.join("cipher.exe"), dir.join("bin").join("cipher.exe"), dir.join("cipher")] {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(format!("cipher.exe was not found beside the app in {}", dir.display()))
}

fn hidden(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

struct Engine {
    child: Child,
    stdin: ChildStdin,
    links: Receiver<String>,
    project: PathBuf,
    model: String,
    demo: bool,
    port: u16,
}

/// The sign-in link in a line the engine printed, if there is one.
fn link_in(line: &str) -> Option<String> {
    let start = line.find("http://127.0.0.1:")?;
    let link = line[start..].split_whitespace().next()?;
    link.contains("/#code=").then(|| link.to_string())
}

/// The console URL for this window: the engine's link, marked as hosted by the app so the
/// page speaks about menus rather than terminals.
fn app_url(link: &str) -> Result<Url, String> {
    Url::parse(&link.replacen("/#code=", "/?host=app#code=", 1)).map_err(|e| e.to_string())
}

impl Engine {
    fn start(project: &Path, model: &str, demo: bool) -> Result<(Engine, String), String> {
        let exe = engine_exe()?;
        let mut cmd = Command::new(&exe);
        if demo {
            cmd.arg("demo").arg(project);
        } else {
            cmd.arg("ui").current_dir(project);
        }
        cmd.args(["--hosted", "--no-open", "--model", model])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = hidden(&mut cmd).spawn().map_err(|e| format!("could not start {}: {e}", exe.display()))?;
        let stdin = child.stdin.take().ok_or("the engine has no stdin")?;
        let stdout = child.stdout.take().ok_or("the engine has no stdout")?;
        let stderr = child.stderr.take().ok_or("the engine has no stderr")?;

        let (tx, links) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Some(link) = link_in(&line) {
                    if tx.send(link).is_err() {
                        break;
                    }
                }
            }
        });
        let errors: Arc<Mutex<VecDeque<String>>> = Arc::default();
        let sink = errors.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                let mut e = sink.lock().unwrap();
                e.push_back(line);
                if e.len() > 20 {
                    e.pop_front();
                }
            }
        });

        let deadline = Instant::now() + Duration::from_secs(40);
        let reason = |errors: &Arc<Mutex<VecDeque<String>>>| {
            let e = errors.lock().unwrap();
            let text: Vec<&str> = e.iter().map(String::as_str).filter(|l| !l.trim().is_empty()).collect();
            if text.is_empty() { "the engine stopped before it was ready".to_string() } else { text.join("\n") }
        };
        loop {
            match links.recv_timeout(Duration::from_millis(150)) {
                Ok(link) => {
                    let port = Url::parse(&link).ok().and_then(|u| u.port()).unwrap_or(0);
                    let engine = Engine { child, stdin, links, project: project.to_path_buf(), model: model.into(), demo, port };
                    return Ok((engine, link));
                }
                Err(RecvTimeoutError::Timeout) => {
                    if let Ok(Some(_)) = child.try_wait() {
                        std::thread::sleep(Duration::from_millis(100));
                        return Err(reason(&errors));
                    }
                    if Instant::now() > deadline {
                        let _ = child.kill();
                        return Err("the engine did not start in time".into());
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    let _ = child.wait();
                    std::thread::sleep(Duration::from_millis(100));
                    return Err(reason(&errors));
                }
            }
        }
    }

    /// A new one-time sign-in link: the engine prints one each time it reads a line.
    fn fresh_link(&mut self) -> Option<String> {
        while self.links.try_recv().is_ok() {}
        self.stdin.write_all(b"\n").ok()?;
        self.stdin.flush().ok()?;
        self.links.recv_timeout(Duration::from_secs(5)).ok()
    }

    fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ---- app state --------------------------------------------------------------------------

struct AppState {
    engine: Mutex<Option<Engine>>,
    prefs: Mutex<Prefs>,
    /// The port of the engine the window may show; read by the navigation guard.
    port: Arc<AtomicU16>,
    error: Mutex<Option<String>>,
    reopened: AtomicBool,
    home: Mutex<Option<Url>>,
    model_items: Mutex<Vec<(String, CheckMenuItem<Wry>)>>,
}

fn stop_engine(state: &AppState) {
    state.port.store(0, Ordering::SeqCst);
    if let Some(engine) = state.engine.lock().unwrap().take() {
        engine.stop();
    }
}

fn set_model_checks(state: &AppState, model: Option<&str>) {
    for (id, item) in state.model_items.lock().unwrap().iter() {
        let _ = item.set_checked(Some(id.as_str()) == model);
    }
}

/// The welcome screen's address: what the page reported when it first called in, or the
/// address Tauri serves the app's own pages from.
fn home_url(state: &AppState) -> Option<Url> {
    state.home.lock().unwrap().clone().or_else(|| {
        Url::parse(if cfg!(windows) { "http://tauri.localhost/" } else { "tauri://localhost/" }).ok()
    })
}

fn is_app_page(url: &Url) -> bool {
    url.host_str() == Some("tauri.localhost") || url.scheme() == "tauri"
}

fn go_home(app: &AppHandle) {
    let state = app.state::<AppState>();
    let home = home_url(&state);
    if let (Some(window), Some(url)) = (app.get_webview_window("main"), home) {
        let _ = window.navigate(url);
        let _ = window.set_title("CIPHER");
    }
}

fn fail(app: &AppHandle, message: String) {
    *app.state::<AppState>().error.lock().unwrap() = Some(message);
    go_home(app);
}

/// Start the engine on a project and show its console in the window.
fn open(app: &AppHandle, project: PathBuf, model: String, demo: bool, init: bool) -> Result<(), String> {
    let state = app.state::<AppState>();
    stop_engine(&state);
    if !demo && !project.is_dir() {
        return Err(format!("{} is not a folder", project.display()));
    }
    if init && !demo && !project.join(".cipher").exists() {
        let output = hidden(Command::new(engine_exe()?).arg("init").current_dir(&project))
            .output()
            .map_err(|e| e.to_string())?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
        }
    }
    let (engine, link) = Engine::start(&project, &model, demo)?;
    state.port.store(engine.port, Ordering::SeqCst);
    *state.engine.lock().unwrap() = Some(engine);

    {
        let mut prefs = state.prefs.lock().unwrap();
        let path = project.to_string_lossy().to_string();
        prefs.recent.retain(|r| r.path != path);
        prefs.recent.insert(0, Recent { path: path.clone(), model: model.clone() });
        prefs.recent.truncate(8);
        prefs.last = Some(path);
        save_prefs(&prefs);
    }
    set_model_checks(&state, Some(&model));

    let window = app.get_webview_window("main").ok_or("the window is gone")?;
    window.navigate(app_url(&link)?).map_err(|e| e.to_string())?;
    let name = project.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let _ = window.set_title(&format!("CIPHER — {name} · {}", model_label(&model)));
    Ok(())
}

/// Run something that may take a moment without holding up the window.
fn in_background(app: &AppHandle, work: impl FnOnce(&AppHandle) -> Result<(), String> + Send + 'static) {
    let app = app.clone();
    std::thread::spawn(move || {
        if let Err(e) = work(&app) {
            fail(&app, e);
        }
    });
}

fn open_external(target: &str) {
    #[cfg(windows)]
    let _ = hidden(Command::new("rundll32").args(["url.dll,FileProtocolHandler", target])).spawn();
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(target).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = Command::new("xdg-open").arg(target).spawn();
}

fn choose_folder() -> Option<PathBuf> {
    rfd::FileDialog::new().set_title("Open a project folder in CIPHER").pick_folder()
}

// ---- commands for the welcome screen -----------------------------------------------------

#[tauri::command]
fn state(app: AppHandle, window: tauri::WebviewWindow) -> Value {
    let st = app.state::<AppState>();
    if let Ok(url) = window.url() {
        if is_app_page(&url) {
            *st.home.lock().unwrap() = Some(url);
        }
    }
    let prefs = st.prefs.lock().unwrap();
    let ollama = ollama_running();
    let models: Vec<Value> = MODELS
        .iter()
        .map(|(id, label, key)| {
            let (available, ready, note) = match (*id, key) {
                ("demo", _) => (true, true, "always available".to_string()),
                ("ollama", _) if ollama => (true, true, "running on this device".to_string()),
                ("ollama", _) => (true, false, "not running — install it from ollama.com".to_string()),
                (_, Some(var)) if std::env::var_os(var).is_some() => (true, true, format!("{var} found")),
                (_, Some(var)) => (false, false, format!("set {var} to use it")),
                _ => (false, false, String::new()),
            };
            json!({"id": id, "label": label, "available": available, "ready": ready, "note": note})
        })
        .collect();
    let recent: Vec<Value> = prefs
        .recent
        .iter()
        .map(|r| {
            let p = Path::new(&r.path);
            json!({
                "path": r.path,
                "name": p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| r.path.clone()),
                "model": r.model,
                "model_label": model_label(&r.model),
                "exists": p.is_dir(),
            })
        })
        .collect();
    let reopen = if !st.reopened.swap(true, Ordering::SeqCst) {
        prefs
            .last
            .as_ref()
            .and_then(|last| prefs.recent.iter().find(|r| &r.path == last))
            .filter(|r| Path::new(&r.path).is_dir())
            .map(|r| {
                let name = Path::new(&r.path).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                json!({"path": r.path, "model": r.model, "name": name})
            })
    } else {
        None
    };
    json!({
        "version": VERSION,
        "demo_path": demo_dir().to_string_lossy(),
        "default_model": if ollama { "ollama" } else { "demo" },
        "models": models,
        "recent": recent,
        "error": st.error.lock().unwrap().take(),
        "reopen": reopen,
    })
}

#[tauri::command]
async fn open_demo(app: AppHandle) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || open(&app, demo_dir(), "demo".into(), true, false))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn open_project(app: AppHandle, path: String, model: String, init: bool) -> Result<(), String> {
    if !MODELS.iter().any(|m| m.0 == model) {
        return Err(format!("unknown model {model}"));
    }
    let demo = Path::new(&path).join(".cipher").join("demo").exists();
    tauri::async_runtime::spawn_blocking(move || open(&app, PathBuf::from(path), model, demo, init))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn pick_folder() -> Option<String> {
    tauri::async_runtime::spawn_blocking(choose_folder)
        .await
        .ok()
        .flatten()
        .map(|p| p.to_string_lossy().to_string())
}

#[tauri::command]
fn forget(app: AppHandle, path: String) {
    let st = app.state::<AppState>();
    let mut prefs = st.prefs.lock().unwrap();
    prefs.recent.retain(|r| r.path != path);
    if prefs.last.as_deref() == Some(path.as_str()) {
        prefs.last = None;
    }
    save_prefs(&prefs);
}

// ---- menus ------------------------------------------------------------------------------

fn build_menu(app: &tauri::App) -> tauri::Result<()> {
    let file = SubmenuBuilder::new(app, "File")
        .item(&MenuItemBuilder::with_id("open", "Open Project…").accelerator("CmdOrCtrl+O").build(app)?)
        .item(&MenuItemBuilder::with_id("demo", "Open the Demo Project").build(app)?)
        .item(&MenuItemBuilder::with_id("reveal", "Show Project in Explorer").build(app)?)
        .separator()
        .item(&MenuItemBuilder::with_id("close", "Close Project").accelerator("CmdOrCtrl+W").build(app)?)
        .separator()
        .item(&MenuItemBuilder::with_id("quit", "Quit CIPHER").accelerator("CmdOrCtrl+Q").build(app)?)
        .build()?;

    let mut model = SubmenuBuilder::new(app, "Model");
    let mut items = Vec::new();
    for (id, label, key) in MODELS {
        let available = key.map_or(true, |k| std::env::var_os(k).is_some());
        let text = match key {
            Some(k) if !available => format!("{label}  (set {k})"),
            _ => label.to_string(),
        };
        let item = CheckMenuItemBuilder::with_id(format!("model:{id}"), text).checked(false).enabled(available).build(app)?;
        model = model.item(&item);
        items.push((id.to_string(), item));
    }
    let model = model.build()?;
    *app.state::<AppState>().model_items.lock().unwrap() = items;

    let view = SubmenuBuilder::new(app, "View")
        .item(&MenuItemBuilder::with_id("reload", "Reload").accelerator("CmdOrCtrl+R").build(app)?)
        .item(&MenuItemBuilder::with_id("browser", "Open This Console in the Browser").build(app)?)
        .build()?;

    let help = SubmenuBuilder::new(app, "Help")
        .item(&MenuItemBuilder::with_id("quickstart", "Quickstart").build(app)?)
        .item(&MenuItemBuilder::with_id("about", "About CIPHER").build(app)?)
        .build()?;

    let menu = MenuBuilder::new(app).items(&[&file, &model, &view, &help]).build()?;
    app.set_menu(menu)?;
    Ok(())
}

fn on_menu(app: &AppHandle, id: &str) {
    let state = app.state::<AppState>();
    match id {
        "open" => in_background(app, |app| {
            let Some(path) = choose_folder() else { return Ok(()) };
            let model = app.state::<AppState>().engine.lock().unwrap().as_ref().map(|e| e.model.clone());
            let model = model.unwrap_or_else(|| if ollama_running() { "ollama".into() } else { "demo".into() });
            open(app, path, model, false, true)
        }),
        "demo" => in_background(app, |app| open(app, demo_dir(), "demo".into(), true, false)),
        "reveal" => {
            if let Some(engine) = state.engine.lock().unwrap().as_ref() {
                let _ = Command::new("explorer").arg(&engine.project).spawn();
            }
        }
        "close" => {
            stop_engine(&state);
            set_model_checks(&state, None);
            go_home(app);
        }
        "quit" => app.exit(0),
        "reload" => in_background(app, |app| {
            let st = app.state::<AppState>();
            let link = st.engine.lock().unwrap().as_mut().and_then(Engine::fresh_link);
            match (link, app.get_webview_window("main")) {
                (Some(link), Some(window)) => window.navigate(app_url(&link)?).map_err(|e| e.to_string()),
                _ => {
                    go_home(app);
                    Ok(())
                }
            }
        }),
        "browser" => {
            if let Some(link) = state.engine.lock().unwrap().as_mut().and_then(Engine::fresh_link) {
                open_external(&link);
            }
        }
        "quickstart" => {
            let local = std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join("QUICKSTART.md")));
            match local.filter(|p| p.is_file()) {
                Some(p) => open_external(&p.to_string_lossy()),
                None => open_external("https://github.com/Abishekkishore-byte/CIPHER/blob/main/QUICKSTART.md"),
            }
        }
        "about" => {
            std::thread::spawn(|| {
                rfd::MessageDialog::new()
                    .set_title("About CIPHER")
                    .set_description(format!(
                        "CIPHER {VERSION}\n\nAn agent harness that never needs to see your secrets: values reach a model as references, and are restored only on the way to disk, for a tool entitled to them.\n\nEverything runs on this computer."
                    ))
                    .set_level(rfd::MessageLevel::Info)
                    .show();
            });
        }
        other => {
            if let Some(model) = other.strip_prefix("model:") {
                let model = model.to_string();
                let current = state.engine.lock().unwrap().as_ref().map(|e| (e.project.clone(), e.demo));
                match current {
                    Some((project, demo)) => in_background(app, move |app| open(app, project, model, demo, false)),
                    // No project open: the choice is made when one is opened.
                    None => set_model_checks(&state, None),
                }
            }
        }
    }
}

fn main() {
    let port = Arc::new(AtomicU16::new(0));
    let guard_port = port.clone();
    tauri::Builder::default()
        .manage(AppState {
            engine: Mutex::new(None),
            prefs: Mutex::new(load_prefs()),
            port,
            error: Mutex::new(None),
            reopened: AtomicBool::new(false),
            home: Mutex::new(None),
            model_items: Mutex::new(Vec::new()),
        })
        .invoke_handler(tauri::generate_handler![state, open_demo, open_project, pick_folder, forget])
        .setup(move |app| {
            build_menu(app)?;
            WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                .title("CIPHER")
                .inner_size(1320.0, 860.0)
                .min_inner_size(900.0, 600.0)
                .center()
                .on_navigation(move |url: &Url| {
                    // The app's own pages, and its own engine's console. Nothing else.
                    let local = is_app_page(url);
                    let engine = guard_port.load(Ordering::SeqCst);
                    let console = url.scheme() == "http"
                        && url.host_str() == Some("127.0.0.1")
                        && engine != 0
                        && url.port() == Some(engine);
                    if !(local || console) && matches!(url.scheme(), "http" | "https") {
                        open_external(url.as_str());
                    }
                    local || console
                })
                .build()?;
            app.on_menu_event(|app, event| on_menu(app, event.id().as_ref()));
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("CIPHER could not start")
        .run(|app, event| {
            if let RunEvent::Exit = event {
                stop_engine(&app.state::<AppState>());
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sign_in_link_is_found_in_the_engines_output_and_marked_as_hosted() {
        let line = "  sign in   http://127.0.0.1:4718/#code=0123abcd0123abcd0123abcd0123abcd";
        let link = link_in(line).unwrap();
        assert_eq!(link, "http://127.0.0.1:4718/#code=0123abcd0123abcd0123abcd0123abcd");
        assert_eq!(app_url(&link).unwrap().as_str(), "http://127.0.0.1:4718/?host=app#code=0123abcd0123abcd0123abcd0123abcd");
        assert!(link_in("CIPHER console on http://127.0.0.1:4718  (this machine only)").is_none());
    }

    #[test]
    fn every_model_has_a_label() {
        for (id, _, _) in MODELS {
            assert_ne!(model_label(id), "model");
        }
    }
}
