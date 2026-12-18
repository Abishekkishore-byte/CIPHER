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
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::menu::{CheckMenuItem, CheckMenuItemBuilder, MenuBuilder, MenuItemBuilder, SubmenuBuilder};
use tauri::{AppHandle, Manager, RunEvent, Url, WebviewUrl, WebviewWindowBuilder, Wry};

use cipher_model::presets::{self, Group};
use cipher_model::{keys, Choice, KeyStatus};

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// A model spec as people read it: "Groq · llama-3.3-70b-versatile".
fn model_label(spec: &str) -> String {
    let (id, model) = spec.split_once(':').unwrap_or((spec, ""));
    let label = presets::preset(presets::canonical(id)).map(|p| p.label).unwrap_or(id);
    if model.is_empty() || id == "demo" { label.to_string() } else { format!("{label} · {model}") }
}

fn provider_of(spec: &str) -> &str {
    presets::canonical(spec.split(':').next().unwrap_or(spec))
}

/// Whether a key this provider needs is there. Keys are never read out here, only checked.
fn has_key(p: &presets::Preset) -> bool {
    p.key_env.map_or(true, |env| keys::status(p.id, Some(env)).is_some())
}

fn choice_key_env(choice: &Choice) -> Option<&str> {
    match choice {
        Choice::OpenAi { key_env: Some(env), .. } => Some(env.as_str()),
        Choice::Anthropic { key_env, .. } | Choice::Vertex { key_env, .. } => Some(key_env.as_str()),
        _ => None,
    }
}

/// The provider to use when the owner has not chosen one for this action: the one they used
/// last, else Ollama when it is running here, else OpenRouter's free router. Never the scripted
/// demo — a project opened from the app works with a real model, and one that does not answer
/// says so before anything opens.
fn default_provider_from(prefs: &Prefs, ollama: bool) -> String {
    match prefs.provider.as_deref() {
        Some(p) if p != "demo" => p.to_string(),
        _ if ollama => "ollama".into(),
        _ => "openrouter".into(),
    }
}

fn default_provider(app: &AppHandle) -> String {
    let st = app.state::<AppState>();
    let prefs = st.prefs.lock().unwrap();
    default_provider_from(&prefs, ollama_running())
}

// ---- preferences ------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Recent {
    path: String,
    model: String,
    #[serde(default)]
    base: Option<String>,
}

/// The last model and server address used with one provider, so choosing it again needs no
/// retyping. Never a key: those live in the credential store.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Pick {
    model: String,
    #[serde(default)]
    base: Option<String>,
}

/// A named API profile contains only non-secret metadata. The corresponding key is stored under
/// a separate account in the OS credential store and is never serialized with these preferences.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Profile {
    id: String,
    name: String,
    provider: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Prefs {
    #[serde(default)]
    recent: Vec<Recent>,
    last: Option<String>,
    /// The provider chosen last on the welcome screen.
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    picks: BTreeMap<String, Pick>,
    /// The last real check of each provider, so the keys screen can say which ones answered
    /// after a restart. Never a key: whether it answered, which model, when, and why not.
    #[serde(default)]
    checks: BTreeMap<String, Check>,
    #[serde(default)]
    profiles: Vec<Profile>,
    #[serde(default)]
    active_profiles: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Check {
    ok: bool,
    /// Seconds since the Unix epoch.
    at: u64,
    /// The model spec and address that were checked.
    model: String,
    #[serde(default)]
    base: Option<String>,
    /// What the model answered, or why it did not — scrubbed of anything key-shaped.
    text: String,
}

/// Provider errors sometimes quote part of the key back ("Incorrect API key provided: sk-…").
/// Before such text is kept on disk, any long unbroken run of key characters is cut out.
fn scrub(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        // Real keys run from about 32 characters up; model names stay well under 24.
        if run.chars().count() >= 24 {
            out.push('…');
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '*' {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out.chars().take(600).collect()
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn profile_selector_env(provider: &str) -> String {
    format!("CIPHER_KEY_PROFILE_{}", provider.to_ascii_uppercase())
}

fn profile_slug(name: &str, existing: &[Profile], provider: &str) -> String {
    let mut base = name
        .chars()
        .filter_map(|c| {
            if c.is_ascii_alphanumeric() { Some(c.to_ascii_lowercase()) } else { Some('-') }
        })
        .collect::<String>();
    while base.contains("--") { base = base.replace("--", "-"); }
    base = base.trim_matches('-').chars().take(32).collect();
    if base.is_empty() { base = "profile".into(); }
    let used = |id: &str| existing.iter().any(|p| p.provider == provider && p.id == id);
    if !used(&base) { return base; }
    for n in 2..1000 {
        let suffix = format!("-{n}");
        let take = 48usize.saturating_sub(suffix.len());
        let id = format!("{}{}", base.chars().take(take).collect::<String>(), suffix);
        if !used(&id) { return id; }
    }
    format!("profile-{}", now_secs())
}

fn profile_metadata(prefs: &Prefs, provider: &str, id: &str) -> Option<Profile> {
    prefs.profiles.iter().find(|p| p.provider == provider && p.id == id).cloned()
}

fn prefs_path() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("CIPHER").join("desktop.json"))
}

fn load_prefs() -> Prefs {
    let mut prefs = prefs_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    if migrate_legacy_gemini_models(&mut prefs) {
        save_prefs(&prefs);
    }
    prefs
}

/// Move saved model selections off the retired Gemini Flash endpoint. The preferences contain
/// model names and project paths only; API keys remain in the OS credential store.
fn migrate_legacy_gemini_models(prefs: &mut Prefs) -> bool {
    let mut changed = false;

    for (provider, pick) in &mut prefs.picks {
        if let Some(model) = presets::replacement_model(provider, &pick.model) {
            pick.model = model.to_string();
            changed = true;
        }
    }

    for recent in &mut prefs.recent {
        if let Some((provider, model)) = recent.model.split_once(':') {
            if let Some(replacement) = presets::replacement_model(provider, model) {
                let provider = presets::canonical(provider).to_string();
                recent.model = format!("{provider}:{replacement}");
                changed = true;
            }
        }
    }

    let mut stale_checks = Vec::new();
    for (provider, check) in &prefs.checks {
        if let Some((model_provider, model)) = check.model.split_once(':') {
            if presets::replacement_model(model_provider, model).is_some() {
                stale_checks.push(provider.clone());
            }
        }
    }

    for provider in stale_checks {
        // A previous connection result describes the retired model, so it must not be shown as
        // the result for the replacement.
        changed |= prefs.checks.remove(&provider).is_some();
    }
    changed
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

fn ollama_running() -> bool {
    local_server_answers("http://127.0.0.1:11434", true)
}

/// Whether a local model server answers at its address. Only loopback addresses are probed:
/// the welcome screen does not reach out to other machines.
fn local_server_up(base: &str) -> bool {
    local_server_answers(base, false)
}

/// Something listening on the port is not enough — another program may own it (a Python web
/// app on port 8000 made vLLM look available). The server is asked for its model list the way
/// its kind answers (Ollama: `/api/tags`; OpenAI-compatible: `{base}/models`), and only a 200 of
/// that shape counts.
fn local_server_answers(base: &str, ollama: bool) -> bool {
    use std::io::{Read, Write};
    let rest = base.split("://").nth(1).unwrap_or(base);
    let (authority, base_path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().unwrap_or(80)),
        None => (authority, 80),
    };
    if !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
        return false;
    }
    let timeout = Duration::from_millis(400);
    let Ok(mut stream) = std::net::TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let path = if ollama { "/api/tags".to_string() } else { format!("/{}/models", base_path.trim_end_matches('/')).replace("//", "/") };
    let request = format!("GET {path} HTTP/1.0
Host: {host}:{port}
Accept: application/json

");
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut reply = Vec::new();
    let _ = stream.take(256 * 1024).read_to_end(&mut reply);
    let reply = String::from_utf8_lossy(&reply);
    let ok = reply.lines().next().is_some_and(|status| status.split_whitespace().nth(1) == Some("200"));
    ok && reply.contains(if ollama { "\"models\"" } else { "\"data\"" })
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
    base: Option<String>,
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
    fn start(project: &Path, model: &str, base: Option<&str>, demo: bool, profile: Option<(String, String)>) -> Result<(Engine, String), String> {
        let exe = engine_exe()?;
        let mut cmd = Command::new(&exe);
        if demo {
            cmd.arg("demo").arg(project);
        } else {
            cmd.arg("ui").current_dir(project);
        }
        cmd.args(["--hosted", "--no-open", "--model", model]);
        if let Some(base) = base {
            cmd.args(["--base-url", base]);
        }
        if let Some((provider, profile_id)) = profile {
            // Only the profile id crosses the process boundary. The child resolves the actual
            // secret from the same OS credential store when it builds the provider.
            cmd.env(profile_selector_env(&provider), profile_id);
        }
        // The engine reads an API key from the credential store itself: it never travels on
        // the command line, where any process on the machine could read it.
        cmd.stdin(Stdio::piped())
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

        // Connected apps (Blender, GitHub…) start one after another before the engine is ready,
        // and one can take most of a minute: wait for them, and say so in the error if they do not.
        let deadline = Instant::now() + Duration::from_secs(150);
        let reason = |errors: &Arc<Mutex<VecDeque<String>>>| {
            let e = errors.lock().unwrap();
            let text: Vec<&str> = e.iter().map(String::as_str).filter(|l| !l.trim().is_empty()).collect();
            if text.is_empty() { "the engine stopped before it was ready".to_string() } else { text.join("\n") }
        };
        loop {
            match links.recv_timeout(Duration::from_millis(150)) {
                Ok(link) => {
                    let port = Url::parse(&link).ok().and_then(|u| u.port()).unwrap_or(0);
                    let engine = Engine { child, stdin, links, project: project.to_path_buf(), model: model.into(), base: base.map(String::from), demo, port };
                    return Ok((engine, link));
                }
                Err(RecvTimeoutError::Timeout) => {
                    if let Ok(Some(_)) = child.try_wait() {
                        std::thread::sleep(Duration::from_millis(100));
                        return Err(reason(&errors));
                    }
                    if Instant::now() > deadline {
                        let _ = child.kill();
                        return Err("the engine did not start in time. A connected app may be slow to start: turn it off under Apps, then open the project again".into());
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
        // The engine starts processes of its own (connected apps, helpers), some of them the
        // same cipher.exe. Stop the whole tree: a survivor keeps the file open, and an update
        // then cannot replace it.
        #[cfg(windows)]
        {
            let _ = hidden(Command::new("taskkill").args(["/F", "/T", "/PID", &self.child.id().to_string()])).output();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ---- app state --------------------------------------------------------------------------

struct AppState {
    engine: Mutex<Option<Engine>>,
    /// Set while an update is being installed: no engine may start, or it would hold cipher.exe.
    updating: AtomicBool,
    prefs: Mutex<Prefs>,
    /// The port of the engine the window may show; read by the navigation guard.
    port: Arc<AtomicU16>,
    error: Mutex<Option<String>>,
    reopened: AtomicBool,
    home: Mutex<Option<Url>>,
    model_items: Mutex<Vec<(String, CheckMenuItem<Wry>)>>,
}

async fn tokio_sleep(d: std::time::Duration) {
    let _ = tauri::async_runtime::spawn_blocking(move || std::thread::sleep(d)).await;
}

/// Look for a newer CIPHER-H and, with the owner's yes, install it and restart.
///
/// The feed is `latest.json` on the CIPHER site (CIPHER_UPDATE_URL replaces it, for testing).
/// The installer it names is installed only if its signature verifies against the public key
/// built into this app, so neither the site nor the network can substitute a build. Keys,
/// settings, sessions and projects live outside the install folder and are left as they are.
async fn check_for_update(app: AppHandle, asked: bool) {
    use rfd::{AsyncMessageDialog, MessageButtons, MessageDialogResult, MessageLevel};
    use tauri_plugin_updater::UpdaterExt;
    let say = |title: &'static str, text: String, level: MessageLevel| async move {
        AsyncMessageDialog::new().set_title(title).set_description(text).set_level(level).show().await;
    };
    let mut builder = app.updater_builder();
    if let Some(url) = std::env::var("CIPHER_UPDATE_URL").ok().and_then(|u| u.parse().ok()) {
        builder = match builder.endpoints(vec![url]) {
            Ok(b) => b,
            Err(e) => return if asked { say("CIPHER-H update", format!("The update address is not usable: {e}"), MessageLevel::Error).await },
        };
    }
    // CIPHER_UPDATE_REINSTALL: offer the feed's build even if it is this version, to test the
    // real path (the live feed, the real installer, its signature) end to end. Still only a
    // build signed with the owner's key can be installed.
    if std::env::var_os("CIPHER_UPDATE_REINSTALL").is_some() {
        builder = builder.version_comparator(|_, _| true);
    }
    let checked = match builder.build() {
        Ok(updater) => updater.check().await,
        Err(e) => Err(e),
    };
    let update = match checked {
        Ok(Some(update)) => update,
        Ok(None) => {
            if asked {
                say("CIPHER-H is up to date", format!("You have the newest version, {VERSION}."), MessageLevel::Info).await;
            }
            return;
        }
        Err(e) => {
            if asked {
                say("CIPHER-H update", format!("Could not check for updates: {e}"), MessageLevel::Warning).await;
            }
            return;
        }
    };
    let notes = update.body.clone().unwrap_or_default();
    let notes = if notes.chars().count() > 900 { format!("{}…", notes.chars().take(900).collect::<String>()) } else { notes };
    // CIPHER_UPDATE_YES: the owner's own answer given in advance, for testing the whole
    // download-verify-install cycle on a machine nobody is sitting at. The signature check
    // below still decides; this only skips the question.
    let preanswered = std::env::var_os("CIPHER_UPDATE_YES").is_some();
    let answer = if preanswered { MessageDialogResult::Custom("Install and restart".into()) } else { AsyncMessageDialog::new()
        .set_title("A new CIPHER-H is ready")
        .set_description(format!(
            "CIPHER-H {} is available (you have {VERSION}).\n\n{notes}\n\nInstalling closes CIPHER-H for a moment and opens it again. Your keys, settings and sessions stay as they are.",
            update.version
        ))
        .set_buttons(MessageButtons::OkCancelCustom("Install and restart".into(), "Later".into()))
        .show()
        .await };
    if answer != MessageDialogResult::Custom("Install and restart".into()) {
        return;
    }
    // The installer relaunches CIPHER-H with this process's environment: the test switches end
    // here, or the new copy would install itself again.
    std::env::remove_var("CIPHER_UPDATE_YES");
    std::env::remove_var("CIPHER_UPDATE_REINSTALL");
    // The installer replaces cipher.exe. Nothing may start an engine from here on, the running
    // one stops with everything it started, and the install waits until the file is free —
    // otherwise the installer stops at "cannot write cipher.exe" and never reopens the app.
    let state = app.state::<AppState>();
    state.updating.store(true, Ordering::SeqCst);
    stop_engine(&state);
    let bytes = match update.download(|_, _| {}, || {}).await {
        Ok(b) => b,
        Err(e) => {
            state.updating.store(false, Ordering::SeqCst);
            return say("CIPHER-H update", format!("The update could not be downloaded: {e}\n\nNothing was changed."), MessageLevel::Error).await;
        }
    };
    if let Ok(exe) = engine_exe() {
        // Every engine running from this install holds cipher.exe: the one this window started,
        // ones it started earlier, and any a previous run left behind. Matched by exact path, so
        // nothing else on the machine is touched.
        let mut left = engines_running(&exe);
        for _ in 0..30 {
            if left == 0 {
                break;
            }
            stop_engines(&exe);
            tokio_sleep(std::time::Duration::from_millis(500)).await;
            left = engines_running(&exe);
        }
        if left > 0 {
            state.updating.store(false, Ordering::SeqCst);
            return say("CIPHER-H update", format!("{} is still in use ({left} process(es) could not be stopped), so the update was not installed. Close any terminal running CIPHER, then choose Help → Check for Updates.", exe.display()), MessageLevel::Warning).await;
        }
    }
    match update.install(bytes) {
        Ok(()) => app.restart(),
        Err(e) => {
            state.updating.store(false, Ordering::SeqCst);
            say("CIPHER-H update", format!("The update was not installed: {e}\n\nNothing was changed. You can try again from Help → Check for Updates."), MessageLevel::Error).await
        }
    }
}

/// How many processes are running this exact cipher.exe.
fn engines_running(exe: &Path) -> usize {
    #[cfg(windows)]
    {
        let path = exe.display().to_string().replace('\'', "''");
        let script = format!("@(Get-CimInstance Win32_Process -Filter \"Name='cipher.exe'\" | Where-Object {{ $_.ExecutablePath -eq '{path}' }}).Count");
        return hidden(Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", &script]))
            .output()
            .ok()
            .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
            .unwrap_or(0);
    }
    #[cfg(not(windows))]
    {
        let _ = exe;
        0
    }
}

/// Stop every process running this exact cipher.exe, with whatever each of them started.
fn stop_engines(exe: &Path) {
    #[cfg(windows)]
    {
        let path = exe.display().to_string().replace('\'', "''");
        let script = format!("Get-CimInstance Win32_Process -Filter \"Name='cipher.exe'\" | Where-Object {{ $_.ExecutablePath -eq '{path}' }} | ForEach-Object {{ taskkill /F /T /PID $_.ProcessId | Out-Null }}");
        let _ = hidden(Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", &script])).output();
    }
    #[cfg(not(windows))]
    let _ = exe;
}

fn stop_engine(state: &AppState) {
    state.port.store(0, Ordering::SeqCst);
    if let Some(engine) = state.engine.lock().unwrap().take() {
        engine.stop();
    }
}

fn set_model_checks(state: &AppState, model: Option<&str>) {
    let provider = model.map(provider_of);
    for (id, item) in state.model_items.lock().unwrap().iter() {
        let _ = item.set_checked(Some(id.as_str()) == provider);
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
fn open(app: &AppHandle, project: PathBuf, model: String, base: Option<String>, demo: bool, init: bool) -> Result<(), String> {
    let state = app.state::<AppState>();
    // Check the choice before stopping anything: a missing key is a message, not a dead engine.
    let base = base.filter(|b| !b.trim().is_empty());
    let choice = Choice::parse_with_base(&model, base.as_deref())?;
    let active_profile = {
        let prefs = state.prefs.lock().unwrap();
        prefs.active_profiles.get(choice.provider_id()).and_then(|id| profile_metadata(&prefs, choice.provider_id(), id))
    };
    let profile_ready = active_profile.as_ref().is_some_and(|profile| keys::profile_status(&profile.provider, &profile.id).is_some());
    if !profile_ready {
        if let KeyStatus::Missing { .. } = choice.key_status() {
            return Err(format!(
                "{} needs an API key. Add it under Model on the welcome screen, then open the project again.",
                model_label(&model)
            ));
        }
    }
    let model = choice.spec();
    if let Some(profile) = &active_profile {
        if keys::status(profile.provider.as_str(), choice_key_env(&choice)).is_none() && keys::profile_status(&profile.provider, &profile.id).is_none() {
            return Err(format!("the active {} profile '{}' has no stored key; choose another profile or add it again", model_label(&model), profile.name));
        }
    }
    if state.updating.load(Ordering::SeqCst) {
        return Err("CIPHER-H is installing an update; it opens again in a moment.".into());
    }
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
    let profile_selector = active_profile.map(|p| (p.provider, p.id));
    let (engine, link) = Engine::start(&project, &model, base.as_deref(), demo, profile_selector)?;
    state.port.store(engine.port, Ordering::SeqCst);
    *state.engine.lock().unwrap() = Some(engine);

    {
        let mut prefs = state.prefs.lock().unwrap();
        let path = project.to_string_lossy().to_string();
        prefs.recent.retain(|r| r.path != path);
        prefs.recent.insert(0, Recent { path: path.clone(), model: model.clone(), base: base.clone() });
        prefs.recent.truncate(8);
        prefs.last = Some(path);
        if !demo {
            let provider = choice.provider_id().to_string();
            prefs.picks.insert(provider.clone(), Pick { model: choice.model_name().to_string(), base: base.clone() });
            prefs.provider = Some(provider);
        }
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
    let models: Vec<Value> = presets::PRESETS
        .iter()
        .map(|p| {
            let pick = prefs.picks.get(p.id);
            let base = pick.and_then(|k| k.base.clone()).unwrap_or_else(|| p.base.to_string());
            let model = pick.map(|k| k.model.clone()).unwrap_or_else(|| p.default_model.to_string());
            let key = p.key_env.map(|env| match keys::status(p.id, Some(env)) {
                Some(keys::Source::Environment) => "environment",
                Some(keys::Source::CredentialStore) => "stored",
                None if prefs.active_profiles.get(p.id).and_then(|id| profile_metadata(&prefs, p.id, id)).is_some_and(|profile| keys::profile_status(&profile.provider, &profile.id).is_some()) => "stored",
                None => "missing",
            });
            let running = match (p.group, p.id) {
                (Group::Local, "ollama") => Some(ollama),
                (Group::Local, _) => Some(local_server_up(&base)),
                _ => None,
            };
            json!({
                "id": p.id, "label": p.label, "group": p.group, "note": p.note, "get": p.get,
                "model": model, "base": base, "check": prefs.checks.get(p.id),
                // Where the owner may type a server address: local servers and custom endpoints.
                "edit_base": p.wire == presets::Wire::OpenAi && (p.group == Group::Local || p.id == "custom"),
                "key": key, "key_env": p.key_env, "running": running,
            })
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
                "base": r.base,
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
                json!({"path": r.path, "model": r.model, "base": r.base, "name": name})
            })
    } else {
        None
    };
    let profiles: Vec<Value> = prefs.profiles.iter().map(|profile| {
        let active = prefs.active_profiles.get(&profile.provider) == Some(&profile.id);
        let present = keys::profile_status(&profile.provider, &profile.id).is_some();
        json!({"id": profile.id, "name": profile.name, "provider": profile.provider, "active": active, "stored": present})
    }).collect();
    json!({
        "version": VERSION,
        // A real model by default: Ollama when it is actually running here, otherwise
        // OpenRouter's free router. The scripted demo is never the default.
        "default_model": default_provider_from(&prefs, ollama),
        "models": models,
        "recent": recent,
        "error": st.error.lock().unwrap().take(),
        "reopen": reopen,
        "profiles": profiles,
    })
}

#[tauri::command]
async fn open_project(app: AppHandle, path: String, model: String, base: Option<String>, init: bool) -> Result<(), String> {
    // Never a demo session from the app, whatever a folder says about itself: a sample project
    // made by an older CIPHER opens like any other folder, on the model the owner chose.
    tauri::async_runtime::spawn_blocking(move || open(&app, PathBuf::from(path), model, base, false, init))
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

/// Store a pasted API key in Windows Credential Manager. The key crosses from the welcome page
/// to here once, is checked, stored, and dropped; it is never written to a file or a log.
#[tauri::command]
fn save_key(app: AppHandle, provider: String, key: String) -> Result<(), String> {
    let p = presets::preset(&provider).filter(|p| p.key_env.is_some()).ok_or("that provider takes no key")?;
    keys::set(p.id, &key)?;
    let _ = build_menu(&app);
    Ok(())
}

/// The provider a pasted key looks like it belongs to, when that is not `provider`. The page
/// asks before saving, so a Google key does not end up filed under OpenAI by a slip.
#[tauri::command]
fn key_hint(provider: String, key: String) -> Option<Value> {
    let other = keys::belongs_elsewhere(&provider, &key).and_then(presets::preset)?;
    Some(json!({"provider": other.id, "label": other.label}))
}

/// Ask the chosen model one fixed question: "connected" means it answered. Nothing from any
/// project is sent; the key never comes back to the page.
#[tauri::command]
async fn test_model(app: AppHandle, model: String, base: Option<String>) -> Result<Value, String> {
    // Parse before the worker so legacy model names are normalized in the result and stored
    // connection state as well as on the wire.
    let choice = cipher_model::Choice::parse_with_base(&model, base.as_deref())?;
    let spec = choice.spec();
    let checked_base = base;
    let profile_key = {
        let provider = choice.provider_id();
        let env_source = choice_key_env(&choice).and_then(|env| keys::get(provider, Some(env))).map(|(_, source)| source);
        if env_source == Some(keys::Source::Environment) {
            None
        } else {
            let state = app.state::<AppState>();
            let prefs = state.prefs.lock().unwrap();
            prefs.active_profiles.get(provider).and_then(|id| keys::get_profile(provider, id))
        }
    };
    let result = tauri::async_runtime::spawn_blocking(move || {
        if choice == cipher_model::Choice::Demo {
            return Err("the demo is scripted, with no AI behind it: there is no model to connect".to_string());
        }
        let health = cipher_model::health_check_with_key(&choice, profile_key.as_deref())?;
        Ok(json!({"model": choice.spec(), "reply": health.reply, "millis": health.millis as u64,
                  "on_device": choice.stays_on_device()}))
    })
    .await
    .map_err(|e| e.to_string())?;
    // Remember the outcome, so the keys screen still knows after a restart.
    let provider = provider_of(&spec).to_string();
    if presets::preset(&provider).is_some_and(|p| p.group != Group::Demo) {
        let text = match &result {
            Ok(v) => format!("answered in {} ms", v["millis"].as_u64().unwrap_or(0)),
            Err(e) => scrub(e),
        };
        let st = app.state::<AppState>();
        let mut prefs = st.prefs.lock().unwrap();
        prefs.checks.insert(provider, Check { ok: result.is_ok(), at: now_secs(), model: spec, base: checked_base, text });
        save_prefs(&prefs);
    }
    result
}

/// Paste any key, and CIPHER does the rest: recognise the provider from the key's shape, store
/// it there, ask the provider which models the key may use, pick one, and prove it answers.
/// Only the providers the shape names are tried, in order — a key is never sent to a provider
/// that did not issue it, to find out. A failed attempt puts back whatever key was stored before.
/// A key of no known shape comes back as `{ask: [...]}`, and the owner says which provider.
#[tauri::command]
async fn auto_connect(app: AppHandle, key: String, provider: Option<String>) -> Result<Value, String> {
    let outcome = tauri::async_runtime::spawn_blocking(move || cipher_model::connect_any_key(&key, provider.as_deref()))
    .await
    .map_err(|e| e.to_string())?;
    if let Ok(v) = &outcome {
        if let (Some(provider), Some(model), Some(spec)) = (v["provider"].as_str(), v["model"].as_str(), v["spec"].as_str()) {
            let st = app.state::<AppState>();
            let mut prefs = st.prefs.lock().unwrap();
            prefs.picks.insert(provider.into(), Pick { model: model.into(), base: None });
            prefs.provider = Some(provider.into());
            let text = format!("answered in {} ms", v["millis"].as_u64().unwrap_or(0));
            prefs.checks.insert(provider.into(), Check { ok: true, at: now_secs(), model: spec.into(), base: None, text });
            save_prefs(&prefs);
            drop(prefs);
            let _ = build_menu(&app);
        }
    }
    outcome
}

/// The models a provider offers to the stored key, asked of the provider: the list that is
/// true today, rather than a name typed from memory.
#[tauri::command]
async fn list_models(model: String, base: Option<String>) -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let choice = cipher_model::Choice::parse_with_base(&model, base.as_deref())?;
        cipher_model::list_models(&choice)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn remove_key(app: AppHandle, provider: String) -> Result<bool, String> {
    let p = presets::preset(&provider).filter(|p| p.key_env.is_some()).ok_or("that provider takes no key")?;
    let removed = keys::remove(p.id)?;
    let _ = build_menu(&app);
    Ok(removed)
}

/// Add a named provider key. The key is tested with a one-shot override before it is made
/// selectable; the metadata written to desktop.json contains only the profile name and id.
#[tauri::command]
async fn profile_add(app: AppHandle, provider: String, name: String, key: String) -> Result<Value, String> {
    let provider = presets::canonical(&provider).to_string();
    let preset = presets::preset(&provider).filter(|p| p.key_env.is_some()).ok_or("that provider does not support API profiles")?;
    let name = name.trim().to_string();
    if name.is_empty() || name.chars().count() > 80 || name.chars().any(|c| c.is_control()) {
        return Err("profile name must be 1–80 characters and contain no line breaks".into());
    }
    let key = keys::validate(&key)?.to_string();
    let (id, model, base) = {
        let state = app.state::<AppState>();
        let prefs = state.prefs.lock().unwrap();
        let id = profile_slug(&name, &prefs.profiles, preset.id);
        let pick = prefs.picks.get(preset.id);
        let model = pick.map(|p| p.model.clone()).unwrap_or_else(|| preset.default_model.to_string());
        let base = pick.and_then(|p| p.base.clone()).or_else(|| (!preset.base.is_empty()).then(|| preset.base.to_string()));
        (id, model, base)
    };
    let choice = Choice::parse_with_base(&format!("{provider}:{model}"), base.as_deref())?;
    let provider_id = preset.id.to_string();
    let id_for_check = id.clone();
    let health = tauri::async_runtime::spawn_blocking(move || {
        let health = cipher_model::health_check_with_key(&choice, Some(&key));
        match health {
            Ok(health) => {
                keys::set_profile(&provider_id, &id_for_check, &key)?;
                Ok(health)
            }
            Err(e) => Err(e),
        }
    }).await.map_err(|e| e.to_string())??;
    let st = app.state::<AppState>();
    let mut prefs = st.prefs.lock().unwrap();
    prefs.profiles.push(Profile { id: id.clone(), name: name.clone(), provider: preset.id.to_string() });
    prefs.active_profiles.entry(preset.id.to_string()).or_insert(id.clone());
    save_prefs(&prefs);
    Ok(json!({"id": id, "name": name, "provider": preset.id, "active": prefs.active_profiles.get(preset.id) == Some(&id), "millis": health.millis as u64, "reply": health.reply}))
}

#[tauri::command]
fn profile_remove(app: AppHandle, provider: String, id: String) -> Result<bool, String> {
    let provider = presets::canonical(&provider).to_string();
    if presets::preset(&provider).filter(|p| p.key_env.is_some()).is_none() {
        return Err("that provider does not support API profiles".into());
    }
    let removed = keys::remove_profile(&provider, &id)?;
    let st = app.state::<AppState>();
    let was_active = {
        let mut prefs = st.prefs.lock().unwrap();
        prefs.profiles.retain(|p| !(p.provider == provider && p.id == id));
        let was_active = prefs.active_profiles.get(&provider) == Some(&id);
        if was_active { prefs.active_profiles.remove(&provider); }
        save_prefs(&prefs);
        was_active
    };
    if was_active {
        stop_engine(&st);
        go_home(&app);
    }
    Ok(removed)
}

#[tauri::command]
async fn profile_activate(app: AppHandle, provider: String, id: String) -> Result<Value, String> {
    let provider = presets::canonical(&provider).to_string();
    let (profile, current) = {
        let st = app.state::<AppState>();
        let prefs = st.prefs.lock().unwrap();
        let profile = profile_metadata(&prefs, &provider, &id).ok_or("unknown API profile")?;
        if keys::profile_status(&provider, &id).is_none() {
            return Err("that profile has no stored key; remove it and add it again".into());
        }
        let current = st.engine.lock().unwrap().as_ref().map(|e| (e.project.clone(), e.model.clone(), e.base.clone(), e.demo));
        (profile, current)
    };
    {
        let st = app.state::<AppState>();
        let mut prefs = st.prefs.lock().unwrap();
        prefs.active_profiles.insert(provider.clone(), id.clone());
        save_prefs(&prefs);
    }
    if let Some((project, model, base, demo)) = current.filter(|(_, _, _, demo)| !*demo) {
        let app2 = app.clone();
        tauri::async_runtime::spawn_blocking(move || open(&app2, project, model, base, demo, false))
            .await.map_err(|e| e.to_string())??;
    }
    Ok(json!({"provider": profile.provider, "id": profile.id, "active": true}))
}

/// Open a provider's sign-up or download page. Only the addresses in the provider list are
/// accepted, so the page cannot use this to open anything else.
#[tauri::command]
fn open_link(url: String) -> Result<(), String> {
    if presets::PRESETS.iter().any(|p| !p.get.is_empty() && p.get == url) {
        open_external(&url);
        Ok(())
    } else {
        Err("not a provider link".into())
    }
}

// ---- connections: the apps the agent can work with ----------------------------------------

use cipher_mcp::connections::{self as conns, Connections};

fn store_secrets(secrets: Vec<(String, String)>) -> Result<(), String> {
    for (account, value) in secrets {
        keys::store(&account, &value)?;
    }
    Ok(())
}

#[tauri::command]
fn connections_state() -> Result<Value, String> {
    let list = Connections::load()?;
    let servers: Vec<Value> = list
        .servers
        .iter()
        .map(|s| {
            let label = conns::preset(&s.name).map(|p| p.label).unwrap_or(&s.name);
            json!({
                "name": s.name, "label": label, "enabled": s.enabled,
                "description": s.description, "remote": s.url.is_some(),
                "how": s.url.clone().unwrap_or_else(|| format!("{} {}", s.command, s.args.join(" "))),
            })
        })
        .collect();
    Ok(json!({"presets": conns::PRESETS, "servers": servers}))
}

/// Add a ready-made connection. Secret values go straight to the credential store; the
/// connections file only ever names them.
#[tauri::command]
fn connection_add(preset: String, values: std::collections::HashMap<String, String>) -> Result<(), String> {
    let (server, secrets) = conns::from_preset(&preset, &values)?;
    let mut list = Connections::load()?;
    store_secrets(secrets)?;
    list.upsert(server)?;
    list.save().map(|_| ())
}

#[tauri::command]
fn connection_import(json: String) -> Result<Vec<String>, String> {
    let imported = conns::import(&json)?;
    let mut list = Connections::load()?;
    store_secrets(imported.secrets)?;
    let mut notes = imported.notes;
    for server in imported.servers {
        notes.push(format!("imported {}", server.name));
        list.upsert(server)?;
    }
    list.save()?;
    Ok(notes)
}

#[tauri::command]
fn connection_toggle(name: String, enabled: bool) -> Result<(), String> {
    let mut list = Connections::load()?;
    list.set_enabled(&name, enabled)?;
    list.save().map(|_| ())
}

#[tauri::command]
fn connection_remove(name: String) -> Result<(), String> {
    let mut list = Connections::load()?;
    if let Some(server) = list.get(&name).cloned() {
        for var in server.secret_env.iter().map(String::as_str).chain(server.auth.as_deref().map(|_| "TOKEN")) {
            let _ = keys::remove(&cipher_mcp::secret_account(&name, var));
        }
    }
    list.remove(&name);
    list.save().map(|_| ())
}

// ---- menus ------------------------------------------------------------------------------

fn build_menu<M: Manager<Wry>>(app: &M) -> tauri::Result<()> {
    let file = SubmenuBuilder::new(app, "File")
        .item(&MenuItemBuilder::with_id("open", "Open Project…").accelerator("CmdOrCtrl+O").build(app)?)
        .item(&MenuItemBuilder::with_id("reveal", "Show Project in Explorer").build(app)?)
        .separator()
        .item(&MenuItemBuilder::with_id("close", "Close Project").accelerator("CmdOrCtrl+W").build(app)?)
        .separator()
        .item(&MenuItemBuilder::with_id("quit", "Quit CIPHER").accelerator("CmdOrCtrl+Q").build(app)?)
        .build()?;

    let mut model = SubmenuBuilder::new(app, "Model");
    let mut items = Vec::new();
    let current = app.state::<AppState>().engine.lock().unwrap().as_ref().map(|e| e.model.clone());
    let picks = app.state::<AppState>().prefs.lock().unwrap().picks.clone();
    // Local servers are asked at once: a closed port on Windows waits out its timeout.
    let running: std::collections::HashMap<&str, bool> = std::thread::scope(|s| {
        let probes: Vec<_> = presets::PRESETS
            .iter()
            .filter(|p| p.group == Group::Local)
            .map(|p| s.spawn(move || (p.id, if p.id == "ollama" { ollama_running() } else { local_server_up(p.base) })))
            .collect();
        probes.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    let mut last_group = None;
    let mut listed = 0;
    for p in presets::PRESETS.iter().filter(|p| p.group != Group::Demo) {
        let checked = current.as_deref().map(provider_of) == Some(p.id);
        // Only what can be used now: a key stored, a local server answering. The rest is one
        // "Add a model…" away, not a column of greyed-out names.
        let available = match p.group {
            Group::Local => running.get(p.id).copied().unwrap_or(false),
            _ => has_key(p) && (p.id != "custom" || picks.get("custom").is_some_and(|k| k.base.is_some())),
        };
        if !available && !checked {
            continue;
        }
        if last_group.is_some() && last_group != Some(p.group) {
            model = model.separator();
        }
        last_group = Some(p.group);
        listed += 1;
        let text = if p.group == Group::Local { format!("{}  — on this device", p.label) } else { p.label.to_string() };
        let item = CheckMenuItemBuilder::with_id(format!("model:{}", p.id), text).checked(checked).enabled(available).build(app)?;
        model = model.item(&item);
        items.push((p.id.to_string(), item));
    }
    if listed > 0 {
        model = model.separator();
    }
    let model = model.item(&MenuItemBuilder::with_id("add-model", "Add a model — paste any API key…").build(app)?).build()?;
    *app.state::<AppState>().model_items.lock().unwrap() = items;

    let view = SubmenuBuilder::new(app, "View")
        .item(&MenuItemBuilder::with_id("reload", "Reload").accelerator("CmdOrCtrl+R").build(app)?)
        .item(&MenuItemBuilder::with_id("browser", "Open This Console in the Browser").build(app)?)
        .build()?;

    let help = SubmenuBuilder::new(app, "Help")
        .item(&MenuItemBuilder::with_id("check-updates", "Check for Updates…").build(app)?)
        .item(&MenuItemBuilder::with_id("quickstart", "Quickstart").build(app)?)
        .item(&MenuItemBuilder::with_id("about", "About CIPHER").build(app)?)
        .build()?;

    let menu = MenuBuilder::new(app).items(&[&file, &model, &view, &help]).build()?;
    app.app_handle().set_menu(menu)?;
    Ok(())
}

fn on_menu(app: &AppHandle, id: &str) {
    let state = app.state::<AppState>();
    match id {
        "open" => in_background(app, |app| {
            let Some(path) = choose_folder() else { return Ok(()) };
            let current = app.state::<AppState>().engine.lock().unwrap().as_ref().map(|e| (e.model.clone(), e.base.clone()));
            let (model, base) = current.unwrap_or_else(|| (default_provider(app), None));
            open(app, path, model, base, false, true)
        }),
        "reveal" => {
            if let Some(engine) = state.engine.lock().unwrap().as_ref() {
                let _ = Command::new("explorer").arg(&engine.project).spawn();
            }
        }
        // Straight to the paste box: the console's Settings when a project is open, else Home.
        "add-model" => {
            if let Some(window) = app.get_webview_window("main") {
                let open = state.engine.lock().unwrap().is_some();
                let _ = window.eval(if open {
                    "location.hash = '#/settings'; setTimeout(() => document.querySelector('.paste-key input')?.focus(), 700);"
                } else {
                    "document.querySelector('.tab[data-tab=\"home\"]')?.click(); document.getElementById('model-change')?.click(); setTimeout(() => document.getElementById('paste-key')?.focus(), 200);"
                });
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
        "check-updates" => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move { check_for_update(app, true).await });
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
            if let Some(id) = other.strip_prefix("model:") {
                // The provider's last-used model and address, or its defaults.
                let pick = state.prefs.lock().unwrap().picks.get(id).cloned();
                let default = presets::preset(id).map(|p| p.default_model).unwrap_or_default();
                let model = format!("{id}:{}", pick.as_ref().map_or(default, |k| k.model.as_str()));
                let base = pick.and_then(|k| k.base);
                let current = state.engine.lock().unwrap().as_ref().map(|e| (e.project.clone(), e.demo));
                match current {
                    Some((project, _)) => in_background(app, move |app| open(app, project, model, base, false, false)),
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
        // One CIPHER at a time: opening it again brings the running window forward. A second
        // copy could not open its window anyway (WebView2 keeps its profile folder locked) and
        // would otherwise just vanish.
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .manage(AppState {
            engine: Mutex::new(None),
            updating: AtomicBool::new(false),
            prefs: Mutex::new(load_prefs()),
            port,
            error: Mutex::new(None),
            reopened: AtomicBool::new(false),
            home: Mutex::new(None),
            model_items: Mutex::new(Vec::new()),
        })
        .invoke_handler(tauri::generate_handler![state, key_hint, auto_connect, list_models, open_project, pick_folder, forget, save_key, remove_key, profile_add, profile_remove, profile_activate, test_model, open_link,
            connections_state, connection_add, connection_import, connection_toggle, connection_remove])
        .setup(move |app| {
            build_menu(app)?;
            // A quiet look for a new version a little after start. Asked from the menu, it
            // also says when there is none. CIPHER_NO_UPDATE_CHECK turns the quiet one off.
            if std::env::var_os("CIPHER_NO_UPDATE_CHECK").is_none() {
                let handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    tokio_sleep(std::time::Duration::from_secs(6)).await;
                    check_for_update(handle, false).await;
                });
            }
            WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                .title("CIPHER")
                .inner_size(1320.0, 860.0)
                .min_inner_size(900.0, 600.0)
                // Files dropped on the window go to the page (the console's composer attaches
                // them) instead of being swallowed by the native handler.
                .disable_drag_drop_handler()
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
    fn every_provider_has_a_label_of_its_own() {
        for p in presets::PRESETS {
            assert!(model_label(p.id).starts_with(p.label), "{}", p.id);
        }
    }

    #[test]
    fn a_model_spec_reads_as_provider_and_model() {
        assert_eq!(model_label("groq:llama-3.3-70b-versatile"), "Groq · llama-3.3-70b-versatile");
        assert_eq!(model_label("demo"), "Demo — scripted, no AI");
        assert_eq!(model_label("ollama"), "Ollama");
        assert_eq!(provider_of("openrouter:meta-llama/x:free"), "openrouter");
        assert_eq!(provider_of("local:llama3.1"), "ollama");
    }

    #[test]
    fn what_is_kept_about_a_check_never_carries_a_key() {
        let said = "the provider refused the API key (HTTP 401). It said: Incorrect API key provided: sk-proj-abcdEFGH1234ijklMNOP5678.";
        let kept = scrub(said);
        assert!(!kept.contains("abcdEFGH1234"), "{kept}");
        assert!(kept.contains("Incorrect API key provided: …"), "{kept}");
        // Ordinary words, model names and numbers survive.
        assert_eq!(scrub("answered in 612 ms by gemini-3.5-flash-lite"), "answered in 612 ms by gemini-3.5-flash-lite");
        assert_eq!(scrub("unknown model deepseek-chat-v3-0324"), "unknown model deepseek-chat-v3-0324");
    }

    #[test]
    fn only_loopback_servers_are_probed() {
        assert!(!local_server_up("https://api.groq.com/openai/v1"));
        assert!(!local_server_up("http://192.168.1.5:1234/v1"));
    }

    #[test]
    fn preferences_from_before_this_version_still_load() {
        let old = r#"{"recent":[{"path":"C:\\p","model":"ollama"}],"last":"C:\\p"}"#;
        let prefs: Prefs = serde_json::from_str(old).unwrap();
        assert_eq!(prefs.recent[0].base, None);
        assert!(prefs.picks.is_empty());
    }

    #[test]
    fn saved_gemini_models_migrate_without_touching_keys_or_other_preferences() {
        let mut prefs = Prefs {
            recent: vec![Recent {
                path: "C:\\project".into(),
                model: "gemini:gemini-2.5-flash".into(),
                base: Some("https://generativelanguage.googleapis.com/v1beta/openai".into()),
            }],
            last: Some("C:\\project".into()),
            provider: Some("gemini".into()),
            picks: BTreeMap::from([("gemini".into(), Pick {
                model: "gemini-2.5-flash".into(),
                base: Some("https://generativelanguage.googleapis.com/v1beta/openai".into()),
            })]),
            checks: BTreeMap::from([
                ("gemini".into(), Check {
                    ok: true,
                    at: 123,
                    model: "gemini:gemini-2.5-flash".into(),
                    base: None,
                    text: "answered in 20 ms".into(),
                }),
                ("groq".into(), Check {
                    ok: true,
                    at: 124,
                    model: "groq:llama-3.3-70b-versatile".into(),
                    base: None,
                    text: "answered in 21 ms".into(),
                }),
            ]),
            profiles: Vec::new(),
            active_profiles: BTreeMap::new(),
        };

        assert!(migrate_legacy_gemini_models(&mut prefs));
        assert_eq!(prefs.recent[0].model, "gemini:gemini-3.5-flash-lite");
        assert_eq!(prefs.recent[0].base.as_deref(), Some("https://generativelanguage.googleapis.com/v1beta/openai"));
        assert_eq!(prefs.last.as_deref(), Some("C:\\project"));
        assert_eq!(prefs.provider.as_deref(), Some("gemini"));
        assert_eq!(prefs.picks["gemini"].model, "gemini-3.5-flash-lite");
        assert_eq!(prefs.picks["gemini"].base.as_deref(), Some("https://generativelanguage.googleapis.com/v1beta/openai"));
        assert!(!prefs.checks.contains_key("gemini"));
        assert_eq!(prefs.checks["groq"].model, "groq:llama-3.3-70b-versatile");
        assert!(!migrate_legacy_gemini_models(&mut prefs));
    }
}
