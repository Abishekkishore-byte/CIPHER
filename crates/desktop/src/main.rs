// Windows subsystem: no console window pops up behind the app window in a release build.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! The desktop shell: a thin Tauri layer over `cipher-core`, showing the transform itself.
//!
//! What this window is for is *seeing* the thing the harness does — one sentence, governed
//! differently for each destination, with the raw values separated out the whole time. It is
//! not a second agent loop. The agent lives in `cipher` (the CLI), drives real tools against a
//! real project, and would have nothing to show in a window that has no workspace open.
//!
//! So this app answers the question the CLI cannot answer at a glance: *for this input, what
//! would each destination actually receive?* The per-tool rows come from the same
//! [`cipher_core::firewall::expose`] the agent calls — not a parallel implementation that
//! could drift.
//!
//! State: the session [`Vault`] is held in `tauri::State` behind a mutex, so every turn in a
//! window's lifetime shares one vault and a person mentioned twice keeps one reference.

use std::sync::Mutex;

use cipher_core::context_ir::EntityKind;
use cipher_core::{
    expose, govern, guard, rehydrate, render, ExposedContext, Profile, Target, Vault,
};
use serde::Serialize;

struct AppState {
    vault: Mutex<Vault>,
}

/// One destination's view of the input.
#[derive(Serialize)]
struct View {
    target: String,
    prompt: String,
    blocked: usize,
    minimized: usize,
    permitted: bool,
    /// What a trusted tool would actually resolve at action time, as `KIND = value` lines.
    /// Present only for tool targets, and only for the kinds that tool was granted.
    resolved: Vec<String>,
}

/// What one turn sends back to the UI: the same context, seen from every destination.
#[derive(Serialize)]
struct TurnResult {
    views: Vec<View>,
    vault_size: usize,
}

/// The destinations worth contrasting: the untrusted remote model, the trusted on-device
/// model, and two tools with deliberately different appetites.
const TOOL_TARGETS: &[&str] = &["payments", "messaging"];

#[tauri::command]
fn run_turn(input: String, state: tauri::State<AppState>) -> TurnResult {
    let mut vault = state.vault.lock().expect("vault mutex poisoned");
    let mut views = Vec::new();

    for target in [Target::RemoteModel, Target::LocalModel] {
        let (_ir, exposed): (_, ExposedContext) = govern(&input, target.clone(), &mut vault);
        views.push(view(&target, &exposed, Vec::new()));
    }

    // Tool views reuse the IR from a single analysis pass; `Vault::intern` is idempotent per
    // (kind, value), so re-analyzing would mint no new refs either way.
    let (ir, _) = govern(&input, Target::LocalModel, &mut vault);
    for name in TOOL_TARGETS {
        let target = Target::Tool((*name).to_string());
        let exposed = expose(&ir, &Profile::for_target(target.clone()), &vault);
        let resolved = cipher_core::resolve_for_execution(&exposed, &vault)
            .into_iter()
            .map(|(kind, value): (EntityKind, String)| format!("{} = {value}", kind.tag()))
            .collect();
        views.push(view(&target, &exposed, resolved));
    }

    TurnResult { views, vault_size: vault.len() }
}

fn view(target: &Target, exposed: &ExposedContext, resolved: Vec<String>) -> View {
    View {
        target: cipher_core::audit::target_name(target),
        prompt: render::to_prompt(exposed),
        blocked: exposed.blocked.len(),
        minimized: exposed.minimized_away.len(),
        permitted: exposed.permitted,
        resolved,
    }
}

/// The output boundary, on demand: the same text re-hydrated for the owner and guarded for an
/// untrusted sink, so the two directions can be compared side by side.
#[derive(Serialize)]
struct OutputDemo {
    to_owner: String,
    to_untrusted_sink: String,
    redactions: usize,
}

#[tauri::command]
fn demo_output_boundary(text: String, state: tauri::State<AppState>) -> OutputDemo {
    let mut vault = state.vault.lock().expect("vault mutex poisoned");
    let to_owner = rehydrate(&text, &vault);
    let guarded = guard(&text, Target::RemoteModel, &mut vault);
    OutputDemo { to_owner, to_untrusted_sink: guarded.text, redactions: guarded.redacted }
}

fn main() {
    tauri::Builder::default()
        .manage(AppState { vault: Mutex::new(Vault::new()) })
        .invoke_handler(tauri::generate_handler![run_turn, demo_output_boundary])
        .run(tauri::generate_context!())
        .expect("error while running the cipher desktop app");
}
