//! The browser build: the exact same `cipher-core` library the CLI links, compiled to
//! WebAssembly instead of a native binary. There is no server component — `govern()`,
//! `expose()`, `guard()` and `rehydrate()` all run inside the visitor's own tab, so a sentence
//! typed into the page never leaves the browser process.
//!
//! What it shows is the **transform**, not an agent. The agent loop drives real tools against
//! a real project and belongs in `cipher` on a machine with a workspace; a browser tab has no
//! project to act on. So each "step" here is a *permission decision* — what that tool would be
//! allowed to resolve for this input — computed by the same
//! [`cipher_core::firewall::expose`] the real agent calls.
//!
//! The returned shape keeps the field names the page's JavaScript already reads (`run.steps`
//! with `tool` / `permitted` / `result` / `denial_reason`), so the UI needed no changes.

use std::cell::RefCell;

use cipher_core::context_ir::EntityKind;
use cipher_core::{expose, govern, guard, rehydrate, render, ExposedContext, Profile, Target, Vault};
use serde::Serialize;
use wasm_bindgen::prelude::*;

/// The tools worth contrasting, chosen because their policy rows differ: payments may resolve
/// an account and an amount, messaging may resolve a recipient, and neither may touch the
/// other's values.
const TOOL_TARGETS: &[&str] = &["payments", "messaging", "calendar"];

// wasm is single-threaded, so a thread_local RefCell stands in for the desktop app's
// tauri::State<Mutex<..>> — one session vault per page load, exactly as one `cipher` run has.
thread_local! {
    static VAULT: RefCell<Vault> = RefCell::new(Vault::new());
}

/// One tool's permission decision. Field names match what the page already renders.
#[derive(Serialize)]
struct Step {
    tool: String,
    permitted: bool,
    denial_reason: Option<String>,
    /// The real values this tool would resolve from the vault at action time, or `None` when
    /// it was refused. This is the re-hydration boundary, shown rather than described.
    result: Option<String>,
}

#[derive(Serialize)]
struct Run {
    intent: String,
    steps: Vec<Step>,
    reply: String,
}

#[derive(Serialize)]
struct TurnResult {
    remote_prompt: String,
    remote_blocked: usize,
    remote_minimized: usize,
    remote_permitted: bool,
    run: Run,
    vault_size: usize,
}

/// Called from JS once per submitted sentence.
#[wasm_bindgen]
pub fn run_turn(input: String) -> Result<JsValue, JsValue> {
    VAULT.with(|vault_cell| {
        let mut vault = vault_cell.borrow_mut();

        let (ir, remote_view): (_, ExposedContext) =
            govern(&input, Target::RemoteModel, &mut vault);
        let remote_prompt = render::to_prompt(&remote_view);

        let steps: Vec<Step> = TOOL_TARGETS
            .iter()
            .map(|name| {
                let target = Target::Tool((*name).to_string());
                let exposed = expose(&ir, &Profile::for_target(target), &vault);
                let resolved: Vec<String> = cipher_core::resolve_for_execution(&exposed, &vault)
                    .into_iter()
                    .map(|(kind, value): (EntityKind, String)| {
                        format!("{} = {value}", kind.tag())
                    })
                    .collect();
                Step {
                    tool: (*name).to_string(),
                    permitted: exposed.permitted,
                    denial_reason: exposed.denial_reason.clone(),
                    result: if !exposed.permitted {
                        None
                    } else if resolved.is_empty() {
                        Some("(nothing this tool is entitled to)".into())
                    } else {
                        Some(resolved.join(", "))
                    },
                }
            })
            .collect();

        let result = TurnResult {
            remote_prompt,
            remote_blocked: remote_view.blocked.len(),
            remote_minimized: remote_view.minimized_away.len(),
            remote_permitted: remote_view.permitted,
            run: Run {
                intent: ir.intent.name.clone(),
                steps,
                reply: format!(
                    "{} value(s) separated into the vault; each tool sees only its own row.",
                    vault.len()
                ),
            },
            vault_size: vault.len(),
        };
        serde_wasm_bindgen::to_value(&result).map_err(|e| JsValue::from_str(&e.to_string()))
    })
}

#[derive(Serialize)]
struct OutputDemo {
    to_owner: String,
    to_untrusted_sink: String,
    redactions: usize,
}

#[wasm_bindgen]
pub fn demo_output_boundary(text: String) -> Result<JsValue, JsValue> {
    VAULT.with(|vault_cell| {
        let mut vault = vault_cell.borrow_mut();
        let to_owner = rehydrate(&text, &vault);
        let guarded = guard(&text, Target::RemoteModel, &mut vault);
        let result = OutputDemo {
            to_owner,
            to_untrusted_sink: guarded.text,
            redactions: guarded.redacted,
        };
        serde_wasm_bindgen::to_value(&result).map_err(|e| JsValue::from_str(&e.to_string()))
    })
}

/// Reset the session vault — the browser equivalent of closing and reopening the window.
/// The privacy playground, in the visitor's own tab: what each target would be handed for one
/// sentence. Returns JSON (see `cipher_core::playground::inspect`); nothing leaves the page.
#[wasm_bindgen]
pub fn inspect(text: String, purpose: String, stage: String) -> Result<String, JsValue> {
    let purpose = (!purpose.is_empty()).then_some(purpose.as_str());
    cipher_core::playground::inspect(&text, purpose, &stage)
        .map(|v| v.to_string())
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen]
pub fn reset_session() {
    VAULT.with(|vault_cell| *vault_cell.borrow_mut() = Vault::new());
}
