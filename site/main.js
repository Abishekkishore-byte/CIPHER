// Browser build: identical rendering logic to crates/desktop/ui/main.js, but talking directly
// to the wasm module instead of Tauri's IPC bridge. There is no HTTP call here — run_turn and
// demo_output_boundary are synchronous WebAssembly function calls into cipher_core, compiled
// for wasm32-unknown-unknown from the exact same source the CLI and desktop app link
// (see crates/wasm/src/lib.rs). Nothing typed into this page ever leaves the tab.
import init, { run_turn, demo_output_boundary } from "./pkg/cipher_wasm.js";

const form = document.getElementById("turn-form");
const input = document.getElementById("turn-input");
const log = document.getElementById("log");
const vaultStatus = document.getElementById("vault-status");
const template = document.getElementById("turn-template");

let ready = false;
init().then(() => {
  ready = true;
  vaultStatus.textContent = "0 value(s) held in the session vault — never written to disk, never sent anywhere";
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const text = input.value.trim();
  if (!text || !ready) return;

  const button = form.querySelector("button");
  button.disabled = true;
  clearError();
  try {
    const result = run_turn(text);
    renderTurn(text, result);
    vaultStatus.textContent = `${result.vault_size} value(s) held in the session vault — never written to disk, never sent anywhere`;
    input.value = "";
  } catch (error) {
    showError(String(error));
  } finally {
    button.disabled = false;
    input.focus();
  }
});

function renderTurn(text, result) {
  const node = template.content.cloneNode(true);
  node.querySelector(".turn-input").textContent = text;
  node.querySelector(".remote-prompt").textContent = result.remote_prompt;

  const meta = node.querySelector(".remote-meta");
  const notes = [];
  if (result.remote_blocked > 0) notes.push(`${result.remote_blocked} protected value(s) blocked outright`);
  if (result.remote_minimized > 0) notes.push(`${result.remote_minimized} detail(s) the task didn't need, omitted`);
  if (!result.remote_permitted) notes.push("a required element could not be exposed to this target");
  if (notes.length) {
    meta.textContent = notes.join(" · ");
  } else {
    meta.textContent = "nothing withheld — this turn had nothing sensitive to govern";
    meta.classList.add("clear");
  }

  const steps = node.querySelector(".steps");
  if (result.run.steps.length === 0) {
    const li = document.createElement("li");
    li.className = "none";
    li.textContent = `(no tool needed — ${result.run.reply})`;
    steps.appendChild(li);
  } else {
    for (const step of result.run.steps) {
      const li = document.createElement("li");
      if (step.permitted) {
        li.className = "ok";
        li.innerHTML = `<span class="mark">✓</span><span>${step.tool}: ${escapeHtml(step.result ?? "")}</span>`;
      } else {
        li.className = "denied";
        li.innerHTML = `<span class="mark">✗</span><span>${step.tool}: blocked — ${escapeHtml(step.denial_reason ?? "")}</span>`;
      }
      steps.appendChild(li);
    }
  }

  log.appendChild(node);
}

function showError(message) {
  clearError();
  const banner = document.createElement("div");
  banner.className = "error-banner";
  banner.id = "error-banner";
  banner.textContent = message;
  form.after(banner);
}
function clearError() {
  document.getElementById("error-banner")?.remove();
}

function escapeHtml(s) {
  const div = document.createElement("div");
  div.textContent = s;
  return div.innerHTML;
}

// Exposed on window for anyone who wants to poke at the output boundary from devtools —
// mirrors the desktop app's demo_output_boundary command.
window.cipherDemoOutputBoundary = (text) => demo_output_boundary(text);
