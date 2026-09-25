// The frontend talks to Rust through exactly two commands — run_turn and
// demo_output_boundary — both defined in src/main.rs. No HTTP, no separate server: Tauri's
// IPC is the whole transport, and the payloads are the same Serialize-derived structs the
// core library already uses (ExposedContext's render::to_prompt output, AgentRun).

const form = document.getElementById("turn-form");
const input = document.getElementById("turn-input");
const log = document.getElementById("log");
const vaultStatus = document.getElementById("vault-status");
const template = document.getElementById("turn-template");

// Outside the Tauri runtime (e.g. previewing this file directly in a browser while the Rust
// side is still being built), window.__TAURI__ does not exist. Falling back to a fixed mock
// response keeps the layout inspectable without the native app — never used once the real
// invoke bridge is present.
const invoke = window.__TAURI__?.core?.invoke ?? mockInvoke;

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const text = input.value.trim();
  if (!text) return;

  const button = form.querySelector("button");
  button.disabled = true;
  clearError();
  try {
    const result = await invoke("run_turn", { input: text });
    renderTurn(text, result);
    vaultStatus.textContent = `${result.vault_size} value(s) held in the session vault — never written to disk`;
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

// --- preview-only fallback, never reached inside the real app ---------------------------
async function mockInvoke(command, args) {
  await new Promise((r) => setTimeout(r, 150));
  if (command === "run_turn") {
    const text = args.input;
    return {
      remote_prompt: `intent: financial_transfer\namount: ₹25,000\nperson: PERSON_01\n(withheld 2 protected value(s))`,
      remote_blocked: 2,
      remote_minimized: 0,
      remote_permitted: false,
      vault_size: 3,
      run: {
        intent: "financial_transfer",
        reply: "",
        steps: [
          { tool: "payments", permitted: true, denial_reason: null, result: `transferred ₹25,000 to account 8832 (mock preview — no Tauri backend attached).` },
        ],
      },
    };
  }
  return {};
}
