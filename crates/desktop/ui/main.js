// The CIPHER desktop welcome screen. It talks to the app over Tauri's IPC; the console it opens
// is served by the engine on 127.0.0.1 and has no IPC at all.
"use strict";
(() => {
  const { invoke } = window.__TAURI__.core;
  const $ = (id) => document.getElementById(id);

  function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v == null || v === false) continue;
      if (k === "class") el.className = v;
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else if (k === "checked") el.checked = !!v;
      else el.setAttribute(k, v === true ? "" : String(v));
    }
    for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    return el;
  }

  function showError(message) {
    const box = $("error");
    box.textContent = message || "";
    box.hidden = !message;
  }

  function busy(text) {
    $("busy").hidden = !text;
    $("busy-text").textContent = text || "";
  }

  /** Run one of the app's open commands. On success the window navigates to the console. */
  async function go(label, command, args) {
    showError("");
    busy(label);
    try {
      await invoke(command, args);
    } catch (e) {
      busy("");
      showError(String(e));
    }
  }

  // The provider list from the app, and what the owner has picked in it.
  let models = [];
  // The last real check, per model spec: { ok, text }. "Connected" is only ever shown from here.
  const checks = new Map();
  const specKey = () => { const { model, base } = chosenModel(); return `${model}|${base || ""}`; };
  const GROUPS = [["local", "On this computer: nothing leaves it"], ["free_tier", "Cloud with a free tier: sees references only"],
    ["paid", "Cloud: sees references only"], ["demo", "No AI"]];
  const current = () => models.find((m) => m.id === $("provider").value) || models[0];

  function chosenModel() {
    const m = current();
    if (!m || m.id === "demo") return { model: "demo", base: null };
    const name = $("model-name").value.trim() || m.model;
    return { model: `${m.id}:${name}`, base: m.edit_base ? ($("base-url").value.trim() || null) : null };
  }

  /** Show the fields that apply to the chosen provider, and whether it can be used yet. */
  function showProvider() {
    const m = current();
    if (!m) return;
    $("model-field").hidden = m.id === "demo";
    $("model-name").value = m.model;
    $("model-name").placeholder = m.model || "model name";
    $("base-field").hidden = !m.edit_base;
    $("base-url").value = m.base;
    $("base-url").placeholder = m.id === "custom" ? "https://your-endpoint/v1" : m.base;
    const local = m.group === "local" || m.group === "demo";
    $("where").replaceChildren(h("span", { class: "dot " + (local ? "ok" : "cloud") }),
      m.group === "local" ? "Runs on this computer. Nothing leaves it."
        : m.group === "demo" ? "A scripted stand-in. Not AI, and nothing leaves this computer."
        : "Runs in the cloud. It is handed references, never your secrets.");

    $("key-box").hidden = !m.key;
    $("key-have").hidden = m.key !== "stored" && m.key !== "environment";
    $("key-remove").hidden = m.key !== "stored";
    $("key-have-text").textContent = m.key === "environment" ? `Key found in ${m.key_env}` : "Key stored in Windows Credential Manager";
    $("key-need").hidden = m.key !== "missing";
    $("key-get").hidden = !m.get;

    let note = m.note;
    if (m.running === false) note = m.id === "ollama" ? "Ollama isn't running. Install it from ollama.com and start it." : `Nothing is listening at ${m.base}. ${m.note}`;
    $("provider-note").textContent = note;
    $("provider-note").className = "hint" + (m.running === false ? " warn" : "");
    const blocked = m.key === "missing" || (m.id === "custom" && !$("base-url").value.trim());
    $("open").disabled = blocked;
    $("open").title = blocked ? (m.key === "missing" ? "Add an API key first" : "Give the endpoint's address first") : "";

    // First run with OpenRouter and no key yet: say what to do, plainly.
    $("open-title").textContent = m.id === "openrouter" && m.key === "missing" ? "Connect your free model provider" : "Open a project folder";
    showCheck();
  }

  /** The connection line: never "Connected" without a real answer from the model. */
  function showCheck() {
    const m = current();
    const row = $("conn-row");
    row.hidden = !m || m.id === "demo" || m.key === "missing";
    const c = checks.get(specKey());
    $("conn").className = "conn-state" + (c ? (c.ok ? " ok" : " bad") : "");
    $("conn").textContent = c ? c.text : "Not checked yet";
  }

  async function testConnection() {
    const { model, base } = chosenModel();
    const key = specKey();
    $("test").disabled = true;
    $("conn").className = "conn-state";
    $("conn").textContent = "Checking: one fixed question, nothing from any project…";
    try {
      const r = await invoke("test_model", { model, base });
      checks.set(key, { ok: true, text: `Connected · ${r.model} · Ready (answered in ${r.millis} ms)` });
    } catch (e) {
      checks.set(key, { ok: false, text: `Not connected: ${String(e)}` });
    }
    $("test").disabled = false;
    showCheck();
    return checks.get(key).ok;
  }

  function render(st) {
    $("version").textContent = `v${st.version}`;
    $("demo-path").textContent = st.demo_path;
    if (st.error) showError(st.error);

    models = st.models;
    const select = $("provider");
    const keep = select.value || st.default_model;
    select.replaceChildren(...GROUPS.map(([g, label]) => h("optgroup", { label },
      models.filter((m) => m.group === g).map((m) => h("option", { value: m.id },
        m.label + (m.key === "missing" ? " (needs a key)" : m.running === false ? " (not running)" : ""))))));
    select.value = models.some((m) => m.id === keep) ? keep : "demo";
    showProvider();

    // Recent projects, in the sidebar: one click reopens a project with the model it last used.
    const list = $("recent");
    list.replaceChildren();
    for (const r of st.recent) {
      list.append(h("li", {},
        h("button", { type: "button", class: "proj", title: r.exists ? `Open ${r.path}` : `${r.path} is not there any more`, disabled: !r.exists,
          onclick: () => go(`Opening ${r.name}…`, "open_project", { path: r.path, model: r.model, base: r.base, init: false }) },
          h("span", { class: "name" }, r.name),
          h("span", { class: "path" }, r.path),
          r.exists ? h("span", { class: "model" }, r.model_label) : h("span", { class: "missing" }, "folder not found")),
        h("button", { type: "button", class: "forget", title: "Remove from this list", "aria-label": `Remove ${r.name} from this list`,
          onclick: async () => { await invoke("forget", { path: r.path }); refresh(); } }, "✕")));
    }
    $("recent-empty").hidden = st.recent.length > 0;

    if (st.reopen) go(`Opening ${st.reopen.name}…`, "open_project", { path: st.reopen.path, model: st.reopen.model, base: st.reopen.base, init: false });
  }

  async function refresh() {
    try { render(await invoke("state")); } catch (e) { showError(String(e)); }
  }

  $("demo").addEventListener("click", () => go("Setting up the demo project…", "open_demo"));
  $("open-side").addEventListener("click", () => { if ($("open").disabled) { $("provider").focus(); showError($("open").title); } else $("open").click(); });
  $("open").addEventListener("click", async () => {
    showError("");
    const path = await invoke("pick_folder").catch((e) => { showError(String(e)); return null; });
    if (!path) return;
    const { model, base } = chosenModel();
    // Open only with a model that answers; a failed check says why, here, before any project opens.
    if (model !== "demo" && !(checks.get(specKey()) || {}).ok && !(await testConnection())) {
      showError("This model did not answer, so the project was not opened. " + $("conn").textContent);
      return;
    }
    go("Starting CIPHER…", "open_project", { path, model, base, init: $("init").checked });
  });
  $("test").addEventListener("click", testConnection);

  $("provider").addEventListener("change", showProvider);
  $("base-url").addEventListener("input", () => { const m = current(); if (m) { m.base = $("base-url").value; showProvider(); } });
  $("model-name").addEventListener("input", () => { const m = current(); if (m) m.model = $("model-name").value; });
  $("key-save").addEventListener("click", async () => {
    const input = $("key-input");
    showError("");
    try {
      await invoke("save_key", { provider: current().id, key: input.value });
      input.value = "";
      await refresh();
      // A stored key is not yet a working one.
      await testConnection();
    } catch (e) { showError(String(e)); }
  });
  $("key-input").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); $("key-save").click(); } });
  $("key-remove").addEventListener("click", async () => {
    showError("");
    try { await invoke("remove_key", { provider: current().id }); await refresh(); } catch (e) { showError(String(e)); }
  });
  $("key-get").addEventListener("click", () => { const m = current(); if (m && m.get) invoke("open_link", { url: m.get }).catch(() => {}); });

  // ---- connected apps ----
  let presets = [];

  function showPreset() {
    const p = presets.find((x) => x.id === $("app-preset").value);
    $("app-desc").textContent = p ? `${p.description} Needs ${p.requires}.` : "";
    $("app-params").replaceChildren(...(p ? p.params : []).map((q) =>
      h("label", { class: "field" }, h("span", {}, q.label + (q.secret ? " (stored in Windows Credential Manager)" : "")),
        h("input", { "data-key": q.key, type: q.secret ? "password" : "text", autocomplete: "off", spellcheck: "false" }))));
  }

  async function refreshApps() {
    let st;
    try { st = await invoke("connections_state"); } catch (e) { showError(String(e)); return; }
    presets = st.presets;
    const select = $("app-preset");
    const keep = select.value;
    select.replaceChildren(...presets.map((p) => h("option", { value: p.id }, p.label)));
    if (presets.some((p) => p.id === keep)) select.value = keep;
    showPreset();
    const list = $("app-list");
    list.replaceChildren(...st.servers.map((s) => h("li", {},
      h("label", { class: "switch", title: s.enabled ? "On: starts with the next project" : "Off" },
        h("input", { type: "checkbox", checked: s.enabled, onchange: async (e) => {
          try { await invoke("connection_toggle", { name: s.name, enabled: e.target.checked }); } catch (err) { showError(String(err)); }
          refreshApps();
        } }),
        h("span", { class: "track" })),
      h("div", { class: "app-name" }, h("b", {}, s.label), h("span", {}, s.description || s.how)),
      h("span", { class: "app-kind" }, s.remote ? "remote" : "on this PC"),
      h("button", { type: "button", class: "btn small", title: "Remove this app", onclick: async () => {
        try { await invoke("connection_remove", { name: s.name }); } catch (err) { showError(String(err)); }
        refreshApps();
      } }, "Remove"))));
    if (!st.servers.length) list.append(h("li", { class: "empty" }, "No apps yet. Add Blender, a browser, GitHub and more below."));
  }

  $("app-preset").addEventListener("change", showPreset);
  $("app-add").addEventListener("click", async () => {
    const values = {};
    $("app-params").querySelectorAll("input").forEach((i) => { values[i.dataset.key] = i.value; });
    showError("");
    try { await invoke("connection_add", { preset: $("app-preset").value, values }); } catch (e) { showError(String(e)); }
    refreshApps();
  });
  $("app-import").addEventListener("click", async () => {
    showError("");
    try {
      const notes = await invoke("connection_import", { json: $("app-json").value });
      $("app-json").value = "";
      showError(notes.length ? notes.join("\n") : "");
    } catch (e) { showError(String(e)); }
    refreshApps();
  });

  refresh();
  refreshApps();
})();
