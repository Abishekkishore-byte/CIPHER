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

    const list = $("recent");
    list.replaceChildren();
    for (const r of st.recent) {
      list.append(h("li", {},
        h("span", { class: "name" }, r.name),
        h("span", { class: "path", title: r.path }, r.path),
        h("span", { class: "model" }, r.model_label),
        r.exists
          ? h("button", { type: "button", class: "btn small primary", onclick: () => go(`Opening ${r.name}…`, "open_project", { path: r.path, model: r.model, base: r.base, init: false }) }, "Open")
          : h("span", { class: "missing" }, "folder not found"),
        h("button", { type: "button", class: "btn small", title: "Remove from this list", onclick: async () => { await invoke("forget", { path: r.path }); refresh(); } }, "✕")));
    }
    $("recent-box").hidden = st.recent.length === 0;

    if (st.reopen) go(`Opening ${st.reopen.name}…`, "open_project", { path: st.reopen.path, model: st.reopen.model, base: st.reopen.base, init: false });
  }

  async function refresh() {
    try { render(await invoke("state")); } catch (e) { showError(String(e)); }
  }

  $("demo").addEventListener("click", () => go("Setting up the demo project…", "open_demo"));
  $("open").addEventListener("click", async () => {
    showError("");
    const path = await invoke("pick_folder").catch((e) => { showError(String(e)); return null; });
    if (!path) return;
    const { model, base } = chosenModel();
    go("Starting CIPHER…", "open_project", { path, model, base, init: $("init").checked });
  });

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
    } catch (e) { showError(String(e)); }
  });
  $("key-input").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); $("key-save").click(); } });
  $("key-remove").addEventListener("click", async () => {
    showError("");
    try { await invoke("remove_key", { provider: current().id }); await refresh(); } catch (e) { showError(String(e)); }
  });
  $("key-get").addEventListener("click", () => { const m = current(); if (m && m.get) invoke("open_link", { url: m.get }).catch(() => {}); });

  refresh();
})();
