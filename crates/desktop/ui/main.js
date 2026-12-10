// CIPHER desktop shell: API keys, Projects, Connected apps. It talks to the app over Tauri's
// IPC; the console a project opens in is served by the engine on 127.0.0.1 and has no IPC.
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
      else if (k === "checked" || k === "disabled" || k === "selected") el[k] = !!v;
      else el.setAttribute(k, v === true ? "" : String(v));
    }
    for (const kid of kids.flat()) {
      if (kid != null && kid !== false) el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }

  // ---- one error area, above whichever view is showing ----
  function showError(message) {
    $("error-text").textContent = message || "";
    $("error").hidden = !message;
  }
  $("error-close").addEventListener("click", () => showError(""));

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

  // ---- tabs ----
  const tabs = [...document.querySelectorAll(".tab")];
  function switchTab(name, focus) {
    for (const t of tabs) {
      const on = t.dataset.tab === name;
      t.setAttribute("aria-selected", String(on));
      t.tabIndex = on ? 0 : -1;
      if (on && focus) t.focus();
    }
    for (const v of document.querySelectorAll(".view")) v.hidden = v.dataset.view !== name;
    if (name === "apps") refreshApps();
  }
  // A tab list as the platform expects one: arrows and Home/End move between the sections, and
  // Ctrl+1, 2, 3 jump straight to one from anywhere.
  tabs.forEach((t, i) => {
    t.addEventListener("click", () => switchTab(t.dataset.tab));
    t.addEventListener("keydown", (e) => {
      const step = { ArrowDown: 1, ArrowRight: 1, ArrowUp: -1, ArrowLeft: -1 }[e.key];
      const to = step ? (i + step + tabs.length) % tabs.length : e.key === "Home" ? 0 : e.key === "End" ? tabs.length - 1 : -1;
      if (to >= 0) { e.preventDefault(); switchTab(tabs[to].dataset.tab, true); }
    });
  });
  window.addEventListener("keydown", (e) => {
    if (e.ctrlKey && !e.shiftKey && !e.altKey && ["1", "2", "3"].includes(e.key)) {
      e.preventDefault();
      switchTab(tabs[Number(e.key) - 1].dataset.tab, true);
    }
  });
  switchTab("keys");

  // ---- what the app reports, and what this window has learned ----
  let models = [];          // providers, without the scripted demo: this app is for real work
  let state = null;
  let expanded = null;      // the provider whose editor is open
  const results = new Map(); // provider id -> { kind: "ok" | "bad" | "busy", text, spec }

  const GROUPS = [["free_tier", "list-free", "n-free"], ["paid", "list-paid", "n-paid"], ["local", "list-local", "n-local"]];
  const byId = (id) => models.find((m) => m.id === id);
  const hasKey = (m) => m.key === "stored" || m.key === "environment";
  const ready = (m) => (m.group === "local" ? m.running === true : hasKey(m));
  const specOf = (m, name, base) => ({ model: `${m.id}:${(name || m.model || "").trim()}`, base: m.edit_base ? ((base ?? m.base) || "").trim() || null : null });
  const sameSpec = (a, b) => a && b && a.model === b.model && a.base === b.base;

  async function refresh() {
    try { state = await invoke("state"); } catch (e) { showError(String(e)); return; }
    $("version").textContent = `v${state.version}`;
    if (state.error) showError(state.error);
    models = state.models.filter((m) => m.group !== "demo");
    // What the app remembers of earlier real checks: shown, but never counted as fresh — a
    // project opens only after an answer in this session.
    for (const m of models) {
      if (!m.check || (results.has(m.id) && results.get(m.id).fresh)) continue;
      const c = m.check;
      results.set(m.id, { kind: c.ok ? "ok" : "bad", fresh: false, spec: { model: c.model, base: c.base || null },
        text: `${c.ok ? "Connected" : "Not connected"} · ${c.model.slice(c.model.indexOf(":") + 1)} · checked ${ago(c.at)}${c.ok ? "" : `. ${c.text}`}` });
    }
    renderKeys();
    renderProjects();
    // The project open when the app was last closed comes back by itself, once.
    if (state.reopen) {
      go(`Opening ${state.reopen.name}…`, "open_project", { path: state.reopen.path, model: state.reopen.model, base: state.reopen.base, init: false });
    }
  }

  // =====================================================================================
  // API keys
  // =====================================================================================

  /** Quiet for the normal case, solid for ready, inverted only for a check that just failed. */
  function chipFor(m) {
    const r = results.get(m.id);
    // A pass only counts while the provider is still ready: a key removed from the terminal since
    // makes an old "connected" untrue.
    if (r && r.kind === "ok" && ready(m)) return ["ok", "connected"];
    if (r && r.kind === "bad" && (m.group === "local" ? m.running : hasKey(m))) return ["bad", "not connected"];
    if (m.group === "local") return m.running ? ["ok", "running"] : ["warn", "not running"];
    if (m.key === "environment") return ["ok", `from ${m.key_env}`];
    if (m.key === "stored") return ["ok", "key stored"];
    return ["", "no key"];
  }

  function noteFor(m) {
    if (m.group === "local" && !m.running) {
      return m.id === "ollama" ? "Not running. Install Ollama and start it, then come back to this window." : `Nothing is listening at ${m.base}. ${m.note}`;
    }
    return m.note;
  }

  function actionFor(m) {
    if (m.group === "local") {
      if (m.running) return h("button", { type: "button", class: "btn small", onclick: () => toggle(m) }, expanded === m.id ? "Close" : "Test");
      return m.get ? h("button", { type: "button", class: "btn small quiet", onclick: () => openLink(m.get) }, "Get it ↗") : h("span");
    }
    if (expanded === m.id) return h("button", { type: "button", class: "btn small", onclick: () => toggle(m) }, "Close");
    return hasKey(m)
      ? h("button", { type: "button", class: "btn small", onclick: () => toggle(m) }, "Manage")
      : h("button", { type: "button", class: "btn small", onclick: () => toggle(m) }, "Add key");
  }

  function toggle(m) {
    expanded = expanded === m.id ? null : m.id;
    renderKeys();
  }

  function row(m) {
    const [kind, label] = chipFor(m);
    const el = h("div", { class: "row" + (expanded === m.id ? " open" : ""), "data-provider": m.id },
      h("div", { class: "row-main" },
        h("div", { class: "row-id" }, h("b", {}, m.label), h("span", { class: "pid" }, m.id)),
        h("span", { class: `chip ${kind}` }, label),
        actionFor(m)),
      h("div", { class: "row-note" }, noteFor(m)));
    if (expanded === m.id) el.append(editor(m));
    return el;
  }

  function resultLine(m) {
    const r = results.get(m.id);
    return h("p", { class: "result" + (r ? " " + r.kind : ""), id: `result-${m.id}`, role: "status" }, r ? r.text : "");
  }

  function editor(m) {
    const box = h("div", { class: "row-edit" });
    const address = m.edit_base
      ? h("input", { id: `base-${m.id}`, value: m.base || "", placeholder: m.id === "custom" ? "https://your-endpoint/v1" : m.base, spellcheck: "false", autocomplete: "off",
          oninput: (e) => { m.base = e.target.value; } })
      : null;
    if (address) box.append(h("div", { class: "line" }, h("span", { class: "hint", style: "width:112px" }, "Server address"), address));

    if (m.group === "local") {
      box.append(h("div", { class: "line" },
        h("p", { class: "say" }, `Ask ${m.label} one fixed question with ${m.model}. Nothing from any project is sent.`),
        h("button", { type: "button", class: "btn small primary", onclick: () => test(m) }, "Test")));
    } else if (m.key === "environment") {
      box.append(h("div", { class: "line" },
        h("p", { class: "say" }, "The key comes from the environment variable ", h("code", {}, m.key_env), ", which always wins over a stored one. Unset it to manage a key here."),
        h("button", { type: "button", class: "btn small primary", onclick: () => test(m) }, "Test")));
    } else if (m.key === "stored") {
      box.append(
        h("div", { class: "line" },
          h("p", { class: "say" }, "A key is stored in Windows Credential Manager."),
          h("button", { type: "button", class: "btn small primary", onclick: () => test(m) }, "Test"),
          h("button", { type: "button", class: "btn small danger", onclick: () => removeKey(m) }, "Remove")),
        h("div", { class: "line" },
          h("input", { id: `key-${m.id}`, type: "password", placeholder: "Paste a new key to replace it", autocomplete: "off", spellcheck: "false" }),
          h("button", { type: "button", class: "btn small", onclick: () => saveKey(m) }, "Replace")));
    } else {
      box.append(
        h("div", { class: "line" },
          h("input", { id: `key-${m.id}`, type: "password", placeholder: `Paste your ${m.label} API key`, autocomplete: "off", spellcheck: "false" }),
          h("button", { type: "button", class: "btn small primary", onclick: () => saveKey(m) }, "Save and test")),
        h("p", { class: "hint" }, "Kept in Windows Credential Manager, never in a file, and never shown again. ",
          m.get ? h("button", { type: "button", class: "link", onclick: () => openLink(m.get) }, "Get a key ↗") : null));
    }
    box.append(resultLine(m));

    const input = box.querySelector("input[type=password]") || address;
    if (input) {
      input.addEventListener("keydown", (e) => {
        if (e.key === "Enter" && input.type === "password") { e.preventDefault(); saveKey(m); }
        if (e.key === "Escape") { expanded = null; renderKeys(); }
      });
      requestAnimationFrame(() => input.focus());
    }
    return box;
  }

  function setResult(m, r) {
    if (r) results.set(m.id, r); else results.delete(m.id);
    const el = $(`result-${m.id}`);
    if (el) { el.className = "result" + (r ? " " + r.kind : ""); el.textContent = r ? r.text : ""; }
    const chip = document.querySelector(`.row[data-provider="${m.id}"] .chip`);
    if (chip && (!r || r.kind !== "busy")) { const [kind, label] = chipFor(m); chip.className = `chip ${kind}`; chip.textContent = label; }
  }

  async function saveKey(m, anyway) {
    const input = $(`key-${m.id}`);
    const key = input ? input.value.trim() : "";
    if (!key) { setResult(m, { kind: "bad", text: "Paste a key first." }); return; }
    showError("");
    // A key with another provider's shape is asked about first: a slip of the row is the
    // commonest reason a fresh key "does not work".
    if (!anyway) {
      const other = await invoke("key_hint", { provider: m.id, key }).catch(() => null);
      if (other) { askWhere(m, other); return; }
    }
    setResult(m, { kind: "busy", text: "Storing the key…" });
    try {
      await invoke("save_key", { provider: m.id, key });
    } catch (e) {
      setResult(m, { kind: "bad", text: String(e) });
      return;
    }
    input.value = "";
    await refresh();
    // A stored key is not yet a working one: check it now, while the owner is looking.
    await test(byId(m.id));
  }

  /** "an Anthropic key", "a Groq key": the article goes by sound, and "LM" starts with one. */
  const an = (name) => (/^([AEIOU]|LM\b)/i.test(name) ? "an " : "a ") + name;

  function askWhere(m, other) {
    const el = $(`result-${m.id}`);
    if (!el) return;
    el.className = "result ask";
    el.replaceChildren(
      h("span", {}, `This looks like ${an(other.label)} key, not ${an(m.label)} one.`),
      h("span", { class: "ask-actions" },
        h("button", { type: "button", class: "btn small primary", onclick: () => moveKey(m, other) }, `Save under ${other.label}`),
        h("button", { type: "button", class: "btn small", onclick: () => saveKey(m, true) }, `Keep it under ${m.label}`)));
  }

  /** File the pasted key under the provider it belongs to, then test it there. */
  async function moveKey(m, other) {
    const input = $(`key-${m.id}`);
    const key = input ? input.value.trim() : "";
    if (input) input.value = "";
    setResult(m, null);
    try {
      await invoke("save_key", { provider: other.provider, key });
    } catch (e) { showError(String(e)); return; }
    expanded = other.provider;
    await refresh();
    const row = document.querySelector(`.row[data-provider="${other.provider}"]`);
    if (row) row.scrollIntoView({ block: "center", behavior: "smooth" });
    await test(byId(other.provider));
  }

  async function removeKey(m) {
    showError("");
    try {
      await invoke("remove_key", { provider: m.id });
      setResult(m, null);
      await refresh();
    } catch (e) { showError(String(e)); }
  }

  /** One fixed question to the model. "Connected" is only ever shown from a real answer. */
  async function test(m, spec) {
    if (!m) return false;
    spec = spec || specOf(m);
    setResult(m, { kind: "busy", text: "Checking: one fixed question, nothing from any project…" });
    try {
      const r = await invoke("test_model", spec);
      setResult(m, { kind: "ok", fresh: true, text: `Connected · ${r.model.slice(r.model.indexOf(":") + 1)} · answered in ${r.millis} ms`, spec });
      renderProjectState();
      return true;
    } catch (e) {
      const why = String(e);
      setResult(m, { kind: "bad", fresh: true, text: `Not connected. ${why.charAt(0).toUpperCase()}${why.slice(1)}`, spec });
      renderProjectState();
      return false;
    }
  }

  function renderKeys() {
    for (const [group, list, count] of GROUPS) {
      const rows = models.filter((m) => m.group === group);
      $(list).replaceChildren(...rows.map(row));
      $(count).textContent = `${rows.filter(ready).length} of ${rows.length} ready`;
    }
    const n = models.filter(ready).length;
    $("count-keys").textContent = n ? String(n) : "";
  }

  // =====================================================================================
  // Projects
  // =====================================================================================

  // Only a ready model can be chosen: with none ready, the select's fallback option must not count.
  const chosen = () => { const m = byId($("open-provider").value); return m && ready(m) ? m : null; };

  function renderProjects() {
    const select = $("open-provider");
    const keep = select.value;
    const want = [keep, state.default_model].find((id) => byId(id) && ready(byId(id))) || (models.find(ready) || {}).id;
    select.replaceChildren(
      ...[["free_tier", "Cloud · free tier"], ["paid", "Cloud · paid"], ["local", "On this computer"]].map(([g, label]) =>
        h("optgroup", { label },
          models.filter((m) => m.group === g).map((m) =>
            h("option", { value: m.id, disabled: !ready(m), selected: m.id === want },
              m.label + (ready(m) ? "" : m.group === "local" ? " — not running" : " — no key"))))));
    showChosen();

    const list = $("recent");
    list.replaceChildren(...state.recent.map((r) =>
      h("li", {},
        h("div", {},
          h("div", { class: "rec-name" }, r.name, r.exists ? null : h("span", { class: "gone" }, "folder not found")),
          h("div", { class: "rec-path" }, r.path),
          h("div", { class: "rec-model" }, r.model_label)),
        h("div", { class: "rec-actions" },
          h("button", { type: "button", class: "btn small", disabled: !r.exists, title: r.exists ? `Open ${r.path}` : `${r.path} is not there any more`,
            onclick: () => go(`Opening ${r.name}…`, "open_project", { path: r.path, model: r.model, base: r.base, init: false }) }, "Open"),
          h("button", { type: "button", class: "btn small quiet", title: "Remove from this list", "aria-label": `Remove ${r.name} from this list`,
            onclick: async () => { await invoke("forget", { path: r.path }); refresh(); } }, "✕")))));
    const n = list.children.length;
    $("recent-empty").hidden = n > 0;
    $("count-projects").textContent = n ? String(n) : "";
  }

  function showChosen() {
    const m = chosen();
    $("open-model-field").hidden = !m;
    $("open-base-field").hidden = !m || !m.edit_base;
    if (m) {
      $("open-model").value = m.model;
      $("open-model").placeholder = m.model || "model name";
      $("open-base").value = m.base || "";
      $("open-base").placeholder = m.id === "custom" ? "https://your-endpoint/v1" : m.base;
    }
    offerModels(m);
    renderProjectState();
  }

  function renderProjectState() {
    const m = chosen();
    const line = $("open-state");
    const pick = $("open-pick");
    if (!m) {
      line.className = "ready-line warn";
      line.replaceChildren("No model is ready yet. ", h("button", { type: "button", class: "link", onclick: () => switchTab("keys") }, "Add an API key"), " first.");
      pick.disabled = true;
      return;
    }
    if (m.edit_base && !$("open-base").value.trim()) {
      line.className = "ready-line warn";
      line.textContent = "Give the server address first.";
      pick.disabled = true;
      return;
    }
    const r = results.get(m.id);
    const spec = specOf(m, $("open-model").value, $("open-base").value);
    pick.disabled = false;
    if (r && sameSpec(r.spec, spec) && r.kind === "ok") { line.className = "ready-line ok"; line.textContent = r.text; }
    else if (r && sameSpec(r.spec, spec) && r.kind === "bad") { line.className = "ready-line warn"; line.textContent = r.text; }
    else { line.className = "ready-line"; line.textContent = `${m.label} · ${spec.model.slice(m.id.length + 1)} — tested when you open a folder`; }
    if (r && r.kind === "ok" && !r.fresh && sameSpec(r.spec, spec)) line.textContent += " — checked again when you open a folder";
  }

  /** "just now", "5 min ago", "2 h ago", "3 d ago". */
  function ago(at) {
    const s = Math.max(0, Math.floor(Date.now() / 1000) - at);
    if (s < 60) return "just now";
    if (s < 3600) return `${Math.floor(s / 60)} min ago`;
    if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
    return `${Math.floor(s / 86400)} d ago`;
  }

  // ---- the models a provider really offers, for the model field ----
  const lists = new Map(); // provider id + address -> Promise<string[] | {error}>
  async function offerModels(m) {
    const note = $("open-models-note");
    const list = $("open-models");
    list.replaceChildren();
    note.textContent = "";
    if (!m) return;
    const base = m.edit_base ? ($("open-base").value.trim() || null) : null;
    const key = `${m.id}|${base || ""}`;
    if (!lists.has(key)) {
      lists.set(key, invoke("list_models", { model: `${m.id}:${m.model}`, base }).catch((e) => ({ error: String(e) })));
    }
    note.textContent = `Asking ${m.label} which models this key can use…`;
    const got = await lists.get(key);
    if ((chosen() || {}).id !== m.id) return; // the owner picked another provider meanwhile
    if (Array.isArray(got)) {
      list.replaceChildren(...got.map((name) => h("option", { value: name })));
      note.textContent = got.length ? `${got.length} model${got.length === 1 ? "" : "s"} from ${m.label} — start typing to pick one` : "";
    } else {
      lists.delete(key); // try again next time
      note.textContent = "";
    }
  }

  $("open-provider").addEventListener("change", showChosen);
  $("open-model").addEventListener("input", renderProjectState);
  $("open-base").addEventListener("input", renderProjectState);

  $("open-pick").addEventListener("click", async () => {
    const m = chosen();
    if (!m) return;
    showError("");
    const spec = specOf(m, $("open-model").value, $("open-base").value);
    // Open only with a model that answers: a failed check says why, here, before any project opens.
    const r = results.get(m.id);
    if (!(r && r.kind === "ok" && r.fresh && sameSpec(r.spec, spec))) {
      $("open-pick").disabled = true;
      const ok = await test(m, spec);
      $("open-pick").disabled = false;
      if (!ok) { showError(`${m.label} did not answer, so no project was opened.\n${results.get(m.id).text}`); return; }
    }
    const path = await invoke("pick_folder").catch((e) => { showError(String(e)); return null; });
    if (!path) return;
    go("Starting CIPHER…", "open_project", { path, model: spec.model, base: spec.base, init: $("open-init").checked });
  });

  // =====================================================================================
  // Connected apps
  // =====================================================================================

  let presets = [];

  function showPreset() {
    const p = presets.find((x) => x.id === $("app-preset").value);
    $("app-desc").textContent = p ? `${p.description} Needs ${p.requires}.` : "";
    $("app-params").replaceChildren(...(p ? p.params : []).map((q) =>
      h("label", { class: "field" }, h("span", {}, q.label + (q.secret ? " (kept in Credential Manager)" : "")),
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
    list.replaceChildren(...st.servers.map((s) =>
      h("div", { class: "row" },
        h("div", { class: "row-main" },
          h("div", { class: "row-id" }, h("b", {}, s.label), h("span", { class: "pid" }, s.remote ? "remote" : "on this PC")),
          h("span", { class: "chip " + (s.enabled ? "ok" : "") }, s.enabled ? "on" : "off"),
          h("div", { class: "rec-actions" },
            h("button", { type: "button", class: "btn small", onclick: async () => {
              try { await invoke("connection_toggle", { name: s.name, enabled: !s.enabled }); } catch (err) { showError(String(err)); }
              refreshApps();
            } }, s.enabled ? "Turn off" : "Turn on"),
            h("button", { type: "button", class: "btn small quiet", title: "Remove this app", onclick: async () => {
              try { await invoke("connection_remove", { name: s.name }); } catch (err) { showError(String(err)); }
              refreshApps();
            } }, "Remove"))),
        h("div", { class: "row-note" }, s.description || s.how || ""))));
    if (!st.servers.length) list.append(h("p", { class: "empty" }, "No apps yet. Add one below."));
    $("count-apps").textContent = st.servers.length ? String(st.servers.length) : "";
  }

  $("app-preset").addEventListener("change", showPreset);
  $("app-add").addEventListener("click", async () => {
    const values = {};
    $("app-params").querySelectorAll("input").forEach((i) => { values[i.dataset.key] = i.value; });
    showError("");
    try { await invoke("connection_add", { preset: $("app-preset").value, values }); } catch (e) { showError(String(e)); return; }
    refreshApps();
  });
  $("app-import").addEventListener("click", async () => {
    showError("");
    try {
      const notes = await invoke("connection_import", { json: $("app-json").value });
      $("app-json").value = "";
      if (notes.length) showError(notes.join("\n"));
    } catch (e) { showError(String(e)); return; }
    refreshApps();
  });

  function openLink(url) { invoke("open_link", { url }).catch(() => {}); }

  // Coming back to the window (after starting Ollama, say) re-reads what is running — unless
  // an editor is open, where a re-render would drop what the owner was typing.
  window.addEventListener("focus", () => { if (!expanded) refresh(); });

  refresh();
  refreshApps();
})();
