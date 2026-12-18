// CIPHER desktop shell: API keys, Projects, Connected apps. It talks to the app over Tauri's
// IPC; the console a project opens in is served by the engine on 127.0.0.1 and has no IPC.
"use strict";
(() => {
  const { invoke } = window.__TAURI__.core;
  const $ = (id) => document.getElementById(id);
  // Where keys are kept on this machine: Windows Credential Manager, or the Keychain on a Mac.
  const STORE = /Mac/.test(navigator.userAgent) ? "the macOS Keychain" : "Windows Credential Manager";
  document.querySelectorAll(".store").forEach((el) => { el.textContent = STORE; });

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
    // Connected apps start before a project opens, and some take most of a minute.
    const slow = label.startsWith("Starting") ? setTimeout(() => busy(`${label}\nStill starting your connected apps. Blender and similar apps can take up to a minute.`), 10000) : null;
    try {
      await invoke(command, args);
    } catch (e) {
      busy("");
      showError(String(e));
    } finally { if (slow) clearTimeout(slow); }
  }

  // ---- tabs ----
  // ---- sections ----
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
    if (name === "home") renderHome();
  }
  tabs.forEach((t, i) => {
    t.addEventListener("click", () => switchTab(t.dataset.tab));
    t.addEventListener("keydown", (e) => {
      const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
      if (step) { e.preventDefault(); switchTab(tabs[(i + step + tabs.length) % tabs.length].dataset.tab, true); }
    });
  });
  window.addEventListener("keydown", (e) => {
    if (e.ctrlKey && !e.shiftKey && !e.altKey && ["1", "2", "3"].includes(e.key)) {
      e.preventDefault();
      switchTab(tabs[Number(e.key) - 1].dataset.tab, true);
    }
  });

  // ---- what the app reports, and what this window has learned ----
  let models = [];          // providers, without the scripted demo: this app is for real work
  let state = null;
  let expanded = null;      // the provider whose editor is open
  const results = new Map(); // provider id -> { kind: "ok" | "bad" | "busy", text, spec, fresh }
  let active = null;        // the provider Home uses
  let changing = false;     // the owner pressed Change

  const GROUPS = [["free_tier", "list-free", "n-free"], ["paid", "list-paid", "n-paid"], ["local", "list-local", "n-local"]];
  const byId = (id) => models.find((m) => m.id === id);
  const hasKey = (m) => m.key === "stored" || m.key === "environment";
  const ready = (m) => (m.group === "local" ? m.running === true : hasKey(m));
  const specOf = (m, name, base) => ({ model: `${m.id}:${(name || m.model || "").trim()}`, base: m.edit_base ? ((base ?? m.base) || "").trim() || null : null });
  const sameSpec = (a, b) => a && b && a.model === b.model && a.base === b.base;
  const renderProjectState = () => renderHome();

  async function refresh() {
    try { state = await invoke("state"); } catch (e) { showError(String(e)); return; }
    $("version").textContent = `v${state.version}`;
    if (state.error) showError(state.error);
    models = state.models.filter((m) => m.group !== "demo");
    for (const m of models) {
      if (!m.check || (results.has(m.id) && results.get(m.id).fresh)) continue;
      const c = m.check;
      results.set(m.id, { kind: c.ok ? "ok" : "bad", fresh: false, spec: { model: c.model, base: c.base || null },
        text: `${c.ok ? "Connected" : "Not connected"} · ${c.model.slice(c.model.indexOf(":") + 1)} · checked ${ago(c.at)}${c.ok ? "" : `. ${c.text}`}` });
    }
    renderKeys();
    renderProfiles();
    renderHome();
    if (state.reopen) {
      go(`Opening ${state.reopen.name}…`, "open_project", { path: state.reopen.path, model: state.reopen.model, base: state.reopen.base, init: false });
    }
  }

  // =====================================================================================
  // Home: find a model by itself, or take any pasted key; then a folder.
  // =====================================================================================

  /** The model to use without asking: the one used last if it is still ready, else one that
   *  answered before, else anything ready (a stored key, Ollama running). */
  function pickActive() {
    const last = byId(state.default_model);
    if (last && ready(last)) return last;
    const answered = models.find((m) => ready(m) && results.get(m.id)?.kind === "ok");
    return answered || models.find(ready) || null;
  }

  function renderHome() {
    if (!state) return;
    if (!active || !ready(active)) active = pickActive();
    const connect = changing || !active;
    $("connect").hidden = !connect;
    $("ready").hidden = connect;
    renderRecent();
    if (connect) {
      const local = models.find((m) => m.group === "local" && m.running);
      const aside = $("aside");
      aside.replaceChildren();
      if (changing && active) {
        aside.append("Or use one that is ready: ");
        models.filter(ready).forEach((m, i) => {
          if (i) aside.append(" · ");
          aside.append(h("button", { type: "button", class: "link", onclick: () => { active = m; changing = false; renderHome(); autoTest(); } }, m.label));
        });
        aside.append(" · ", h("button", { type: "button", class: "link", onclick: () => { changing = false; renderHome(); } }, "Cancel"));
      } else if (local) {
        aside.append(`${local.label} is running on this computer. `, h("button", { type: "button", class: "link", onclick: () => { active = local; renderHome(); autoTest(); } }, `Use ${local.label}`));
      } else {
        aside.append("No key yet? ", h("button", { type: "button", class: "link", onclick: () => openLink("https://aistudio.google.com/apikey") }, "Get a free Gemini key"), " in a minute.");
      }
      if (!$("paste-key").value) setTimeout(() => $("paste-key").focus(), 0);
      return;
    }
    $("model-label").textContent = active.label;
    const r = results.get(active.id);
    const current = (r && r.spec && r.spec.model.startsWith(active.id + ":")) ? r.spec.model.slice(active.id.length + 1) : active.model;
    fillModels(active, current);
    const dot = $("model-dot"), st = $("model-state");
    if (r && r.kind === "busy") { dot.className = "pulse busy"; st.className = "model-state"; st.textContent = "checking…"; $("ready-title").textContent = "Checking your model"; }
    else if (r && r.kind === "ok") { dot.className = "pulse ok"; st.className = "model-state"; st.textContent = r.fresh ? (r.text.match(/\d+ ms/) || ["ready"])[0] : "ready"; $("ready-title").textContent = "Ready to work"; }
    else if (r && r.kind === "bad") { dot.className = "pulse"; st.className = "model-state bad"; st.textContent = "not answering"; $("ready-title").textContent = "Your model did not answer"; }
    else { dot.className = "pulse"; st.className = "model-state"; st.textContent = ""; $("ready-title").textContent = "Ready to work"; }
    $("model-state").title = r ? r.text : "";
  }

  // The model menu offers what the provider says this key can use.
  const lists = new Map();
  async function fillModels(m, current) {
    const sel = $("model-name");
    if (sel.dataset.for !== m.id) {
      sel.dataset.for = m.id;
      sel.replaceChildren(h("option", { value: current, selected: true }, current));
    }
    if (!lists.has(m.id)) lists.set(m.id, invoke("list_models", { model: `${m.id}:${m.model}`, base: m.edit_base ? m.base : null }).catch(() => []));
    const names = await lists.get(m.id);
    if (sel.dataset.for !== m.id || !Array.isArray(names) || !names.length) return;
    const all = names.includes(current) ? names : [current, ...names];
    if (sel.options.length === all.length) return;
    sel.replaceChildren(...all.map((n) => h("option", { value: n, selected: n === current }, n)));
  }
  $("model-name").addEventListener("change", () => { if (active) { active.model = $("model-name").value; autoTest(); } });

  /** Ask the active model one fixed question, quietly, so Home can say it is ready. */
  async function autoTest() {
    if (!active) return false;
    const spec = specOf(active, $("model-name").value || active.model);
    results.set(active.id, { kind: "busy", text: "", spec });
    renderHome();
    let ok = await test(active, spec);
    // A retired model whose successor the provider names: switch to it and check again.
    const next = !ok && /use models\/([\w.-]+)/i.exec(results.get(active.id)?.text || "");
    if (next) {
      const to = next[1].replace(/\.$/, "");
      active.model = to;
      const sel = $("model-name");
      if (![...sel.options].some((o) => o.value === to)) sel.append(h("option", { value: to }, to));
      sel.value = to;
      ok = await test(active, specOf(active, to));
    }
    renderHome();
    return ok;
  }

  $("model-change").addEventListener("click", () => { changing = true; renderHome(); });

  $("paste").addEventListener("submit", (e) => { e.preventDefault(); connect(); });
  async function connect(provider) {
    const key = $("paste-key").value.trim();
    const status = $("paste-status");
    if (!key) { status.className = "status"; status.textContent = "Paste a key first."; return; }
    showError("");
    $("choose").hidden = true;
    $("paste-go").disabled = true;
    status.className = "status busy";
    status.textContent = provider ? `Trying ${byId(provider)?.label || provider}…` : "Recognising the key, finding a model, checking it answers…";
    let r;
    try { r = await invoke("auto_connect", { key, provider: provider || null }); }
    catch (e) {
      $("paste-go").disabled = false;
      status.className = "status bad";
      status.textContent = `Not connected.\n${String(e)}`;
      return;
    }
    $("paste-go").disabled = false;
    if (r.ask) {
      status.className = "status"; status.textContent = "";
      $("choose-list").replaceChildren(...r.ask.map((p) => h("button", { type: "button", class: "chip-btn", onclick: () => connect(p.provider) }, p.label)));
      $("choose").hidden = false;
      return;
    }
    $("paste-key").value = "";
    status.className = "status"; status.textContent = "";
    lists.set(r.provider, Promise.resolve(r.models || []));
    changing = false;
    await refresh();
    active = byId(r.provider);
    if (active) active.model = r.model;
    results.set(r.provider, { kind: "ok", fresh: true, text: `Connected · ${r.model} · answered in ${r.millis} ms`, spec: { model: r.spec, base: null } });
    renderKeys();
    renderHome();
    offerUpgrades(r);
  }

  /** After a key connects on the fast default, name the stronger models it can use, one click each. */
  function offerUpgrades(r) {
    const box = $("upgrades");
    if (!box) return;
    const names = r.upgrades || [];
    box.hidden = !names.length;
    if (!names.length) return;
    box.replaceChildren(`Using ${r.model}, a fast, light model. Your key can also use: `,
      ...names.flatMap((n, i) => [i ? " · " : "", h("button", { type: "button", class: "link", "data-upgrade": n, onclick: () => {
        const sel = $("model-name");
        if (![...sel.options].some((o) => o.value === n)) sel.append(h("option", { value: n }, n));
        sel.value = n; box.hidden = true;
        if (active) { active.model = n; autoTest(); }
      } }, n)]));
  }

  $("open-folder").addEventListener("click", async () => {
    if (!active) return;
    showError("");
    const spec = specOf(active, $("model-name").value || active.model);
    const r = results.get(active.id);
    if (!(r && r.kind === "ok" && r.fresh && sameSpec(r.spec, spec))) {
      if (!(await autoTest())) { showError(`${active.label} did not answer, so no project was opened.\n${results.get(active.id).text}`); return; }
    }
    const path = await invoke("pick_folder").catch((e) => { showError(String(e)); return null; });
    if (!path) return;
    go("Starting CIPHER…", "open_project", { path, model: spec.model, base: spec.base, init: true });
  });

  function renderRecent() {
    const list = $("recent");
    const items = (state.recent || []).filter((r) => r.model !== "demo");
    $("recent-wrap").hidden = !items.length;
    list.replaceChildren(...items.map((r) => {
      const li = h("li", { class: r.exists ? "" : "gone", title: r.exists ? `Open ${r.path}` : `${r.path} is not there any more` },
        h("span", { class: "rec-ico", "aria-hidden": "true" }, (r.name || "?").slice(0, 1).toUpperCase()),
        h("span", { class: "rec-text" }, h("span", { class: "rec-name" }, r.name), h("span", { class: "rec-path" }, `${r.path} · ${r.model_label}`)),
        h("button", { type: "button", class: "btn quiet small rec-forget", "aria-label": `Remove ${r.name} from this list`,
          onclick: async (e) => { e.stopPropagation(); await invoke("forget", { path: r.path }); refresh(); } }, "✕"));
      if (r.exists) li.addEventListener("click", () => go(`Opening ${r.name}…`, "open_project", { path: r.path, model: r.model, base: r.base, init: false }));
      return li;
    }));
    $("count-keys").textContent = models.filter(ready).length || "";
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
          h("p", { class: "say" }, `A key is stored in ${STORE}.`),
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
        h("p", { class: "hint" }, `Kept in ${STORE}, never in a file, and never shown again. `,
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

  // Named profiles deliberately expose only metadata returned by the desktop shell. The key
  // input is cleared after every attempt, including failures, so it cannot linger in the DOM.
  function renderProfiles() {
    const select = $("profile-provider");
    const list = $("profile-list");
    if (!select || !list) return;
    const previous = select.value;
    const providers = models.filter((m) => m.group !== "local" && m.key_env);
    select.replaceChildren(...providers.map((m) => h("option", { value: m.id }, m.label)));
    if (providers.some((m) => m.id === previous)) select.value = previous;
    const profiles = state?.profiles || [];
    list.replaceChildren(...profiles.map((p) => {
      const m = byId(p.provider);
      return h("div", { class: "row profile-row" },
        h("div", { class: "row-main" },
          h("div", { class: "row-id" }, h("b", {}, p.name), h("span", { class: "pid" }, m?.label || p.provider)),
          h("span", { class: "chip " + (p.stored ? "ok" : "bad") }, p.stored ? (p.active ? "active" : "stored") : "missing"),
          h("div", { class: "rec-actions" },
            p.stored && !p.active ? h("button", { type: "button", class: "btn small", onclick: async () => {
              try { busy("Switching API profile…"); await invoke("profile_activate", { provider: p.provider, id: p.id }); await refresh(); }
              catch (e) { showError(String(e)); } finally { busy(""); }
            } }, "Use") : null,
            h("button", { type: "button", class: "btn small quiet", onclick: async () => {
              try { await invoke("profile_remove", { provider: p.provider, id: p.id }); await refresh(); }
              catch (e) { showError(String(e)); }
            } }, "Remove"))),
        h("div", { class: "row-note" }, p.stored ? (p.active ? "Selected for new and reopened projects." : "Stored securely; select Use to make it active.") : "Credential is missing from the OS store; remove this entry and add it again."));
    }));
    if (!profiles.length) list.append(h("p", { class: "empty" }, "No named profiles yet. Your existing provider key remains unchanged."));
  }

  $("profile-add").addEventListener("click", async () => {
    const provider = $("profile-provider").value;
    const name = $("profile-name").value.trim();
    const keyInput = $("profile-key");
    const key = keyInput.value.trim();
    if (!name || !key) { showError("Enter a profile name and API key first."); return; }
    showError("");
    busy("Testing the profile with a real model request…");
    try {
      await invoke("profile_add", { provider, name, key });
      $("profile-name").value = "";
      await refresh();
    } catch (e) { showError(String(e)); }
    finally { keyInput.value = ""; busy(""); }
  });

  /** "just now", "5 min ago", "2 h ago", "3 d ago". */
  function ago(at) {
    const s = Math.max(0, Math.floor(Date.now() / 1000) - at);
    if (s < 60) return "just now";
    if (s < 3600) return `${Math.floor(s / 60)} min ago`;
    if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
    return `${Math.floor(s / 86400)} d ago`;
  }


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

  // Start: find a model by itself and check it quietly, unless a project is about to reopen.
  refresh().then(() => { if (state && !state.reopen && active && results.get(active.id)?.fresh !== true) autoTest(); });
  refreshApps();
})();
