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

  function chosenModel() {
    const picked = document.querySelector('input[name="model"]:checked');
    return picked ? picked.value : "ollama";
  }

  function render(st) {
    $("version").textContent = `v${st.version}`;
    $("demo-path").textContent = st.demo_path;
    if (st.error) showError(st.error);

    const box = $("models");
    box.querySelectorAll("label").forEach((l) => l.remove());
    for (const m of st.models) {
      box.append(h("label", { class: m.available ? null : "off", title: m.available ? null : m.note },
        h("input", { type: "radio", name: "model", value: m.id, checked: m.id === st.default_model, disabled: m.available ? null : true }),
        h("span", {}, m.label),
        h("span", { class: "note" + (m.ready ? " ok" : "") }, m.note)));
    }

    const list = $("recent");
    list.replaceChildren();
    for (const r of st.recent) {
      list.append(h("li", {},
        h("span", { class: "name" }, r.name),
        h("span", { class: "path", title: r.path }, r.path),
        h("span", { class: "model" }, r.model_label),
        r.exists
          ? h("button", { type: "button", class: "btn small primary", onclick: () => go(`Opening ${r.name}…`, "open_project", { path: r.path, model: r.model, init: false }) }, "Open")
          : h("span", { class: "missing" }, "folder not found"),
        h("button", { type: "button", class: "btn small", title: "Remove from this list", onclick: async () => { await invoke("forget", { path: r.path }); refresh(); } }, "✕")));
    }
    $("recent-box").hidden = st.recent.length === 0;

    if (st.reopen) go(`Opening ${st.reopen.name}…`, "open_project", { path: st.reopen.path, model: st.reopen.model, init: false });
  }

  async function refresh() {
    try { render(await invoke("state")); } catch (e) { showError(String(e)); }
  }

  $("demo").addEventListener("click", () => go("Setting up the demo project…", "open_demo"));
  $("open").addEventListener("click", async () => {
    showError("");
    const path = await invoke("pick_folder").catch((e) => { showError(String(e)); return null; });
    if (!path) return;
    go("Starting CIPHER…", "open_project", { path, model: chosenModel(), init: $("init").checked });
  });

  refresh();
})();
