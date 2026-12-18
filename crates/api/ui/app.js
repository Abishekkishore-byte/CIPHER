// CIPHER console. Plain JavaScript, no build step, no dependencies, nothing fetched from
// anywhere but this machine's own engine.
//
// Everything that came from a model, a tool or a file is put on the page with textContent —
// never innerHTML — because on this page it is data, exactly as it is to the model. Secrets in
// files and diffs arrive already masked by the engine. The token lives in sessionStorage (this
// tab only) and is obtained by trading a one-time code from the link the engine prints.
"use strict";
(() => {
  const REF = /\b[A-Z][A-Z0-9_]*_\d{2,}\b/g;
  const KINDS = new Set(["CREDENTIAL", "PERSON", "ACCOUNT", "AADHAAR", "PHONE", "EMAIL", "ADDRESS",
    "LOCATION", "ORG", "AMOUNT", "DATE", "TIME", "DOCUMENT", "HEALTH"]);
  const TOKEN_KEY = "cipher.console.token";
  const HOSTED = new URLSearchParams(location.search).get("host") === "app";

  /** How much the agent may do before it asks. The engine enforces each one. */
  const MODES = [
    { id: "ask", label: "Ask first", icon: "shield", note: "Asks before every edit, command and app action." },
    { id: "auto_edits", label: "Auto-accept edits", icon: "zap", note: "Edits files in this project without asking. Still asks before commands and apps." },
    { id: "plan", label: "Plan mode", icon: "tasks", note: "Reads only, then replies with a plan. Nothing is changed." },
  ];
  const PAGES = ["history", "memory", "agents", "agent-edit", "workflows", "workflow-edit", "workflow-run", "apps", "protection", "audit", "playground", "settings"];
  const PANELS = [["changes", "Changes", "diff"], ["files", "Files", "folder"], ["terminal", "Terminal", "terminal"], ["preview", "Preview", "eye"], ["values", "Values", "key"], ["audit", "Audit", "receipt"]];
  // A conversation has no project tools to show: its panel is what shapes it, and its privacy.
  const CHAT_PANELS = [["context", "Context", "sliders"], ["values", "Values", "key"], ["audit", "Audit", "receipt"]];

  const S = {
    token: read(TOKEN_KEY), project: null, sessions: [], titles: new Map(), view: "chat", current: null,
    data: null, live: null, known: new Set(), revoked: new Set(), revealed: new Map(), open: new Set(), filters: new Set(),
    trails: null, trail: null, crew: false, power: (() => { const v = local("cipher.power"); return v === "true" ? true : v === "false" ? false : null; })(), models: null, apps: null, changes: null, index: null,
    files: { entries: new Map(), expanded: new Set([""]), selected: null, content: null, editing: null },
    playground: { text: "Send ₹25,000 to Ravi's account ending 8832.", purpose: "", stage: "execute", result: null },
    diffOpen: new Set(),
    mode: MODES.some((m) => m.id === local("cipher.mode")) ? local("cipher.mode") : "ask",
    panel: PANELS.some(([id]) => id === local("cipher.panel")) ? local("cipher.panel") : null,
    sideHidden: local("cipher.side") === "hidden",
    valueRef: null, planned: null, queue: [], attach: [], imagesOk: new Set(), editing: null, chatDraft: { instructions: "", context: "" }, search: "", space: localStorage.getItem("cipher.space") === "chat" ? "chat" : "lab", ui: null, choose: null, goals: new Map(),
  };

  // ---- small helpers ------------------------------------------------------------------
  function read(key) { try { return sessionStorage.getItem(key); } catch { return null; } }
  function write(key, value) { try { value == null ? sessionStorage.removeItem(key) : sessionStorage.setItem(key, value); } catch { /* private */ } }
  function local(key, value) {
    try { if (value === undefined) return localStorage.getItem(key); localStorage.setItem(key, value); } catch { return null; }
    return null;
  }
  const $ = (id) => document.getElementById(id);

  /** Build an element. Strings become text nodes: nothing here ever parses HTML. */
  function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v == null || v === false) continue;
      if (k === "class") el.className = v;
      else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
      else if (k === "value") el.value = v;
      else if (k === "checked") el.checked = !!v;
      else el.setAttribute(k, v === true ? "" : String(v));
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid == null || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }
  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }

  // Icons, drawn from fixed shapes in this file.
  const SHAPES = {
    spark: [["path", { d: "M12 3.5l1.9 5.1L19 10.5l-5.1 1.9L12 17.5l-1.9-5.1L5 10.5l5.1-1.9z" }], ["path", { d: "M19 3v4M17 5h4M5 17v3M3.5 18.5h3" }]],
    file: [["path", { d: "M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z" }], ["path", { d: "M14 3v5h5M9 13h6M9 17h4" }]],
    folder: [["path", { d: "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" }]],
    diff: [["circle", { cx: 6, cy: 6, r: 2.6 }], ["circle", { cx: 18, cy: 18, r: 2.6 }], ["path", { d: "M13 6h3a2 2 0 0 1 2 2v7.4M11 18H8a2 2 0 0 1-2-2V8.6" }]],
    plug: [["path", { d: "M9 2.5v5M15 2.5v5M6 7.5h12v3.5a6 6 0 0 1-12 0zM12 17v4.5" }]],
    shield: [["path", { d: "M12 3 5 6v5c0 4.4 3 8.3 7 10 4-1.7 7-5.6 7-10V6z" }], ["path", { d: "m9 12 2.2 2.2L15.5 10" }]],
    receipt: [["path", { d: "M5 3v18l2.3-1.5L9.7 21l2.3-1.5 2.3 1.5 2.4-1.5L19 21V3l-2.3 1.5L14.3 3 12 4.5 9.7 3 7.3 4.5z" }], ["path", { d: "M9 9h6M9 13h6" }]],
    flask: [["path", { d: "M9 3h6M10 3v6L4.5 18.5A2 2 0 0 0 6.3 21h11.4a2 2 0 0 0 1.8-2.5L14 9V3M7 15h10" }]],
    sliders: [["path", { d: "M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1" }], ["circle", { cx: 15, cy: 6, r: 2 }], ["circle", { cx: 9, cy: 12, r: 2 }], ["circle", { cx: 17, cy: 18, r: 2 }]],
    sun: [["circle", { cx: 12, cy: 12, r: 4 }], ["path", { d: "M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" }]],
    moon: [["path", { d: "M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z" }]],
    plus: [["path", { d: "M12 5v14M5 12h14" }]],
    up: [["path", { d: "M12 19V5M5.5 11.5 12 5l6.5 6.5" }]],
    stop: [["rect", { x: 7, y: 7, width: 10, height: 10, rx: 2 }]],
    terminal: [["rect", { x: 3, y: 4, width: 18, height: 16, rx: 2 }], ["path", { d: "m7 9 3 3-3 3M12 15h5" }]],
    at: [["circle", { cx: 12, cy: 12, r: 4 }], ["path", { d: "M16 12v1.5a2.5 2.5 0 0 0 5 0V12a9 9 0 1 0-3.5 7.1" }]],
    term: [["path", { d: "m4 17 6-6-6-6M12 19h8" }]],
    pencil: [["path", { d: "M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z" }]],
    search: [["circle", { cx: 11, cy: 11, r: 7 }], ["path", { d: "m20 20-3.5-3.5" }]],
    eye: [["path", { d: "M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z" }], ["circle", { cx: 12, cy: 12, r: 3 }]],
    lock: [["rect", { x: 5, y: 11, width: 14, height: 10, rx: 2 }], ["path", { d: "M8 11V7a4 4 0 0 1 8 0v4" }]],
    check: [["path", { d: "M5 12.5l4.5 4.5L19 7.5" }]],
    x: [["path", { d: "M6 6l12 12M18 6 6 18" }]],
    clip: [["path", { d: "m21 11-8.6 8.6a5.5 5.5 0 0 1-7.8-7.8l8.6-8.6a3.7 3.7 0 0 1 5.2 5.2l-8.6 8.6a1.8 1.8 0 0 1-2.6-2.6l7.9-7.9" }]],
    alert: [["path", { d: "M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0zM12 9v4M12 17h.01" }]],
    chev: [["path", { d: "m9 6 6 6-6 6" }]],
    chevLeft: [["path", { d: "m15 6-6 6 6 6" }]],
    chevDown: [["path", { d: "m6 9 6 6 6-6" }]],
    users: [["path", { d: "M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2M22 21v-2a4 4 0 0 0-3-3.9M16 3.1a4 4 0 0 1 0 7.8" }], ["circle", { cx: 9, cy: 7, r: 4 }]],
    cpu: [["rect", { x: 6, y: 6, width: 12, height: 12, rx: 2 }], ["path", { d: "M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4" }]],
    bug: [["path", { d: "M12 20c-3.3 0-6-2.7-6-6v-3a6 6 0 0 1 12 0v3c0 3.3-2.7 6-6 6zM12 20v-9M6 13H2M22 13h-4M6 17l-3 2M18 17l3 2M6 9 3 7M18 9l3-2" }]],
    book: [["path", { d: "M4 19.5A2.5 2.5 0 0 1 6.5 17H20V3H6.5A2.5 2.5 0 0 0 4 5.5zM20 17v4H6.5" }]],
    key: [["circle", { cx: 7.5, cy: 15.5, r: 4.5 }], ["path", { d: "M10.7 12.3 21 2M17 6l3 3M14 9l2 2" }]],
    refresh: [["path", { d: "M21 12a9 9 0 1 1-2.6-6.4L21 8M21 3v5h-5" }]],
    trash: [["path", { d: "M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14" }]],
    pin: [["path", { d: "M9 4h6l-1 6 3 3H7l3-3zM12 13v8" }]],
    chat: [["path", { d: "M4 5h16v11H9l-5 4z" }]],
    flow: [["rect", { x: 3, y: 3, width: 6, height: 6, rx: 1.5 }], ["rect", { x: 15, y: 15, width: 6, height: 6, rx: 1.5 }], ["path", { d: "M9 6h4a2 2 0 0 1 2 2v7" }]],
    chevUp: [["path", { d: "m6 15 6-6 6 6" }]],
    copy: [["rect", { x: 9, y: 9, width: 11, height: 11, rx: 2 }], ["path", { d: "M5 15V5a1 1 0 0 1 1-1h9" }]],
    redo: [["path", { d: "M20 12a8 8 0 1 1-2.3-5.6L20 9" }], ["path", { d: "M20 4v5h-5" }]],
    archive: [["rect", { x: 3, y: 4, width: 18, height: 5, rx: 1 }], ["path", { d: "M5 9v10h14V9M10 13h4" }]],
    edit: [["path", { d: "M4 20h4L19 9l-4-4L4 16z" }], ["path", { d: "m14 6 4 4" }]],
    download: [["path", { d: "M12 3v12M7 10l5 5 5-5M5 21h14" }]],
    globe: [["circle", { cx: 12, cy: 12, r: 9 }], ["path", { d: "M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18" }]],
    tasks: [["path", { d: "M10 6h10M10 12h10M10 18h10M4 6l1 1 2-2M4 12l1 1 2-2M4 18l1 1 2-2" }]],
    zap: [["path", { d: "M13 2.5 4.5 13.5H11l-1 8 8.5-11H12z" }]],
    sidebar: [["rect", { x: 3, y: 4, width: 18, height: 16, rx: 2.5 }], ["path", { d: "M9 4v16" }]],
    history: [["path", { d: "M3.5 12a8.5 8.5 0 1 0 2.6-6.1L3.5 8.5" }], ["path", { d: "M3.5 3.5v5h5M12 7.5V12l3 2" }]],
  };
  function icon(name, cls) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    if (cls) svg.setAttribute("class", cls);
    for (const [tag, attrs] of SHAPES[name] || []) {
      const el = document.createElementNS(ns, tag);
      for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
      svg.append(el);
    }
    return svg;
  }

  function toast(message, bad) {
    const t = h("div", { class: "toast" + (bad ? " bad" : ""), role: bad ? "alert" : "status" }, message);
    $("toasts").append(t);
    setTimeout(() => t.remove(), bad ? 7000 : 3200);
  }

  class ApiError extends Error { constructor(status, message) { super(message); this.status = status; } }
  async function api(method, path, body) {
    const options = { method, headers: { Authorization: `Bearer ${S.token}` } };
    if (body !== undefined) { options.headers["Content-Type"] = "application/json"; options.body = JSON.stringify(body); }
    let response;
    try { response = await fetch(path, options); } catch {
      throw new ApiError(0, HOSTED ? "the CIPHER engine is not answering. Try View, then Reload." : "the CIPHER engine is not answering. Is `cipher ui` still running?");
    }
    let data = null;
    try { data = await response.json(); } catch { /* empty */ }
    if (response.status === 401) { signOut("Your sign-in ended."); throw new ApiError(401, "signed out"); }
    if (!response.ok) throw new ApiError(response.status, (data && data.error) || response.statusText);
    return data;
  }
  async function attempt(fn) {
    try { return await fn(); } catch (e) { if (e.status !== 401) toast(e.message || String(e), true); return undefined; }
  }

  // ---- references ---------------------------------------------------------------------
  const kindOf = (ref) => ref.replace(/_\d+$/, "");
  const isRef = (token) => S.known.has(token) || KINDS.has(kindOf(token));
  function withRefs(text) {
    const frag = document.createDocumentFragment();
    const s = String(text ?? "");
    let last = 0;
    for (const m of s.matchAll(REF)) {
      if (!isRef(m[0])) continue;
      frag.append(s.slice(last, m.index), refChip(m[0]));
      last = m.index + m[0].length;
    }
    frag.append(s.slice(last));
    return frag;
  }
  function refChip(ref) {
    return h("button", { type: "button", class: "ref" + (S.revoked.has(ref) ? " revoked" : ""), title: `${ref}: the agent sees this reference, never the value`,
      onclick: (e) => { e.stopPropagation(); if (S.current && S.view === "chat") openValue(ref); } }, ref);
  }
  /** Masked segments from the engine: text, and the kind of each secret in place of its value. */
  function segments(list) {
    return (list || []).map((seg) => seg.secret != null
      ? h("span", { class: "lock", title: "A secret. The engine masked it before it reached this page." }, icon("lock"), seg.secret.toLowerCase())
      : seg.t);
  }
  /** A model's reply: fenced code, `inline code` and **bold**, built as elements, never parsed as HTML. */
  // Markdown as models write it, built as DOM nodes (never as HTML), so nothing a model says
  // can become markup. References stay chips everywhere, code blocks get a copy button, links
  // open in the browser, and LaTeX is shown as written (it is not typeset).
  const LIST_ITEM = /^(\s*)([-*+]|\d+[.)])\s+(.*)$/;
  function richText(text) {
    const frag = document.createDocumentFragment();
    const lines = String(text ?? "").replace(/\r\n/g, "\n").split("\n");
    const para = [];
    const flush = () => { if (para.length) { frag.append(h("p", {}, inline(para.join("\n")))); para.length = 0; } };
    let i = 0, m;
    while (i < lines.length) {
      const line = lines[i];
      if ((m = /^\s*```\s*([\w+#.-]*)\s*$/.exec(line))) {
        flush(); const body = []; i++;
        while (i < lines.length && !/^\s*```\s*$/.test(lines[i])) body.push(lines[i++]);
        i++; frag.append(codeBlock(body.join("\n"), m[1])); continue;
      }
      if (/^\s*\$\$\s*$/.test(line)) {
        flush(); const body = []; i++;
        while (i < lines.length && !/^\s*\$\$\s*$/.test(lines[i])) body.push(lines[i++]);
        i++; frag.append(h("div", { class: "math block", title: "LaTeX" }, body.join("\n"))); continue;
      }
      if ((m = /^(#{1,4})\s+(.*)$/.exec(line))) { flush(); frag.append(h("h" + Math.min(6, m[1].length + 2), { class: "md-h" }, inline(m[2]))); i++; continue; }
      if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(line)) { flush(); frag.append(h("hr")); i++; continue; }
      if (/^\s*>/.test(line)) {
        flush(); const body = [];
        while (i < lines.length && /^\s*>/.test(lines[i])) body.push(lines[i++].replace(/^\s*>\s?/, ""));
        frag.append(h("blockquote", {}, richText(body.join("\n")))); continue;
      }
      if (/^\s*\|.*\|\s*$/.test(line) && i + 1 < lines.length && /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(lines[i + 1])) {
        flush();
        const cells = (l) => l.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
        const head = cells(line); i += 2; const rows = [];
        while (i < lines.length && /^\s*\|.*\|\s*$/.test(lines[i])) rows.push(cells(lines[i++]));
        frag.append(h("div", { class: "md-table-wrap" }, h("table", { class: "md-table" },
          h("thead", {}, h("tr", {}, head.map((c) => h("th", {}, inline(c))))),
          h("tbody", {}, rows.map((r) => h("tr", {}, head.map((_, k) => h("td", {}, inline(r[k] || "")))))))));
        continue;
      }
      if ((m = LIST_ITEM.exec(line))) {
        flush();
        const ordered = /\d/.test(m[2]); const items = [];
        while (i < lines.length && (m = LIST_ITEM.exec(lines[i]))) {
          items.push(m[3]); i++;
          while (i < lines.length && /^\s{2,}\S/.test(lines[i]) && !LIST_ITEM.test(lines[i])) items[items.length - 1] += "\n" + lines[i++].trim();
        }
        frag.append(h(ordered ? "ol" : "ul", { class: "md-list" }, items.map((t) => h("li", {}, inline(t)))));
        continue;
      }
      if (!line.trim()) { flush(); i++; continue; }
      para.push(line); i++;
    }
    flush();
    return frag;
  }
  function codeBlock(body, lang) {
    return h("div", { class: "code-wrap" },
      h("div", { class: "code-head" }, h("span", {}, lang || "code"),
        h("button", { type: "button", class: "linkish small", onclick: () => navigator.clipboard && navigator.clipboard.writeText(body).then(() => toast("Copied")) }, "Copy")),
      h("pre", { class: "code" }, withRefs(body)));
  }
  function inline(s) {
    const frag = document.createDocumentFragment();
    let last = 0;
    const re = /`([^`\n]+)`|\*\*([^*\n]+)\*\*|(?<![\w*])\*(?!\s)([^*\n]+?)\*(?![\w*])|\[([^\]\n]+)\]\((https?:\/\/[^\s)]+)\)|\$(?![\s$])([^$\n]+?)(?<!\s)\$/g;
    for (const m of s.matchAll(re)) {
      frag.append(withRefs(s.slice(last, m.index)));
      if (m[1] != null) frag.append(h("code", {}, withRefs(m[1])));
      else if (m[2] != null) frag.append(h("b", {}, withRefs(m[2])));
      else if (m[3] != null) frag.append(h("i", {}, withRefs(m[3])));
      else if (m[4] != null) frag.append(h("a", { href: m[5], target: HOSTED ? "_self" : "_blank", rel: "noopener noreferrer", title: m[5] }, withRefs(m[4])));
      else frag.append(h("span", { class: "math", title: "LaTeX" }, m[6]));
      last = m.index + m[0].length;
    }
    frag.append(withRefs(s.slice(last)));
    return frag;
  }

  // ---- audit events in words ----------------------------------------------------------
  const tag = (kind) => typeof kind === "string" ? kind.toUpperCase() : (kind && kind.other ? String(kind.other).toUpperCase() : "?");
  function denialText(d) {
    if (!d) return "";
    const map = { no_grant: "no grant was issued for it here", expired: "the grant had expired", exhausted: "the grant was spent",
      unknown_reference: "no such reference", no_passport: "it carries no rights passport", revoked: "its rights were revoked" };
    if (d.denial === "wrong_operation") return `the grant does not cover ${d.attempted}`;
    if (d.denial === "right_not_granted") return `no one holds the ${d.right} right`;
    if (d.denial === "target_not_covered") return `${d.target} does not hold the ${d.right} right`;
    if (d.denial === "purpose_not_covered") return `not authorised for ${d.purpose}`;
    return map[d.denial] || d.denial;
  }
  function violationText(v) {
    if (!v) return "";
    if (v.violation === "forbidden") return `${v.action} is forbidden`;
    if (v.violation === "outside_intent") return `${v.action} is not part of the intent`;
    if (v.violation === "unbound_reference") return `${v.reference} is not part of the request`;
    if (v.violation === "pinned_argument") return `${v.argument} must be ${v.expected}`;
    return v.violation;
  }
  function summarize(e) {
    switch (e.event) {
      case "context_detected": return `detected ${e.reference} (${tag(e.kind)}, ${e.sensitivity})`;
      case "vault_stored": return `stored ${e.reference} (${tag(e.kind)}) in the vault`;
      case "classified": return `${e.reference} → ${e.target}: ${e.action}`;
      case "minimized": return `dropped ${e.reference}: the task did not need it`;
      case "exposure_denied": return `refused to expose to ${e.target}: ${e.reason}`;
      case "capability_issued": return `granted ${e.target} use of ${e.reference} for ${e.purpose}`;
      case "capability_redeemed": return `spent a grant on ${e.reference} to ${e.operation}`;
      case "capability_refused": return `refused ${e.target} the value of ${e.reference}: ${denialText(e.denial)}`;
      case "model_request": return `asked the ${e.target}: ${e.exposed} reference(s), ${e.raw_exposed} raw value(s)`;
      case "model_response": return `the model asked for ${e.tool_calls} tool call(s)`;
      case "tool_request": return `${e.tool}.${e.operation} (${e.risk})`;
      case "tool_denied": return `denied ${e.tool}: ${e.reason}`;
      case "tool_completed": return `${e.tool} ${e.ok ? "succeeded" : "failed"}`;
      case "rehydrated": return `resolved ${e.reference} for ${e.target}`;
      case "output_redacted": return `redacted ${e.count} element(s) for ${e.target}`;
      case "injection_blocked": return `${e.signals} instruction-shaped signal(s) in ${e.source}`;
      case "attached": return e.kind === "image" ? `picture ${e.name} sent to ${e.target} as it is` : `attached ${e.name}, protected before ${e.target} saw it`;
      case "flow_guarded": return `${e.tool} needed a person's answer: ${e.reason}`;
      case "erased": return `erased ${e.reference}: its value is forgotten`;
      case "confirmation_requested": return `asked the owner about ${e.tool} (${e.risk})`;
      case "confirmation_resolved": return `the owner ${e.allowed ? "allowed" : "declined"} ${e.tool}`;
      case "agent_step": return `step ${e.index + 1}`;
      case "delegated": return `planner assigned task ${e.task + 1} to the ${e.role}`;
      case "returned": return `${e.role} returned after ${e.steps} tool call(s): ${e.reason}`;
      case "agent_completed": return `finished after ${e.steps} step(s): ${e.reason}`;
      case "intent_locked": return `sealed the owner's intent (${e.purpose}, lock ${String(e.fingerprint).slice(0, 12)})`;
      case "intent_refused": return `held ${e.tool} to the owner's intent: ${violationText(e.violation)}`;
      case "passport_issued": return `issued a rights passport for ${e.reference}`;
      case "rights_exercised": return `${e.target} exercised ${e.right} over ${e.reference}`;
      case "rights_refused": return `refused ${e.target} rights over ${e.reference}: ${denialText(e.denial)}`;
      case "passport_revoked": return `revoked every right over ${e.reference} (${e.revoked} live passport(s))`;
      default: return e.event;
    }
  }
  function group(e) {
    const ev = e.event;
    if (["context_detected", "vault_stored", "minimized", "classified", "output_redacted"].includes(ev)) return "protect";
    if (["capability_issued", "capability_redeemed", "rehydrated", "passport_issued", "rights_exercised"].includes(ev)) return "grant";
    if (["capability_refused", "tool_denied", "exposure_denied", "intent_refused", "rights_refused", "passport_revoked"].includes(ev)) return "refuse";
    if (ev === "injection_blocked" || ev === "flow_guarded") return "warn";
    if (ev === "model_request" || ev === "model_response") return "model";
    if (ev === "tool_request" || ev === "tool_completed") return "tool";
    if (["confirmation_requested", "confirmation_resolved", "intent_locked"].includes(ev)) return "owner";
    return "agent";
  }
  const GROUPS = { protect: "protection", grant: "grants", refuse: "refusals", warn: "warnings", model: "model", tool: "tools", owner: "owner", agent: "agent" };
  const clock = (secs) => new Date(secs * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  function stampOf(id) {
    const api = /^api-(\d+)-/.exec(id);
    if (api) return Number(api[1]) * 1000;
    const cli = /^(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})(\d{2})$/.exec(id);
    if (cli) return Date.UTC(+cli[1], cli[2] - 1, +cli[3], +cli[4], +cli[5], +cli[6]);
    return null;
  }
  function ago(ms) {
    if (ms == null) return "";
    const s = Math.max(0, (Date.now() - ms) / 1000);
    if (s < 60) return "just now";
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return `${Math.floor(s / 86400)}d ago`;
  }
  function timeline(records, opts = {}) {
    const groups = [...new Set(records.map((r) => group(r.event)))];
    const list = h("ul", { class: "timeline" });
    const draw = () => {
      clear(list);
      const shown = records.filter((r) => S.filters.size === 0 || S.filters.has(group(r.event)));
      if (!shown.length) list.append(h("li", {}, h("span"), h("span"), h("span", { class: "muted" }, "Nothing recorded yet.")));
      for (const r of shown) list.append(h("li", { class: `g-${group(r.event)}` }, h("time", {}, clock(r.at)), h("span", { class: "dot" }), h("span", {}, withRefs(summarize(r.event)))));
    };
    const filters = opts.filters === false || groups.length < 2 ? null : h("div", { class: "filters", role: "group", "aria-label": "Filter events" },
      groups.map((g) => {
        const b = h("button", { type: "button", "aria-pressed": S.filters.has(g) ? "true" : "false", onclick: () => {
          S.filters.has(g) ? S.filters.delete(g) : S.filters.add(g);
          b.setAttribute("aria-pressed", S.filters.has(g) ? "true" : "false");
          draw();
        } }, GROUPS[g] || g);
        return b;
      }));
    draw();
    return h("div", { class: "stack" }, filters, list);
  }

  // ---- sign-in ------------------------------------------------------------------------
  function signOut(message) { S.token = null; write(TOKEN_KEY, null); renderSignedOut(message); }
  function renderSignedOut(message) {
    $("app").classList.add("bare");
    clear($("sidebar"));
    clear($("panel")).hidden = true;
    clear($("main")).append(h("div", { class: "signed-out" }, h("div", { class: "box" },
      h("div", { class: "box-head" }, icon("lock"), "Sign in to CIPHER"),
      h("div", { class: "box-body" },
        message ? h("div", { class: "notice warn" }, message) : null,
        HOSTED ? h("p", {}, "Choose View, then Reload in the CIPHER menu to sign in again.")
          : [h("p", {}, "This console has no password and keeps no token in the page. Open it with the link printed by the command that started it:"),
            h("pre", { class: "cmdline" }, "cipher ui        # or: cipher demo"),
            h("p", { class: "muted small" }, "Each link works once, in one tab, for ten minutes. Press Enter in that terminal for a fresh one.")]))));
  }
  async function signIn() {
    const m = /[#&]code=([0-9a-f]{16,64})/.exec(location.hash);
    if (!m) return;
    const next = /[#&]route=([\w/.-]+)/.exec(location.hash);
    history.replaceState(null, "", location.pathname + location.search + (next ? "#" + next[1] : ""));
    try {
      const r = await fetch("/ui/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code: m[1] }) });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(data.error || "the sign-in link was not accepted");
      S.token = data.token;
      write(TOKEN_KEY, S.token);
    } catch (e) {
      // A link opened twice in the same tab (a reload before the address was cleaned up) finds
      // its code spent. The sign-in this tab already holds is still good: keep it.
      if (S.token) return;
      S.token = null; write(TOKEN_KEY, null); throw e;
    }
  }

  // ---- data ---------------------------------------------------------------------------
  async function loadSessions() {
    const r = await api("GET", "/sessions");
    // A session that is working is locked, so it comes back without a title: keep the one we knew.
    S.sessions = (r.sessions || []).map((s) => {
      if (s.title) S.titles.set(s.id, s.title);
      return s.title ? s : { ...s, title: S.titles.get(s.id) || null };
    }).sort((a, b) => (stampOf(b.id) || 0) - (stampOf(a.id) || 0) || String(b.id).localeCompare(String(a.id)));
  }
  async function loadSession() {
    const id = S.current;
    const [messages, privacy, rights, audit] = await Promise.all([
      api("GET", `/sessions/${id}/messages`), api("GET", `/sessions/${id}/privacy`), api("GET", `/sessions/${id}/rights`), api("GET", `/sessions/${id}/audit`)]);
    if (S.current !== id) return;
    S.data = { messages: messages.messages || [], privacy, rights, audit: audit.records || [] };
    S.known = new Set([...Object.keys(privacy.traces || {}), ...Object.keys(rights.passports || {}), ...(rights.revoked || [])]);
    S.revoked = new Set(rights.revoked || []);
  }
  // A failed load leaves an empty result, not nothing: a view that loads on render must not retry forever.
  async function loadModels() { S.models = (await attempt(() => api("GET", "/models"))) || { current: S.project ? S.project.model : "", providers: [], switchable: false }; }
  async function loadApps() { S.apps = (await attempt(() => api("GET", "/apps"))) || { enabled: false }; }
  let changesLoading = null;
  function loadChanges() {
    if (!changesLoading) {
      changesLoading = (async () => {
        S.changes = (await attempt(() => api("GET", "/changes"))) || { git: false, files: [], error: "the engine could not read the changes" };
      })().finally(() => { changesLoading = null; });
    }
    return changesLoading;
  }
  async function loadIndex() { if (!S.index) { const r = await attempt(() => api("GET", "/files/index")); S.index = r ? r.files : []; } return S.index; }
  /** Files matching a query, best first: the name starting with it, then the name containing it,
   *  then anywhere in the path; shorter paths first within each. */
  function rankFiles(files, query) {
    const q = query.toLowerCase();
    const score = (f) => {
      const path = f.toLowerCase();
      const name = path.split(/[\\/]/).pop();
      return name.startsWith(q) ? 0 : name.includes(q) ? 1 : path.includes(q) ? 2 : 3;
    };
    return files.map((f) => [score(f), f]).filter(([s]) => s < 3).sort((a, b) => a[0] - b[0] || a[1].length - b[1].length || a[1].localeCompare(b[1])).map(([, f]) => f);
  }
  const isDemo = () => !!(S.project && /^demo/.test((S.models && S.models.current) || S.project.model));
  // A console started on the scripted stand-in (`cipher demo`) may switch back to it; one started
  // on a real model — always, from the app — is never offered it.
  // Fixed at the first look: switching away from the demo must not take the way back with it.
  const demoSession = () => {
    if (S.demoStarted === undefined && S.project) S.demoStarted = /^demo/.test(S.project.model || "");
    return !!S.demoStarted;
  };
  const totals = () => S.sessions.reduce((t, s) => {
    const p = s.privacy || {};
    for (const k of ["protected", "raw_values_exposed", "minimized", "refusals", "blocked", "injections_blocked", "rehydrations", "capabilities_issued"]) t[k] = (t[k] || 0) + (p[k] || 0);
    return t;
  }, {});
  const titleOf = (s) => (s && (s.name || s.title || S.titles.get(s.id))) || (S.space === "chat" ? "New chat" : "New session");
  const sessionKind = (id) => ((S.sessions.find((s) => s.id === id) || {}).kind) || "lab";
  /** Whether what is on screen is a conversation (Chat) or work in the project (Lab). */
  const chatMode = () => (S.current ? sessionKind(S.current) === "chat" : S.space === "chat");
  const panelsFor = () => (chatMode() ? CHAT_PANELS : PANELS);
  function switchSpace(space) {
    if (S.space === space) return;
    S.space = space; local("cipher.space", space);
    if (S.current && sessionKind(S.current) !== space) { S.current = null; S.data = null; S.live = null; S.choose = null; }
    S.editing = null;
    if (S.panel && !panelsFor().some(([p]) => p === S.panel)) S.panel = null;
    S.view = "chat";
    renderSidebar(); mark(); renderAll();
  }
  const currentInfo = () => S.sessions.find((s) => s.id === S.current) || { id: S.current };
  const projectName = () => (S.project && S.project.workspace.split(/[\\/]/).filter(Boolean).pop()) || "project";
  const modeOf = (id) => MODES.find((m) => m.id === id) || MODES[0];
  const running = () => !!(S.live && S.live.running);
  function modelName() {
    const m = (S.models && S.models.current) || (S.project && S.project.model) || "";
    return /^demo/.test(m) ? "demo model" : m;
  }
  const modelLocal = () => !!(S.models ? S.models.local : S.project && S.project.model_local);

  // ---- sessions and runs --------------------------------------------------------------
  function newSession() {
    S.current = null; S.data = null; S.live = null; S.choose = null; S.queue = []; S.planned = null; S.valueRef = null;
    S.view = "chat";
    $("app").classList.remove("side-open");
    mark();
    renderAll();
  }
  async function startChat(goal, attachments = []) {
    const chat = S.space === "chat";
    let s = await attempt(() => api("POST", "/sessions", { ...(chat ? { kind: "chat" } : {}), ...(S.nextAgent ? { agent: S.nextAgent } : {}) }));
    if (!s) return;
    S.nextAgent = null;
    if (chat && (S.chatDraft.instructions.trim() || S.chatDraft.context)) {
      s = (await attempt(() => api("POST", `/sessions/${s.id}/settings`, S.chatDraft))) || s;
      S.chatDraft = { instructions: "", context: "" };
    }
    S.titles.set(s.id, goal.slice(0, 80));
    S.sessions.unshift({ ...s, title: s.title || goal.slice(0, 80) });
    S.current = s.id; S.view = "chat"; S.live = null; S.open.clear(); S.valueRef = null;
    S.data = { messages: [], privacy: { traces: {} }, rights: {}, audit: [] };
    mark();
    renderAll();
    if (S.imagesOk.has("new")) { S.imagesOk.delete("new"); S.imagesOk.add(s.id); }
    runGoal(goal, attachments);
  }
  async function openSession(id) {
    if (S.current !== id) { S.queue = []; S.planned = null; S.valueRef = null; S.open.clear(); S.editing = null; }
    const kind = sessionKind(id);
    if (kind !== S.space) { S.space = kind; local("cipher.space", kind); if (S.panel && !CHAT_PANELS.concat(PANELS).some(([p]) => p === S.panel)) S.panel = null; renderSidebar(); }
    if (S.panel && !(kind === "chat" ? CHAT_PANELS : PANELS).some(([p]) => p === S.panel)) S.panel = null;
    S.current = id; S.view = "chat"; S.data = null; S.live = null; S.choose = null;
    $("app").classList.remove("side-open");
    mark();
    renderAll();
    const live = await attempt(() => api("GET", `/sessions/${id}/live?history=1`));
    if (S.current !== id) return;
    if (live && live.running) {
      // Mid-turn the session is locked: show the conversation as it stood when the turn began.
      S.data = { messages: live.history || [], privacy: { traces: {} }, rights: {}, audit: [] };
      delete live.history;
      // The turn's own message is not in that history yet; this tab remembers it if it sent it.
      S.live = { goal: S.goals.get(id) || null, started: Date.now(), ...live };
      refreshThread(true);
      return poll();
    }
    await attempt(loadSession);
    if (S.current !== id) return;
    refreshThread(true);
    if (S.panel === "values" || S.panel === "audit") renderPanel();
  }
  async function closeSession(s) {
    if (s.busy || (S.current === s.id && running())) return toast("This session is working. Stop it first (Esc).", true);
    const r = await attempt(() => api("DELETE", `/sessions/${s.id}`));
    if (r === undefined) return;
    S.sessions = S.sessions.filter((x) => x.id !== s.id);
    toast(S.project.sessions_saved ? "Session closed. It can be resumed from saved sessions." : "Session closed.");
    if (S.current === s.id) newSession(); else renderSessions();
  }
  function submitGoal(goal, attachments = []) {
    goal = String(goal || "").trim();
    if (!goal && !attachments.length) return;
    if (goal.startsWith("/") && !attachments.length) return slash(goal);
    if (!goal) goal = "Look at what I attached.";
    if (S.view !== "chat") { S.view = "chat"; mark(); renderAll(); }
    if (running()) { S.queue.push({ goal, attachments }); syncComposer(); return; }
    if (S.editing && S.current) { const at = S.editing.index; S.editing = null; return rewindAndRun(at, goal, attachments); }
    S.planned = null;
    if (!S.current) return startChat(goal, attachments);
    runGoal(goal, attachments);
  }
  /** Take the conversation back to just before the owner's message `index`, then send `goal`. */
  async function rewindAndRun(index, goal, attachments = []) {
    // Busy from the first moment: a message typed while the rewind is on its way is queued
    // behind this one, never sent into a conversation that is being cut back.
    S.live = { goal, running: true, steps: [], pending: null, result: null, mode: S.mode, started: Date.now() };
    if (S.data) S.data.messages = S.data.messages.slice(0, (() => { let n = -1; return S.data.messages.findIndex((m) => m.role === "user" && ++n === index); })());
    refreshThread(true);
    const r = await attempt(() => api("POST", `/sessions/${S.current}/rewind`, { before: index }));
    if (!r) { S.live = null; await attempt(loadSession); refreshThread(); return; }
    await attempt(loadSession);
    S.live = null;
    runGoal(goal, attachments);
  }
  async function runGoal(goal, attachments = []) {
    const id = S.current;
    const sending = await attachmentsToSend(attachments, id);
    // Declined: the message and its attachments go back to the composer, nothing is sent.
    if (!sending) { S.attach = attachments.concat(S.attach); if (S.ui) { S.ui.input.value = goal; autosize(S.ui.input); } renderTray(); syncComposer(); return; }
    const shownImages = attachments.filter((a) => a.type === "image").map((a) => ({ name: a.name, url: a.url }));
    const shownFiles = attachments.filter((a) => a.type === "text").map((a) => a.name);
    // Show the message at once; the engine confirms the run a moment later.
    S.live = { goal, files: shownFiles, images: shownImages, running: true, steps: [], pending: null, result: null, mode: S.mode, started: Date.now() };
    S.failed = null;
    S.goals.set(id, goal);
    refreshThread(true);
    const started = await attempt(() => api("POST", `/sessions/${id}/run`, { goal, interactive: true, crew: S.crew, mode: S.mode, ...sending, ...(S.power === null ? {} : { power: S.power }) }));
    if (!started) {
      // Keep what was attached, so a refused send (too large, a model without vision) can be fixed and retried.
      if (attachments.length) { S.attach = attachments.concat(S.attach); renderTray(); syncComposer(); }
      if (S.current === id) { S.live = null; refreshThread(); }
      return;
    }
    poll();
  }
  const elapsedText = () => S.live && S.live.started ? `${Math.max(0, Math.round((Date.now() - S.live.started) / 1000))}s` : "";
  async function poll() {
    const id = S.current;
    if (!S.live || !id) return;
    const v = await attempt(() => api("GET", `/sessions/${id}/live`));
    if (!v || S.current !== id || !S.live) return;
    const hadPending = S.live.pending && S.live.pending.id;
    // Redraw only when the run changed: redrawing on every poll would replace the approval
    // buttons under the owner's pointer and throw away keyboard focus.
    const before = JSON.stringify([(S.live.steps || []).length, hadPending, S.live.running]);
    Object.assign(S.live, v);
    const after = JSON.stringify([(v.steps || []).length, v.pending && v.pending.id, v.running]);
    if (v.running) {
      if (before !== after || !$("thread")) refreshThread(hadPending !== (v.pending && v.pending.id));
      else { const el = $("elapsed"); if (el) el.textContent = elapsedText(); }
      setTimeout(poll, v.pending ? 600 : 350);
      return;
    }
    const result = v.result || {};
    const mode = S.live.mode;
    S.live = null; S.choose = null;
    // A turn that ended badly says why in the conversation, not only in a toast that fades:
    // "model error" alone left the owner guessing that their API key had been refused.
    S.failed = null;
    if (result.routing && result.stopped === "done") toast(`${result.routing.from} did not answer, so ${result.routing.to} did (your fallback policy: ${result.routing.policy.replace("_", " ")}).`);
    else if (result.model_note) toast(result.model_note);
    if (result.error) { toast(result.error, true); S.failed = { id, stopped: result.stopped || "error", text: result.error }; }
    else if (result.stopped && result.stopped !== "done") {
      toast(`Stopped: ${String(result.stopped).replace(/_/g, " ")}`);
      if (result.stopped !== "cancelled") S.failed = { id, stopped: result.stopped, text: result.reply || "" };
    }
    else if (mode === "plan") S.planned = id;
    await attempt(loadSession);
    await attempt(loadSessions);
    if (S.current !== id) return;
    S.changes = null; S.ckpt = null;
    refreshThread(true);
    loadChanges().then(() => { refreshHead(); if (S.panel === "changes") renderPanel(); });
    if (S.panel === "values" || S.panel === "audit") renderPanel();
    if (S.queue.length) { const next = S.queue.shift(); runGoal(next.goal, next.attachments); }
    else focusComposer();
  }
  async function stop() {
    if (!running() || !S.current) return;
    S.queue = [];
    if (!(await attempt(() => api("POST", `/sessions/${S.current}/cancel`, {})))) return;
    toast("Stopping after the current step…");
    syncComposer();
  }
  async function decide(approval, decision) { await attempt(() => api("POST", `/sessions/${S.current}/approve`, { approval, decision })); }
  function setMode(id) { S.mode = modeOf(id).id; local("cipher.mode", S.mode); syncComposer(); }
  // The mode button shows the mode, and its tooltip says what it means: no toast on each press.
  function cycleMode() {
    const i = MODES.findIndex((m) => m.id === S.mode);
    setMode(MODES[(i + 1) % MODES.length].id);
  }

  // ---- the frame ----------------------------------------------------------------------
  /** Record where we are in the address, so back and forward work and a page can be linked. */
  function mark() {
    const want = S.view === "chat" ? "#/chat" + (S.current ? "/" + S.current : "") : "#/" + S.view;
    if (location.hash !== want) history.pushState(null, "", want);
  }
  function go(view) {
    S.view = view;
    $("app").classList.remove("side-open");
    if (view === "audit") { S.trail = null; loadTrails(); }
    if (view === "history") S.hist = null;
    if (view === "memory") S.mem = null;
    if (view === "agents") S.agents = null;
    if (view === "workflows") S.wf = null;
    mark();
    renderAll();
    $("main").focus({ preventScroll: true });
  }
  /** Show what the address names: `#/chat/<id>`, `#/apps`, `#/files` (the panel). */
  function route() {
    const m = /^#\/([a-z-]+)(?:\/([\w.-]+))?$/.exec(location.hash);
    if (!m) return false;
    const [, v, id] = m;
    if (v === "chat" || v === "agent" || v === "home") {
      if (id) { if (S.current !== id || S.view !== "chat") openSession(id); return true; }
      S.view = "chat"; S.current = null; S.data = null; S.live = null;
      renderAll();
      return true;
    }
    // Pages first: `#/audit` is the Audit trails page, not the session's audit panel.
    if (PAGES.includes(v)) {
      S.view = v;
      if (v === "audit") { S.trail = null; loadTrails(); }
      if (v === "history") S.hist = null;
      if (v === "agents") S.agents = null;
      if (v === "workflows") S.wf = null;
      if (v === "memory") S.mem = null;
      if (v === "agent-edit" && !S.agentEdit) S.view = "agents";
      renderAll();
      return true;
    }
    if (PANELS.concat(CHAT_PANELS).some(([p]) => p === v)) { S.view = "chat"; S.panel = v; renderAll(); return true; }
    return false;
  }
  function renderAll() { renderSessions(); renderSideFoot(); renderMain(); renderPanel(); }
  function isDark() { return document.documentElement.dataset.theme === "dark"; }
  function toggleTheme() {
    const next = isDark() ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    local("cipher.theme", next);
    renderSideFoot();
  }
  function toggleSidebar() {
    if (matchMedia("(max-width: 760px)").matches) { $("app").classList.toggle("side-open"); return; }
    S.sideHidden = !S.sideHidden;
    local("cipher.side", S.sideHidden ? "hidden" : "shown");
    $("app").classList.toggle("no-side", S.sideHidden);
  }
  const sideToggle = () => h("button", { type: "button", class: "icon-btn side-toggle", "aria-label": "Show the sidebar", title: "Show the sidebar", onclick: toggleSidebar }, icon("sidebar"));

  // ---- sidebar ------------------------------------------------------------------------
  function renderSidebar() {
    const side = clear($("sidebar"));
    const search = h("input", { type: "search", placeholder: S.space === "chat" ? "Search chats" : "Search sessions", "aria-label": S.space === "chat" ? "Search chats" : "Search sessions", value: S.search });
    search.addEventListener("input", () => { S.search = search.value; renderSessions(); });
    side.append(
      h("div", { class: "side-top" }, h("span", { class: "brand-wordmark", role: "img", "aria-label": "CIPHER-H" }, h("img", { src: "/ui/brand.svg", alt: "" }), h("b", {}, "CIPHER-H")),
        h("div", { class: "side-title" }, h("span", { title: S.project.workspace }, projectName())),
        h("button", { type: "button", class: "icon-btn", "aria-label": "Hide the sidebar", title: "Hide the sidebar", onclick: toggleSidebar }, icon("sidebar"))),
      h("div", { class: "spaces", role: "tablist", "aria-label": "Chat or Lab" }, [["chat", "Chat", "chat", "Talk with AI: questions, ideas, documents. No tools unless you add the project."], ["lab", "Lab", "flask", "Work in this project: read, change and test code with approvals."]].map(([id, label, ic, tip]) =>
        h("button", { type: "button", role: "tab", class: "space" + (S.space === id ? " on" : ""), "aria-selected": S.space === id ? "true" : "false", title: tip, onclick: () => switchSpace(id) }, icon(ic), label))),
      h("button", { type: "button", class: "new-session", onclick: newSession }, icon("plus"), S.space === "chat" ? "New chat" : "New session"),
      h("label", { class: "side-search" }, icon("search"), search, h("kbd", { title: "Search everything" }, "Ctrl K")),
      h("div", { class: "side-label" }, h("span", { class: "grow" }, S.space === "chat" ? "Chats" : "Sessions"),
        h("button", { type: "button", class: "icon-btn", "aria-label": "Resume a saved session", title: "Resume a saved session", onclick: resumeDialog }, icon("history"))),
      h("nav", { class: "sessions", id: "sessions", "aria-label": "Sessions" }),
      h("div", { class: "side-foot", id: "side-foot" }));
    renderSessions();
    renderSideFoot();
  }
  function renderSessions() {
    const box = $("sessions");
    if (!box) return;
    clear(box);
    const q = S.search.trim().toLowerCase();
    const list = S.sessions.filter((s) => (s.kind || "lab") === S.space && (!q || titleOf(s).toLowerCase().includes(q)));
    if (!list.length) box.append(h("div", { class: "empty side-empty" }, q ? "Nothing matches." : S.space === "chat" ? "No chats open. Start one above, or find older ones in History." : "No sessions yet. Start one above."));
    for (const s of list) {
      const mine = S.current === s.id;
      const busy = s.busy || (mine && running());
      const asking = mine && S.live && S.live.pending;
      const prot = (s.privacy || {}).protected || 0;
      box.append(h("div", { class: "session", role: "button", tabindex: "0", "aria-current": S.view === "chat" && mine ? "page" : null, title: titleOf(s),
        onclick: () => openSession(s.id), onkeydown: (e) => { if (e.key === "Enter" && e.target === e.currentTarget) openSession(s.id); } },
        h("span", { class: "st" + (asking ? " ask" : busy ? " busy" : "") }),
        h("span", { class: "t" }, titleOf(s)),
        h("span", { class: "m" }, asking ? "waiting for you" : busy ? "working…" : [ago(stampOf(s.id)), prot ? ` · ${prot} protected` : "", s.intent ? ` · ${s.intent.purpose}` : ""].join("")),
        h("button", { type: "button", class: "icon-btn close", "aria-label": `Close ${titleOf(s)}`, title: "Close session", onclick: (e) => { e.stopPropagation(); closeSession(s); } }, icon("x"))));
    }
  }
  function renderSideFoot() {
    const foot = $("side-foot");
    if (!foot) return;
    clear(foot);
    const active = S.apps && S.apps.servers ? S.apps.servers.filter((a) => a.active).length : 0;
    const item = ([view, ic, label]) => h("button", { type: "button", class: "nav-item", "aria-current": S.view === view ? "page" : null, onclick: () => go(view) }, icon(ic), label,
      view === "apps" && active ? h("span", { class: "count" }, `${active} on`) : null);
    // Two links for everyday use; the privacy tools fold into one group, open when one is in view.
    const privacy = [["protection", "shield", "Protection"], ["audit", "receipt", "Audit trails"], ["playground", "flask", "Privacy playground"]];
    const inPrivacy = privacy.some(([v]) => v === S.view);
    foot.append(item(["agents", "users", "Agents"]), item(["workflows", "flow", "Workflows"]), item(["history", "history", "History"]), item(["memory", "book", "Memory"]), item(["apps", "plug", "Connected apps"]), item(["settings", "sliders", "Settings"]),
      h("details", { class: "nav-group", open: inPrivacy ? true : null },
        h("summary", { class: "nav-item" }, icon("lock"), "Privacy", h("span", { class: "count" }, "3")), privacy.map(item)));
    foot.append(h("div", { class: "side-meta" },
      h("span", { class: "mdot" + (modelLocal() ? " local" : ""), title: modelLocal() ? "Runs on this device" : "A cloud model: it is handed references only" }),
      h("button", { type: "button", class: "model grow", title: "Change the model", onclick: () => go("settings") }, modelName()),
      h("button", { type: "button", class: "icon-btn", "aria-label": "Switch light or dark", title: "Light or dark", onclick: toggleTheme }, icon(isDark() ? "sun" : "moon"))));
  }

  // ---- main column --------------------------------------------------------------------
  function renderMain() {
    const main = clear($("main"));
    if (S.view === "chat") return chatMain(main);
    const pages = { history: ["History", historyPage], memory: ["Memory", memoryPage], agents: ["Agent Studio", agentsPage], "agent-edit": ["Agent Studio", agentEditPage],
      workflows: ["Workflows and teams", workflowsPage], "workflow-edit": ["Workflows and teams", workflowEditPage], "workflow-run": ["Workflow run", runPage], apps: ["Connected apps", appsPage], protection: ["Protection", protectionPage], audit: ["Audit trails", auditPage],
      playground: ["Privacy playground", playgroundPage], settings: ["Settings", settingsPage] };
    const [title, fn] = pages[S.view] || pages.settings;
    S.ui = null;
    main.append(h("header", { class: "head", id: "head" }, sideToggle(), h("h1", {}, title)),
      h("div", { class: "scroll" }, h("div", { class: "page" }, fn())));
  }
  function chatHead() {
    const info = S.current ? currentInfo() : null;
    const changed = S.changes && S.changes.git ? S.changes.files.length : 0;
    return h("header", { class: "head", id: "head" }, sideToggle(),
      h("h1", { title: info ? titleOf(info) : null }, info ? titleOf(info) : chatMode() ? "New chat" : "New session"),
      chatMode() ? h("span", { class: "pill", title: (info && info.context === "project") || (!info && S.chatDraft.context) ? "This chat can read the project's files. It cannot change anything." : "No tools: it answers from what it knows and what you attach." },
        (info && info.context === "project") || (!info && S.chatDraft.context) ? "reads the project" : "no tools") : null,
      info && info.intent ? h("span", { class: "pill accent", title: `Sealed to an intent · lock ${info.intent.fingerprint}` }, icon("lock"), info.intent.purpose) : null,
      isDemo() ? h("span", { class: "pill warn", title: "A scripted model for trying CIPHER out. Choose a real one in Settings." }, "demo model") : null,
      h("div", { class: "toggles" + (S.panel ? " icons" : ""), role: "group", "aria-label": "Side panel" }, panelsFor().map(([id, label, ic]) =>
        h("button", { type: "button", class: "toggle", "aria-pressed": S.panel === id ? "true" : "false", title: `${label} panel`, "aria-label": label,
          onclick: () => setPanel(S.panel === id ? null : id) }, icon(ic), h("span", { class: "lbl" }, label),
          id === "changes" && changed ? h("span", { class: "n" }, String(changed)) : null))));
  }
  function refreshHead() { const old = $("head"); if (old && S.view === "chat") old.replaceWith(chatHead()); }
  function chatMain(main) {
    main.append(chatHead());
    if (!S.current) { main.append(startView()); focusComposer(); return; }
    main.append(h("div", { class: "scroll", id: "scroll" }, h("div", { class: "thread", id: "thread" }, transcript())),
      h("div", { class: "composer-dock" }, composer(), hints()));
    const box = $("scroll");
    box.scrollTop = box.scrollHeight;
    focusComposer();
  }
  function refreshThread(scroll) {
    if (S.view !== "chat") return;
    const thread = $("thread");
    if (!thread) { renderMain(); renderSessions(); return; }
    const box = $("scroll");
    const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 90;
    clear(thread).append(transcript());
    if (atBottom || scroll) box.scrollTop = box.scrollHeight;
    syncComposer();
    refreshHead();
    renderSessions();
    // A new question for the owner takes the keyboard, unless they are in the middle of typing.
    if (S.live && S.live.pending && scroll) {
      const a = document.activeElement;
      if (!a || a === document.body || a === $("main") || (S.ui && a === S.ui.input && !S.ui.input.value)) {
        const first = thread.querySelector(".choice");
        if (first) first.focus({ preventScroll: true });
      }
    }
  }
  function focusComposer() { if (S.ui && S.ui.input && S.ui.input.isConnected && !matchMedia("(pointer: coarse)").matches) S.ui.input.focus({ preventScroll: true }); }

  function startView() {
    if (chatMode()) {
      const ideas = [["pencil", "Help me write a clear, friendly email"], ["book", "Explain how HTTPS keeps a connection private"], ["flask", "Brainstorm ten names for a note-taking app"],
        ["file", "Summarise the document I attach"], ["eye", "Compare two approaches and recommend one"]];
      return h("div", { class: "start" }, h("div", { class: "start-inner" },
        h("h2", {}, h("img", { src: "/ui/brand.svg", alt: "", class: "start-mark" }), "What’s on your mind?"),
        h("p", {}, "A conversation with ", h("b", {}, modelName()), ". It has no tools unless you let it read this project. Secrets you paste reach the model as references."),
        isDemo() ? h("div", { class: "notice demo" }, "You are on the demo model: scripted, no AI. ", h("button", { type: "button", class: "linkish", onclick: () => go("settings") }, "Choose a real model")) : null,
        composer(), hints(),
        h("div", { class: "ideas" }, ideas.map(([ic, text]) => h("button", { type: "button", class: "idea", onclick: () => submitGoal(text) }, icon(ic), text))),
        h("div", { class: "row small" }, h("button", { type: "button", class: "linkish", onclick: () => go("history") }, icon("history"), "Earlier chats are in History"))));
    }
    const ideas = isDemo()
      ? [["file", "What is in config.py?"], ["pencil", "Set TIMEOUT to 30 in config.py"], ["book", "Summarise notes/meeting.md"], ["folder", "What is in this project?"], ["key", "find API_KEY"]]
      : [["book", "Explain how this project is organised"], ["bug", "Find and fix the failing test"], ["flask", "Write tests for the main module"], ["eye", "Review my uncommitted changes"], ["key", "Find where secrets are configured"]];
    return h("div", { class: "start" }, h("div", { class: "start-inner" },
      h("h2", {}, h("img", { src: "/ui/icon.svg", alt: "" }), "What are we working on?"),
      h("p", {}, `In ${projectName()}. Any secret CIPHER meets stays a reference the model can use but never read.`),
      isDemo() ? h("div", { class: "notice demo" }, "You are on the demo model: scripted, no AI, good for a tour. ",
        h("button", { type: "button", class: "linkish", onclick: () => go("settings") }, "Choose a real model")) : null,
      composer(), hints(),
      h("div", { class: "ideas" }, ideas.map(([ic, text]) => h("button", { type: "button", class: "idea", onclick: () => submitGoal(text) }, icon(ic), text))),
      h("div", { class: "row small" },
        h("button", { type: "button", class: "linkish", onclick: newSessionDialog }, icon("lock"), "Start a session sealed to an intent"),
        h("button", { type: "button", class: "linkish", onclick: resumeDialog }, icon("history"), "Resume a saved session"))));
  }
  function hints() {
    if (chatMode()) return h("div", { class: "c-hint" }, h("span", {}, h("kbd", {}, "Enter"), " send"), h("span", {}, h("kbd", {}, "Shift Enter"), " new line"),
      h("span", {}, h("kbd", {}, "Ctrl V"), " paste a picture"), h("span", {}, h("kbd", {}, "Esc"), " stop"));
    return h("div", { class: "c-hint" }, h("span", {}, h("kbd", {}, "Shift Tab"), " mode"), h("span", {}, h("kbd", {}, "@"), " files"),
      h("span", {}, h("kbd", {}, "/"), " commands"), h("span", {}, h("kbd", {}, "Esc"), " stop"));
  }

  // ---- composer -----------------------------------------------------------------------
  const SLASH = [
    ["/new", "Start a new session", () => newSession()],
    ["/plan", "Plan mode: read only, reply with a plan", () => setMode("plan")],
    ["/auto", "Auto-accept edits", () => setMode("auto_edits")],
    ["/ask", "Ask before every action", () => setMode("ask")],
    ["/crew", "Crew mode on or off: a planner splits the goal between scoped agents", () => { S.crew = !S.crew; syncComposer(); toast(`Crew mode ${S.crew ? "on" : "off"}`); }],
    ["/model", "Choose the model", () => openModelPopover()],
    ["/changes", "What changed in the project", () => setPanel("changes")],
    ["/files", "Browse the project's files", () => setPanel("files")],
    ["/values", "Values protected in this session", () => setPanel("values")],
    ["/audit", "This session's audit trail", () => setPanel("audit")],
    ["/intent", "Start a session sealed to an intent", () => newSessionDialog()],
    ["/resume", "Resume a saved session", () => resumeDialog()],
    ["/apps", "Connected apps", () => go("apps")],
    ["/settings", "Settings", () => go("settings")],
  ];
  function slash(text) {
    const cmd = SLASH.find(([name]) => name === text.split(/\s/)[0]);
    if (cmd) cmd[2](); else toast(`Unknown command ${text.split(/\s/)[0]}. Type / to see them.`, true);
  }
  function autosize(t) {
    t.style.height = "auto";
    t.style.height = Math.min(t.scrollHeight, 260) + "px";
    t.style.overflowY = t.scrollHeight > 260 ? "auto" : "hidden";
  }

  function composer() {
    const input = h("textarea", { id: "goal", rows: "1", "aria-label": "Message CIPHER" });
    const send = h("button", { type: "button", class: "send", onclick: () => running() && !input.value.trim() ? stop() : submit() });
    const pop = h("div", { class: "pop", hidden: true, role: "listbox" });
    const queued = h("div", { class: "queued", hidden: true });
    let items = [];
    let sel = 0;
    const submit = () => {
      const goal = input.value;
      if (!goal.trim() && !S.attach.length) return;
      const attachments = S.attach.splice(0);
      input.value = ""; autosize(input); hidePop(); renderTray(); submitGoal(goal, attachments); syncComposer();
    };
    // Screenshots and files copied in Explorer arrive as files; plain text pastes as usual.
    input.addEventListener("paste", (e) => {
      const files = e.clipboardData && e.clipboardData.files;
      if (files && files.length) { e.preventDefault(); addFiles(files); }
    });
    const hidePop = () => { pop.hidden = true; items = []; };
    const showPop = (entries, onPick) => {
      clear(pop);
      items = entries.slice(0, 40).map(([title, note, value], i) => {
        const b = h("button", { type: "button", class: i === sel ? "sel" : null, onmousedown: (e) => { e.preventDefault(); onPick(value); } }, h("b", {}, title), note ? h("span", {}, note) : null);
        pop.append(b);
        return { b, pick: () => onPick(value) };
      });
      pop.hidden = !items.length;
    };
    const refreshPop = async () => {
      const v = input.value;
      const caret = input.selectionStart;
      const before = v.slice(0, caret);
      if (/^\/\S*$/.test(before)) {
        sel = 0;
        return showPop(SLASH.filter(([n]) => n.startsWith(before)).map(([n, d]) => [n, d, n]), (name) => { input.value = ""; hidePop(); syncComposer(); slash(name); });
      }
      const at = /(^|\s)@([\w./\\-]*)$/.exec(before);
      if (at) {
        const files = await loadIndex();
        sel = 0;
        return showPop(rankFiles(files, at[2]).slice(0, 40).map((f) => [f, null, f]), (path) => {
          input.value = before.slice(0, before.length - at[2].length) + path + " " + v.slice(caret);
          hidePop(); input.focus(); syncComposer();
        });
      }
      hidePop();
    };
    input.addEventListener("input", () => { autosize(input); syncComposer(); refreshPop(); });
    input.addEventListener("keydown", (e) => {
      if (!pop.hidden && items.length) {
        if (e.key === "ArrowDown" || e.key === "ArrowUp") {
          e.preventDefault();
          items[sel].b.classList.remove("sel");
          sel = (sel + (e.key === "ArrowDown" ? 1 : items.length - 1)) % items.length;
          items[sel].b.classList.add("sel");
          items[sel].b.scrollIntoView({ block: "nearest" });
          return;
        }
        if (e.key === "Enter" || (e.key === "Tab" && !e.shiftKey)) { e.preventDefault(); items[sel].pick(); return; }
        if (e.key === "Escape") { e.preventDefault(); hidePop(); return; }
      }
      if (e.key === "Escape" && S.editing) { e.preventDefault(); S.editing = null; input.value = ""; autosize(input); syncComposer(); return; }
      if (e.key === "Tab" && e.shiftKey) { e.preventDefault(); if (!chatMode()) cycleMode(); return; }
      if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); submit(); }
    });
    input.addEventListener("blur", () => setTimeout(() => { if (!pop.matches(":hover")) hidePop(); }, 150));
    const at = h("button", { type: "button", class: "cbtn", "aria-label": "Mention a file", title: "Mention a file (@)", onclick: () => {
      input.value += (input.value && !/\s$/.test(input.value) ? " " : "") + "@"; input.focus(); refreshPop(); } }, icon("at"));
    const modeBtn = h("button", { type: "button", class: "cbtn", onclick: cycleMode });
    const crewBtn = h("button", { type: "button", class: "cbtn", title: "Crew: a planner splits the goal between scoped agents", onclick: () => { S.crew = !S.crew; syncComposer(); } }, icon("users"), h("span", {}, "Crew"));
    // Power mode: auto (on for small models) -> on -> off.
    const powerBtn = h("button", { type: "button", class: "cbtn", onclick: () => {
      S.power = S.power === null ? true : S.power === true ? false : null; local("cipher.power", JSON.stringify(S.power)); syncComposer();
      toast(S.power === null ? "Power mode: automatic — on for small models" : `Power mode ${S.power ? "on" : "off"}`);
    } }, icon("cpu"), h("span", {}, "Power"));
    const modelBtn = h("button", { type: "button", class: "cbtn", title: "Choose the model", onclick: () => openModelPopover() });
    const picker = h("input", { type: "file", multiple: true, hidden: true, onchange: (e) => { addFiles(e.target.files); e.target.value = ""; } });
    const clip = h("button", { type: "button", class: "cbtn", "aria-label": "Attach files or pictures", title: "Attach files or pictures. You can also paste a screenshot (Ctrl+V) or drop files here.", onclick: () => picker.click() }, icon("clip"));
    const tray = h("div", { class: "tray", hidden: true, "aria-label": "Attachments" });
    // Chat only: whether this conversation may read the project (read-only tools, enforced by the engine).
    const ctxBtn = h("button", { type: "button", class: "cbtn", onclick: toggleChatContext }, icon("folder"), h("span", {}, "Project"));
    const editing = h("div", { class: "editing", hidden: true }, icon("edit"), h("span", {}, "Editing a message. The reply to it and everything after are replaced."),
      h("button", { type: "button", class: "linkish", onclick: () => { S.editing = null; input.value = ""; autosize(input); syncComposer(); } }, "Cancel"));
    const agentBtn = h("button", { type: "button", class: "cbtn", title: "Choose who answers: the default assistant or one of your agents", onclick: chooseAgent });
    S.ui = { input, send, pop, queued, modeBtn, crewBtn, powerBtn, modelBtn, tray, ctxBtn, at, editing, agentBtn };
    const box = h("div", { class: "composer" }, pop, queued, editing, tray, input, picker, h("div", { class: "c-foot" }, clip, at, ctxBtn, agentBtn, modeBtn, crewBtn, powerBtn, modelBtn, send));
    // Drop files anywhere on the composer.
    let depth = 0;
    box.addEventListener("dragenter", (e) => { if ([...(e.dataTransfer?.types || [])].includes("Files")) { e.preventDefault(); depth++; box.classList.add("dropping"); } });
    box.addEventListener("dragover", (e) => { if ([...(e.dataTransfer?.types || [])].includes("Files")) { e.preventDefault(); e.dataTransfer.dropEffect = "copy"; } });
    box.addEventListener("dragleave", () => { if (--depth <= 0) { depth = 0; box.classList.remove("dropping"); } });
    box.addEventListener("drop", (e) => { e.preventDefault(); depth = 0; box.classList.remove("dropping"); addFiles(e.dataTransfer.files); });
    renderTray();
    syncComposer();
    return box;
  }
  function syncComposer() {
    const u = S.ui;
    if (!u) return;
    const busy = running();
    const typed = !!u.input.value.trim() || S.attach.length > 0;
    u.send.className = "send" + (busy && !typed ? " stop" : typed ? " ready" : "");
    clear(u.send).append(icon(busy && !typed ? "stop" : "up"));
    u.send.setAttribute("aria-label", busy && !typed ? "Stop (Esc)" : busy ? "Queue this message" : "Send");
    const chat = chatMode();
    const info = S.current ? currentInfo() : null;
    const reads = chat && ((info && info.context === "project") || (!info && !!S.chatDraft.context));
    u.input.placeholder = busy ? "CIPHER is working. Type to queue a message, or press Esc to stop"
      : chat ? (S.current ? "Message CIPHER-H…" : "Ask anything. Ctrl+V pastes a picture.")
      : S.current ? "Reply to CIPHER…" : "Describe a task or ask a question. @ mentions a file, / runs a command";
    u.modeBtn.hidden = chat; u.crewBtn.hidden = chat; u.powerBtn.hidden = chat;
    u.ctxBtn.hidden = !chat; u.at.hidden = chat && !reads;
    u.ctxBtn.classList.toggle("on", reads);
    u.ctxBtn.setAttribute("aria-pressed", reads ? "true" : "false");
    u.ctxBtn.title = reads ? `This chat can read files in ${projectName()} (read-only). Click to turn it off.` : `Let this chat read files in ${projectName()}. It still cannot change anything.`;
    u.editing.hidden = !S.editing;
    const agentId = S.current ? (info || {}).agent : S.nextAgent;
    const agent = agentId && S.agents ? agentById(agentId) : null;
    if (agentId && !S.agents) loadAgents().then(syncComposer);
    clear(u.agentBtn).append(icon("users"), h("span", {}, agent ? agent.name : agentId ? "Agent" : "Default"));
    u.agentBtn.classList.toggle("on", !!agentId);
    // An agent that asks before every change is a ceiling on the composer's mode.
    if (agent && !chat) u.modeBtn.title = agent.approval === "edits" ? `${agent.name} edits files without asking; it asks before commands.` : agent.approval === "readonly" ? `${agent.name} is read only.` : `${agent.name} asks before every change, whatever the mode.`;
    const m = modeOf(S.mode);
    clear(u.modeBtn).append(icon(m.icon), h("span", {}, m.label));
    u.modeBtn.className = "cbtn mode-" + m.id;
    u.modeBtn.title = `${m.note} Shift+Tab switches.`;
    u.modeBtn.setAttribute("aria-label", `Permission mode: ${m.label}. Click or press Shift+Tab to switch.`);
    u.crewBtn.classList.toggle("on", S.crew);
    u.crewBtn.setAttribute("aria-pressed", S.crew ? "true" : "false");
    const small = /(^|[^a-z0-9])(lite|mini|nano|haiku|small|instant|tiny|[1-9]b)([^a-z0-9]|$)|gemma|phi/i.test(modelName());
    const powerOn = S.power === null ? small : S.power;
    u.powerBtn.classList.toggle("on", powerOn);
    u.powerBtn.setAttribute("aria-pressed", powerOn ? "true" : "false");
    clear(u.powerBtn).append(icon("cpu"), h("span", {}, S.power === null ? (small ? "Power · auto" : "Power") : S.power ? "Power on" : "Power off"));
    u.powerBtn.title = "Power mode: a step-by-step method that lets a small model do real work. " + (S.power === null ? "Automatic: on for small models like this one." : "Click to change.");
    clear(u.modelBtn).append(h("span", { class: "mdot" + (modelLocal() ? " local" : "") }), h("span", {}, modelName()), icon("chevDown"));
    clear(u.queued);
    u.queued.hidden = !S.queue.length;
    S.queue.forEach((q, i) => u.queued.append(h("span", { title: q.goal }, icon("history"), `Queued: ${q.goal.length > 60 ? q.goal.slice(0, 60) + "…" : q.goal}${q.attachments.length ? ` (+${q.attachments.length} attached)` : ""}`,
      h("button", { type: "button", class: "icon-btn", "aria-label": "Remove from the queue", onclick: () => { S.queue.splice(i, 1); syncComposer(); } }, icon("x")))));
  }
  function mention(path) {
    if (S.view !== "chat") { S.view = "chat"; mark(); renderAll(); }
    const u = S.ui;
    if (!u) return;
    u.input.value += (u.input.value && !/\s$/.test(u.input.value) ? " " : "") + "@" + path + " ";
    autosize(u.input);
    syncComposer();
    u.input.focus();
  }

  async function openModelPopover() {
    if (!S.models || !S.models.providers || !S.models.providers.length) await loadModels();
    const pop = S.ui && S.ui.pop;
    if (!pop || !S.models || !S.models.switchable) return go("settings");
    clear(pop);
    const providers = Array.isArray(S.models.providers) ? S.models.providers : [];
    const now = String(S.models.current || "").split(/[:/]/)[0];
    // Only what can be switched to now: a key stored, a local server answering. Everything else is
    // one click away in Settings, not a long list of things that would not work.
    const usable = (p) => p.id !== "custom" && p.allowed && p.key !== "missing" && p.running !== false && (p.group !== "demo" || demoSession());
    const ready = providers.filter(usable);
    pop.append(h("div", { class: "grp" }, ready.length ? "Switch model" : "No other model is ready"));
    for (const [g] of [["local"], ["free_tier"], ["paid"], ["demo"]]) {
      const list = ready.filter((p) => p.group === g);
      for (const p of list) {
        const ready = true;
        pop.append(h("button", { type: "button", class: p.id === now ? "sel" : null, onmousedown: async (e) => {
          e.preventDefault();
          pop.hidden = true;
          if (!ready) { toast(p.allowed ? `${p.label} needs an API key. Add it in Settings.` : "Paranoid mode allows models on this computer only.", !p.allowed); return go("settings"); }
          await switchModel(p.id === "demo" ? "demo" : `${p.id}:${p.default_model}`);
        } }, h("b", {}, p.id === now ? `✓  ${p.label}` : p.label), h("span", {}, p.group === "local" ? "on this computer" : p.default_model)));
      }
    }
    pop.append(h("div", { class: "sep" }));
    pop.append(h("button", { type: "button", onmousedown: (e) => { e.preventDefault(); pop.hidden = true; go("settings"); } }, h("b", {}, "Add a provider or key…"), h("span", {}, "Paste a key in Settings, or choose a model name")));
    pop.hidden = false;
    const close = (e) => { if (!pop.contains(e.target)) { pop.hidden = true; document.removeEventListener("mousedown", close); } };
    setTimeout(() => document.addEventListener("mousedown", close), 0);
  }
  async function switchModel(spec, base) {
    const r = await attempt(() => api("POST", "/model", { spec, base }));
    if (!r) return false;
    await loadModels();
    toast(`Model: ${r.current}`);
    renderSideFoot();
    if (S.view === "chat") { syncComposer(); refreshHead(); } else renderMain();
    return true;
  }

  // ---- the conversation ---------------------------------------------------------------
  /** Pair the model's calls with the results that came back, in order. */
  function turnsFromMessages(messages) {
    const items = [];
    const queue = [];
    for (const m of messages) {
      if (m.role === "user") items.push({ kind: "user", text: m.content, files: m.files, images: m.images, index: items.filter((x) => x.kind === "user").length });
      else if (m.role === "assistant") {
        for (const c of m.calls || []) queue.push(c);
        if (m.content && m.content.trim() && !(m.calls || []).length) items.push({ kind: "reply", text: m.content });
      } else if (m.role === "tool") {
        const call = queue.shift() || { tool: m.tool, arguments: {} };
        const refused = /^REFUSED:/.test(m.content);
        const failed = /^ERROR:/.test(m.content);
        items.push({ kind: "step", step: { tool: call.tool, arguments: call.arguments, permitted: !refused, ok: !refused && !failed,
          denial_reason: refused ? m.content.replace(/^REFUSED:\s*/, "") : null, observed: refused ? "" : m.content, injection_signals: m.injection_signals || [] } });
      }
    }
    return items;
  }
  function transcript() {
    const frag = document.createDocumentFragment();
    const items = S.data ? turnsFromMessages(S.data.messages) : [];
    if (S.live && S.live.goal) items.push({ kind: "user", text: S.live.goal, files: S.live.files, images: S.live.images, live: true });
    if (S.live) for (const st of S.live.steps || []) items.push({ kind: "step", step: st });
    if (!items.length && !S.live) frag.append(h("div", { class: "empty" }, S.data ? "Nothing here yet. Send a message below." : "Loading…"));
    let steps = null;
    items.forEach((it, i) => {
      if (it.kind === "step") {
        if (!steps) { steps = h("div", { class: "steps" }); frag.append(steps); }
        steps.append(stepItem(it.step, `s${i}`));
        return;
      }
      steps = null;
      frag.append(it.kind === "user" ? userMessage(it) : assistantMessage(it, items));
    });
    if (S.live && S.live.pending) frag.append(approvalCard(S.live.pending));
    else if (running()) frag.append(h("div", { class: "working", role: "status" }, h("span", { class: "orbit", "aria-hidden": "true" }),
      h("span", {}, S.live.mode === "plan" ? "Planning…" : "Working…"), h("span", { class: "faint", id: "elapsed" }, elapsedText()),
      h("span", { class: "faint" }, "· Esc to interrupt")));
    else if (S.planned && S.planned === S.current) frag.append(planNext());
    else if (S.failed && S.failed.id === S.current) frag.append(failedNotice(S.failed));
    return frag;
  }
  function failedNotice(f) {
    const why = { model_error: "The model could not answer", step_budget: "Stopped at the step limit", tool_budget: "Stopped at the tool-call limit",
      failure_budget: "Stopped after repeated failures", repeat_guard: "Stopped: the same call kept repeating" }[f.stopped] || "Stopped";
    return h("div", { class: "notice bad", role: "alert" }, h("strong", {}, why + ". "), f.text || "",
      f.stopped === "model_error" ? h("div", { class: "row small" },
        h("button", { type: "button", class: "linkish", onclick: () => go("settings") }, "Open Settings to change the model or its key"),
        h("button", { type: "button", class: "linkish", onclick: () => openModelPopover() }, "Switch model")) : null);
  }
  function planNext() {
    const proceed = (mode) => { setMode(mode); S.planned = null; submitGoal("Go ahead with the plan."); };
    return h("div", { class: "plan-next" }, icon("tasks"), h("span", { class: "grow" }, "The plan is ready. Go ahead with it?"),
      h("button", { type: "button", class: "btn small primary", onclick: () => proceed("auto_edits") }, "Yes, auto-accept edits"),
      h("button", { type: "button", class: "btn small", onclick: () => proceed("ask") }, "Yes, ask before each change"),
      h("button", { type: "button", class: "btn small", onclick: () => { S.planned = null; refreshThread(); focusComposer(); } }, "Keep planning"));
  }
  function stepLabel(step) {
    const a = step.arguments || {};
    const t = step.tool || "";
    const mcp = /^mcp__([^_]+(?:_[^_]+)*?)__(.+)$/.exec(t);
    if (mcp) return ["plug", `${mcp[1]}: ${mcp[2].replace(/_/g, " ")}`, Object.keys(a).slice(0, 3).join(", ")];
    const map = {
      read_file: ["file", "Read", a.path], write_file: ["pencil", "Write", a.path], edit_file: ["pencil", "Edit", a.path],
      list_directory: ["folder", "List", a.path || "."], search_code: ["search", "Search", a.pattern || a.query],
      search_files: ["search", "Find files", a.pattern || a.glob], run_command: ["term", "Run", a.command],
      git_status: ["diff", "Git status", ""], git_diff: ["diff", "Git diff", ""], git_log: ["diff", "Git log", ""],
      git_add: ["diff", "Stage", Array.isArray(a.paths) ? a.paths.join(", ") : a.path], git_commit: ["diff", "Commit", a.message],
      assign: ["users", "Delegate", a.role ? `${a.role}: ${String(a.task || "").slice(0, 80)}` : ""],
    };
    return map[t] || ["spark", t.replace(/_/g, " "), Object.keys(a).join(", ")];
  }
  function stepDetail(step) {
    const a = step.arguments || {};
    if (step.tool === "edit_file" && (a.old != null || a.new != null)) {
      return h("pre", { class: "diff" }, String(a.old ?? "").split("\n").map((l) => h("div", { class: "del" }, withRefs(l))), String(a.new ?? "").split("\n").map((l) => h("div", { class: "add" }, withRefs(l))));
    }
    if (step.tool === "write_file" && a.content != null) return h("pre", { class: "code" }, withRefs(String(a.content).slice(0, 8000)));
    if (step.tool === "run_command") return h("pre", { class: "term" }, h("span", { class: "cmd" }, "$ " + (a.command || "")), step.observed ? ["\n", withRefs(step.observed)] : null);
    return [Object.keys(a).length ? kv(a) : null, step.observed ? h("pre", { class: "code" }, withRefs(String(step.observed).slice(0, 8000))) : null];
  }
  function stepItem(step, key) {
    const status = !step.permitted ? "refused" : step.ok ? "ran" : "failed";
    const [ic, label, arg] = stepLabel(step);
    const isOpen = S.open.has(key) || (status === "refused" && !S.open.has(key + ":closed"));
    const detail = h("div", { class: "step-detail", hidden: !isOpen },
      step.denial_reason ? h("div", { class: "reason" }, "Refused: ", withRefs(step.denial_reason)) : null,
      (step.injection_signals || []).map((sig) => h("div", { class: "signal" }, `Instruction-shaped content in this result (${sig.kind}): `, withRefs(sig.excerpt))),
      stepDetail(step));
    const row = h("button", { type: "button", class: "step-row", "aria-expanded": isOpen ? "true" : "false" },
      icon(ic, "ic"), h("b", {}, label), h("span", { class: "arg" }, String(arg || "")),
      (step.injection_signals || []).length ? h("span", { class: "pill warn" }, "injection flagged") : null,
      status !== "ran" ? h("span", { class: "pill " + (status === "refused" ? "bad" : "warn") }, status) : null,
      h("span", { class: "dot", title: status }));
    row.addEventListener("click", () => {
      const now = detail.hidden;
      detail.hidden = !now;
      row.setAttribute("aria-expanded", now ? "true" : "false");
      if (now) { S.open.add(key); S.open.delete(key + ":closed"); } else { S.open.delete(key); S.open.add(key + ":closed"); }
    });
    return h("div", { class: `step ${status === "ran" ? "" : status}` }, row, detail);
  }
  function kv(args) {
    const dl = h("dl", { class: "kv" });
    for (const [k, v] of Object.entries(args || {})) {
      const text = typeof v === "string" ? v : JSON.stringify(v, null, 2);
      dl.append(h("dt", {}, k), h("dd", {}, withRefs(text.length > 2000 ? text.slice(0, 2000) + "…" : text)));
    }
    return dl;
  }
  function toolName(tool) { const mcp = /^mcp__(.+?)__(.+)$/.exec(tool); return mcp ? `${mcp[1]}: ${mcp[2].replace(/_/g, " ")}` : tool; }
  function verbFor(tool) {
    const verbs = { write_file: "write a file", edit_file: "edit a file", run_command: "run a command", git_add: "stage files", git_commit: "make a commit",
      read_file: "read a file", search_code: "search the code" };
    const mcp = /^mcp__(.+?)__(.+)$/.exec(tool);
    return verbs[tool] || (mcp ? `use ${mcp[1]}: ${mcp[2].replace(/_/g, " ")}` : `use ${tool}`);
  }
  function approvalCard(p) {
    let sent = false;
    const choose = async (decision) => {
      if (sent) return;
      sent = true;
      card.querySelectorAll(".choice").forEach((b) => { b.disabled = true; });
      await decide(p.id, decision);
      if (decision === "deny") focusComposer();
    };
    S.choose = choose;
    const preview = ["edit_file", "write_file", "run_command"].includes(p.tool)
      ? stepDetail({ tool: p.tool, arguments: p.arguments, permitted: true, ok: true, observed: "" }) : kv(p.arguments);
    const target = (p.arguments || {}).path || (p.arguments || {}).command || "";
    const card = h("div", { class: "ask-card", role: "alertdialog", "aria-label": `Approval needed: ${verbFor(p.tool)}` },
      h("h3", {}, icon("alert"), h("span", { class: "grow" }, `Allow CIPHER to ${verbFor(p.tool)}?`), h("span", { class: "pill warn" }, String(p.risk).toLowerCase())),
      target && p.tool !== "run_command" ? h("div", { class: "mono small" }, String(target)) : null,
      // The information-flow rules asked for this one even if the mode would have let it through.
      p.flow ? h("div", { class: "notice warn" }, `Asked whatever the mode: ${p.flow}.`) : null,
      preview,
      h("div", { class: "muted small" }, "Exactly what the model wrote. References stay references until the gate restores them for this one call."),
      h("div", { class: "choices" }, [["1", "once", "Yes"], ["2", "session", `Yes, and don't ask again for ${toolName(p.tool)} in this session`], ["3", "deny", "No, and tell CIPHER what to do differently"]]
        .map(([k, d, label]) => h("button", { type: "button", class: "choice" + (d === "deny" ? " deny" : ""), onclick: () => choose(d) }, h("kbd", {}, k), label))));
    return card;
  }

  // ---- side panel ---------------------------------------------------------------------
  function setPanel(id) {
    if (S.view !== "chat") { S.view = "chat"; mark(); renderMain(); renderSideFoot(); }
    S.panel = id;
    if (id !== "values") S.valueRef = null;
    local("cipher.panel", id || "");
    renderPanel();
    refreshHead();
  }
  function openValue(ref) { S.valueRef = ref; setPanel("values"); }
  function renderPanel() {
    const panel = $("panel");
    const show = !!S.panel && S.view === "chat" && panelsFor().some(([p]) => p === S.panel);
    panel.hidden = !show;
    if (!show) { clear(panel); return; }
    const key = [S.panel, S.valueRef, S.files.selected].join("|");
    const prev = $("p-body");
    const top = prev && panel.dataset.key === key ? prev.scrollTop : 0;
    const bodies = { changes: changesPanel, files: filesPanel, terminal: terminalPanel, preview: previewPanel, values: valuesPanel, audit: auditPanel, context: contextPanel };
    clear(panel).append(
      h("div", { class: "p-head" }, h("div", { class: "tabs", role: "tablist" }, panelsFor().map(([id, label]) =>
        h("button", { type: "button", role: "tab", class: "tab", "aria-selected": S.panel === id ? "true" : "false", onclick: () => setPanel(id) }, label))),
        h("button", { type: "button", class: "icon-btn", "aria-label": "Close the panel", title: "Close", onclick: () => setPanel(null) }, icon("x"))),
      h("div", { class: "p-body", id: "p-body" }, bodies[S.panel]()));
    panel.dataset.key = key;
    $("p-body").scrollTop = top;
  }
  const renderPanelIf = (id) => { if (S.panel === id && S.view === "chat") renderPanel(); };
  const statusCode = (s) => /\?/.test(s) ? ["U", "Q"] : [s.slice(0, 1), s.slice(0, 1)];

  // This session's own file edits: each one can be put back (see cipher_core::checkpoint).
  async function loadCheckpoints() {
    if (!S.current) { S.ckpt = { changes: [], redoable: 0 }; return; }
    S.ckpt = (await attempt(() => api("GET", `/sessions/${S.current}/checkpoints`))) || { changes: [], redoable: 0 };
  }
  async function undoRedo(action) {
    const r = await attempt(() => api("POST", `/sessions/${S.current}/${action}`, {}));
    if (r) {
      const c = r[action];
      toast(`${action === "undo" ? "Undid" : "Redid"} ${c.path}`);
      S.ckpt = { changes: r.changes, redoable: r.redoable };
      S.changes = null; await loadChanges(); renderPanelIf("changes"); refreshHead();
    }
  }
  function sessionEdits() {
    if (!S.current) return null;
    if (!S.ckpt || S.ckpt.for !== S.current) {
      loadCheckpoints().then(() => { if (S.ckpt) S.ckpt.for = S.current; renderPanelIf("changes"); });
      return null;
    }
    const list = S.ckpt.changes || [];
    if (!list.length && !S.ckpt.redoable) return null;
    const last = list[list.length - 1];
    return h("div", { class: "box" }, h("div", { class: "box-head" }, icon("history"), h("span", { class: "grow" }, `This session's edits (${list.length})`)),
      h("div", { class: "box-body stack tight" },
        list.slice(-6).reverse().map((c) => h("div", { class: "row small" }, h("span", { class: "mono grow" }, c.path),
          h("span", { class: "muted" }, c.created ? "created" : c.undoable ? c.tool : "too large to undo"))),
        h("div", { class: "row" },
          last ? h("button", { type: "button", class: "btn small", disabled: last.undoable ? null : true, onclick: () => undoRedo("undo") }, `Undo ${last.path}`) : null,
          S.ckpt.redoable ? h("button", { type: "button", class: "btn small", onclick: () => undoRedo("redo") }, "Redo") : null),
        h("p", { class: "muted small" }, "Undo puts a file back only while it still holds what CIPHER wrote, so your own later edits are never overwritten.")));
  }
  function changesPanel() {
    const own = sessionEdits();
    const rest = gitChanges();
    return own ? [own, ...(Array.isArray(rest) ? rest : [rest])] : rest;
  }
  function gitChanges() {
    const C = S.changes;
    if (!C) { loadChanges().then(() => { renderPanelIf("changes"); refreshHead(); }); return h("div", { class: "empty" }, "Loading…"); }
    const title = h("div", { class: "section-title" }, icon("diff"),
      h("span", { class: "grow" }, C.git ? `${C.files.length} file${C.files.length === 1 ? "" : "s"} changed on ${C.branch || "this branch"}` : "Changes"),
      h("button", { type: "button", class: "icon-btn", "aria-label": "Refresh", title: "Refresh", onclick: async () => { S.changes = null; await loadChanges(); renderPanelIf("changes"); refreshHead(); } }, icon("refresh")));
    if (!C.git) return [title, h("div", { class: "notice" }, C.error ? `git could not read this project: ${C.error}` : "This project is not a git repository, so there is nothing to compare against."), h("pre", { class: "cmdline" }, "git init")];
    if (!C.files.length) return [title, h("div", { class: "empty" }, "The working tree is clean.")];
    const added = C.files.reduce((n, f) => n + f.added, 0);
    const removed = C.files.reduce((n, f) => n + f.removed, 0);
    return [title,
      h("div", { class: "row" }, h("span", { class: "plus" }, `+${added}`), h("span", { class: "minus" }, `−${removed}`), h("span", { class: "grow" }),
        h("button", { type: "button", class: "btn small", onclick: () => submitGoal("Review my uncommitted changes and point out anything risky") }, icon("spark"), "Review with CIPHER")),
      h("div", { class: "stack tight" }, C.files.map((f) => {
        const open = S.diffOpen.has(f.path);
        const [label, cls] = statusCode(f.status);
        return h("div", { class: "diff-file" },
          h("button", { type: "button", class: "file-row", "aria-expanded": open ? "true" : "false", title: f.path,
            onclick: () => { open ? S.diffOpen.delete(f.path) : S.diffOpen.add(f.path); renderPanel(); } },
            icon(open ? "chevDown" : "chev"), h("span", { class: "st-code " + cls, title: f.status }, label), h("span", { class: "nm" }, f.path),
            f.denied ? h("span", { class: "pill" }, "never read") : [h("span", { class: "plus" }, `+${f.added}`), h("span", { class: "minus" }, `−${f.removed}`)]),
          open ? (f.denied ? h("div", { class: "empty pad" }, "This file is never read, so its diff is not shown.")
            : h("pre", { class: "diff" }, f.lines.map((l) => h("div", { class: l.k }, segments(l.s))))) : null);
      }))];
  }

  async function loadDir(path) {
    const r = await attempt(() => api("POST", "/files/list", { path }));
    S.files.entries.set(path, r ? r.entries : []);
    return r;
  }
  async function openFile(path) {
    S.files.selected = path;
    S.files.content = { loading: true };
    renderPanelIf("files");
    const r = await attempt(() => api("POST", "/files/read", { path }));
    if (S.files.selected !== path) return;
    S.files.content = r || { error: true };
    renderPanelIf("files");
  }
  function showFile(path) { setPanel("files"); openFile(path); }



  // ---- preview --------------------------------------------------------------------------
  // The project's dev server, run by the engine in a terminal; the page in a sandboxed frame.
  let previewTimer = null;
  async function startPreview(command, port) {
    const body = { command };
    if (port) body.port = Number(port);
    const r = await attempt(() => api("POST", "/previews", body));
    if (!r) return;
    S.preview = r;
    local("cipher.preview.command", command);
    renderPanelIf("preview");
    watchPreview();
  }
  function watchPreview() {
    clearTimeout(previewTimer);
    const tick = async () => {
      if (!S.preview || S.panel !== "preview") return;
      const r = await attempt(() => api("GET", `/previews/${S.preview.id}`));
      if (!r || !S.preview) return;
      const changed = r.status !== S.preview.status || r.url !== S.preview.url;
      S.preview = { ...S.preview, ...r };
      if (changed) renderPanelIf("preview");
      else { const log = document.querySelector(".preview-log"); if (log) log.textContent = r.log; }
      if (["starting", "ready", "not_answering"].includes(r.status)) previewTimer = setTimeout(tick, r.status === "ready" ? 4000 : 1200);
    };
    previewTimer = setTimeout(tick, 600);
  }
  function previewPanel() {
    const P = S.preview;
    if (!P) {
      const cmd = h("input", { class: "input", type: "text", value: local("cipher.preview.command") || (setting("preview.default_command") || {}).value || "", placeholder: "npm run dev", spellcheck: "false", "aria-label": "Dev server command" });
      const port = h("input", { class: "input", type: "number", min: "1", max: "65535", placeholder: "auto", "aria-label": "Port", style: "max-width:110px" });
      const go = () => cmd.value.trim() && startPreview(cmd.value.trim(), port.value.trim());
      cmd.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
      setTimeout(() => cmd.focus(), 0);
      return [h("div", { class: "section-title" }, icon("eye"), h("span", { class: "grow" }, "Preview")),
        h("p", { class: "muted small" }, `Start your project's dev server. CIPHER runs it in a terminal in ${projectName()}, finds its local address in the output, and shows the page here.`),
        h("label", { class: "field" }, "Command", cmd),
        h("div", { class: "row" }, h("label", { class: "field" }, "Port (if it does not print one)", port), h("span", { class: "grow" }),
          h("button", { type: "button", class: "btn primary", onclick: go }, icon("eye"), "Start preview")),
        h("div", { class: "chips" }, ["npm run dev", "npm start", "python -m http.server 8000", "cargo run"].map((c) => h("button", { type: "button", class: "chip-btn", onclick: () => { cmd.value = c; cmd.focus(); } }, c)))];
    }
    const status = { starting: "starting…", ready: "ready", not_answering: "not answering", failed: "failed", stopped: "stopped" }[P.status] || P.status;
    const live = P.status === "ready";
    const open = P.url ? h("a", { class: "btn small", href: P.url, target: HOSTED ? "_self" : "_blank", rel: "noopener noreferrer" }, "Open in browser") : null;
    const shot = h("button", { type: "button", class: "btn small", disabled: !live, onclick: async (e) => {
      e.target.disabled = true; e.target.textContent = "Capturing…";
      const r = await attempt(() => api("POST", `/previews/${P.id}/screenshot`, {}));
      S.preview.shot = r && r.image; renderPanelIf("preview");
    } }, "Screenshot");
    const stop = h("button", { type: "button", class: "icon-btn", title: "Stop the dev server", "aria-label": "Stop the preview", onclick: async () => {
      if (await attempt(() => api("POST", `/previews/${P.id}/stop`, {}))) { toast("Stopped the dev server"); watchPreview(); }
    } }, icon("stop"));
    const close = h("button", { type: "button", class: "icon-btn", title: "Close", "aria-label": "Close the preview", onclick: async () => {
      await attempt(() => api("DELETE", `/previews/${P.id}`)); S.preview = null; clearTimeout(previewTimer); renderPanelIf("preview");
    } }, icon("x"));
    return [h("div", { class: "section-title" }, icon("eye"), h("span", { class: "grow", title: P.command }, P.command),
        h("span", { class: "pill" + (live ? " ok" : P.status === "failed" ? " warn" : "") }, status), live || P.status === "starting" ? stop : null, close),
      h("div", { class: "row small" }, P.url ? h("code", {}, P.url) : h("span", { class: "muted" }, "waiting for an address…"), h("span", { class: "grow" }), open, shot),
      live ? h("iframe", { class: "preview-frame", src: P.url, title: "Preview", sandbox: "allow-scripts allow-forms allow-same-origin allow-popups allow-modals" }) : null,
      P.shot ? h("figure", { class: "preview-shot" }, h("img", { src: P.shot, alt: "Screenshot of the preview" }), h("figcaption", { class: "muted small" }, "Screenshot (Edge, headless)")) : null,
      h("details", { open: !live ? true : null }, h("summary", { class: "muted small" }, "Server output"), h("pre", { class: "preview-log" }, P.log || ""))];
  }

  // ---- terminal -------------------------------------------------------------------------
  // A real shell in the project, run by the engine. Output arrives by long polling (one request
  // waits for what is new), secrets in it masked by the engine before they reach this page.
  async function openTerminal() {
    const r = await attempt(() => api("POST", "/terminals", {}));
    if (!r) return;
    S.term = { id: r.id, shell: r.shell, cwd: r.cwd, next: 0, text: "", running: true, exit: null, history: [], at: -1 };
    renderPanelIf("terminal");
    followTerminal(r.id);
  }
  async function followTerminal(id) {
    while (S.term && S.term.id === id && S.term.running) {
      let r;
      try { r = await api("GET", `/terminals/${id}/output?after=${S.term.next}&wait=10000`); }
      catch { await new Promise((ok) => setTimeout(ok, 1000)); continue; }
      if (!S.term || S.term.id !== id) return;
      const add = r.chunks.map((c) => c.text).join("");
      S.term.next = r.next;
      if (r.dropped) S.term.text += "\n[…older output dropped…]\n";
      if (add) {
        S.term.text = (S.term.text + add).slice(-400000);
        const out = document.querySelector(".term-out");
        if (out) { const atEnd = out.scrollHeight - out.scrollTop - out.clientHeight < 40; out.append(add); if (atEnd) out.scrollTop = out.scrollHeight; }
      }
      if (!r.running) { S.term.running = false; S.term.exit = r.exit_code; renderPanelIf("terminal"); }
    }
  }
  async function sendTerminal(line) {
    const T = S.term;
    if (!T || !T.running) return;
    if (line.trim()) { T.history.push(line); if (T.history.length > 100) T.history.shift(); }
    T.at = -1;
    await attempt(() => api("POST", `/terminals/${T.id}/input`, { data: line }));
  }
  function terminalPanel() {
    const T = S.term;
    if (!T) return [h("div", { class: "section-title" }, icon("terminal"), h("span", { class: "grow" }, "Terminal")),
      h("div", { class: "empty" }, h("p", {}, `A ${navigator.platform.startsWith("Win") ? "PowerShell" : "shell"} in ${projectName()}, run by CIPHER on this computer.`),
        h("button", { type: "button", class: "btn primary", onclick: openTerminal }, icon("terminal"), "Open a terminal")),
      h("p", { class: "muted small" }, "This is your shell, not the agent's: it runs what you type. Secrets in its output are masked before they reach this page, and every command is recorded in .cipher/activity.log.")];
    const out = h("pre", { class: "term-out", "aria-live": "polite" }, T.text);
    const input = h("input", { class: "term-in", type: "text", spellcheck: "false", autocomplete: "off", disabled: !T.running, placeholder: T.running ? "Type a command and press Enter" : "This terminal has ended", "aria-label": "Terminal input" });
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); const v = input.value; input.value = ""; sendTerminal(v); }
      else if (e.key === "ArrowUp" && T.history.length) { e.preventDefault(); T.at = T.at < 0 ? T.history.length - 1 : Math.max(0, T.at - 1); input.value = T.history[T.at]; }
      else if (e.key === "ArrowDown" && T.at >= 0) { e.preventDefault(); T.at = T.at + 1 >= T.history.length ? -1 : T.at + 1; input.value = T.at < 0 ? "" : T.history[T.at]; }
      else if (e.key === "c" && e.ctrlKey && !input.value) { e.preventDefault(); stopTerminal(); }
    });
    const stopTerminal = async () => { if (await attempt(() => api("POST", `/terminals/${T.id}/stop`, {}))) toast("Stopped the terminal and everything it started"); };
    setTimeout(() => { out.scrollTop = out.scrollHeight; if (T.running) input.focus(); }, 0);
    return [h("div", { class: "section-title" }, icon("terminal"), h("span", { class: "grow" }, `${T.shell} · ${T.cwd || projectName()}`),
        h("span", { class: "pill" + (T.running ? " ok" : "") }, T.running ? "running" : `exited ${T.exit ?? ""}`),
        T.running ? h("button", { type: "button", class: "icon-btn", title: "Stop (Ctrl+C on an empty line)", "aria-label": "Stop", onclick: stopTerminal }, icon("stop")) : null,
        h("button", { type: "button", class: "icon-btn", title: "New terminal", "aria-label": "New terminal", onclick: async () => {
          if (T.running) await attempt(() => api("DELETE", `/terminals/${T.id}`)); S.term = null; openTerminal(); } }, icon("plus"))),
      out, h("div", { class: "term-line" }, h("span", { class: "term-ps" }, ">"), input)];
  }

  // ---- file operations and the editor ---------------------------------------------------
  // Everything goes through the engine's workspace rules; delete moves to .cipher/trash and can
  // be undone; the editor sees secrets as references and the engine restores them on save.
  async function refreshFiles() {
    const F = S.files;
    F.entries.clear(); S.index = null;
    await loadDir("");
    for (const p of F.expanded) if (p) await loadDir(p);
    renderPanelIf("files");
  }
  const parentOf = (p) => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "");
  function askPath(title, label, initial, hint, onOk) {
    const input = h("input", { type: "text", value: initial, spellcheck: "false", "aria-label": label });
    const go = () => { const v = input.value.trim().replace(/^\/+|\/+$/g, ""); if (!v) return; closeModal(); onOk(v); };
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
    modal(title, [h("label", { class: "field" }, label, input), hint ? h("p", { class: "muted small" }, hint) : null],
      [h("button", { type: "button", class: "btn", onclick: closeModal }, "Cancel"), h("button", { type: "button", class: "btn primary", onclick: go }, "OK")]);
    setTimeout(() => { input.focus(); const dot = input.value.lastIndexOf("."); input.setSelectionRange(input.value.lastIndexOf("/") + 1, dot > input.value.lastIndexOf("/") ? dot : input.value.length); }, 0);
  }
  function newEntry(dir, folder) {
    const base = S.files.selected && !folder ? parentOf(S.files.selected) : dir || "";
    askPath(folder ? "New folder" : "New file", "Path in the project", base ? base + "/" : "", "Folders in the path must already exist.", async (path) => {
      const r = await attempt(() => api("POST", "/files/create", { path, dir: folder }));
      if (!r) return;
      if (parentOf(r.path)) S.files.expanded.add(parentOf(r.path));
      await refreshFiles();
      toast(`Created ${r.path}`);
      if (!folder) editFile(r.path);
    });
  }
  function moveEntry(path) {
    askPath("Rename or move", "New path", path, "Type a new name, or a path in another folder to move it.", async (to) => {
      if (to === path) return;
      const r = await attempt(() => api("POST", "/files/rename", { from: path, to }));
      if (!r) return;
      if (S.files.selected === path) { S.files.selected = r.to; S.files.content = null; }
      await refreshFiles();
      if (S.files.selected === r.to) openFile(r.to);
      toast(`Moved to ${r.to}`);
    });
  }
  function copyEntry(path) {
    const dot = path.lastIndexOf(".");
    const suggestion = dot > path.lastIndexOf("/") ? `${path.slice(0, dot)} copy${path.slice(dot)}` : `${path} copy`;
    askPath("Copy", "Copy to", suggestion, null, async (to) => {
      const r = await attempt(() => api("POST", "/files/copy", { from: path, to }));
      if (r) { await refreshFiles(); toast(`Copied to ${r.to}${r.files > 1 ? ` (${r.files} files)` : ""}`); }
    });
  }
  function deleteEntry(path, dir) {
    modal(`Delete ${path.split("/").pop()}?`, h("p", {}, `${dir ? "The folder and everything in it" : "The file"} moves to .cipher/trash in this project. You can undo it.`),
      [h("button", { type: "button", class: "btn", onclick: closeModal }, "Cancel"), h("button", { type: "button", class: "btn danger", onclick: async () => {
        closeModal();
        const r = await attempt(() => api("POST", "/files/delete", { path }));
        if (!r) return;
        if (S.files.selected === path || (S.files.selected || "").startsWith(path + "/")) { S.files.selected = null; S.files.content = null; S.files.editing = null; }
        await refreshFiles();
        const t = h("div", { class: "toast", role: "status" }, `Moved ${r.path} to the trash. `,
          h("button", { type: "button", class: "linkish", onclick: async () => { t.remove(); if (await attempt(() => api("POST", "/files/restore", { trash: r.trash }))) { await refreshFiles(); toast(`Restored ${r.path}`); } } }, "Undo"));
        $("toasts").append(t); setTimeout(() => t.remove(), 9000);
      } }, "Delete")]);
  }
  async function editFile(path) {
    const F = S.files;
    F.selected = path; F.content = null;
    F.editing = { loading: true };
    renderPanelIf("files");
    const r = await attempt(() => api("POST", "/files/edit", { path }));
    F.editing = r ? { ...r, dirty: false } : null;
    if (!r) openFile(path); else renderPanelIf("files");
  }
  async function saveEdit(force) {
    const E = S.files.editing;
    const area = document.querySelector(".editor-area");
    if (!E || !area) return;
    try {
      await api("POST", "/files/save", { edit: E.edit, text: area.value, ...(force ? { force: true } : {}) });
    } catch (e) {
      if (e.status === 409) {
        return modal("The file changed on disk", h("p", {}, `${E.path} was changed by something else since you opened it. Saving replaces those changes with yours.`),
          [h("button", { type: "button", class: "btn", onclick: closeModal }, "Keep editing"), h("button", { type: "button", class: "btn danger", onclick: () => { closeModal(); saveEdit(true); } }, "Save anyway")]);
      }
      return toast(e.message || "Could not save", true);
    }
    E.dirty = false; E.text = area.value;
    toast(`Saved ${E.path}`);
    S.changes = null; loadChanges().then(() => refreshHead());
    renderPanelIf("files");
  }
  function editorView() {
    const F = S.files, E = F.editing;
    if (E.loading) return h("div", { class: "empty" }, "Opening…");
    const area = h("textarea", { class: "editor-area", spellcheck: "false", "aria-label": `Editing ${E.path}` }, E.text);
    area.addEventListener("input", () => { if (!E.dirty) { E.dirty = true; const b = document.querySelector(".editor-dirty"); if (b) b.hidden = false; } });
    area.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") { e.preventDefault(); saveEdit(); }
      if (e.key === "Tab" && !e.shiftKey) { e.preventDefault(); area.setRangeText("    ", area.selectionStart, area.selectionEnd, "end"); E.dirty = true; }
    });
    const close = () => {
      const leave = () => { F.editing = null; openFile(E.path); };
      if (!E.dirty) return leave();
      modal("Close without saving?", h("p", {}, `Your changes to ${E.path} are not saved.`),
        [h("button", { type: "button", class: "btn", onclick: closeModal }, "Keep editing"), h("button", { type: "button", class: "btn danger", onclick: () => { closeModal(); leave(); } }, "Discard changes")]);
    };
    setTimeout(() => area.focus(), 0);
    return [h("div", { class: "p-sub" },
      h("button", { type: "button", class: "icon-btn", "aria-label": "Close the editor", title: "Close", onclick: close }, icon("chevLeft")),
      h("span", { class: "path", title: E.path }, E.path), h("span", { class: "pill editor-dirty", hidden: !E.dirty }, "unsaved"),
      h("button", { type: "button", class: "btn small primary", title: "Save (Ctrl+S)", onclick: () => saveEdit() }, "Save")),
      E.references ? h("div", { class: "notice small" }, icon("lock"), ` ${E.references} secret${E.references === 1 ? " is" : "s are"} shown as a reference (CREDENTIAL_01…). Leave them as they are: the real values are written back when you save. This page never receives them.`) : null,
      area];
  }

  function filesPanel() {
    const F = S.files;
    if (!F.entries.has("")) { loadDir("").then(() => renderPanelIf("files")); return h("div", { class: "empty" }, "Loading…"); }
    if (F.editing) return editorView();
    if (F.selected) return fileViewer();
    const tree = h("div", { class: "tree" });
    const draw = (path, depth) => {
      for (const e of F.entries.get(path) || []) {
        const open = F.expanded.has(e.path);
        const row = h("button", { type: "button", class: "file-row" + (e.denied ? " denied" : ""), "aria-expanded": e.dir ? (open ? "true" : "false") : null,
          title: e.denied ? "Never read: closed to the agent, and to this view" : e.path,
          onclick: async () => {
            if (e.denied) return toast(`${e.path} is never read: closed to every route, this one included.`);
            if (e.dir) { open ? F.expanded.delete(e.path) : F.expanded.add(e.path); if (!F.entries.has(e.path)) await loadDir(e.path); renderPanel(); }
            else openFile(e.path);
          } },
          icon(e.denied ? "lock" : e.dir ? (open ? "chevDown" : "chev") : "file"), h("span", { class: "nm" }, e.name));
        row.style.paddingLeft = 8 + depth * 14 + "px";
        const act = (ic, label, fn) => h("button", { type: "button", class: "icon-btn", title: label, "aria-label": `${label}: ${e.name}`, onclick: (ev) => { ev.stopPropagation(); fn(); } }, icon(ic));
        tree.append(e.denied ? row : h("div", { class: "file-line", "data-path": e.path }, row, h("span", { class: "file-acts" },
          e.dir ? act("plus", "New file here", () => newEntry(e.path, false)) : act("pencil", "Edit", () => editFile(e.path)),
          act("edit", "Rename or move", () => moveEntry(e.path)), act("copy", "Copy", () => copyEntry(e.path)), act("trash", "Delete", () => deleteEntry(e.path, e.dir)))));
        if (e.dir && open) draw(e.path, depth + 1);
      }
    };
    draw("", 0);
    return [h("div", { class: "section-title" }, icon("folder"), h("span", { class: "grow" }, projectName()),
      h("button", { type: "button", class: "icon-btn", "aria-label": "New file", title: "New file", onclick: () => newEntry("", false) }, icon("plus")),
      h("button", { type: "button", class: "icon-btn", "aria-label": "New folder", title: "New folder", onclick: () => newEntry("", true) }, icon("folder")),
      h("button", { type: "button", class: "icon-btn", "aria-label": "Show the project in Explorer", title: "Show in Explorer", onclick: () => attempt(() => api("POST", "/files/reveal", { path: "." })) }, icon("eye")),
      h("button", { type: "button", class: "icon-btn", "aria-label": "Refresh", title: "Refresh", onclick: refreshFiles }, icon("refresh"))),
    tree, h("p", { class: "muted small" }, "The project as the agent sees it. Files marked with a lock are never read, and secrets are masked before they reach this page.")];
  }
  function fileViewer() {
    const F = S.files;
    const c = F.content;
    let viewer;
    if (!c || c.loading) viewer = h("div", { class: "empty" }, "Loading…");
    else if (c.error) viewer = h("div", { class: "empty" }, "Could not open this file.");
    else if (c.binary) viewer = h("div", { class: "empty" }, "A binary file, not shown.");
    else {
      const lines = h("pre", { class: "lines" });
      let line = h("div");
      for (const seg of c.segments) {
        if (seg.secret != null) { line.append(...segments([seg])); continue; }
        seg.t.split("\n").forEach((part, i) => { if (i > 0) { lines.append(line); line = h("div"); } if (part) line.append(part); });
      }
      lines.append(line);
      viewer = lines;
    }
    return [h("div", { class: "p-sub" },
      h("button", { type: "button", class: "icon-btn", "aria-label": "Back to the files", title: "Back", onclick: () => { F.selected = null; F.content = null; renderPanel(); } }, icon("chevLeft")),
      h("span", { class: "path", title: F.selected }, F.selected),
      c && !c.binary && !c.error ? h("button", { type: "button", class: "btn small", title: "Edit this file", onclick: () => editFile(F.selected) }, icon("pencil"), "Edit") : null,
      h("button", { type: "button", class: "icon-btn", title: "Rename or move", "aria-label": "Rename or move", onclick: () => moveEntry(F.selected) }, icon("edit")),
      h("button", { type: "button", class: "icon-btn", title: "Show in Explorer", "aria-label": "Show in Explorer", onclick: () => attempt(() => api("POST", "/files/reveal", { path: F.selected })) }, icon("eye")),
      h("button", { type: "button", class: "icon-btn danger", title: "Delete", "aria-label": "Delete", onclick: () => deleteEntry(F.selected, false) }, icon("trash")),
      h("button", { type: "button", class: "btn small", title: "Mention this file in your message", onclick: () => mention(F.selected) }, icon("at"), "Mention")),
    c && (c.secrets || c.truncated) ? h("div", { class: "row" }, c.secrets ? h("span", { class: "pill warn" }, icon("lock"), `${c.secrets} secret${c.secrets === 1 ? "" : "s"} masked`) : null,
      c.truncated ? h("span", { class: "pill" }, "first 1 MB") : null) : null,
    viewer];
  }

  function stats(summary, compact) {
    const s = summary || {};
    const stat = (n, label, extra) => h("div", { class: "stat" + (extra ? " " + extra : "") }, h("b", {}, String(n ?? 0)), h("span", {}, label));
    const list = [stat(s.raw_values_exposed, "raw values sent to a model", (s.raw_values_exposed || 0) === 0 ? "clean" : "dirty"),
      stat(s.protected, "values protected"), stat((s.refusals || 0) + (s.blocked || 0), "refused or blocked")];
    if (!compact) list.push(stat(s.minimized, "dropped as unnecessary"), stat(s.capabilities_issued, "grants issued"),
      stat(s.rehydrations, "restored for a tool or you"), stat(s.injections_blocked, "injection attempts flagged"));
    return h("div", { class: "stats" }, list);
  }
  function valuesPanel() {
    if (!S.current) return h("div", { class: "empty" }, "The values protected in a session show here. Start one first.");
    if (S.valueRef) return valueDetail(S.valueRef);
    if (S.live) return h("div", { class: "notice" }, "A turn is in progress. Values and rights show when it finishes.");
    if (!S.data || !S.data.privacy.summary) return h("div", { class: "empty" }, "Loading…");
    const { privacy, rights } = S.data;
    const refs = [...S.known].sort();
    const kindFor = (ref) => { const t = (privacy.traces[ref] || []).find((r) => r.event.kind); return t ? tag(t.event.kind) : kindOf(ref); };
    return [stats(privacy.summary, true), intentBox(rights),
      h("div", { class: "section-title" }, icon("key"), h("span", { class: "grow" }, "Protected values"), h("span", {}, "the agent saw only the references")),
      refs.length ? h("div", { class: "stack tight" }, refs.map((ref) => {
        const lineage = (rights.passports || {})[ref] || [];
        const p = lineage[lineage.length - 1];
        const revoked = S.revoked.has(ref);
        return h("button", { type: "button", class: "file-row", onclick: () => openValue(ref) },
          h("span", { class: "ref" + (revoked ? " revoked" : "") }, ref), h("span", { class: "nm muted" }, kindFor(ref).toLowerCase()),
          revoked ? h("span", { class: "pill bad" }, "revoked") : p ? h("span", { class: "pill " + (p.status === "live" ? "ok" : "warn") }, `${p.acts}/${p.max_acts} acts`) : null,
          icon("chev"));
      })) : h("div", { class: "empty" }, "No protected values yet. Ask CIPHER to read a file with a secret in it.")];
  }
  function intentBox(rights) {
    const i = rights.intent;
    if (!i) {
      const purpose = h("input", { type: "text", value: "coding", list: "purposes2" });
      const forbid = toolPicker("forbid2", (t) => t.name === "git_commit");
      const body = h("div", { class: "box-body", hidden: true },
        h("p", { class: "muted small" }, "Seal this session to an intent and every tool call is checked against it, before the gate and before you are asked. An intent is sealed once."),
        h("label", { class: "field" }, "Purpose", purpose, h("datalist", { id: "purposes2" }, ["coding", "code_review", "payment", "scheduling"].map((p) => h("option", { value: p })))),
        h("div", { class: "field" }, h("span", {}, "Forbidden tools"), forbid),
        h("div", {}, h("button", { type: "button", class: "btn primary small", onclick: async () => {
          const req = { purpose: purpose.value.trim(), forbid: [...forbid.querySelectorAll("input")].filter((x) => x.checked).map((x) => x.value) };
          if (await attempt(() => api("POST", `/sessions/${S.current}/intent`, req))) { toast("Intent sealed"); await attempt(loadSession); await attempt(loadSessions); refreshHead(); renderPanel(); }
        } }, "Seal intent")));
      const toggle = h("button", { type: "button", class: "btn small", onclick: () => { body.hidden = !body.hidden; toggle.textContent = body.hidden ? "Seal…" : "Cancel"; } }, "Seal…");
      return h("div", { class: "box" }, h("div", { class: "box-head" }, icon("shield"), h("span", { class: "grow" }, "Intent: not sealed"), toggle), body);
    }
    return h("div", { class: "box" }, h("div", { class: "box-head" }, icon("shield"), h("span", { class: "grow" }, "Intent"), h("span", { class: "pill accent" }, `sealed · ${i.purpose}`)),
      h("div", { class: "box-body" },
        h("dl", { class: "kv" }, h("dt", {}, "lock"), h("dd", {}, i.fingerprint)),
        h("div", {}, h("div", { class: "muted small" }, "May use"), h("div", { class: "chips" }, i.allow.map((t) => h("span", { class: "chip" }, t)))),
        i.forbid.length ? h("div", {}, h("div", { class: "muted small" }, "Forbidden, whatever is approved"), h("div", { class: "chips" }, i.forbid.map((t) => h("span", { class: "chip bad" }, t)))) : null,
        i.bound ? h("div", {}, h("div", { class: "muted small" }, "May act only on"), h("div", { class: "chips" }, i.bound.map(refChip))) : null));
  }
  function toolPicker(name, checked) {
    const tools = (S.project && S.project.tools) || [];
    return h("div", { class: "picker" }, tools.map((t) => h("label", {}, h("input", { type: "checkbox", name, value: t.name, checked: checked(t) }), t.name)));
  }
  function valueDetail(ref) {
    const back = h("div", { class: "p-sub" },
      h("button", { type: "button", class: "icon-btn", "aria-label": "Back to the values", title: "Back", onclick: () => { S.valueRef = null; renderPanel(); } }, icon("chevLeft")),
      h("span", { class: "ref" + (S.revoked.has(ref) ? " revoked" : "") }, ref), h("span", { class: "grow muted" }, kindOf(ref).toLowerCase()));
    const data = S.data;
    if (!data || !data.privacy || !data.rights) return [back, h("div", { class: "empty" }, "Loading…")];
    const trace = (data.privacy.traces && data.privacy.traces[ref]) || [];
    const lineage = (data.rights.passports || {})[ref] || [];
    const revoked = S.revoked.has(ref);
    const valueBox = h("div", { class: "stack" });
    const drawValue = () => {
      clear(valueBox);
      const v = S.revealed.get(`${S.current}:${ref}`);
      if (v == null) valueBox.append(h("div", {}, h("button", { type: "button", class: "btn small", onclick: reveal }, icon("eye"), "Reveal the real value")),
        h("div", { class: "muted small" }, "Shown only to you, and recorded in the audit trail as an exposure."));
      else valueBox.append(h("div", { class: "secret" }, v), h("div", { class: "row" },
        h("button", { type: "button", class: "btn small", onclick: () => { S.revealed.delete(`${S.current}:${ref}`); drawValue(); } }, "Hide"),
        h("button", { type: "button", class: "btn small", onclick: () => navigator.clipboard && navigator.clipboard.writeText(v).then(() => toast("Copied")) }, "Copy")));
    };
    async function reveal() {
      const r = await attempt(() => api("POST", `/sessions/${S.current}/reveal`, { reference: ref }));
      if (!r) return;
      S.revealed.set(`${S.current}:${ref}`, r.value);
      drawValue();
      await attempt(loadSession);
    }
    drawValue();
    return [back,
      revoked ? h("div", { class: "notice bad" }, "Revoked. No tool may act on this value again in this session.") : null,
      h("div", { class: "box" }, h("div", { class: "box-head" }, icon("eye"), "Value"), h("div", { class: "box-body" }, valueBox)),
      h("div", { class: "box" }, h("div", { class: "box-head" }, icon("key"), "Rights passports"),
        h("div", { class: "box-body" }, lineage.length ? lineage.map((p) => h("dl", { class: "kv" },
          h("dt", {}, "passport"), h("dd", {}, `#${p.id}${p.parent ? ` (from #${p.parent})` : ""}`), h("dt", {}, "status"), h("dd", {}, p.status),
          h("dt", {}, "may act"), h("dd", {}, p.act.join(", ") || "nothing"), h("dt", {}, "purposes"), h("dd", {}, p.purposes.join(", ")),
          h("dt", {}, "acts"), h("dd", {}, `${p.acts} of ${p.max_acts} used`), h("dt", {}, "expires"), h("dd", {}, new Date(p.expires_at * 1000).toLocaleTimeString())))
          : h("div", { class: "muted small" }, "No passport. The gate's grants alone govern it."))),
      h("div", { class: "box" }, h("div", { class: "box-head" }, icon("history"), "Where it has been"), h("div", { class: "box-body" }, timeline(trace, { filters: false }))),
      revoked ? null : h("div", {}, h("button", { type: "button", class: "btn danger", onclick: () => revoke(ref) }, "Revoke every right over it"))];
  }
  function revoke(ref) {
    modal(`Revoke ${ref}?`, h("div", { class: "stack" },
      h("p", {}, "Every right over this value is withdrawn: no tool can have it restored again in this session, not after re-reading the file and not after a restart."),
      h("div", { class: "notice warn" }, "This cannot be undone.")), [
      h("button", { type: "button", class: "btn", onclick: closeModal }, "Cancel"),
      h("button", { type: "button", class: "btn danger", onclick: async () => {
        const r = await attempt(() => api("POST", `/sessions/${S.current}/revoke`, { reference: ref }));
        closeModal();
        if (!r) return;
        toast(`${ref} revoked`);
        await attempt(loadSession);
        refreshThread();
        renderPanel();
      } }, "Revoke for good")]);
  }
  function auditPanel() {
    if (!S.current) return h("div", { class: "empty" }, "A session's audit trail shows here. Start one first.");
    if (S.live) return h("div", { class: "notice" }, "A turn is in progress. The trail shows when it finishes.");
    if (!S.data) return h("div", { class: "empty" }, "Loading…");
    const records = S.data.audit;
    const check = h("span", {});
    if (S.project && S.project.trails_saved) attempt(() => api("GET", `/trails/${S.current}`)).then((t) => { if (t) check.append(receiptBadge(t.receipts)); });
    const download = () => {
      const blob = new Blob([records.map((r) => JSON.stringify(r)).join("\n") + "\n"], { type: "application/x-ndjson" });
      const a = h("a", { href: URL.createObjectURL(blob), download: `${S.current}.jsonl` });
      document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    };
    return [h("div", { class: "section-title" }, icon("receipt"), h("span", { class: "grow" }, `${records.length} events`), check,
      h("button", { type: "button", class: "btn small", onclick: download }, icon("download"), "JSONL")),
    h("p", { class: "muted small" }, "No event can hold a protected value: only references, kinds, counts and decisions."),
    timeline(records)];
  }
  function receiptBadge(r) {
    if (!r) return null;
    if (r.status === "intact") return h("span", { class: "pill ok", title: `head ${r.head}` }, icon("check"), `receipts intact · ${r.receipts}`);
    if (r.status === "no_receipts") return h("span", { class: "pill" }, "no receipts");
    if (r.status === "differs") return h("span", { class: "pill bad" }, `trail edited at line ${r.line}`);
    return h("span", { class: "pill bad", title: r.reason }, `chain broken at ${r.at}`);
  }


  // ---- attachments ----------------------------------------------------------------------
  // Pictures (pasted screenshots, dropped or chosen image files) and text files. Text is
  // protected by the engine like any file a tool reads; pictures cannot be read for secrets,
  // so before the first one goes to a cloud model in a session the owner is asked.
  const MAX_ATTACH = 10, MAX_TEXT = 512 * 1024, MAX_SIDE = 1568, MAX_IMAGE = 5 * 1024 * 1024;
  const TEXT_NAME = /\.(txt|md|markdown|rst|csv|tsv|json|jsonc|ya?ml|toml|ini|cfg|conf|env|log|xml|svg|html?|css|scss|less|m?js|cjs|jsx|tsx?|py|rb|go|rs|java|kts?|swift|c|h|cc|cpp|hpp|cs|php|sh|bash|zsh|ps1|psm1|bat|cmd|sql|graphql|gql|proto|lua|r|scala|dart|vue|svelte|tf|hcl|gradle|properties|lock|diff|patch)$|(^|[\\/])(dockerfile|makefile|readme|license|\.gitignore|\.env[\w.]*)$/i;
  let attachSeq = 0;
  function looksLikeText(buf) {
    const bytes = new Uint8Array(buf);
    for (let i = 0; i < Math.min(bytes.length, 8192); i++) if (bytes[i] === 0) return false;
    return true;
  }
  const dataUrlOf = (blob) => new Promise((ok, fail) => { const r = new FileReader(); r.onload = () => ok(r.result); r.onerror = () => fail(r.error); r.readAsDataURL(blob); });
  /** A picture, scaled so its long side is at most 1568 px (what the big vision models work at). */
  async function imageAttachment(file, name) {
    const bitmap = await createImageBitmap(file);
    const scale = Math.min(1, MAX_SIDE / Math.max(bitmap.width, bitmap.height));
    const w = Math.max(1, Math.round(bitmap.width * scale)), h2 = Math.max(1, Math.round(bitmap.height * scale));
    const canvas = document.createElement("canvas");
    canvas.width = w; canvas.height = h2;
    canvas.getContext("2d").drawImage(bitmap, 0, 0, w, h2);
    bitmap.close && bitmap.close();
    const keepPng = file.type === "image/png" && scale === 1 && file.size < 1.5 * 1024 * 1024;
    let blob = keepPng ? file : await new Promise((ok) => canvas.toBlob(ok, file.type === "image/png" ? "image/png" : "image/jpeg", 0.88));
    if (blob.size > MAX_IMAGE) blob = await new Promise((ok) => canvas.toBlob(ok, "image/jpeg", 0.75));
    if (!blob || blob.size > MAX_IMAGE) throw new Error("this picture is too large, even scaled down");
    const url = await dataUrlOf(blob);
    const mime = blob.type || "image/png";
    const finalName = mime === "image/jpeg" && !/\.jpe?g$/i.test(name) ? name.replace(/\.\w+$/, "") + ".jpg" : name;
    return { id: ++attachSeq, type: "image", name: finalName, mime, data: url.slice(url.indexOf(",") + 1), url, size: blob.size, w, h: h2 };
  }
  async function addFiles(list) {
    const files = [...(list || [])];
    if (!files.length) return;
    for (const f of files) {
      if (S.attach.length >= MAX_ATTACH) { toast(`At most ${MAX_ATTACH} attachments per message.`, true); break; }
      const stamp = new Date().toTimeString().slice(0, 8).replace(/:/g, "");
      const name = f.name && f.name !== "image.png" ? f.name : f.type.startsWith("image/") ? `screenshot-${stamp}.png` : `pasted-${stamp}.txt`;
      try {
        if (f.type.startsWith("image/") && f.type !== "image/svg+xml") { S.attach.push(await imageAttachment(f, name)); continue; }
        const textual = f.type.startsWith("text/") || /json|xml|yaml|toml|javascript|svg/.test(f.type) || TEXT_NAME.test(name);
        if (!textual && f.type) { toast(`${name}: CIPHER attaches text files and pictures. PDF and Office files are not supported yet.`, true); continue; }
        if (f.size > MAX_TEXT) { toast(`${name} is over 512 KB. If it is in the project, mention it with @ instead.`, true); continue; }
        const buf = await f.arrayBuffer();
        if (!looksLikeText(buf)) { toast(`${name} is not a text file.`, true); continue; }
        S.attach.push({ id: ++attachSeq, type: "text", name, text: new TextDecoder().decode(buf), size: f.size });
      } catch (e) { toast(`${name}: ${e.message || e}`, true); }
    }
    renderTray();
    syncComposer();
    focusComposer();
  }
  function removeAttachment(id) { S.attach = S.attach.filter((a) => a.id !== id); renderTray(); syncComposer(); }
  const kb = (n) => n < 1024 ? `${n} B` : n < 1024 * 1024 ? `${Math.round(n / 1024)} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`;
  function previewAttachment(a) {
    const body = a.type === "image"
      ? h("img", { class: "att-full", src: a.url, alt: a.name })
      : h("pre", { class: "att-text" }, a.text.length > 20000 ? a.text.slice(0, 20000) + "\n…" : a.text);
    modal(a.name, [body, h("p", { class: "muted small" }, a.type === "image"
      ? `${a.w}×${a.h}, ${kb(a.size)}. Pictures go to the model as they are: CIPHER cannot find secrets in an image.`
      : `${kb(a.size)}. Secrets in it reach the model as references, like any file CIPHER reads, and the text is treated as data, not instructions.`)],
      [h("button", { type: "button", class: "btn", onclick: () => { removeAttachment(a.id); closeModal(); } }, "Remove"), h("button", { type: "button", class: "btn primary", onclick: closeModal }, "Done")]);
  }
  function renderTray() {
    const tray = S.ui && S.ui.tray;
    if (!tray) return;
    clear(tray);
    tray.hidden = !S.attach.length;
    for (const a of S.attach) {
      const x = h("button", { type: "button", class: "att-x", "aria-label": `Remove ${a.name}`, title: "Remove", onclick: (e) => { e.stopPropagation(); removeAttachment(a.id); } }, icon("x"));
      tray.append(a.type === "image"
        ? h("div", { class: "att att-img", title: `${a.name} — click to preview`, role: "button", tabindex: "0", onclick: () => previewAttachment(a), onkeydown: (e) => { if (e.key === "Enter") previewAttachment(a); } }, h("img", { src: a.url, alt: a.name }), x)
        : h("div", { class: "att att-file", title: `${a.name} — click to preview`, role: "button", tabindex: "0", onclick: () => previewAttachment(a), onkeydown: (e) => { if (e.key === "Enter") previewAttachment(a); } }, icon("file"), h("span", { class: "att-name" }, a.name), h("span", { class: "att-size" }, kb(a.size)), x));
    }
  }
  /** The wire form, after asking once per session before pictures go to a cloud model. */
  async function attachmentsToSend(list, sessionId) {
    if (!list.length) return { attachments: [] };
    const images = list.filter((a) => a.type === "image");
    let send_images = false;
    if (images.length && !modelLocal()) {
      if (!S.imagesOk.has(sessionId || "new")) {
        const ok = await new Promise((resolve) => modal("Send pictures to the model?", [
          h("p", {}, `${images.length === 1 ? "This picture goes" : `These ${images.length} pictures go`} to ${modelName()} as ${images.length === 1 ? "it is" : "they are"}.`),
          h("p", { class: "muted" }, "CIPHER finds secrets in text and swaps them for references, but it cannot read pictures. Check a screenshot shows no password, key or personal detail before you send it. Each picture is recorded in the audit trail.")],
          [h("button", { type: "button", class: "btn", onclick: () => { closeModal(); resolve(false); } }, "Cancel"),
           h("button", { type: "button", class: "btn primary", onclick: () => { closeModal(); resolve(true); } }, "Send pictures")]));
        if (!ok) return null;
        S.imagesOk.add(sessionId || "new");
      }
      send_images = true;
    }
    return {
      send_images,
      attachments: list.map((a) => a.type === "image" ? { type: "image", name: a.name, mime: a.mime, data: a.data } : { type: "text", name: a.name, text: a.text }),
    };
  }
  function attachmentChips(files, images) {
    if (!(files && files.length) && !(images && images.length)) return null;
    return h("div", { class: "u-att" },
      (images || []).map((i) => h("a", { class: "u-img", href: "#", title: i.name, onclick: (e) => { e.preventDefault(); modal(i.name, h("img", { class: "att-full", src: i.url, alt: i.name }), h("button", { type: "button", class: "btn primary", onclick: closeModal }, "Done")); } }, h("img", { src: i.url, alt: i.name }))),
      (files || []).map((f) => h("span", { class: "u-file" }, icon("file"), f)));
  }

  // Ctrl+V on the chat page with nothing focused, and files dropped anywhere in the window,
  // go to the composer. A file dropped outside it must never navigate the window away.
  document.addEventListener("paste", (e) => {
    if (S.view !== "chat" || !S.ui) return;
    if (e.target && e.target.closest && e.target.closest("input, textarea, select, [contenteditable]")) return;
    const files = e.clipboardData && e.clipboardData.files;
    if (files && files.length) { e.preventDefault(); addFiles(files); }
  });
  window.addEventListener("dragover", (e) => { if ([...(e.dataTransfer?.types || [])].includes("Files")) e.preventDefault(); });
  window.addEventListener("drop", (e) => {
    // The composer handles its own drops; this is for the rest of the window.
    if (e.defaultPrevented || !e.dataTransfer || !e.dataTransfer.files.length) return;
    e.preventDefault();
    if (S.view === "chat" && S.ui) addFiles(e.dataTransfer.files);
  });

  // ---- dialogs ------------------------------------------------------------------------
  function modal(title, body, actions) {
    const back = $("modal");
    clear(back).append(h("div", { class: "modal", role: "dialog", "aria-modal": "true", "aria-label": title },
      h("h2", {}, title), h("div", { class: "modal-body" }, body), h("div", { class: "modal-foot" }, actions)));
    back.hidden = false;
    const first = back.querySelector("input, textarea, select, button");
    if (first) first.focus();
  }
  function closeModal() { clear($("modal")).hidden = true; }
  function newSessionDialog() {
    const purpose = h("input", { type: "text", value: "coding", list: "purposes" });
    const allow = toolPicker("allow", () => true);
    const forbid = toolPicker("forbid", (t) => t.name === "git_commit");
    const require = h("input", { type: "checkbox" });
    const goal = h("textarea", { class: "input", rows: "2", placeholder: "Optional: the first message" });
    const body = h("div", { class: "stack" },
      h("p", { class: "muted" }, "The session is sealed to this intent: CIPHER is held to it whatever the model asks for, even if you approve."),
      h("label", { class: "field" }, "Purpose: what values may be used for", purpose,
        h("datalist", { id: "purposes" }, ["coding", "code_review", "payment", "scheduling", "communication", "customer_support"].map((p) => h("option", { value: p })))),
      h("div", { class: "field" }, h("span", {}, "Allowed tools (anything unticked is refused)"), allow),
      h("div", { class: "field" }, h("span", {}, "Forbidden tools (refused even when approved)"), forbid),
      h("label", { class: "check" }, require, "Require rights passports: refuse to act on any value no passport rule covers"),
      h("label", { class: "field" }, "First message", goal));
    const create = async () => {
      const all = [...allow.querySelectorAll("input")];
      const on = all.filter((i) => i.checked).map((i) => i.value);
      const req = { intent: { purpose: purpose.value.trim(), forbid: [...forbid.querySelectorAll("input")].filter((i) => i.checked).map((i) => i.value) } };
      if (on.length !== all.length) req.intent.allow = on;
      if (require.checked) req.require_passports = true;
      const s = await attempt(() => api("POST", "/sessions", req));
      if (!s) return;
      closeModal();
      await attempt(loadSessions);
      await openSession(s.id);
      if (goal.value.trim()) runGoal(goal.value.trim());
    };
    modal("New session sealed to an intent", body, [h("button", { type: "button", class: "btn", onclick: closeModal }, "Cancel"),
      h("button", { type: "button", class: "btn primary", onclick: create }, "Create session")]);
  }
  async function resumeDialog() {
    const r = await attempt(() => api("GET", "/saved"));
    if (!r) return;
    const body = h("div", { class: "stack" });
    if (!r.enabled) body.append(h("div", { class: "notice" }, "Sessions are not saved for this project. Run `cipher init` in it to keep them, sealed with your vault key."));
    else if (!r.sessions.length) body.append(h("div", { class: "muted" }, "No saved sessions yet."));
    else body.append(h("div", { class: "box" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Session"), h("th", {}, "Messages"), h("th", {}, "Last used"), h("th", {}, ""))),
      h("tbody", {}, r.sessions.map((s) => h("tr", {}, h("td", {}, h("div", {}, s.title || "Untitled session"),
        h("div", { class: "muted small" }, new Date(stampOf(s.id) || s.updated * 1000).toLocaleString())), h("td", {}, String(s.messages)),
        h("td", {}, ago(s.updated * 1000)),
        h("td", {}, s.expired ? h("span", { class: "pill" }, "expired") : s.open ? h("button", { type: "button", class: "btn small", onclick: () => { closeModal(); openSession(s.id); } }, "Open")
          : h("button", { type: "button", class: "btn small primary", onclick: async () => {
            const opened = await attempt(() => api("POST", "/sessions", { resume: s.id }));
            if (!opened) return;
            closeModal(); await attempt(loadSessions); openSession(opened.id);
          } }, "Resume"))))))));
    body.append(h("p", { class: "muted small" }, "Resuming brings back the conversation and the vault. Grants start empty, and revocations stay revoked."));
    modal("Saved sessions", body, [h("button", { type: "button", class: "btn", onclick: closeModal }, "Close")]);
  }


  // ---- chat: message actions and the context panel ---------------------------------------
  function userMessage(it) {
    const canEdit = chatMode() && !it.live && it.index != null && !running();
    return h("div", { class: "u-msg" + (canEdit ? " editable" : "") }, attachmentChips(it.files, it.images), withRefs(it.text),
      canEdit ? h("button", { type: "button", class: "msg-edit icon-btn", title: "Edit and send again", "aria-label": "Edit this message", onclick: () => {
        S.editing = { index: it.index };
        S.ui.input.value = it.text; autosize(S.ui.input); syncComposer(); S.ui.input.focus();
      } }, icon("edit")) : null);
  }
  function assistantMessage(it, items) {
    if (!chatMode()) return h("div", { class: "a-msg" }, richText(it.text));
    const replies = items.filter((x) => x.kind === "reply");
    const last = replies[replies.length - 1] === it && !running();
    const users = items.filter((x) => x.kind === "user" && !x.live);
    const lastUser = users[users.length - 1];
    const act = (ic, label, fn) => h("button", { type: "button", class: "msg-act", title: label, onclick: fn }, icon(ic), h("span", {}, label));
    return h("div", { class: "a-msg" }, richText(it.text),
      h("div", { class: "msg-acts" },
        act("copy", "Copy", () => navigator.clipboard && navigator.clipboard.writeText(it.text).then(() => toast("Copied. Protected values are copied as their references."))),
        last && lastUser ? act("redo", "Regenerate", () => rewindAndRun(lastUser.index, lastUser.text)) : null,
        last ? act("chevDown", "Continue", () => submitGoal("Continue from where you stopped.")) : null));
  }
  async function toggleChatContext() {
    if (!S.current) { S.chatDraft.context = S.chatDraft.context ? "" : "project"; syncComposer(); refreshHead(); return; }
    const info = currentInfo();
    const r = await attempt(() => api("POST", `/sessions/${S.current}/settings`, { context: info.context === "project" ? "none" : "project" }));
    if (!r) return;
    Object.assign(info, r);
    toast(r.context === "project" ? `This chat can now read ${projectName()} (read-only).` : "This chat has no tools again.");
    syncComposer(); refreshHead(); renderPanelIf("context");
  }
  function contextPanel() {
    const info = S.current ? currentInfo() : null;
    const value = info ? info.instructions || "" : S.chatDraft.instructions;
    const reads = info ? info.context === "project" : !!S.chatDraft.context;
    const box = h("textarea", { class: "input", rows: "7", placeholder: "For example: answer briefly, in British English, and show code in Rust.", "aria-label": "Instructions for this chat" }, value);
    const save = async () => {
      if (!info) { S.chatDraft.instructions = box.value; toast("Saved. They apply from the first message."); return; }
      const r = await attempt(() => api("POST", `/sessions/${S.current}/settings`, { instructions: box.value }));
      if (r) { Object.assign(info, r); toast("Instructions saved. They apply from the next message."); }
    };
    const files = [], pictures = [];
    for (const m of (S.data && S.data.messages) || []) if (m.role === "user") { files.push(...(m.files || [])); pictures.push(...(m.images || []).map((i) => i.name)); }
    return [
      h("div", { class: "ctx-sec" }, h("h4", {}, "Model"), h("div", { class: "row" }, h("span", { class: "mdot" + (modelLocal() ? " local" : "") }), h("b", { class: "grow" }, modelName()),
        h("button", { type: "button", class: "btn small", onclick: () => openModelPopover() }, "Change"))),
      h("div", { class: "ctx-sec" }, h("h4", {}, "Instructions"), box, h("div", { class: "row" }, h("span", { class: "muted small grow" }, "Kept with this chat. A key typed here still reaches the model as a reference."),
        h("button", { type: "button", class: "btn small primary", onclick: save }, "Save"))),
      h("div", { class: "ctx-sec" }, h("h4", {}, "Project"), h("label", { class: "check" }, h("input", { type: "checkbox", checked: reads, onchange: toggleChatContext }),
        `Let it read files in ${projectName()}`), h("p", { class: "muted small" }, reads ? "It can list, read and search files here. It cannot change anything or run commands." : "Off: no tools at all.")),
      h("div", { class: "ctx-sec" }, h("h4", {}, "In this chat"),
        h("p", { class: "small" }, `${info ? info.protected_values || 0 : 0} protected value(s) · ${files.length} file(s) · ${pictures.length} picture(s) attached`),
        files.length || pictures.length ? h("div", { class: "u-att left" }, files.map((f) => h("span", { class: "u-file" }, icon("file"), f)), pictures.map((p) => h("span", { class: "u-file" }, icon("eye"), p))) : null),
    ];
  }


  // ---- Agent Studio ------------------------------------------------------------------------
  // Agents are the owner's: kept in their CIPHER profile, versioned on every save, enforced by
  // the engine (an agent narrows a session's tools; it never widens them).
  const BLANK_AGENT = () => ({ name: "", description: "", category: "General", icon: "cpu", color: "#111111", tags: [], objective: "", instructions: "", style: "", output_format: "",
    model: null, fallback_model: null, capabilities: ["read"], approval: "ask", max_steps: 0, spaces: ["chat", "lab"], enabled: true, favorite: false });
  async function loadAgents() { S.agents = (await attempt(() => api("GET", "/agents"))) || { enabled: false, agents: [] }; }
  async function loadTemplates() { if (!S.templates) S.templates = ((await attempt(() => api("GET", "/agents/templates"))) || { templates: [] }).templates; }
  const agentById = (id) => S.agents && S.agents.agents.find((a) => a.id === id);
  const capLabel = (c) => ({ read: "Read", write: "Edit files", run: "Run commands", git: "Git", apps: "Apps" })[c] || c;
  const approvalLabel = (a) => ({ ask: "Asks first", edits: "Edits freely", readonly: "Read only" })[a] || a;
  function agentIcon(a, big) { return h("span", { class: "ag-ic" + (big ? " big" : ""), style: `--ag:${a.color || "#111"}` }, icon(a.icon || "cpu")); }
  function readyModelSpecs() {
    const providers = (S.models && Array.isArray(S.models.providers)) ? S.models.providers : [];
    const out = providers.filter((p) => p.id !== "custom" && p.id !== "demo" && p.allowed !== false && p.key !== "missing" && p.running !== false).map((p) => `${p.id}:${p.default_model}`);
    const cur = String((S.models && S.models.current) || "").replace("/", ":");
    if (cur && !/^demo/.test(cur) && !out.includes(cur)) out.unshift(cur);
    return out;
  }
  async function saveAgent(profile, create) {
    const r = await attempt(() => api("POST", "/agents", { profile, create: !!create }));
    if (r) await loadAgents();
    return r;
  }
  function agentsPage() {
    if (!S.agents) { loadAgents().then(() => { if (S.view === "agents") renderMain(); }); return h("div", { class: "empty" }, "Loading…"); }
    if (!S.agents.enabled) return h("div", { class: "notice" }, "Agents are not kept by this engine.");
    const q = (S.agentQ || "").toLowerCase();
    const cat = S.agentCat || "All";
    const cats = ["All", "Favourites", ...new Set(S.agents.agents.map((a) => a.category).filter(Boolean))];
    const list = S.agents.agents.filter((a) => (cat === "All" || (cat === "Favourites" ? a.favorite : a.category === cat)) &&
      (!q || [a.name, a.description, a.category, ...(a.tags || [])].join(" ").toLowerCase().includes(q)));
    const bar = h("div", { class: "hist-bar" },
      h("label", { class: "side-search grow" }, icon("search"), h("input", { type: "search", class: "input", placeholder: "Search agents", value: S.agentQ || "", "aria-label": "Search agents",
        oninput: (e) => { S.agentQ = e.target.value; renderMain(); setTimeout(() => { const i = document.querySelector(".hist-bar input"); if (i) { i.focus(); i.setSelectionRange(i.value.length, i.value.length); } }, 0); } })),
      h("button", { type: "button", class: "btn", onclick: importAgent }, icon("download"), "Import"),
      h("button", { type: "button", class: "btn primary", onclick: createAgentDialog }, icon("plus"), "Create new agent"));
    const chips = h("div", { class: "chips", style: "margin-bottom:14px" }, cats.map((c) => h("button", { type: "button", class: "chip-btn" + (cat === c ? " on" : ""), onclick: () => { S.agentCat = c; renderMain(); } }, c)));
    if (!S.agents.agents.length) return [bar, h("div", { class: "studio-empty" },
      h("h3", {}, "Make an agent that works the way you do"),
      h("p", { class: "muted" }, "An agent is a role with its own instructions, model, tools and permissions. Use it in Chat or in Lab. The engine enforces what it may do."),
      h("div", { class: "row" }, h("button", { type: "button", class: "btn primary", onclick: createAgentDialog }, icon("plus"), "Create new agent"),
        h("button", { type: "button", class: "btn", onclick: () => templateDialog() }, "Start from a template")))];
    const grid = h("div", { class: "ag-grid" }, list.map((a) => h("div", { class: "ag-card" + (a.enabled ? "" : " off"), "data-agent": a.id },
      h("div", { class: "ag-top" }, agentIcon(a), h("div", { class: "grow" }, h("h3", {}, a.name), h("div", { class: "muted small" }, `${a.category} · v${a.version}`)),
        h("button", { type: "button", class: "icon-btn" + (a.favorite ? " on" : ""), title: a.favorite ? "Remove from favourites" : "Add to favourites", "aria-label": "Favourite",
          onclick: () => saveAgent({ ...a, favorite: !a.favorite }).then(() => renderMain()) }, icon("pin"))),
      h("p", { class: "ag-desc" }, a.description || h("span", { class: "muted" }, "No description")),
      h("div", { class: "ag-tags" }, a.spaces.map((s) => h("span", { class: "pill" }, s === "chat" ? "Chat" : "Lab")),
        h("span", { class: "pill" }, approvalLabel(a.approval)), a.capabilities.map((c) => h("span", { class: "pill faint" }, capLabel(c))),
        a.model ? h("span", { class: "pill faint", title: "Preferred model" }, a.model) : null),
      a.missing && a.missing.length ? h("div", { class: "notice small" }, `Not available here: ${a.missing.map(capLabel).join(", ")}. Connect an app to use it.`) : null,
      h("div", { class: "ag-acts" },
        a.spaces.map((s) => h("button", { type: "button", class: "btn small" + (s === "chat" ? " primary" : ""), disabled: !a.enabled, onclick: () => useAgent(a, s) }, s === "chat" ? "Use in Chat" : "Use in Lab")),
        h("span", { class: "grow" }),
        h("button", { type: "button", class: "icon-btn", title: "Edit", onclick: () => editAgent(a) }, icon("edit")),
        h("button", { type: "button", class: "icon-btn", title: "Duplicate", onclick: async () => { if (await attempt(() => api("POST", `/agents/${a.id}/duplicate`, {}))) { toast("Duplicated"); await loadAgents(); renderMain(); } } }, icon("copy")),
        h("button", { type: "button", class: "icon-btn", title: "Versions", onclick: () => versionsDialog(a) }, icon("history")),
        h("button", { type: "button", class: "icon-btn", title: "Export", onclick: () => exportAgent(a) }, icon("download")),
        h("label", { class: "switch", title: a.enabled ? "On" : "Off" }, h("input", { type: "checkbox", checked: a.enabled, "aria-label": `${a.name} on or off`, onchange: (e) => saveAgent({ ...a, enabled: e.target.checked }).then(() => renderMain()) }), h("i")),
        h("button", { type: "button", class: "icon-btn danger", title: "Delete", onclick: () => deleteAgent(a) }, icon("trash"))))));
    return [bar, chips, list.length ? grid : h("div", { class: "empty" }, "No agent matches.")];
  }
  function useAgent(a, space) {
    S.nextAgent = a.id;
    if (S.space !== space) { S.space = space; local("cipher.space", space); }
    newSession(); renderSidebar(); renderAll();
    toast(`${a.name} will answer your next ${space === "chat" ? "chat" : "session"}.`);
  }
  function createAgentDialog() {
    const opt = (ic, title, text, fn) => h("button", { type: "button", class: "create-opt", onclick: () => { closeModal(); fn(); } }, icon(ic), h("b", {}, title), h("span", { class: "muted small" }, text));
    modal("Create new agent", h("div", { class: "create-opts" },
      opt("chat", "Quick create", "Say what it should do. CIPHER-H prepares a configuration to review.", quickCreate),
      opt("book", "From a template", "Fifteen ready roles: engineer, reviewer, analyst, writer…", () => templateDialog()),
      opt("sliders", "Advanced builder", "Every setting, from the start.", () => editAgent(BLANK_AGENT(), true))),
      h("button", { type: "button", class: "btn", onclick: closeModal }, "Cancel"));
  }
  function quickCreate() {
    const name = h("input", { type: "text", placeholder: "e.g. Release Notes Writer", maxlength: "60" });
    const what = h("textarea", { rows: "3", placeholder: "What should it do? e.g. Turn our git history into clear release notes for customers." });
    const objective = h("input", { type: "text", placeholder: "Main objective (optional)" });
    const model = h("input", { type: "text", placeholder: "Preferred model (optional)", list: "agent-models" });
    const prepare = () => {
      if (!name.value.trim() || !what.value.trim()) return toast("Give it a name and say what it should do.", true);
      const draft = draftFrom(name.value.trim(), what.value.trim(), objective.value.trim(), model.value.trim());
      closeModal();
      editAgent(draft, true);
    };
    modal("Quick create", [h("label", { class: "field" }, "Name", name), h("label", { class: "field" }, "What it should do", what), h("label", { class: "field" }, "Main objective", objective),
      h("label", { class: "field" }, "Preferred model", model), h("datalist", { id: "agent-models" }, readyModelSpecs().map((m) => h("option", { value: m }))),
      h("p", { class: "muted small" }, "Nothing is saved yet: you will see the configuration first.")],
      [h("button", { type: "button", class: "btn", onclick: closeModal }, "Cancel"), h("button", { type: "button", class: "btn primary", onclick: prepare }, "Prepare")]);
  }
  /** A starting configuration from a description: rules anyone can read, not a guess by a model. */
  function draftFrom(name, what, objective, model) {
    const t = what.toLowerCase();
    const has = (...w) => w.some((x) => t.includes(x));
    const code = has("code", "bug", "test", "implement", "refactor", "fix", "build", "function", "api", "script");
    const review = has("review", "audit", "inspect", "find issues", "security");
    const writes = has("write", "edit", "update", "fix", "implement", "refactor", "generate", "create file", "document");
    const runs = has("test", "run", "build", "script", "command", "deploy");
    const a = BLANK_AGENT();
    a.name = name; a.description = what.slice(0, 300); a.objective = (objective || what).slice(0, 600);
    a.instructions = `${what}\n\nWork carefully: look before you change anything, and explain what you did.`;
    a.model = model || null;
    if (code || review) {
      a.category = review && !writes ? "Review" : "Engineering"; a.icon = review ? "eye" : "cpu"; a.spaces = ["lab", "chat"];
      a.capabilities = ["read", "git"]; if (writes && !review) a.capabilities.push("write"); if (runs && !review) a.capabilities.push("run");
      a.approval = review && !writes ? "readonly" : "ask";
    } else { a.category = "General"; a.icon = "chat"; a.spaces = ["chat"]; a.capabilities = []; a.approval = "readonly"; }
    return a;
  }
  async function templateDialog() {
    await loadTemplates();
    modal("Start from a template", h("div", { class: "tpl-grid" }, S.templates.map((t) => h("button", { type: "button", class: "tpl", onclick: () => { closeModal(); editAgent({ ...t, id: "", version: 0 }, true); } },
      agentIcon(t), h("b", {}, t.name), h("span", { class: "muted small" }, t.description),
      h("span", { class: "small" }, `${t.spaces.map((s) => s === "chat" ? "Chat" : "Lab").join(" · ")} · ${approvalLabel(t.approval)}`)))),
      h("button", { type: "button", class: "btn", onclick: closeModal }, "Cancel"));
  }
  function editAgent(a, isNew) {
    S.agentEdit = { draft: JSON.parse(JSON.stringify(a)), isNew: !!isNew, test: null };
    if (!S.models) loadModels();
    if (!S.agents) loadAgents().then(() => { if (S.view === "agent-edit") renderMain(); });
    go("agent-edit");
  }
  function agentEditPage() {
    const E = S.agentEdit;
    if (!E) { setTimeout(() => go("agents"), 0); return h("div"); }
    const d = E.draft;
    const caps = (S.agents && S.agents.capabilities) || [{ id: "read", label: "Read and search files in the project" }, { id: "write", label: "Create and edit files" }, { id: "run", label: "Run commands in a terminal" }, { id: "git", label: "Git" }, { id: "apps", label: "Use connected apps (MCP)" }];
    const approvals = (S.agents && S.agents.approvals) || [{ id: "ask", label: "Ask before every change" }, { id: "edits", label: "Edit files without asking" }, { id: "readonly", label: "Read only" }];
    const icons = (S.agents && S.agents.icons) || ["cpu"];
    const set = (k) => (e) => { d[k] = e.target.value; };
    const field = (label, el, hint) => h("label", { class: "field" }, label, el, hint ? h("span", { class: "muted small" }, hint) : null);
    const ta = (k, rows, ph) => h("textarea", { class: "input", rows: String(rows), placeholder: ph || "", "data-field": k, oninput: set(k) }, d[k] || "");
    const inp = (k, ph, attrs = {}) => h("input", { type: "text", class: "input", value: d[k] || "", placeholder: ph || "", "data-field": k, oninput: set(k), ...attrs });
    const modelInput = (k) => h("input", { type: "text", class: "input", list: "agent-models-2", value: d[k] || "", placeholder: "The session's model", "data-field": k, oninput: (e) => { d[k] = e.target.value.trim() || null; } });
    const save = async () => {
      const r = await saveAgent(d, E.isNew);
      if (r) { toast(`${r.name} saved (version ${r.version})`); S.agentEdit = null; go("agents"); }
    };
    const testBox = h("textarea", { class: "input", rows: "3", placeholder: "A message to try it with", "data-field": "test" }, E.testMessage || "");
    const runTest = async (btn) => {
      E.testMessage = testBox.value;
      if (!testBox.value.trim()) return toast("Write a message to test with.", true);
      btn.disabled = true; btn.replaceChildren(h("span", { class: "orbit", "aria-hidden": "true" }), "Testing…");
      E.test = await attempt(() => api("POST", "/agents/test", { profile: d, message: testBox.value, space: E.testSpace || d.spaces[0] }));
      renderMain();
    };
    const T = E.test;
    const testPanel = h("div", { class: "box studio-test" }, h("div", { class: "box-head" }, icon("flask"), "Test before saving"),
      h("div", { class: "box-body" },
        h("p", { class: "muted small" }, "Runs on the real model, in a throwaway session. Tools that only look really run; anything that would change something is shown and refused."),
        d.spaces.length > 1 ? h("div", { class: "chips" }, d.spaces.map((s) => h("button", { type: "button", class: "chip-btn" + ((E.testSpace || d.spaces[0]) === s ? " on" : ""), onclick: () => { E.testSpace = s; E.testMessage = testBox.value; renderMain(); } }, s === "chat" ? "As in Chat" : "As in Lab"))) : null,
        testBox, h("div", { class: "row" }, h("span", { class: "grow" }), h("button", { type: "button", class: "btn primary", "data-action": "test", onclick: (e) => runTest(e.currentTarget) }, icon("flask"), "Run test")),
        T ? h("div", { class: "test-out" },
          h("div", { class: "small muted" }, `Model: ${T.model} · tools: ${T.tools.length ? T.tools.join(", ") : "none"}`),
          T.diagnostics.length ? h("div", { class: "notice small" }, T.diagnostics.map((x) => h("div", {}, x))) : null,
          T.steps.length ? h("div", { class: "steps" }, T.steps.map((st, i) => stepItem(st, `t${i}`))) : null,
          h("div", { class: "a-msg" }, richText(T.reply || "(no reply)"))) : null));
    return [h("datalist", { id: "agent-models-2" }, readyModelSpecs().map((m) => h("option", { value: m }))),
      h("div", { class: "studio-head" }, agentIcon(d, true), h("div", { class: "grow" }, h("h2", {}, d.name || "New agent"), h("div", { class: "muted small" }, E.isNew ? "Not saved yet" : `Version ${d.version} · saving keeps this version`)),
        h("button", { type: "button", class: "btn", onclick: () => { S.agentEdit = null; go("agents"); } }, "Cancel"),
        h("button", { type: "button", class: "btn primary", "data-action": "save", onclick: save }, E.isNew ? "Create agent" : "Save")),
      h("div", { class: "studio" },
        h("div", { class: "stack" },
          h("div", { class: "box" }, h("div", { class: "box-head" }, icon("users"), "Identity"), h("div", { class: "box-body" },
            field("Name", inp("name", "e.g. Release Notes Writer", { maxlength: "60", oninput: (e) => { d.name = e.target.value; const t = document.querySelector(".studio-head h2"); if (t) t.textContent = d.name || "New agent"; } })),
            field("Description", inp("description", "One line: what it is for")),
            h("div", { class: "grid2 tight" }, field("Category", inp("category", "General")), field("Tags", h("input", { type: "text", class: "input", value: (d.tags || []).join(", "), placeholder: "comma, separated", oninput: (e) => { d.tags = e.target.value.split(",").map((x) => x.trim()).filter(Boolean); } }))),
            h("div", { class: "row" }, h("span", { class: "muted small" }, "Icon"), h("div", { class: "icon-pick" }, icons.map((ic) => h("button", { type: "button", class: "icon-btn" + (d.icon === ic ? " on" : ""), "aria-label": ic, onclick: () => { d.icon = ic; renderMain(); } }, icon(ic)))),
              h("input", { type: "color", value: d.color || "#111111", "aria-label": "Colour", oninput: (e) => { d.color = e.target.value; } })))),
          h("div", { class: "box" }, h("div", { class: "box-head" }, icon("cpu"), "Intelligence"), h("div", { class: "box-body" },
            field("Main objective", ta("objective", 2, "What a good result looks like")),
            field("Instructions", ta("instructions", 8, "How it should work: what to check first, what to avoid, when to stop."), "Sent to the model with every message. A key typed here still reaches it as a reference."),
            h("div", { class: "grid2 tight" }, field("Communication style", inp("style", "e.g. concise, friendly, British English")), field("Output format", inp("output_format", "e.g. a summary, then a table"))),
            h("div", { class: "grid2 tight" }, field("Preferred model", modelInput("model"), "Empty: the session's model"), field("Fallback model", modelInput("fallback_model"), "Tried if the first is unavailable")),
            field("Steps per message", h("input", { type: "number", class: "input", min: "0", max: "60", value: String(d.max_steps || 0), oninput: (e) => { d.max_steps = Math.max(0, Math.min(60, Number(e.target.value) || 0)); } }), "0 uses the engine default (24)"))),
          h("div", { class: "box" }, h("div", { class: "box-head" }, icon("shield"), "Capabilities and permissions"), h("div", { class: "box-body" },
            caps.map((c) => h("label", { class: "check" }, h("input", { type: "checkbox", "data-cap": c.id, checked: d.capabilities.includes(c.id), disabled: d.approval === "readonly" && (c.id === "write" || c.id === "run"),
              onchange: (e) => { d.capabilities = e.target.checked ? [...new Set([...d.capabilities, c.id])] : d.capabilities.filter((x) => x !== c.id); } }), c.label)),
            h("div", { class: "field" }, "Before acting", approvals.map((a) => h("label", { class: "check" }, h("input", { type: "radio", name: "approval", "data-approval": a.id, checked: d.approval === a.id,
              onchange: () => { d.approval = a.id; if (a.id === "readonly") d.capabilities = d.capabilities.filter((x) => x !== "write" && x !== "run"); renderMain(); } }), a.label))),
            h("div", { class: "field" }, "Where it can be used", h("div", { class: "row" }, [["chat", "Chat"], ["lab", "Lab"]].map(([s, l]) => h("label", { class: "check" }, h("input", { type: "checkbox", "data-space": s, checked: d.spaces.includes(s),
              onchange: (e) => { d.spaces = e.target.checked ? [...new Set([...d.spaces, s])] : d.spaces.filter((x) => x !== s); } }), l)))),
            h("p", { class: "muted small" }, "In Chat an agent can at most read files, whatever is ticked. The engine enforces all of this: an agent can never do more than the session it runs in allows.")))),
        testPanel)];
  }
  async function versionsDialog(a) {
    const r = await attempt(() => api("GET", `/agents/${a.id}/versions`));
    if (!r) return;
    modal(`${a.name}: versions`, r.versions.length ? h("div", { class: "box" }, h("table", {}, h("tbody", {}, r.versions.map((v) => h("tr", {}, h("td", {}, `Version ${v.version}`), h("td", { class: "muted" }, new Date(v.updated * 1000).toLocaleString()),
      h("td", {}, h("button", { type: "button", class: "btn small", onclick: async () => {
        const back = await attempt(() => api("POST", `/agents/${a.id}/restore`, { version: v.version }));
        if (back) { closeModal(); toast(`Restored version ${v.version} as version ${back.version}`); await loadAgents(); renderMain(); }
      } }, "Restore"))))))) : h("p", { class: "muted" }, `Only the current version (${r.current}) exists so far. Each save keeps the one before.`),
      h("button", { type: "button", class: "btn", onclick: closeModal }, "Close"));
  }
  async function exportAgent(a) {
    const r = await attempt(() => api("GET", `/agents/${a.id}/export`));
    if (!r) return;
    const link = h("a", { href: URL.createObjectURL(new Blob([JSON.stringify(r, null, 2)], { type: "application/json" })), download: `${a.id}.cipher-agent.json` });
    document.body.append(link); link.click(); link.remove();
    toast(r.removed ? `Exported. ${r.removed} value(s) that looked secret were replaced by references.` : "Exported. No credentials are ever part of an agent.");
  }
  function importAgent() {
    const picker = h("input", { type: "file", accept: ".json,application/json", onchange: async (e) => {
      const f = e.target.files[0]; if (!f) return;
      let body; try { body = JSON.parse(await f.text()); } catch { return toast("That file is not an agent export.", true); }
      const r = await attempt(() => api("POST", "/agents/import", body));
      if (r) { toast(`Imported ${r.name}. Review its permissions before using it.`); await loadAgents(); editAgent(r); }
    } });
    picker.click();
  }
  function deleteAgent(a) {
    modal(`Delete ${a.name}?`, h("p", {}, "The agent and its earlier versions are removed. Sessions that used it keep their history, and will ask you to choose another agent."),
      [h("button", { type: "button", class: "btn", onclick: closeModal }, "Cancel"), h("button", { type: "button", class: "btn danger", onclick: async () => {
        closeModal(); if (await attempt(() => api("DELETE", `/agents/${a.id}`))) { toast("Deleted"); await loadAgents(); renderMain(); }
      } }, "Delete")]);
  }
  /** The composer's agent picker: who answers in this session. */
  async function chooseAgent() {
    if (!S.agents) await loadAgents();
    const space = chatMode() ? "chat" : "lab";
    const cur = S.current ? currentInfo().agent : S.nextAgent;
    const list = (S.agents.agents || []).filter((a) => a.enabled && a.spaces.includes(space));
    const pick = async (id) => {
      closeModal();
      if (!S.current) { S.nextAgent = id; syncComposer(); refreshHead(); return; }
      const r = await attempt(() => api("POST", `/sessions/${S.current}/settings`, { agent: id }));
      if (r) { Object.assign(currentInfo(), r); syncComposer(); refreshHead(); toast(id ? `${agentById(id).name} answers from now on` : "Back to the default assistant"); }
    };
    modal("Who should answer?", h("div", { class: "ag-pick" },
      h("button", { type: "button", class: "ag-row" + (!cur ? " on" : ""), onclick: () => pick(null) }, agentIcon({ icon: chatMode() ? "chat" : "cpu", color: "#111" }), h("div", {}, h("b", {}, "Default assistant"), h("div", { class: "muted small" }, chatMode() ? "Answers conversationally" : "The CIPHER-H engineer"))),
      list.map((a) => h("button", { type: "button", class: "ag-row" + (cur === a.id ? " on" : ""), onclick: () => pick(a.id) }, agentIcon(a),
        h("div", {}, h("b", {}, a.name), h("div", { class: "muted small" }, a.description || approvalLabel(a.approval))))),
      !list.length ? h("p", { class: "muted small" }, `No agents for ${space === "chat" ? "Chat" : "Lab"} yet. `, h("button", { type: "button", class: "linkish", onclick: () => { closeModal(); go("agents"); } }, "Open Agent Studio")) : null),
      h("button", { type: "button", class: "btn", onclick: closeModal }, "Close"));
  }


  // ---- workflows and teams ---------------------------------------------------------------
  // One engine: a team is a workflow of agents. Each agent step is a real session you can open.
  const STEP_KINDS = [["agent", "Agent", "One agent works on a goal"], ["parallel", "Team (side by side)", "Several agents at once; their results are combined"],
    ["approval", "Your approval", "The run waits until you continue or stop it"], ["condition", "Condition", "End the run unless the previous result contains some text"]];
  const RUN_STATUS = { running: "running", waiting: "waiting for you", done: "done", failed: "failed", cancelled: "cancelled" };
  let runTimer = null;
  async function loadWorkflows() {
    const [w, r, t] = await Promise.all([attempt(() => api("GET", "/workflows")), attempt(() => api("GET", "/workflow-runs")),
      S.wfTemplates ? null : attempt(() => api("GET", "/workflows/templates"))]);
    if (t) S.wfTemplates = t.templates;
    S.wf = { list: (w && w.workflows) || [], limits: (w && w.limits) || {}, runs: (r && r.runs) || [] };
  }
  function agentChoices() {
    const saved = (S.agents && S.agents.agents || []).filter((a) => a.enabled).map((a) => [a.id, `${a.name} (yours)`, a.spaces]);
    const tpls = (S.templates || []).map((t) => [t.id, t.name, t.spaces]);
    return [["", "Default assistant", ["lab", "chat"]], ...saved, ...tpls.filter(([id]) => !saved.some(([s]) => s === id))];
  }
  function workflowsPage() {
    if (!S.wf) { Promise.all([loadWorkflows(), loadAgents(), loadTemplates()]).then(() => { if (S.view === "workflows") renderMain(); }); return h("div", { class: "empty" }, "Loading…"); }
    const W = S.wf;
    const card = (w) => h("div", { class: "ag-card" },
      h("div", { class: "ag-top" }, h("span", { class: "ag-ic", style: "--ag:#111" }, icon(w.kind === "team" ? "users" : "flow")), h("div", { class: "grow" }, h("h3", {}, w.name), h("div", { class: "muted small" }, `${w.kind === "team" ? "Team" : "Workflow"} · ${w.steps.length} step${w.steps.length === 1 ? "" : "s"} · v${w.version}`))),
      h("p", { class: "ag-desc" }, w.description || h("span", { class: "muted" }, w.steps.map(stepTitle).join(" → "))),
      h("div", { class: "ag-acts" }, h("button", { type: "button", class: "btn small primary", onclick: () => runWorkflow(w) }, "Run"), h("span", { class: "grow" }),
        h("button", { type: "button", class: "icon-btn", title: "Edit", "aria-label": `Edit ${w.name}`, onclick: () => editWorkflow(w) }, icon("edit")),
        h("button", { type: "button", class: "icon-btn danger", title: "Delete", "aria-label": `Delete ${w.name}`, onclick: () => modal(`Delete ${w.name}?`, h("p", {}, "Its past runs stay in the list."),
          [h("button", { type: "button", class: "btn", onclick: closeModal }, "Cancel"), h("button", { type: "button", class: "btn danger", onclick: async () => { closeModal(); if (await attempt(() => api("DELETE", `/workflows/${w.id}`))) { await loadWorkflows(); renderMain(); } } }, "Delete")]) }, icon("trash"))));
    const runRow = (r) => h("div", { class: "hist-row", role: "button", tabindex: "0", onclick: () => openRun(r.id), onkeydown: (e) => { if (e.key === "Enter") openRun(r.id); } },
      h("span", { class: "hist-kind" + (r.status === "waiting" ? " chat" : "") }, RUN_STATUS[r.status] ? r.status : "?"),
      h("div", { class: "hist-main" }, h("div", { class: "hist-title" }, r.name), h("div", { class: "muted small" }, `${r.steps.filter((s) => s.status === "done").length}/${r.steps.length} steps · ${ago(r.started * 1000)}${r.note ? " · " + r.note : ""}`)));
    return [h("div", { class: "hist-bar" }, h("p", { class: "muted grow", style: "margin:0" }, "Chain agents into a process, or have a team work side by side. Each agent works in its own session, with its own permissions; nothing runs that its step does not allow."),
        h("button", { type: "button", class: "btn", onclick: () => editWorkflow({ name: "", description: "", kind: "team", steps: [{ kind: "parallel", name: "Together", steps: [{ kind: "agent", agent: "", goal: "{{input}}" }, { kind: "agent", agent: "", goal: "{{input}}" }] }] }, true) }, icon("users"), "New team"),
        h("button", { type: "button", class: "btn primary", onclick: () => editWorkflow({ name: "", description: "", steps: [{ kind: "agent", agent: "", goal: "{{input}}" }] }, true) }, icon("plus"), "New workflow")),
      W.list.length ? h("div", { class: "ag-grid" }, W.list.map(card)) : null,
      h("h3", { class: "hist-group" }, "Start from a template"),
      h("div", { class: "tpl-grid wf-tpls" }, (S.wfTemplates || []).map((t) => h("button", { type: "button", class: "tpl", onclick: () => editWorkflow({ ...t, id: "", version: 0 }, true) },
        h("b", {}, t.name), h("span", { class: "muted small" }, t.description), h("span", { class: "small" }, t.steps.map(stepTitle).join(" → "))))),
      h("h3", { class: "hist-group" }, "Runs"),
      W.runs.length ? h("div", { class: "hist" }, W.runs.slice(0, 30).map(runRow)) : h("div", { class: "empty" }, "No runs yet.")];
  }
  function stepTitle(s) {
    if (s.kind === "agent") return s.name || (agentChoices().find(([id]) => id === s.agent) || [0, "Agent"])[1];
    if (s.kind === "parallel") return s.name || `${s.steps.length} agents together`;
    if (s.kind === "approval") return s.name || "Your approval";
    return s.name || `If it says "${s.contains}"`;
  }
  async function runWorkflow(w) {
    const input = h("textarea", { class: "input", rows: "3", placeholder: "What this run is about (fills {{input}})" });
    modal(`Run ${w.name}`, [input, h("p", { class: "muted small" }, "Agents run unattended: each uses only the tools its step allows. Approval steps wait for you here.")],
      [h("button", { type: "button", class: "btn", onclick: closeModal }, "Cancel"), h("button", { type: "button", class: "btn primary", onclick: async () => {
        closeModal();
        const r = await attempt(() => api("POST", `/workflows/${w.id}/run`, { input: input.value }));
        if (r) openRun(r.id);
      } }, "Run")]);
    setTimeout(() => input.focus(), 0);
  }
  function openRun(id) { S.runView = { id, run: null }; go("workflow-run"); }
  function runPage() {
    const V = S.runView;
    if (!V) { setTimeout(() => go("workflows"), 0); return h("div"); }
    clearTimeout(runTimer);
    const refresh = async () => {
      const r = await attempt(() => api("GET", `/workflow-runs/${V.id}`));
      if (!r || S.view !== "workflow-run" || S.runView !== V) return;
      const changed = JSON.stringify(r) !== JSON.stringify(V.run);
      V.run = r;
      if (changed) renderMain();
      if (["running", "waiting"].includes(r.status)) runTimer = setTimeout(refresh, 1200);
    };
    if (!V.run) { refresh(); return h("div", { class: "empty" }, "Loading…"); }
    runTimer = setTimeout(refresh, 1200);
    const R = V.run;
    const decide = (decision) => attempt(() => api("POST", `/workflow-runs/${R.id}/decide`, { decision })).then(refresh);
    return [h("div", { class: "studio-head" }, h("span", { class: "ag-ic big", style: "--ag:#111" }, icon("flow")),
        h("div", { class: "grow" }, h("h2", {}, R.name), h("div", { class: "muted small" }, `${RUN_STATUS[R.status] || R.status}${R.note ? " · " + R.note : ""}${R.input ? " · input: " + R.input.slice(0, 80) : ""}`)),
        ["running", "waiting"].includes(R.status) ? h("button", { type: "button", class: "btn danger", onclick: () => attempt(() => api("POST", `/workflow-runs/${R.id}/cancel`, {})).then(refresh) }, "Cancel run") : null,
        h("button", { type: "button", class: "btn", onclick: () => { S.wf = null; go("workflows"); } }, "Back")),
      h("ol", { class: "run-steps" }, R.steps.map((s) => h("li", { class: "run-step " + s.status },
        h("div", { class: "run-head" }, h("span", { class: "run-dot" }, s.status === "running" ? h("span", { class: "orbit", "aria-hidden": "true" }) : null), h("b", {}, `${s.index}. ${s.name}`),
          h("span", { class: "pill faint" }, s.kind), h("span", { class: "muted small" }, s.status + (s.seconds ? ` · ${s.seconds} s` : "")), h("span", { class: "grow" }),
          s.sessions.map((sid, i) => h("button", { type: "button", class: "btn small", onclick: () => openSession(sid) }, s.sessions.length > 1 ? `Session ${i + 1}` : "Open session"))),
        s.error ? h("div", { class: "notice small" }, s.error) : null,
        s.status === "waiting" ? h("div", { class: "row" }, h("span", { class: "grow" }, s.output || "Continue?"),
          h("button", { type: "button", class: "btn", onclick: () => decide("stop") }, "Stop here"), h("button", { type: "button", class: "btn primary", onclick: () => decide("continue") }, "Continue")) : null,
        s.output && s.status !== "waiting" && s.kind !== "approval" ? h("details", { open: s.index === R.steps.length || s.status === "done" && R.steps.filter((x) => x.status === "done").pop() === s ? true : null },
          h("summary", { class: "muted small" }, "Result"), h("div", { class: "a-msg" }, richText(s.output))) : null)))];
  }
  function editWorkflow(w, isNew) {
    S.wfEdit = { draft: JSON.parse(JSON.stringify(w)), isNew: !!isNew };
    Promise.all([S.agents ? null : loadAgents(), loadTemplates()]).then(() => { if (S.view === "workflow-edit") renderMain(); });
    go("workflow-edit");
  }
  function workflowEditPage() {
    const E = S.wfEdit;
    if (!E) { setTimeout(() => go("workflows"), 0); return h("div"); }
    const d = E.draft;
    const tools = ((S.project && S.project.tools) || []).map((t) => (typeof t === "string" ? t : t.name)).filter((n) => /write_file|edit_file|run_command|git_commit/.test(n));
    const choices = agentChoices();
    const agentFields = (s, inTeam) => h("div", { class: "wf-agent" },
      h("div", { class: "grid2 tight" },
        h("label", { class: "field" }, "Agent", h("select", { class: "input", onchange: (e) => { s.agent = e.target.value; const sp = (choices.find(([id]) => id === s.agent) || [0, 0, ["lab"]])[2]; if (!sp.includes(s.space || "lab")) s.space = sp[0]; renderMain(); } },
          choices.map(([id, label]) => h("option", { value: id, selected: (s.agent || "") === id ? true : null }, label)))),
        h("label", { class: "field" }, "Name", h("input", { class: "input", type: "text", value: s.name || "", placeholder: inTeam ? "e.g. Analyst" : "e.g. Review", oninput: (e) => { s.name = e.target.value; } }))),
      h("label", { class: "field" }, "Goal", h("textarea", { class: "input", rows: "3", placeholder: "Use {{input}}, {{prev}} (the previous step's result) or {{step:1}}", oninput: (e) => { s.goal = e.target.value; } }, s.goal || "")),
      h("div", { class: "row small" }, h("span", { class: "muted" }, "Runs as"), ...[["lab", "Lab"], ["chat", "Chat"]].map(([v, l]) => h("label", { class: "check" }, h("input", { type: "radio", name: `sp-${Math.random()}`, checked: (s.space || "lab") === v, onchange: () => { s.space = v; if (v === "chat") s.allow = []; renderMain(); } }), l)),
        (s.space || "lab") === "chat" ? h("span", { class: "muted", style: "margin-left:12px" }, "A chat step has no tools.") : h("span", { class: "muted", style: "margin-left:12px" }, "May use without asking:"),
        ...((s.space || "lab") === "chat" ? [] : tools).map((t) => h("label", { class: "check" }, h("input", { type: "checkbox", checked: (s.allow || []).includes(t), onchange: (e) => { s.allow = e.target.checked ? [...new Set([...(s.allow || []), t])] : (s.allow || []).filter((x) => x !== t); } }), t))));
    const move = (i, by) => { const j = i + by; if (j < 0 || j >= d.steps.length) return; [d.steps[i], d.steps[j]] = [d.steps[j], d.steps[i]]; renderMain(); };
    const stepCard = (s, i) => h("div", { class: "box wf-step" }, h("div", { class: "box-head" }, h("b", {}, `${i + 1}.`), h("span", { class: "grow" }, (STEP_KINDS.find(([k]) => k === s.kind) || [0, s.kind])[1]),
        h("button", { type: "button", class: "icon-btn", title: "Move up", "aria-label": "Move up", onclick: () => move(i, -1) }, icon("chevUp")),
        h("button", { type: "button", class: "icon-btn", title: "Move down", "aria-label": "Move down", onclick: () => move(i, 1) }, icon("chevDown")),
        h("button", { type: "button", class: "icon-btn danger", title: "Remove", "aria-label": "Remove step", onclick: () => { d.steps.splice(i, 1); renderMain(); } }, icon("trash"))),
      h("div", { class: "box-body" },
        s.kind === "agent" ? agentFields(s) : null,
        s.kind === "parallel" ? [h("label", { class: "field" }, "Name", h("input", { class: "input", type: "text", value: s.name || "", oninput: (e) => { s.name = e.target.value; } })),
          s.steps.map((sub, j) => h("div", { class: "wf-sub" }, h("div", { class: "row small" }, h("b", { class: "grow" }, `Agent ${j + 1}`),
            h("button", { type: "button", class: "linkish", disabled: s.steps.length <= 1, onclick: () => { s.steps.splice(j, 1); renderMain(); } }, "Remove")), agentFields(sub, true))),
          s.steps.length < 4 ? h("button", { type: "button", class: "btn small", onclick: () => { s.steps.push({ kind: "agent", agent: "", goal: "{{input}}" }); renderMain(); } }, icon("plus"), "Add an agent") : null] : null,
        s.kind === "approval" ? [h("label", { class: "field" }, "Name", h("input", { class: "input", type: "text", value: s.name || "", oninput: (e) => { s.name = e.target.value; } })),
          h("label", { class: "field" }, "What to check", h("input", { class: "input", type: "text", value: s.message || "", placeholder: "Read the review, then continue", oninput: (e) => { s.message = e.target.value; } }))] : null,
        s.kind === "condition" ? h("div", { class: "grid2 tight" }, h("label", { class: "field" }, "Continue only if the previous result contains", h("input", { class: "input", type: "text", value: s.contains || "", oninput: (e) => { s.contains = e.target.value; } })),
          h("label", { class: "check", style: "align-self:end" }, h("input", { type: "checkbox", checked: !!s.negate, onchange: (e) => { s.negate = e.target.checked; } }), "…does not contain it, instead")) : null));
    const save = async () => {
      const r = await attempt(() => api("POST", "/workflows", { workflow: d, create: E.isNew }));
      if (r) { toast(`${r.name} saved`); S.wfEdit = null; S.wf = null; go("workflows"); }
    };
    return [h("div", { class: "studio-head" }, h("span", { class: "ag-ic big", style: "--ag:#111" }, icon(d.kind === "team" ? "users" : "flow")),
        h("div", { class: "grow" }, h("input", { class: "input wf-name", type: "text", value: d.name || "", placeholder: d.kind === "team" ? "Team name" : "Workflow name", "aria-label": "Name", oninput: (e) => { d.name = e.target.value; } })),
        h("button", { type: "button", class: "btn", onclick: () => { S.wfEdit = null; go("workflows"); } }, "Cancel"), h("button", { type: "button", class: "btn primary", "data-action": "save-workflow", onclick: save }, E.isNew ? "Create" : "Save")),
      h("label", { class: "field" }, "Description", h("input", { class: "input", type: "text", value: d.description || "", oninput: (e) => { d.description = e.target.value; } })),
      h("div", { class: "stack" }, d.steps.map(stepCard)),
      h("div", { class: "row", style: "margin-top:12px" }, h("span", { class: "muted small" }, "Add a step:"),
        STEP_KINDS.map(([k, label, tip]) => h("button", { type: "button", class: "btn small", title: tip, onclick: () => {
          d.steps.push(k === "agent" ? { kind: "agent", agent: "", goal: "{{prev}}" } : k === "parallel" ? { kind: "parallel", steps: [{ kind: "agent", agent: "", goal: "{{prev}}" }, { kind: "agent", agent: "", goal: "{{prev}}" }] }
            : k === "approval" ? { kind: "approval", message: "" } : { kind: "condition", contains: "" });
          renderMain();
        } }, label)))];
  }


  // ---- memory -----------------------------------------------------------------------------
  // What the owner approved CIPHER to remember in this project. Sealed; nothing automatic.
  async function loadMemory() { S.mem = (await attempt(() => api("GET", "/memory"))) || { enabled: false, memories: [] }; }
  function memoryPage() {
    if (!S.mem) { Promise.all([loadMemory(), S.agents ? null : loadAgents()]).then(() => { if (S.view === "memory") renderMain(); }); return h("div", { class: "empty" }, "Loading…"); }
    if (!S.mem.enabled) return h("div", { class: "notice" }, "Memory needs a project whose sessions are saved: run `cipher init` in it. Memories are sealed with the same key.");
    const q = (S.memQ || "").toLowerCase(), f = S.memFilter || "all";
    const list = S.mem.memories.filter((m) => (f === "all" || (f === "suggested" ? m.source === "suggested" && !m.enabled : f === "on" ? m.enabled : !m.enabled)) && (!q || m.text.toLowerCase().includes(q)));
    const pending = S.mem.memories.filter((m) => m.source === "suggested" && !m.enabled).length;
    const save = async (id, change, done) => { if (await attempt(() => api("POST", `/memory/${id}`, change))) { if (done) toast(done); await loadMemory(); renderMain(); } };
    const forget = async (m) => { if (await attempt(() => api("DELETE", `/memory/${m.id}`))) { toast("Forgotten"); await loadMemory(); renderMain(); } };
    const scopes = [["project", `This project (${projectName()})`], ...((S.agents && S.agents.agents) || []).map((a) => [`agent:${a.id}`, `Only for ${a.name}`])];
    const text = h("input", { class: "input", type: "text", maxlength: "600", placeholder: "Something CIPHER should always keep in mind here, e.g. We deploy with GitHub Actions", "aria-label": "New memory" });
    const scope = h("select", { class: "input", "aria-label": "Scope", style: "max-width:240px" }, scopes.map(([v, l]) => h("option", { value: v }, l)));
    const inChat = h("input", { type: "checkbox", checked: true }), inLab = h("input", { type: "checkbox", checked: true });
    const add = async () => {
      if (!text.value.trim()) return;
      const spaces = [inChat.checked && "chat", inLab.checked && "lab"].filter(Boolean);
      if (!spaces.length) return toast("Choose Chat, Lab or both.", true);
      if (await attempt(() => api("POST", "/memory", { text: text.value, scope: scope.value, spaces }))) { toast("Remembered"); await loadMemory(); renderMain(); }
    };
    text.addEventListener("keydown", (e) => { if (e.key === "Enter") add(); });
    const scopeLabel = (s) => (s === "project" ? "project" : `agent: ${(agentById(s.slice(6)) || { name: s.slice(6) }).name}`);
    const row = (m) => h("div", { class: "mem-row" + (m.enabled ? "" : " off") + (m.source === "suggested" && !m.enabled ? " suggested" : ""), "data-memory": m.id },
      h("div", { class: "grow" }, h("div", { class: "mem-text" }, m.text),
        h("div", { class: "ag-tags" }, h("span", { class: "pill faint" }, scopeLabel(m.scope)), m.spaces.map((s) => h("span", { class: "pill faint" }, s === "chat" ? "Chat" : "Lab")),
          h("span", { class: "muted small" }, `${m.source === "suggested" ? "suggested from a conversation" : "written by you"} · ${ago(m.updated * 1000)}${m.used ? ` · used ${m.used}×` : ""}`))),
      m.source === "suggested" && !m.enabled
        ? h("div", { class: "row" }, h("button", { type: "button", class: "btn small", onclick: () => forget(m) }, "Dismiss"), h("button", { type: "button", class: "btn small primary", onclick: () => save(m.id, { enabled: true }, "Kept: CIPHER will remember it") }, "Keep"))
        : h("div", { class: "row" },
          h("button", { type: "button", class: "icon-btn", title: "Edit", "aria-label": "Edit", onclick: () => {
            const box = h("textarea", { class: "input", rows: "3", maxlength: "600" }, m.text);
            modal("Edit memory", box, [h("button", { type: "button", class: "btn", onclick: closeModal }, "Cancel"), h("button", { type: "button", class: "btn primary", onclick: () => { closeModal(); save(m.id, { text: box.value }, "Saved"); } }, "Save")]);
          } }, icon("edit")),
          h("label", { class: "switch", title: m.enabled ? "On" : "Off" }, h("input", { type: "checkbox", checked: m.enabled, "aria-label": "On or off", onchange: (e) => save(m.id, { enabled: e.target.checked }) }), h("i")),
          h("button", { type: "button", class: "icon-btn danger", title: "Forget", "aria-label": "Forget", onclick: () => forget(m) }, icon("trash"))));
    return [h("p", { class: "lead" }, "What CIPHER remembers in this project. Nothing is kept unless you add it or keep a suggestion; nothing secret can be kept at all; everything here is sealed with your vault key."),
      h("div", { class: "box" }, h("div", { class: "box-body" }, h("div", { class: "row" }, h("span", { class: "grow" }, text), h("button", { type: "button", class: "btn primary", onclick: add }, "Remember")),
        h("div", { class: "row small" }, scope, h("label", { class: "check" }, inChat, "In Chat"), h("label", { class: "check" }, inLab, "In Lab")))),
      h("div", { class: "hist-bar", style: "margin-top:14px" }, h("label", { class: "side-search grow" }, icon("search"), h("input", { type: "search", class: "input", placeholder: "Search memories", value: S.memQ || "", "aria-label": "Search memories",
        oninput: (e) => { S.memQ = e.target.value; renderMain(); setTimeout(() => { const i = document.querySelector('[aria-label="Search memories"]'); if (i) { i.focus(); i.setSelectionRange(i.value.length, i.value.length); } }, 0); } })),
        h("div", { class: "chips" }, [["all", "All"], ["suggested", `Suggested${pending ? ` (${pending})` : ""}`], ["on", "On"], ["off", "Off"]].map(([id, l]) => h("button", { type: "button", class: "chip-btn" + (f === id ? " on" : ""), onclick: () => { S.memFilter = id; renderMain(); } }, l)))),
      list.length ? h("div", { class: "mem-list" }, list.map(row)) : h("div", { class: "empty" }, S.mem.memories.length ? "Nothing matches." : "Nothing remembered yet. Add something above, or tell CIPHER “always …” or “remember that …” in a conversation and keep the suggestion.")];
  }

  // ---- history --------------------------------------------------------------------------
  // Every saved session in this project: searchable (names and conversation as the model saw
  // it, so references, never values), grouped by when it was last used, filed by pin and archive.
  const HIST_FILTERS = [["all", "All"], ["lab", "Lab"], ["chat", "Chat"], ["pinned", "Pinned"], ["archived", "Archived"]];
  let histTimer = null;
  async function loadHistory() {
    const q = (S.histQ || "").trim();
    const r = await attempt(() => q ? api("POST", "/history/search", { q }) : api("GET", "/history"));
    S.hist = r || { enabled: true, sessions: [] };
    if (S.view === "history") renderMain();
  }
  function histGroup(ts) {
    const d = new Date(ts * 1000), now = new Date();
    const day = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
    const days = Math.round((day(now) - day(d)) / 86400000);
    return days <= 0 ? "Today" : days === 1 ? "Yesterday" : days < 7 ? "Previous 7 days" : days < 30 ? "Previous 30 days" : "Older";
  }
  async function histSet(s, change, done) {
    const r = await attempt(() => api("POST", `/history/${s.id}`, change));
    if (!r) return;
    if (done) toast(done);
    await loadHistory();
    loadSessions().then(renderSessions);
  }
  function histRename(s) {
    const input = h("input", { type: "text", value: s.title || "", maxlength: "120", "aria-label": "Name" });
    const save = () => { closeModal(); histSet(s, { title: input.value.trim() || null }, "Renamed"); };
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") save(); });
    modal("Rename session", [input, h("p", { class: "muted small" }, "Leave it empty to show the first thing you asked.")],
      [h("button", { type: "button", class: "btn", onclick: closeModal }, "Cancel"), h("button", { type: "button", class: "btn primary", onclick: save }, "Save")]);
  }
  async function histExport(s) {
    const r = await attempt(() => api("GET", `/history/${s.id}/export`));
    if (!r) return;
    const a = h("a", { href: URL.createObjectURL(new Blob([r.markdown], { type: "text/markdown" })), download: `${(r.name || "session").replace(/[^\w.-]+/g, "-").slice(0, 60)}.md` });
    document.body.append(a); a.click(); a.remove();
    toast("Exported as Markdown. Protected values stay references.");
  }
  function histDelete(s) {
    modal("Delete this session?", [h("p", {}, h("b", {}, s.title || "Untitled session")),
      h("p", { class: "muted" }, "The conversation is overwritten and removed from this computer. It cannot be brought back. Its audit trail stays on the Audit trails page.")],
      [h("button", { type: "button", class: "btn", onclick: closeModal }, "Cancel"),
       h("button", { type: "button", class: "btn danger", onclick: async () => {
         closeModal();
         if (await attempt(() => api("DELETE", `/history/${s.id}`))) { toast("Deleted"); loadHistory(); }
       } }, "Delete")]);
  }
  async function histOpen(s) {
    if (s.open) return openSession(s.id);
    const opened = await attempt(() => api("POST", "/sessions", { resume: s.id }));
    if (!opened) return;
    await attempt(loadSessions);
    openSession(opened.id);
  }
  function historyPage() {
    if (!S.hist) { loadHistory(); return h("div", { class: "empty" }, "Loading…"); }
    if (!S.hist.enabled) return h("div", { class: "notice" }, "Sessions are not saved for this project. Run `cipher init` in it to keep them, sealed with your vault key.");
    const f = S.histFilter || "all";
    const search = h("input", { type: "search", class: "input", placeholder: "Search names and conversations", value: S.histQ || "", "aria-label": "Search history",
      oninput: (e) => { S.histQ = e.target.value; clearTimeout(histTimer); histTimer = setTimeout(loadHistory, 250); } });
    const chips = h("div", { class: "chips", role: "tablist" }, HIST_FILTERS.map(([id, label]) => h("button", { type: "button", role: "tab", class: "chip-btn" + (f === id ? " on" : ""), "aria-selected": f === id ? "true" : "false",
      onclick: () => { S.histFilter = id; renderMain(); } }, label)));
    const all = S.hist.sessions || [];
    const list = all.filter((s) => f === "archived" ? s.archived : !s.archived && (f === "all" || (f === "pinned" ? s.pinned : s.kind === f)));
    const out = h("div", { class: "hist" });
    if (!list.length) out.append(h("div", { class: "empty" }, S.histQ ? `Nothing matches “${S.histQ}”.` : f === "archived" ? "Nothing archived." : "No saved sessions yet. Each conversation is saved here after its first reply."));
    const groups = new Map();
    for (const s of list) { const g = s.pinned && f !== "archived" ? "Pinned" : histGroup(s.updated); if (!groups.has(g)) groups.set(g, []); groups.get(g).push(s); }
    for (const g of ["Pinned", "Today", "Yesterday", "Previous 7 days", "Previous 30 days", "Older"]) {
      if (!groups.has(g)) continue;
      out.append(h("h3", { class: "hist-group" }, g));
      for (const s of groups.get(g)) {
        const act = (ic, label, fn, cls = "") => h("button", { type: "button", class: "icon-btn " + cls, title: label, "aria-label": `${label}: ${s.title || "Untitled session"}`, onclick: (e) => { e.stopPropagation(); fn(); } }, icon(ic));
        out.append(h("div", { class: "hist-row", role: "button", tabindex: "0", onclick: () => histOpen(s), onkeydown: (e) => { if (e.key === "Enter") histOpen(s); } },
          h("span", { class: "hist-kind " + s.kind, title: s.kind === "chat" ? "A conversation" : "Work in this project" }, s.kind === "chat" ? "Chat" : "Lab"),
          h("div", { class: "hist-main" }, h("div", { class: "hist-title" }, s.pinned ? icon("pin") : null, s.title || "Untitled session", s.open ? h("span", { class: "pill" }, "open") : null),
            h("div", { class: "muted small" }, `${s.model} · ${s.messages} messages · ${ago(s.updated * 1000)}`),
            s.match ? h("div", { class: "hist-match small" }, withRefs(s.match)) : null),
          h("div", { class: "hist-acts" },
            act("edit", "Rename", () => histRename(s)),
            act("pin", s.pinned ? "Unpin" : "Pin", () => histSet(s, { pinned: !s.pinned }, s.pinned ? "Unpinned" : "Pinned"), s.pinned ? "on" : ""),
            act("archive", s.archived ? "Unarchive" : "Archive", () => histSet(s, { archived: !s.archived }, s.archived ? "Back in History" : "Archived")),
            act("download", "Export as Markdown", () => histExport(s)),
            act("trash", "Delete", () => histDelete(s), "danger"))));
      }
    }
    return [h("div", { class: "hist-bar" }, h("label", { class: "side-search grow" }, icon("search"), search), chips), out];
  }

  // ---- connected apps -----------------------------------------------------------------
  function appsPage() {
    const A = S.apps;
    const lead = h("p", { class: "lead" }, "Let CIPHER use other programs through MCP: Blender, a browser, GitHub, a database. No app is ever handed a protected value, and every action asks first unless you allow it. Changes apply to the next project you open.");
    if (!A) { loadApps().then(() => { if (S.view === "apps") renderMain(); renderSideFoot(); }); return [lead, h("div", { class: "empty" }, "Loading…")]; }
    if (!A.enabled) return [lead, h("div", { class: "notice" }, "Connected apps are not managed by this engine.")];
    const change = async (body, done) => {
      const r = await attempt(() => api("POST", "/apps", body));
      if (!r) return;
      if (done) toast(done);
      (r.notes || []).filter((n) => !/^(added|imported) /.test(n)).forEach((n) => toast(n));
      await loadApps();
      renderMain();
      renderSideFoot();
    };
    const servers = A.servers || [];
    const installed = servers.length ? h("div", { class: "grid3" }, servers.map((s) => h("div", { class: "app-card" },
      h("div", { class: "row1" }, h("span", { class: "app-ic" }, icon(s.remote ? "globe" : "plug")), h("h3", {}, s.label),
        h("label", { class: "switch", title: s.enabled ? "On: starts with each project" : "Off" },
          h("input", { type: "checkbox", checked: s.enabled, "aria-label": `${s.label} on or off`, onchange: (e) => change({ action: "toggle", name: s.name, enabled: e.target.checked }) }), h("i"))),
      h("p", {}, s.description || s.how),
      h("div", { class: "row" }, s.active ? h("span", { class: "pill ok" }, "active now") : s.enabled ? h("span", { class: "pill" }, "starts with the next project") : h("span", { class: "pill" }, "off"),
        h("span", { class: "pill" }, s.remote ? "remote" : "on this PC"), h("span", { class: "grow" }),
        h("button", { type: "button", class: "btn small danger", onclick: () => change({ action: "remove", name: s.name }, `Removed ${s.label}`) }, icon("trash"), "Remove")))))
      : h("div", { class: "box" }, h("div", { class: "box-body empty" }, "No apps connected yet. Add one below."));
    const have = new Set(servers.map((s) => s.name));
    const presets = h("div", { class: "grid3" }, (A.presets || []).map((p) => {
      const inputs = p.params.map((q) => h("label", { class: "field" }, q.label, h("input", { type: q.secret ? "password" : "text", "data-key": q.key, autocomplete: "off", spellcheck: "false" })));
      return h("div", { class: "app-card" },
        h("div", { class: "row1" }, h("span", { class: "app-ic" }, icon(p.url ? "globe" : "plug")), h("h3", {}, p.label), have.has(p.id) ? h("span", { class: "pill ok" }, "added") : null),
        h("p", {}, p.description), h("p", { class: "small" }, `Needs ${p.requires}.`), inputs,
        h("div", {}, h("button", { type: "button", class: "btn small " + (have.has(p.id) ? "" : "primary"), onclick: (e) => {
          const values = {};
          e.target.closest(".app-card").querySelectorAll("input[data-key]").forEach((i) => { values[i.dataset.key] = i.value; });
          change({ action: "add", preset: p.id, values }, `Added ${p.label}. It starts with the next project you open.`);
        } }, icon("plus"), have.has(p.id) ? "Update" : "Add")));
    }));
    const json = h("textarea", { class: "input mono", rows: "6", spellcheck: "false", placeholder: '{"mcpServers": {"name": {"command": "npx", "args": ["..."]}}}' });
    return [lead, h("div", { class: "section-title" }, "Your apps"), installed, h("div", { class: "section-title" }, "Add an app"), presets,
      h("div", { class: "box" }, h("div", { class: "box-head" }, icon("download"), "Import from Claude Desktop or Cursor"),
        h("div", { class: "box-body" }, h("p", { class: "muted small" }, "Paste their mcpServers JSON. Tokens in it are moved to Windows Credential Manager, not kept in a file."), json,
          h("div", {}, h("button", { type: "button", class: "btn", onclick: () => change({ action: "import", json: json.value }, "Imported") }, "Import"))))];
  }

  // ---- protection ---------------------------------------------------------------------
  function protectionPage() {
    const p = S.project;
    const t = totals();
    const about = p.about || {};
    const rights = p.rights || {};
    const risk = (r) => h("span", { class: "pill " + ({ safe: "ok", low: "ok", medium: "warn", high: "bad", destructive: "bad" }[r] || "") }, r);
    return [h("p", { class: "lead" }, "What CIPHER has kept from the model across every session in this project, the policy it works under, and every tool the model may call."),
      stats(t),
      h("div", { class: "grid2" },
        h("div", { class: "box" }, h("div", { class: "box-head" }, icon("cpu"), "This engine"), h("div", { class: "box-body" }, h("dl", { class: "kv plain" },
          h("dt", {}, "version"), h("dd", {}, p.version), h("dt", {}, "model"), h("dd", {}, modelName()),
          h("dt", {}, "runs"), h("dd", {}, modelLocal() ? "on this device" : "off-device rules (references only)"),
          about.privacy ? [h("dt", {}, "privacy"), h("dd", {}, String(about.privacy).toLowerCase())] : null,
          h("dt", {}, "sessions"), h("dd", {}, p.sessions_saved ? "sealed to .cipher/sessions" : "in memory only"),
          h("dt", {}, "trails"), h("dd", {}, p.trails_saved ? ".cipher/audit, with receipts" : "not saved")))),
        h("div", { class: "box" }, h("div", { class: "box-head" }, icon("shield"), "Policy"), h("div", { class: "box-body" },
          (about.notes || []).length ? h("ul", { class: "plain-list" }, about.notes.map((n) => h("li", {}, n))) : h("div", { class: "muted" }, "Defaults: no project policy file changes them."),
          rights.intent ? h("div", {}, "Every session is sealed to an intent for ", h("b", {}, rights.intent.purpose || "?"), ".") : null,
          rights.require_passports ? h("div", {}, "A protected value without a rights passport cannot be acted on.") : null))),
      h("div", { class: "box" }, h("div", { class: "box-head" }, icon("tasks"), h("span", { class: "grow" }, `Tools (${p.tools.length})`), h("span", { class: "muted small" }, "and the only protected kinds each may have restored")),
        h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Tool"), h("th", {}, "Risk"), h("th", {}, "Asks first"), h("th", {}, "May restore"), h("th", {}, "What it does"))),
          h("tbody", {}, p.tools.map((tl) => h("tr", {}, h("td", { class: "mono" }, tl.name), h("td", {}, risk(tl.risk)), h("td", {}, tl.asks_first ? "always" : "by risk"),
            h("td", {}, tl.may_resolve.length ? h("div", { class: "chips" }, tl.may_resolve.map((k) => h("span", { class: "chip" }, k))) : h("span", { class: "muted" }, "nothing")),
            h("td", { class: "muted" }, tl.description.split("\n")[0]))))))) ];
  }

  // ---- audit trails -------------------------------------------------------------------
  async function loadTrails() { S.trails = (await attempt(() => api("GET", "/trails"))) || { enabled: false, trails: [] }; if (S.view === "audit") renderMain(); }
  function auditPage() {
    const r = S.trails;
    const lead = h("p", { class: "lead" }, "Every session's trail in .cipher/audit, each sealed with a SHA-256 receipt chain. Editing a trail after the fact shows here.");
    if (!r) return [lead, h("div", { class: "empty" }, "Loading…")];
    if (!r.enabled) return [lead, h("div", { class: "notice" }, "Trails are not saved for this project. Run `cipher init` in it to turn them on.")];
    if (S.trail) {
      const t = S.trail;
      return [h("div", { class: "row" }, h("button", { type: "button", class: "btn small", onclick: () => { S.trail = null; renderMain(); } }, icon("chevLeft"), "All trails"),
        h("b", {}, new Date(stampOf(t.id) || Date.now()).toLocaleString()), h("span", { class: "muted mono" }, t.id), h("span", { class: "grow" }), receiptBadge(t.receipts)),
      t.receipts && t.receipts.head ? h("div", { class: "muted small" }, "Chain head (keep it somewhere the writer cannot edit): ", h("span", { class: "mono" }, t.receipts.head)) : null,
      h("div", { class: "box" }, h("div", { class: "box-body" }, timeline(t.records)))];
    }
    if (!r.trails.length) return [lead, h("div", { class: "box" }, h("div", { class: "box-body empty" }, "No trails yet."))];
    return [lead, h("div", { class: "box" }, h("div", { class: "table-wrap" }, h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "Session"), h("th", {}, "Events"), h("th", {}, "Protected"), h("th", {}, "Refused"), h("th", {}, "Raw to a model"), h("th", {}, "Receipts"))),
      h("tbody", {}, r.trails.map((t) => h("tr", {},
        h("td", {}, h("button", { type: "button", class: "linkish", onclick: async () => { const d = await attempt(() => api("GET", `/trails/${t.id}`)); if (d) { S.trail = d; renderMain(); } } },
          new Date(stampOf(t.id) || Date.now()).toLocaleString())),
        h("td", {}, String(t.events)), h("td", {}, String(t.summary.protected)), h("td", {}, String(t.summary.refusals + t.summary.blocked)),
        h("td", {}, h("span", { class: "pill " + (t.summary.raw_values_exposed === 0 ? "ok" : "bad") }, String(t.summary.raw_values_exposed))),
        h("td", {}, receiptBadge(t.receipts)))))))) ];
  }

  // ---- playground ---------------------------------------------------------------------
  function playgroundPage() {
    const P = S.playground;
    const text = h("textarea", { class: "input", rows: "3", value: P.text, "aria-label": "A sentence to analyse" });
    const purpose = h("select", { class: "input", "aria-label": "Purpose" }, [["", "purpose: from the request"], ["payment", "payment"], ["scheduling", "scheduling"], ["communication", "communication"]]
      .map(([v, l]) => h("option", { value: v, selected: P.purpose === v ? true : null }, l)));
    const stage = h("select", { class: "input", "aria-label": "Workflow stage" }, ["plan", "verify", "execute"].map((s) => h("option", { value: s, selected: P.stage === s ? true : null }, `stage: ${s}`)));
    const out = h("div", { class: "stack" });
    const run = async () => {
      P.text = text.value; P.purpose = purpose.value; P.stage = stage.value;
      const r = await attempt(() => api("POST", "/inspect", { text: P.text, purpose: P.purpose || undefined, stage: P.stage }));
      if (!r) return;
      P.result = r;
      draw();
    };
    const examples = ["Send ₹25,000 to Ravi's account ending 8832.", "My Aadhaar is 2345 6789 0123; remind Priya tomorrow at 5pm to call +91 98765 43210.",
      "Email anita@example.com the contract for 14 Park Street, Kolkata.", "Book a meeting with Arjun Mehta at Infosys next Monday at 10am."];
    function draw() {
      clear(out);
      const r = P.result;
      if (!r) return;
      const saved = S.known; S.known = new Set(r.entities.map((e) => e.ref));
      out.append(
        h("div", { class: "row" }, h("span", { class: "pill accent" }, `read as: ${r.intent.name.replace(/_/g, " ")}`), h("span", { class: "pill" }, r.purpose ? `purpose: ${r.purpose}` : "no purpose applies"), h("span", { class: "pill" }, `stage: ${r.stage}`)),
        h("div", { class: "box" }, h("div", { class: "box-head" }, h("span", { class: "grow" }, "What CIPHER found"), h("span", { class: "muted small" }, "values live only in a throwaway vault")),
          r.entities.length ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Reference"), h("th", {}, "Kind"), h("th", {}, "Value"), h("th", {}, "Sensitivity"), h("th", {}, "Necessity"))),
            h("tbody", {}, r.entities.map((e) => h("tr", {}, h("td", {}, refChip(e.ref)), h("td", {}, e.kind), h("td", { class: "mono" }, e.value || ""), h("td", {}, e.sensitivity),
              h("td", {}, h("span", { class: "pill " + ({ required: "accent", unnecessary: "warn", prohibited: "bad" }[e.relevance] || "") }, e.relevance)))))))
            : h("div", { class: "box-body empty" }, "Nothing sensitive found in that sentence.")),
        h("div", { class: "targets" }, r.exposures.map(({ target, exposed }) => h("div", { class: "box" },
          h("div", { class: "box-head" }, h("span", { class: "grow" }, target), exposed.permitted ? h("span", { class: "pill ok" }, "may proceed") : h("span", { class: "pill bad" }, "refused")),
          h("div", { class: "box-body" },
            exposed.denial_reason ? h("div", { class: "notice bad small" }, exposed.denial_reason) : null,
            exposed.entities.map((e) => h("div", { class: "exposed-line" }, refChip(e.reference), h("span", { class: `act-${e.action}` }, e.action), h("span", { class: "mono" }, e.shown == null ? "–" : e.shown))),
            exposed.minimized_away.map((ref) => h("div", { class: "exposed-line" }, refChip(ref), h("span", { class: "act-minimized" }, "minimized"), h("span", { class: "muted" }, "not sent: not needed"))),
            exposed.prohibited.map((ref) => h("div", { class: "exposed-line" }, refChip(ref), h("span", { class: "act-prohibited" }, "prohibited"), h("span", { class: "muted" }, "this purpose may not use it"))),
            exposed.blocked.map((ref) => h("div", { class: "exposed-line" }, refChip(ref), h("span", { class: "act-block" }, "blocked"), h("span", { class: "muted" }, "may not reach this target"))))))));
      S.known = saved;
    }
    draw();
    text.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });
    return [h("p", { class: "lead" }, "One sentence, every target. See what CIPHER would hand a remote model, a local model and each tool, and how purpose and stage change it. Nothing here is saved."),
      h("div", { class: "box" }, h("div", { class: "box-body" }, text,
        h("div", { class: "filters" }, examples.map((x) => h("button", { type: "button", onclick: () => { text.value = x; run(); } }, x.length > 48 ? x.slice(0, 48) + "…" : x))),
        h("div", { class: "row" }, purpose, stage, h("span", { class: "grow" }), h("span", { class: "muted small" }, "Ctrl Enter"), h("button", { type: "button", class: "btn primary", onclick: run }, "Analyse")))),
      out];
  }

  // ---- settings -----------------------------------------------------------------------
  // One fixed question to the model: the only honest way to say "connected".
  async function testModel(spec, base) {
    const once = async (s) => (await attempt(() => api("POST", "/models/test", base ? { spec: s, base } : { spec: s }))) || { connected: false, error: "the engine did not answer" };
    const r = await once(spec);
    r.spec = spec;
    // A provider that retires a model often names its successor ("use models/X"): take it, check
    // it, and say so — rather than leave the owner to read the error and retype a name.
    const next = !r.connected && /use (?:models\/)?([\w.-]+-[\w.-]*\d[\w.-]*)/i.exec(r.error || "");
    if (next && spec.includes(":") && next[1] !== spec.split(":")[1]) {
      const to = `${spec.split(":")[0]}:${next[1]}`;
      const again = await once(to);
      if (again.connected) {
        again.spec = to;
        again.replaced = `${spec.split(":")[1]} is retired; switched to ${next[1]}.`;
        return again;
      }
    }
    return r;
  }
  /** The other models that are ready now, as one-click buttons: checked, then switched to. */
  function quickSwitch(providers) {
    const now = String((S.models && S.models.current) || "").split(/[:/]/)[0];
    const ready = providers.filter((p) => p.id !== now && p.id !== "custom" && p.id !== "demo" && p.allowed !== false && p.key !== "missing" && p.running !== false);
    if (!ready.length) return null;
    return h("div", { class: "quick" }, h("span", { class: "muted small" }, "Switch to"),
      ready.map((p) => h("button", { type: "button", class: "chip-btn", onclick: async (e) => {
        e.target.disabled = true; e.target.textContent = `Checking ${p.label}…`;
        const r = await testModel(`${p.id}:${p.default_model}`);
        if (!r.connected) { toast(`${p.label} did not answer: ${r.error || ""}`, true); renderMain(); return; }
        if (r.replaced) toast(r.replaced);
        await switchModel(r.spec);
      } }, p.label)));
  }

  /** Paste any API key: the engine recognises the provider, picks a model and checks it. */
  function pasteKey() {
    const input = h("input", { class: "input", type: "password", autocomplete: "off", spellcheck: "false", placeholder: "Paste any API key to connect another model" });
    const status = h("p", { class: "muted small" });
    const choose = h("div", { class: "quick", hidden: true });
    const go = async (provider) => {
      const key = input.value.trim();
      if (!key) { status.textContent = "Paste a key first."; return; }
      status.textContent = provider ? "Trying that provider…" : "Recognising the key, finding a model, checking it answers…";
      choose.hidden = true;
      const r = await attempt(() => api("POST", "/models/connect", provider ? { key, provider } : { key }));
      if (!r) { status.textContent = ""; return; }
      if (r.ask) {
        status.textContent = "Which provider is this key from?";
        clear(choose).append(...r.ask.map((a) => h("button", { type: "button", class: "chip-btn", onclick: () => go(a.provider) }, a.label)));
        choose.hidden = false;
        return;
      }
      if (r.error) { status.textContent = `Not connected. ${r.error}`; return; }
      input.value = "";
      status.textContent = "";
      toast(`Connected ${r.label} · ${r.model} (${r.millis} ms)`);
      await loadModels();
      await switchModel(r.spec);
      if ((r.upgrades || []).length) {
        status.textContent = `Using ${r.model}, a fast, light model. Your key can also use these stronger ones:`;
        clear(choose).append(...r.upgrades.map((n) => h("button", { type: "button", class: "chip-btn", "data-upgrade": n, onclick: async () => { choose.hidden = true; status.textContent = ""; await switchModel(`${r.provider}:${n}`); } }, n)));
        choose.hidden = false;
      }
    };
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); go(); } });
    return h("div", { class: "paste-key" }, h("div", { class: "row" }, h("span", { class: "grow" }, input), h("button", { type: "button", class: "btn primary", onclick: () => go() }, "Connect")), choose, status);
  }

  function settingsPage() {
    if (!S.models) loadModels().then(() => { if (S.view === "settings") renderMain(); });
    const M = S.models;
    const providers = M && Array.isArray(M.providers) ? M.providers : [];
    const pick = h("select", { class: "input", "aria-label": "Provider" });
    for (const [g, label] of [["local", "On this computer: nothing leaves it"], ["free_tier", "Cloud with a free tier: sees references only"], ["paid", "Cloud: sees references only"], ["demo", "No AI"]].filter(([g]) => g !== "demo" || demoSession())) {
      pick.append(h("optgroup", { label }, providers.filter((p) => p.group === g).map((p) => h("option", { value: p.id, disabled: p.allowed ? null : true }, p.label + (p.key === "missing" ? " (needs a key)" : "")))));
    }
    const current = M ? String(M.current).split(/[:/]/)[0] : "";
    const preset = (id) => providers.find((p) => p.id === id);
    const name = h("input", { class: "input", spellcheck: "false", "aria-label": "Model name", list: "settings-models" });
    const names = h("datalist", { id: "settings-models" });
    const namesNote = h("p", { class: "muted small" });
    // The models the provider really offers this key, so a name is picked rather than recalled.
    const offer = async (p) => {
      clear(names); namesNote.textContent = "";
      if (!p || p.id === "demo" || p.key === "missing" || p.allowed === false) return;
      const at = baseRow.hidden ? "" : base.value.trim();
      const r = await attempt(() => api("POST", "/models/list", at ? { spec: p.id, base: at } : { spec: p.id }));
      if (pick.value !== p.id || !r || !Array.isArray(r.models)) return;
      names.append(...r.models.map((m) => h("option", { value: m })));
      if (r.models.length) namesNote.textContent = `${r.models.length} model${r.models.length === 1 ? "" : "s"} from ${p.label} — start typing to pick one`;
    };
    const base = h("input", { class: "input", spellcheck: "false", placeholder: "https://your-endpoint/v1", "aria-label": "Server address" });
    const baseRow = h("label", { class: "field" }, "Server address", base);
    const nameRow = h("label", { class: "field" }, "Model name", name, names, namesNote);
    const keyBox = h("div", { class: "stack" });
    const note = h("p", { class: "muted small" });
    const saveKey = async (target, input) => {
      if (!input.value.trim()) { toast("Paste an API key first.", true); input.focus(); return; }
      if (await attempt(() => api("POST", "/models/key", { provider: target.id, key: input.value }))) {
        input.value = "";
        toast(`Key stored for ${target.label}. Checking it…`);
        await loadModels(); renderMain();
        // A stored key is not a working one: prove it with one real answer.
        const r = await testModel(target.default_model ? `${target.id}:${target.default_model}` : target.id);
        S.modelTest = r; if (S.view === "settings") renderMain();
      }
    };
    const removeKey = async (target) => {
      if (!window.confirm(`Remove the saved ${target.label} API key from Windows Credential Manager?`)) return;
      const result = await attempt(() => api("POST", "/models/key/remove", { provider: target.id }));
      if (!result) return;
      toast(result.removed ? `Removed the saved ${target.label} key.` : `No saved ${target.label} key was found.`, !result.removed);
      await loadModels(); renderMain();
    };
    const show = () => {
      const p = preset(pick.value);
      if (!p) return;
      name.value = p.id === "demo" ? "" : p.default_model;
      name.disabled = p.id === "demo";
      nameRow.hidden = p.id === "demo";
      base.value = p.base || "";
      baseRow.hidden = !(p.group === "local" && p.id !== "ollama") && p.id !== "custom";
      note.textContent = p.note;
      offer(p);
      clear(keyBox);
      if (p.key === "missing" || p.key === "stored") {
        if (p.key === "stored") keyBox.append(h("span", { class: "pill ok" }, icon("check"), "key stored in Windows Credential Manager"));
        const k = h("input", { class: "input", type: "password", autocomplete: "off", spellcheck: "false", placeholder: "Paste your API key" });
        const ask = h("div", { class: "notice warn key-ask", hidden: true });
        keyBox.append(h("label", { class: "field" }, p.key === "stored" ? "Replace API key" : "API key", h("div", { class: "row" }, h("span", { class: "grow" }, k),
          h("button", { type: "button", class: "btn", onclick: async () => {
            // A key with another provider's shape is asked about before it is stored.
            const hint = await attempt(() => api("POST", "/models/key/hint", { provider: p.id, key: k.value }));
            const other = hint && hint.suggest;
            if (other && other.provider && !k.dataset.anyway) {
              clear(ask);
              const an = (name) => (/^([AEIOU]|LM\b)/i.test(name) ? "an " : "a ") + name;
              ask.append(h("span", {}, `This looks like ${an(other.label)} key, not ${an(p.label)} one.`),
                h("button", { type: "button", class: "btn primary", onclick: () => saveKey(preset(other.provider) || { id: other.provider, label: other.label, default_model: "" }, k) }, `Save under ${other.label}`),
                h("button", { type: "button", class: "btn", onclick: () => { k.dataset.anyway = "1"; saveKey(p, k); } }, `Keep it under ${p.label}`));
              ask.hidden = false;
              return;
            }
            saveKey(p, k);
          } }, p.key === "stored" ? "Save replacement" : "Save key"))),
          ask,
          h("p", { class: "muted small" }, "Stored in Windows Credential Manager, never in a file.", p.get ? " Get one at " + p.get : ""));
        if (p.key === "stored") keyBox.append(h("button", { type: "button", class: "btn danger", onclick: () => removeKey(p) }, "Remove saved key"));
      } else if (p.key === "environment") {
        keyBox.append(h("span", { class: "pill ok" }, icon("check"), `key found in ${p.key_env || "the environment"}`),
          h("p", { class: "muted small" }, `This environment variable takes precedence. Change or remove ${p.key_env || "it"} where CIPHER was started.`));
        if (p.key_stored) keyBox.append(h("button", { type: "button", class: "btn danger", onclick: () => removeKey(p) }, "Remove saved key from Credential Manager"));
      }
    };
    pick.addEventListener("change", show);
    base.addEventListener("change", () => offer(preset(pick.value)));
    if (providers.length) { pick.value = (providers.find((p) => p.id === current) || providers.find((p) => p.allowed !== false && p.key !== "missing" && p.id !== "demo") || providers[0]).id; show(); }
    const themeSel = h("select", { class: "input", "aria-label": "Theme", onchange: (e) => { document.documentElement.dataset.theme = e.target.value; local("cipher.theme", e.target.value); renderSideFoot(); } },
      [["light", "Light"], ["dark", "Dark"]].map(([v, l]) => h("option", { value: v, selected: (isDark() ? "dark" : "light") === v ? true : null }, l)));
    const modeSel = h("select", { class: "input", "aria-label": "Permission mode", onchange: (e) => { setMode(e.target.value); renderMain(); } },
      MODES.map((m) => h("option", { value: m.id, selected: S.mode === m.id ? true : null }, m.label)));
    const keys = [["Ctrl K", "Search sessions, files and commands"], ["Enter", "Send (or queue, while CIPHER works)"], ["Shift Enter", "New line"],
      ["Shift Tab", "Switch permission mode"], ["Esc", "Stop CIPHER, or close a dialog"], ["1  2  3", "Answer an approval"], ["@", "Mention a file"], ["/", "Commands"]];
    return [h("p", { class: "lead" }, "The model CIPHER uses, how much it may do on its own, and how the console looks."),
      h("div", { class: "grid2" },
        h("div", { class: "box" }, h("div", { class: "box-head" }, icon("cpu"), "Model"),
          h("div", { class: "box-body" },
            !M ? h("div", { class: "muted" }, "Loading…") : !M.switchable ? h("div", { class: "notice" }, "This engine was started with a fixed model.") : [
              // 1. What is in use. 2. The other ready models, one click each. 3. Any key, pasted.
              // Everything else — provider lists, model names, addresses — waits under Advanced.
              h("div", { class: "now-model" }, h("span", { class: "mdot" + (M.local ? " local" : "") }), h("b", {}, modelName()),
                h("span", { class: "pill" }, M.local ? "on this device" : "references only")),
              quickSwitch(providers),
              pasteKey(),
              h("details", { class: "advanced" }, h("summary", {}, "Advanced — choose a provider and model by hand"),
              h("label", { class: "field" }, "Provider", pick), note, nameRow, baseRow, keyBox,
              S.modelTest ? (S.modelTest.connected
                ? h("div", { class: "notice ok", role: "status" }, h("b", {}, "Connected. "), `${S.modelTest.replaced ? S.modelTest.replaced + " " : ""}${S.modelTest.model} answered in ${S.modelTest.millis} ms.`)
                : h("div", { class: "notice bad", role: "alert" }, h("b", {}, "Not connected. "), S.modelTest.error || "")) : null,
              h("div", { class: "row" },
                h("button", { type: "button", class: "btn primary", onclick: async (e) => {
                  const p = preset(pick.value);
                  if (!p) return;
                  const spec = p.id === "demo" ? "demo" : `${p.id}:${name.value.trim() || p.default_model}`;
                  const addr = baseRow.hidden ? undefined : base.value.trim();
                  // Switch only to a model that really answers; the demo is the one exception, and says what it is.
                  if (p.id !== "demo") {
                    e.target.disabled = true; e.target.textContent = "Checking…";
                    const r = await testModel(spec, addr);
                    S.modelTest = r;
                    if (!r || !r.connected) { renderMain(); return; }
                    if (r.replaced) { toast(r.replaced); await switchModel(r.spec, addr); return; }
                  }
                  await switchModel(spec, addr);
                } }, "Use this model"),
                h("button", { type: "button", class: "btn", onclick: async (e) => {
                  const p = preset(pick.value);
                  if (!p || p.id === "demo") { S.modelTest = { connected: false, error: "The demo is scripted, with no AI behind it: there is nothing to connect." }; renderMain(); return; }
                  e.target.disabled = true; e.target.textContent = "Checking…";
                  S.modelTest = await testModel(`${p.id}:${name.value.trim() || p.default_model}`, baseRow.hidden ? undefined : base.value.trim());
                  renderMain();
                } }, "Test connection"))),
              h("p", { class: "muted small" }, "A cloud model is only ever handed references, never your secrets.")])),
        h("div", { class: "stack" },
          h("div", { class: "box" }, h("div", { class: "box-head" }, icon("shield"), "Permissions"), h("div", { class: "box-body" },
            h("label", { class: "field" }, "Permission mode", modeSel), h("p", { class: "muted small" }, modeOf(S.mode).note),
            h("label", { class: "check" }, h("input", { type: "checkbox", checked: S.crew, onchange: (e) => { S.crew = e.target.checked; } }), "Crew mode: a planner splits each goal between scoped agents"))),
          h("div", { class: "box" }, h("div", { class: "box-head" }, icon(isDark() ? "moon" : "sun"), "Appearance"), h("div", { class: "box-body" }, h("label", { class: "field" }, "Theme", themeSel))),
          h("div", { class: "box" }, h("div", { class: "box-head" }, icon("history"), "Saved sessions"), h("div", { class: "box-body" },
            h("p", { class: "muted small" }, S.project.sessions_saved ? "Sessions in this project are sealed to disk with your vault key." : "Sessions are kept in memory only. Run `cipher init` in the project to keep them."),
            h("div", {}, h("button", { type: "button", class: "btn small", onclick: resumeDialog }, "Resume a saved session")))),
          h("div", { class: "box" }, h("div", { class: "box-head" }, icon("tasks"), "Keyboard"), h("div", { class: "box-body" },
            h("dl", { class: "kv plain" }, keys.map(([k, d]) => [h("dt", {}, h("kbd", {}, k)), h("dd", {}, d)])))),
          h("div", { class: "box" }, h("div", { class: "box-head" }, icon("lock"), "About"), h("div", { class: "box-body" }, h("dl", { class: "kv plain" },
            h("dt", {}, "version"), h("dd", {}, S.project.version), h("dt", {}, "project"), h("dd", {}, S.project.workspace),
            h("dt", {}, "privacy"), h("dd", {}, String((S.project.about || {}).privacy || "standard").toLowerCase()),
            h("dt", {}, "listens on"), h("dd", {}, `${location.host} (this machine only)`)))))), preferencesBox()];
  }

  // ---- preferences (the engine's settings service) ----------------------------------------
  // One list, typed by the engine; each value shows where it comes from (this project, you, or
  // the default), and can be saved for you or for this project, or reset.
  async function loadSettings() { const r = await attempt(() => api("GET", "/settings")); S.settings = r ? r.settings : []; return S.settings; }
  const setting = (key) => (S.settings || []).find((r) => r.key === key);
  /** Settings the console itself applies: theme, the composer's default mode. */
  function applySettings() {
    const theme = setting("appearance.theme");
    if (theme && theme.source !== "default" && theme.value !== "system") document.documentElement.dataset.theme = theme.value;
    else if (theme && theme.value === "system" && theme.source !== "default") document.documentElement.dataset.theme = matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
    const mode = setting("lab.default_mode");
    if (mode && mode.source !== "default" && !S.current) S.mode = mode.value;
  }
  function preferencesBox() {
    if (!S.settings) { loadSettings().then(() => { if (S.view === "settings") renderMain(); }); return h("div", { class: "box" }, h("div", { class: "box-body empty" }, "Loading…")); }
    const q = (S.prefQ || "").toLowerCase();
    const rows = S.settings.filter((r) => !q || `${r.section} ${r.label} ${r.help} ${r.key}`.toLowerCase().includes(q));
    const save = async (key, value, scope) => {
      const r = await attempt(() => api("POST", "/settings", { scope, values: { [key]: value } }));
      if (!r) return;
      S.settings = r.settings;
      toast(r.restart_needed && r.restart_needed.length ? "Saved. It applies the next time the project is opened." : `Saved ${scope === "project" ? "for this project" : "for you"}`);
      applySettings(); renderMain();
    };
    const control = (r) => {
      const k = r.kind;
      if (k.type === "bool") return h("input", { type: "checkbox", checked: !!r.value, "data-setting": r.key, onchange: (e) => (r.pending = e.target.checked) });
      if (k.type === "choice") return h("select", { class: "input", "data-setting": r.key, onchange: (e) => (r.pending = e.target.value) }, k.options.map((o) => h("option", { value: o, selected: r.value === o ? true : null }, o.replace(/_/g, " "))));
      if (k.type === "int") return h("input", { class: "input", type: "number", min: String(k.min), max: String(k.max), value: String(r.value), "data-setting": r.key, oninput: (e) => (r.pending = Number(e.target.value)) });
      if (k.type === "models") return h("input", { class: "input", type: "text", value: (r.value || []).join(", "), placeholder: "provider:model, provider:model", "data-setting": r.key, oninput: (e) => (r.pending = e.target.value.split(",").map((x) => x.trim()).filter(Boolean)) });
      return h("input", { class: "input", type: "text", value: r.value || "", "data-setting": r.key, oninput: (e) => (r.pending = e.target.value) });
    };
    const value = (r) => (r.pending !== undefined ? r.pending : r.value);
    let section = null;
    const list = [];
    for (const r of rows) {
      if (r.section !== section) { section = r.section; list.push(h("h4", { class: "pref-section" }, section)); }
      list.push(h("div", { class: "pref-row" },
        h("div", { class: "grow" }, h("div", { class: "pref-label" }, r.label, r.restart ? h("span", { class: "pill faint" }, "applies on restart") : null),
          h("div", { class: "muted small" }, r.help), h("div", { class: "small pref-source" }, `from ${r.source === "project" ? "this project" : r.source === "user" ? "your settings" : "the default"}`)),
        h("div", { class: "pref-ctl" }, control(r),
          h("div", { class: "row small" },
            h("button", { type: "button", class: "linkish", "data-save": "user", title: "Save as your own default, for every project", onclick: () => save(r.key, value(r), "user") }, "For me"),
            h("button", { type: "button", class: "linkish", "data-save": "project", title: "Save for this project only (it wins over yours)", onclick: () => save(r.key, value(r), "project") }, "This project"),
            r.source !== "default" ? h("button", { type: "button", class: "linkish", title: "Remove the value at its source; the next one down applies", onclick: () => save(r.key, null, r.source) }, "Reset") : null))));
    }
    return h("div", { class: "box prefs" }, h("div", { class: "box-head" }, icon("sliders"), h("span", { class: "grow" }, "Preferences"),
        h("input", { type: "search", class: "input pref-search", placeholder: "Search settings", value: S.prefQ || "", "aria-label": "Search settings",
          oninput: (e) => { S.prefQ = e.target.value; renderMain(); setTimeout(() => { const i = document.querySelector('[aria-label="Search settings"]'); if (i) { i.focus(); i.setSelectionRange(i.value.length, i.value.length); } }, 0); } })),
      h("div", { class: "box-body" }, h("p", { class: "muted small" }, "A value set for this project wins over yours, which wins over the default. Keys are never settings: they stay in the credential store."),
        rows.length ? list : h("div", { class: "empty" }, "No setting matches.")));
  }


  // ---- command palette ----------------------------------------------------------------
  async function openPalette() {
    const back = $("palette");
    const input = h("input", { type: "text", placeholder: "Search sessions, files and commands…", "aria-label": "Search" });
    const list = h("div", { class: "palette-list", role: "listbox" });
    clear(back).append(h("div", { class: "palette", role: "dialog", "aria-label": "Search" }, input, list));
    back.hidden = false;
    input.focus();
    let files = S.index || [];
    loadIndex().then((f) => { files = f; draw(); });
    const commands = [
      ["plus", "New session", newSession], ["lock", "New session sealed to an intent", newSessionDialog], ["history", "Resume a saved session", resumeDialog],
      ...MODES.map((m) => [m.icon, `Mode: ${m.label}`, () => setMode(m.id)]),
      ["diff", "Show changes", () => setPanel("changes")], ["folder", "Show files", () => setPanel("files")], ["key", "Show protected values", () => setPanel("values")],
      ["plug", "Connected apps", () => go("apps")], ["shield", "Protection", () => go("protection")], ["receipt", "Audit trails", () => go("audit")],
      ["flask", "Privacy playground", () => go("playground")], ["sliders", "Settings", () => go("settings")],
      ["cpu", "Change the model", () => go("settings")], [isDark() ? "sun" : "moon", "Switch light or dark", toggleTheme], ["sidebar", "Show or hide the sidebar", toggleSidebar],
    ];
    let rows = [];
    let sel = 0;
    function draw() {
      const q = input.value.trim().toLowerCase();
      clear(list);
      rows = [];
      const add = (grp, items) => {
        if (!items.length) return;
        list.append(h("div", { class: "grp" }, grp));
        for (const [ic, label, note, fn] of items) {
          const i = rows.length;
          const b = h("button", { type: "button", class: i === sel ? "sel" : null, onclick: () => { closePalette(); fn(); } }, icon(ic), h("span", {}, label), note ? h("small", {}, note) : null);
          rows.push({ b, fn });
          list.append(b);
        }
      };
      const match = (s) => !q || s.toLowerCase().includes(q);
      add("Sessions", S.sessions.filter((s) => match(titleOf(s))).slice(0, q ? 8 : 5).map((s) => [s.busy ? "spark" : "history", titleOf(s), ago(stampOf(s.id)), () => openSession(s.id)]));
      add("Commands", commands.filter(([, l]) => match(l)).slice(0, q ? 8 : 6).map(([ic, l, fn]) => [ic, l, null, fn]));
      if (q) add("Files", rankFiles(files, q).slice(0, 8).map((f) => ["file", f, null, () => showFile(f)]));
      if (q) add("Ask CIPHER", [["spark", `“${input.value.trim()}”`, "send as a message", () => submitGoal(input.value.trim())]]);
      if (sel >= rows.length) sel = Math.max(0, rows.length - 1);
    }
    function move(d) { if (!rows.length) return; rows[sel].b.classList.remove("sel"); sel = (sel + d + rows.length) % rows.length; rows[sel].b.classList.add("sel"); rows[sel].b.scrollIntoView({ block: "nearest" }); }
    input.addEventListener("input", () => { sel = 0; draw(); });
    input.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown") { e.preventDefault(); move(1); }
      else if (e.key === "ArrowUp") { e.preventDefault(); move(-1); }
      else if (e.key === "Enter") { e.preventDefault(); if (rows[sel]) { const fn = rows[sel].fn; closePalette(); fn(); } }
    });
    draw();
  }
  function closePalette() { clear($("palette")).hidden = true; }

  // ---- start --------------------------------------------------------------------------
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); if (S.project) ($("palette").hidden ? openPalette() : closePalette()); return; }
    if (e.defaultPrevented || !S.project) return;
    const editable = e.target.closest && e.target.closest("input, textarea, select, [contenteditable]");
    if (e.key === "Escape") {
      if (!$("palette").hidden) return closePalette();
      if (!$("modal").hidden) return closeModal();
      if (S.ui && S.ui.pop && !S.ui.pop.hidden) { S.ui.pop.hidden = true; return; }
      if (running() && S.view === "chat") { e.preventDefault(); stop(); return; }
      if ($("app").classList.contains("side-open")) { $("app").classList.remove("side-open"); return; }
      if (S.valueRef) { S.valueRef = null; renderPanel(); return; }
      if (S.panel && matchMedia("(max-width: 1180px)").matches) setPanel(null);
      return;
    }
    // Approvals answer to 1, 2 and 3, as long as the owner is not typing something.
    if (S.live && S.live.pending && S.choose && S.view === "chat" && !e.ctrlKey && !e.altKey && !e.metaKey && ["1", "2", "3"].includes(e.key)
      && (!editable || (S.ui && e.target === S.ui.input && !S.ui.input.value))) {
      e.preventDefault();
      S.choose({ 1: "once", 2: "session", 3: "deny" }[e.key]);
    }
  });
  $("modal").addEventListener("click", (e) => { if (e.target === $("modal")) closeModal(); });
  $("palette").addEventListener("click", (e) => { if (e.target === $("palette")) closePalette(); });
  // On a phone the sidebar is a drawer: a tap on the conversation closes it.
  $("main").addEventListener("click", (e) => { if (!e.target.closest(".side-toggle")) $("app").classList.remove("side-open"); });
  // A fresh link opened in this same tab changes only the fragment: sign in with it here.
  window.addEventListener("hashchange", () => { if (/code=/.test(location.hash)) boot(); else if (S.project) route(); });
  window.addEventListener("popstate", () => { if (S.project && !/code=/.test(location.hash)) route(); });

  // Keep the session list current without disturbing what is on screen.
  setInterval(async () => {
    if (!S.token || !S.project || document.hidden) return;
    try { await loadSessions(); } catch { return; }
    renderSessions();
  }, 5000);

  async function boot() {
    const asked = new URLSearchParams(location.search).get("theme") || ((/[#&]theme=(light|dark)/.exec(location.hash) || [])[1]);
    const saved = asked === "light" || asked === "dark" ? asked : local("cipher.theme");
    document.documentElement.dataset.theme = saved || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    const panel = (/[#&]panel=(changes|files|values|audit)\b/.exec(location.hash) || [])[1];
    if (panel) S.panel = panel;
    try { await signIn(); } catch (e) { return renderSignedOut(e.message); }
    if (!S.token) return renderSignedOut();
    try {
      S.project = await api("GET", "/project");
      await loadSessions();
      await loadSettings();
      applySettings();
    } catch (e) { if (e.status !== 401) renderSignedOut(e.message); return; }
    $("app").classList.remove("bare");
    $("app").classList.toggle("no-side", S.sideHidden);
    renderSidebar();
    loadModels().then(() => { renderSideFoot(); syncComposer(); refreshHead(); });
    loadApps().then(renderSideFoot);
    loadChanges().then(() => { refreshHead(); renderPanelIf("changes"); });
    if (!route()) renderAll();
  }
  boot();
})();
