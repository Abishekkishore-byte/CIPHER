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
  const PAGES = ["apps", "protection", "audit", "playground", "settings"];
  const PANELS = [["changes", "Changes", "diff"], ["files", "Files", "folder"], ["values", "Values", "key"], ["audit", "Audit", "receipt"]];

  const S = {
    token: read(TOKEN_KEY), project: null, sessions: [], titles: new Map(), view: "chat", current: null,
    data: null, live: null, known: new Set(), revoked: new Set(), revealed: new Map(), open: new Set(), filters: new Set(),
    trails: null, trail: null, crew: false, power: (() => { const v = local("cipher.power"); return v === "true" ? true : v === "false" ? false : null; })(), models: null, apps: null, changes: null, index: null,
    files: { entries: new Map(), expanded: new Set([""]), selected: null, content: null },
    playground: { text: "Send ₹25,000 to Ravi's account ending 8832.", purpose: "", stage: "execute", result: null },
    diffOpen: new Set(),
    mode: MODES.some((m) => m.id === local("cipher.mode")) ? local("cipher.mode") : "ask",
    panel: PANELS.some(([id]) => id === local("cipher.panel")) ? local("cipher.panel") : null,
    sideHidden: local("cipher.side") === "hidden",
    valueRef: null, planned: null, queue: [], attach: [], imagesOk: new Set(), search: "", ui: null, choose: null, goals: new Map(),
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
  function richText(text) {
    const frag = document.createDocumentFragment();
    const s = String(text ?? "");
    let last = 0;
    for (const m of s.matchAll(/```[^\n]*\n?([\s\S]*?)(?:```|$)/g)) {
      frag.append(inline(s.slice(last, m.index).replace(/\n+$/, "")));
      frag.append(h("pre", { class: "code" }, withRefs(m[1].replace(/\n$/, ""))));
      last = m.index + m[0].length;
    }
    frag.append(inline(s.slice(last).replace(/^\n+/, "")));
    return frag;
  }
  function inline(s) {
    const frag = document.createDocumentFragment();
    let last = 0;
    for (const m of s.matchAll(/`([^`\n]+)`|\*\*([^*\n]+)\*\*/g)) {
      frag.append(withRefs(s.slice(last, m.index)));
      frag.append(m[1] != null ? h("code", {}, withRefs(m[1])) : h("b", {}, withRefs(m[2])));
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
  const titleOf = (s) => (s && (s.title || S.titles.get(s.id))) || "New session";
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
    const s = await attempt(() => api("POST", "/sessions", {}));
    if (!s) return;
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
    if (S.current !== id) { S.queue = []; S.planned = null; S.valueRef = null; S.open.clear(); }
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
    S.planned = null;
    if (!S.current) return startChat(goal, attachments);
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
    mark();
    renderAll();
    $("main").focus({ preventScroll: true });
  }
  /** Show what the address names: `#/chat/<id>`, `#/apps`, `#/files` (the panel). */
  function route() {
    const m = /^#\/([a-z]+)(?:\/([\w.-]+))?$/.exec(location.hash);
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
      renderAll();
      return true;
    }
    if (PANELS.some(([p]) => p === v)) { S.view = "chat"; S.panel = v; renderAll(); return true; }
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
    const search = h("input", { type: "search", placeholder: "Search sessions", "aria-label": "Search sessions", value: S.search });
    search.addEventListener("input", () => { S.search = search.value; renderSessions(); });
    side.append(
      h("div", { class: "side-top" }, h("span", { class: "brand-wordmark", role: "img", "aria-label": "CIPHER-H" }, h("img", { src: "/ui/brand.svg", alt: "" }), h("b", {}, "CIPHER-H")),
        h("div", { class: "side-title" }, h("span", { title: S.project.workspace }, projectName())),
        h("button", { type: "button", class: "icon-btn", "aria-label": "Hide the sidebar", title: "Hide the sidebar", onclick: toggleSidebar }, icon("sidebar"))),
      h("button", { type: "button", class: "new-session", onclick: newSession }, icon("plus"), "New session"),
      h("label", { class: "side-search" }, icon("search"), search, h("kbd", { title: "Search everything" }, "Ctrl K")),
      h("div", { class: "side-label" }, h("span", { class: "grow" }, "Sessions"),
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
    const list = S.sessions.filter((s) => !q || titleOf(s).toLowerCase().includes(q));
    if (!list.length) box.append(h("div", { class: "empty side-empty" }, q ? "No session matches." : "No sessions yet. Start one above."));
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
    foot.append(item(["apps", "plug", "Connected apps"]), item(["settings", "sliders", "Settings"]),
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
    const pages = { apps: ["Connected apps", appsPage], protection: ["Protection", protectionPage], audit: ["Audit trails", auditPage],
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
      h("h1", { title: info ? titleOf(info) : null }, info ? titleOf(info) : "New session"),
      info && info.intent ? h("span", { class: "pill accent", title: `Sealed to an intent · lock ${info.intent.fingerprint}` }, icon("lock"), info.intent.purpose) : null,
      isDemo() ? h("span", { class: "pill warn", title: "A scripted model for trying CIPHER out. Choose a real one in Settings." }, "demo model") : null,
      h("div", { class: "toggles" + (S.panel ? " icons" : ""), role: "group", "aria-label": "Side panel" }, PANELS.map(([id, label, ic]) =>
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
      if (e.key === "Tab" && e.shiftKey) { e.preventDefault(); cycleMode(); return; }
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
    S.ui = { input, send, pop, queued, modeBtn, crewBtn, powerBtn, modelBtn, tray };
    const box = h("div", { class: "composer" }, pop, queued, tray, input, picker, h("div", { class: "c-foot" }, clip, at, modeBtn, crewBtn, powerBtn, modelBtn, send));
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
    u.input.placeholder = busy ? "CIPHER is working. Type to queue a message, or press Esc to stop" : S.current ? "Reply to CIPHER…" : "Describe a task or ask a question. @ mentions a file, / runs a command";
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
      if (m.role === "user") items.push({ kind: "user", text: m.content, files: m.files, images: m.images });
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
    if (S.live && S.live.goal) items.push({ kind: "user", text: S.live.goal, files: S.live.files, images: S.live.images });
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
      frag.append(it.kind === "user" ? h("div", { class: "u-msg" }, attachmentChips(it.files, it.images), withRefs(it.text)) : h("div", { class: "a-msg" }, richText(it.text)));
    });
    if (S.live && S.live.pending) frag.append(approvalCard(S.live.pending));
    else if (running()) frag.append(h("div", { class: "working", role: "status" }, h("span", { class: "spin" }),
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
    const show = !!S.panel && S.view === "chat";
    panel.hidden = !show;
    if (!show) { clear(panel); return; }
    const key = [S.panel, S.valueRef, S.files.selected].join("|");
    const prev = $("p-body");
    const top = prev && panel.dataset.key === key ? prev.scrollTop : 0;
    const bodies = { changes: changesPanel, files: filesPanel, values: valuesPanel, audit: auditPanel };
    clear(panel).append(
      h("div", { class: "p-head" }, h("div", { class: "tabs", role: "tablist" }, PANELS.map(([id, label]) =>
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
  function filesPanel() {
    const F = S.files;
    if (!F.entries.has("")) { loadDir("").then(() => renderPanelIf("files")); return h("div", { class: "empty" }, "Loading…"); }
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
        tree.append(row);
        if (e.dir && open) draw(e.path, depth + 1);
      }
    };
    draw("", 0);
    return [h("div", { class: "section-title" }, icon("folder"), h("span", { class: "grow" }, projectName()),
      h("button", { type: "button", class: "icon-btn", "aria-label": "Refresh", title: "Refresh", onclick: async () => {
        F.entries.clear(); S.index = null; await loadDir(""); for (const p of F.expanded) if (p) await loadDir(p); renderPanelIf("files"); } }, icon("refresh"))),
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
            h("dt", {}, "listens on"), h("dd", {}, `${location.host} (this machine only)`))))))];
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
