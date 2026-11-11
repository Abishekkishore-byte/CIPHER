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

  const S = {
    token: read(TOKEN_KEY), project: null, sessions: [], view: "home", current: null, tab: "conversation",
    data: null, live: null, known: new Set(), revoked: new Set(), revealed: new Map(), open: new Set(), filters: new Set(),
    trails: null, trail: null, crew: false, models: null, apps: null, changes: null, index: null,
    files: { entries: new Map(), expanded: new Set([""]), selected: null, content: null },
    playground: { text: "Send ₹25,000 to Ravi's account ending 8832.", purpose: "", stage: "execute", result: null },
    diffOpen: new Set(),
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
    grid: [["rect", { x: 3.5, y: 3.5, width: 7, height: 7, rx: 1.5 }], ["rect", { x: 13.5, y: 3.5, width: 7, height: 7, rx: 1.5 }], ["rect", { x: 3.5, y: 13.5, width: 7, height: 7, rx: 1.5 }], ["rect", { x: 13.5, y: 13.5, width: 7, height: 7, rx: 1.5 }]],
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
    alert: [["path", { d: "M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0zM12 9v4M12 17h.01" }]],
    chev: [["path", { d: "m9 6 6 6-6 6" }]],
    chevDown: [["path", { d: "m6 9 6 6 6-6" }]],
    clock: [["circle", { cx: 12, cy: 12, r: 9 }], ["path", { d: "M12 7v5l3 2" }]],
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
      onclick: (e) => { e.stopPropagation(); if (S.current && S.view === "agent") openDrawer(ref); } }, ref);
  }
  /** Masked segments from the engine: text, and the kind of each secret in place of its value. */
  function segments(list) {
    return (list || []).map((seg) => seg.secret != null
      ? h("span", { class: "lock", title: "A secret. The engine masked it before it reached this page." }, icon("lock"), seg.secret.toLowerCase())
      : seg.t);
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
    if (ev === "injection_blocked") return "warn";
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
    const filters = opts.filters === false ? null : h("div", { class: "filters", role: "group", "aria-label": "Filter events" },
      groups.map((g) => {
        const b = h("button", { type: "button", "aria-pressed": S.filters.has(g) ? "true" : "false", onclick: () => {
          S.filters.has(g) ? S.filters.delete(g) : S.filters.add(g);
          b.setAttribute("aria-pressed", S.filters.has(g) ? "true" : "false");
          draw();
        } }, GROUPS[g] || g);
        return b;
      }));
    draw();
    return h("div", {}, filters, list);
  }

  // ---- sign-in ------------------------------------------------------------------------
  function signOut(message) { S.token = null; write(TOKEN_KEY, null); renderSignedOut(message); }
  function renderSignedOut(message) {
    clear($("rail"));
    $("drawer").hidden = true;
    $("brand-sub").textContent = "not signed in";
    clear($("main")).append(h("div", { class: "signed-out" }, h("div", { class: "card" },
      h("div", { class: "card-head" }, icon("lock"), "Sign in to CIPHER"),
      h("div", { class: "card-body stack" },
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
    S.sessions = (r.sessions || []).sort((a, b) => (stampOf(b.id) || 0) - (stampOf(a.id) || 0) || String(b.id).localeCompare(String(a.id)));
  }
  async function loadSession() {
    const id = S.current;
    const [messages, privacy, rights, audit] = await Promise.all([
      api("GET", `/sessions/${id}/messages`), api("GET", `/sessions/${id}/privacy`), api("GET", `/sessions/${id}/rights`), api("GET", `/sessions/${id}/audit`)]);
    S.data = { messages: messages.messages || [], privacy, rights, audit: audit.records || [] };
    S.known = new Set([...Object.keys(privacy.traces || {}), ...Object.keys(rights.passports || {}), ...(rights.revoked || [])]);
    S.revoked = new Set(rights.revoked || []);
  }
  // A failed load leaves an empty result, not nothing: a view that loads on render must not retry forever.
  async function loadModels() { S.models = (await attempt(() => api("GET", "/models"))) || { current: S.project ? S.project.model : "", providers: [], switchable: false }; }
  async function loadApps() { S.apps = (await attempt(() => api("GET", "/apps"))) || { enabled: false }; }
  async function loadChanges() { S.changes = (await attempt(() => api("GET", "/changes"))) || { git: false, files: [], error: "the engine could not read the changes" }; }
  async function loadIndex() { if (!S.index) { const r = await attempt(() => api("GET", "/files/index")); S.index = r ? r.files : []; } return S.index; }
  const isDemo = () => !!(S.project && /^demo/.test(S.project.model));
  const totals = () => S.sessions.reduce((t, s) => {
    const p = s.privacy || {};
    for (const k of ["protected", "raw_values_exposed", "minimized", "refusals", "blocked", "injections_blocked", "rehydrations"]) t[k] = (t[k] || 0) + (p[k] || 0);
    return t;
  }, {});

  // ---- live runs ----------------------------------------------------------------------
  async function startChat(goal) {
    goal = goal.trim();
    if (!goal) return;
    const s = await attempt(() => api("POST", "/sessions", {}));
    if (!s) return;
    await attempt(loadSessions);
    S.current = s.id; S.view = "agent"; S.tab = "conversation"; S.data = { messages: [], privacy: { traces: {} }, rights: {}, audit: [] }; S.live = null;
    mark("agent", s.id);
    render();
    runGoal(goal);
  }
  async function openSession(id) {
    S.current = id; S.view = "agent"; S.tab = "conversation"; S.data = null; S.live = null; S.open.clear();
    mark("agent", id);
    closeDrawer();
    render();
    const live = await attempt(() => api("GET", `/sessions/${id}/live`));
    if (live && live.running) { S.live = { goal: null, ...live }; render(); return poll(); }
    await attempt(loadSession);
    render();
    scrollTranscript();
  }
  async function runGoal(goal) {
    const id = S.current;
    const started = await attempt(() => api("POST", `/sessions/${id}/run`, { goal, interactive: true, crew: S.crew }));
    if (!started) return;
    S.live = { goal, running: true, steps: [], pending: null, result: null };
    renderAgentBody();
    poll();
  }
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
      if (before !== after || !$("transcript")) renderAgentBody(hadPending !== (v.pending && v.pending.id));
      setTimeout(poll, v.pending ? 600 : 350);
      renderChrome();
      return;
    }
    const result = v.result || {};
    S.live = null;
    if (result.error) toast(result.error, true);
    else if (result.stopped && result.stopped !== "done") toast(`The run stopped: ${String(result.stopped).replace(/_/g, " ")}`);
    await attempt(loadSession);
    await attempt(loadSessions);
    S.changes = null;
    render();
    scrollTranscript();
  }
  async function decide(approval, decision) { await attempt(() => api("POST", `/sessions/${S.current}/approve`, { approval, decision })); }

  // ---- the frame ----------------------------------------------------------------------
  const NAV = [
    ["home", "grid", "Home"], ["agent", "spark", "Agent"], "sep",
    ["files", "folder", "Files"], ["changes", "diff", "Changes"], ["apps", "plug", "Connected apps"],
    ["protection", "shield", "Protection"], ["audit", "receipt", "Audit trails"], ["playground", "flask", "Privacy playground"],
  ];
  const VIEWS = ["home", "agent", "files", "changes", "apps", "protection", "audit", "playground", "settings"];
  /** Record where we are in the address, so back and forward work and a page can be linked. */
  function mark(view, id) {
    const want = "#/" + view + (id ? "/" + id : "");
    if (location.hash !== want) history.pushState(null, "", want);
  }
  function go(view) {
    S.view = view;
    if (view !== "agent") { closeDrawer(); }
    if (view === "audit") loadTrails();
    mark(view, view === "agent" ? S.current : null);
    render();
    $("main").focus({ preventScroll: true });
  }
  /** Show what the address names: `#/files`, `#/agent/<chat id>`. */
  function route() {
    const m = /^#\/([a-z]+)(?:\/([\w.-]+))?$/.exec(location.hash);
    if (!m || !VIEWS.includes(m[1])) return false;
    if (m[1] === "agent" && m[2]) { if (S.current !== m[2] || S.view !== "agent") openSession(m[2]); return true; }
    if (m[1] === "agent" && !m[2]) { S.current = null; S.data = null; S.live = null; }
    S.view = m[1];
    if (S.view === "audit") loadTrails();
    render();
    return true;
  }
  function render() {
    renderChrome();
    const main = clear($("main"));
    const views = { home: homeView, agent: agentView, files: filesView, changes: changesView, apps: appsView,
      protection: protectionView, audit: auditPage, playground: playgroundView, settings: settingsView };
    main.append((views[S.view] || homeView)());
    if (S.view === "agent") { const t = $("goal"); if (t && !S.live) t.focus({ preventScroll: true }); }
  }
  function renderChrome() {
    const rail = clear($("rail"));
    const running = S.sessions.filter((s) => s.busy).length;
    for (const item of NAV) {
      if (item === "sep") { rail.append(h("span", { class: "rail-sep" })); continue; }
      const [view, ic, label] = item;
      rail.append(h("button", { type: "button", class: "rail-btn" + (view === "home" ? " solid" : ""), "aria-label": label, "data-tip": label,
        "aria-current": S.view === view ? "page" : null, onclick: () => go(view) }, icon(ic),
        view === "agent" && running ? h("span", { class: "count" }, String(running)) : null));
    }
    rail.append(h("span", { class: "rail-grow" }),
      h("button", { type: "button", class: "rail-btn", "aria-label": "Switch light or dark", "data-tip": "Light / dark", onclick: toggleTheme }, icon(isDark() ? "sun" : "moon")),
      h("button", { type: "button", class: "rail-btn", "aria-label": "Settings", "data-tip": "Settings", "aria-current": S.view === "settings" ? "page" : null, onclick: () => go("settings") }, icon("sliders")));
    const p = S.project;
    if (p) {
      const name = p.workspace.split(/[\\/]/).filter(Boolean).pop() || "project";
      $("brand-sub").textContent = `${name} · ${modelName()}`;
      $("avatar").textContent = name.replace(/[^A-Za-z0-9]/g, "").slice(0, 2) || "··";
      $("avatar").title = p.workspace;
    }
    $("bell-dot").hidden = !(running || (S.live && S.live.pending));
  }
  function modelName() {
    const m = (S.models && S.models.current) || (S.project && S.project.model) || "";
    return /^demo/.test(m) ? "demo model, no AI" : m;
  }
  function isDark() { return document.documentElement.dataset.theme === "dark"; }
  function toggleTheme() {
    const next = isDark() ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    local("cipher.theme", next);
    renderChrome();
  }
  function greeting() {
    const hr = new Date().getHours();
    return hr < 5 ? "Working late" : hr < 12 ? "Good morning" : hr < 17 ? "Good afternoon" : "Good evening";
  }

  // menus in the top bar
  function closeMenus() { for (const id of ["new-menu", "bell-menu"]) { $(id).hidden = true; } $("new-btn").setAttribute("aria-expanded", "false"); }
  function openNewMenu() {
    const menu = clear($("new-menu"));
    const item = (ic, label, note, fn) => h("button", { type: "button", role: "menuitem", onclick: () => { closeMenus(); fn(); } }, icon(ic), h("span", {}, label, note ? h("small", {}, note) : null));
    menu.append(
      item("spark", "New chat", "Give the agent a goal", () => { S.current = null; S.data = null; S.live = null; go("agent"); }),
      item("shield", "New chat with an intent", "Seal what the agent may do", newSessionDialog),
      item("plug", "Connect an app", "Blender, a browser, GitHub…", () => go("apps")),
      item("flask", "Try the privacy playground", "See what each target is handed", () => go("playground")));
    menu.hidden = false;
    $("new-btn").setAttribute("aria-expanded", "true");
  }
  function openBell() {
    const menu = clear($("bell-menu"));
    const busy = S.sessions.filter((s) => s.busy);
    if (!busy.length && !(S.live && S.live.pending)) menu.append(h("div", { class: "menu-note" }, "Nothing is running. Approvals will appear here."));
    if (S.live && S.live.pending) menu.append(h("button", { type: "button", onclick: () => { closeMenus(); go("agent"); } }, icon("alert"),
      h("span", {}, `Approval needed: ${S.live.pending.tool}`, h("small", {}, "in the open chat"))));
    for (const s of busy) menu.append(h("button", { type: "button", onclick: () => { closeMenus(); openSession(s.id); } }, icon("spark"),
      h("span", {}, s.title || "Untitled chat", h("small", {}, "working…"))));
    menu.hidden = false;
  }

  // ---- home ---------------------------------------------------------------------------
  function homeView() {
    const t = totals();
    const running = S.sessions.filter((s) => s.busy).length;
    if (!S.changes) loadChanges().then(() => { if (S.view === "home") render(); });
    if (!S.apps) loadApps().then(() => { if (S.view === "home") render(); });
    const changed = S.changes && S.changes.git ? S.changes.files.length : null;
    const apps = S.apps && S.apps.servers ? S.apps.servers : [];
    const raw = t.raw_values_exposed || 0;
    const day = new Date().toLocaleDateString([], { weekday: "long", day: "numeric", month: "long" });
    const input = h("input", { type: "text", placeholder: isDemo() ? "Try: “What is in config.py?”" : "Try: “Find where secrets are configured”", "aria-label": "Give the agent a goal" });
    const send = h("button", { type: "button", class: "send", "aria-label": "Start", onclick: () => startChat(input.value) }, icon("up"));
    input.addEventListener("input", () => send.classList.toggle("ready", !!input.value.trim()));
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); startChat(input.value); } });
    const tile = (title, ic, num, note, view) => h("button", { type: "button", class: "tile", onclick: () => go(view) },
      h("div", { class: "tile-top" }, h("b", {}, title), icon(ic)), h("div", {}, h("div", { class: "tile-num" }, String(num)), h("div", { class: "tile-note" }, note)));
    const recent = S.sessions.slice(0, 5);
    const changedFiles = S.changes && S.changes.files ? S.changes.files.slice(0, 5) : [];
    return h("div", { class: "page" },
      h("div", { class: "hello" }, h("h1", {}, greeting()),
        h("div", { class: "sub" }, h("span", {}, day), h("span", { class: "sep" }),
          h("span", {}, raw === 0 ? "No raw value has reached a model." : `${raw} raw value(s) reached a model. See Protection.`))),
      h("div", { class: "quick" },
        h("div", { class: "quick-bar" }, icon("spark", "spark"), input, h("span", { class: "badge" }, modelName()), send),
        h("div", { class: "quick-links" },
          h("button", { type: "button", onclick: () => go("agent") }, icon("spark"), "Chats"),
          h("button", { type: "button", onclick: () => go("files") }, icon("folder"), "Files"),
          h("button", { type: "button", onclick: () => go("changes") }, icon("diff"), "Changes"),
          h("button", { type: "button", onclick: openPalette }, icon("search"), "Search (Ctrl K)"))),
      h("div", { class: "tiles" },
        tile("Chats", "spark", S.sessions.length, running ? `${running} working now` : "Nothing running", "agent"),
        tile("Protected", "shield", t.protected || 0, raw === 0 ? "0 raw values sent to any model" : `${raw} raw values sent`, "protection"),
        tile("Changes", "diff", changed == null ? "–" : changed, S.changes && S.changes.git ? `on ${S.changes.branch || "this branch"}` : "Not a git repository", "changes"),
        tile("Apps", "plug", apps.filter((a) => a.enabled).length, apps.some((a) => a.active) ? `${apps.filter((a) => a.active).length} active in this project` : "Connect Blender, GitHub…", "apps")),
      h("div", { class: "home-cards" },
        h("div", { class: "card" }, h("div", { class: "card-head" }, icon("clock"), "Continue working", h("button", { type: "button", class: "link-btn", onclick: () => go("agent") }, "view all")),
          h("div", { class: "card-body" }, recent.length ? recent.map((s) => h("button", { type: "button", class: "list-item", onclick: () => openSession(s.id) },
            h("span", { class: "list-icon" }, icon(s.busy ? "spark" : "file")),
            h("span", { class: "list-text" }, h("b", {}, s.title || "Untitled chat"), h("span", {}, s.busy ? "working now" : `${(s.privacy || {}).protected || 0} protected · ${ago(stampOf(s.id))}`))))
            : h("div", { class: "empty" }, "No chats yet. Give the agent a goal above."))),
        h("div", { class: "card" }, h("div", { class: "card-head" }, icon("diff"), "Recent changes", h("button", { type: "button", class: "link-btn", onclick: () => go("changes") }, "view all")),
          h("div", { class: "card-body" }, !S.changes ? h("div", { class: "empty" }, "Loading…")
            : !S.changes.git ? h("div", { class: "empty" }, "This project is not a git repository, so there is nothing to compare against.")
              : changedFiles.length ? changedFiles.map((f) => h("button", { type: "button", class: "list-item", onclick: () => { S.diffOpen.add(f.path); go("changes"); } },
                h("span", { class: "list-icon" }, icon("file")),
                h("span", { class: "list-text" }, h("b", {}, f.path), h("span", {}, f.denied ? "never read: not shown" : `+${f.added} −${f.removed}`))))
                : h("div", { class: "empty" }, "The working tree is clean."))),
        h("div", { class: "card" }, h("div", { class: "card-head" }, icon("shield"), "Protection", h("button", { type: "button", class: "link-btn", onclick: () => go("protection") }, "view all")),
          h("div", { class: "card-body" }, h("div", { class: "shield-lines" },
            h("div", { class: "shield-line " + (raw === 0 ? "good" : "bad") }, h("b", {}, String(raw)), h("span", {}, "raw values sent to any model")),
            h("div", { class: "shield-line" }, h("b", {}, String(t.protected || 0)), h("span", {}, "values kept as references")),
            h("div", { class: "shield-line" }, h("b", {}, String((t.refusals || 0) + (t.blocked || 0))), h("span", {}, "actions refused or blocked")),
            h("div", { class: "shield-line" }, h("b", {}, String(t.injections_blocked || 0)), h("span", {}, "injection attempts flagged")))))));
  }

  // ---- the agent ----------------------------------------------------------------------
  function currentInfo() { return S.sessions.find((s) => s.id === S.current) || { id: S.current }; }
  function agentView() {
    const side = h("aside", { class: "agent-side" },
      h("button", { type: "button", class: "new-chat", onclick: () => { S.current = null; S.data = null; S.live = null; closeDrawer(); go("agent"); } }, icon("plus"), "New chat"),
      h("div", { class: "side-label" }, "Recents"),
      h("div", { id: "recents", class: "stack", style: null }, recentsList()),
      h("div", { class: "side-foot" }, h("button", { type: "button", class: "btn small", onclick: resumeDialog }, icon("refresh"), "Resume a saved chat")));
    return h("div", { class: "agent" }, side, h("section", { class: "agent-main", id: "agent-main" }, agentMainContent()));
  }
  function recentsList() {
    if (!S.sessions.length) return h("div", { class: "empty" }, "Your chats appear here.");
    return S.sessions.map((s) => h("button", { type: "button", class: "recent", "aria-current": S.current === s.id ? "page" : null, onclick: () => openSession(s.id) },
      h("span", { class: "t" }, s.title || "Untitled chat"),
      h("span", { class: "m" }, s.busy ? h("span", { class: "live" }, "working") : h("span", {}, ago(stampOf(s.id))),
        h("span", {}, `${(s.privacy || {}).protected || 0} protected`), s.intent ? h("span", {}, s.intent.purpose) : null)));
  }
  function agentMainContent() {
    if (!S.current) {
      return [h("div", { class: "empty-hero" },
        h("h1", {}, greeting()),
        h("p", {}, "Your coding agent. It reads, edits and runs things in this project, and every secret it meets stays a reference it can use but never see.")),
      h("div", { class: "composer-wrap centered" }, composer({ fresh: true }), prompts()), h("div", { class: "empty-hero" })];
    }
    const info = currentInfo();
    const tabs = [["conversation", "Chat"], ["values", "Values & rights"], ["audit", "Audit"]];
    const head = h("div", { class: "agent-head" },
      h("h2", {}, info.title ? withRefs(info.title) : "New chat"),
      info.intent ? h("span", { class: "badge accent", title: `lock ${info.intent.fingerprint}` }, `intent: ${info.intent.purpose}`) : null,
      h("div", { class: "seg", role: "tablist" }, tabs.map(([key, label]) => h("button", { type: "button", role: "tab", "aria-selected": S.tab === key ? "true" : "false",
        onclick: async () => { S.tab = key; if (!S.live) await attempt(loadSession); renderAgentBody(); } }, label))));
    if (S.tab === "values") return [head, h("div", { class: "transcript" }, h("div", {}, valuesView()))];
    if (S.tab === "audit") return [head, h("div", { class: "transcript" }, h("div", {}, sessionAudit()))];
    return [head, h("div", { class: "transcript", id: "transcript" }, transcript()), h("div", { class: "composer-wrap" }, composer({}))];
  }
  /** Redraw only the agent's main column, keeping a half-typed goal. */
  function renderAgentBody(pendingChanged) {
    const mainCol = $("agent-main");
    if (!mainCol || S.view !== "agent") return render();
    const box = $("transcript");
    const atBottom = !box || box.scrollHeight - box.scrollTop - box.clientHeight < 90;
    const draft = $("goal") ? $("goal").value : "";
    clear(mainCol).append(...agentMainContent());
    if ($("goal") && draft) { $("goal").value = draft; autosize($("goal")); }
    const recents = $("recents");
    if (recents) clear(recents).append(...[].concat(recentsList()));
    if (atBottom || pendingChanged) scrollTranscript();
    renderChrome();
  }
  function scrollTranscript() { const box = $("transcript"); if (box) box.scrollTop = box.scrollHeight; }

  function prompts() {
    const list = isDemo()
      ? [["file", "What is in config.py?"], ["pencil", "Set TIMEOUT to 30 in config.py"], ["book", "Summarise notes/meeting.md"], ["folder", "What is in this project?"], ["key", "find API_KEY"]]
      : [["book", "Explain how this project is organised"], ["bug", "Find and fix the failing test"], ["flask", "Write tests for the main module"], ["eye", "Review my uncommitted changes"], ["key", "Find where secrets are configured"]];
    return h("div", { class: "prompts" }, list.map(([ic, text]) => h("button", { type: "button", class: "prompt", onclick: () => submitGoal(text) }, icon(ic), text)));
  }
  function submitGoal(goal) {
    goal = goal.trim();
    if (!goal || (S.live && S.live.running)) return;
    if (goal.startsWith("/")) return slash(goal);
    if (!S.current) return startChat(goal);
    runGoal(goal);
  }
  const SLASH = [
    ["/new", "Start a new chat", () => { S.current = null; S.data = null; S.live = null; go("agent"); }],
    ["/crew", "Toggle crew mode: a planner splits the goal between scoped agents", () => { S.crew = !S.crew; toast(`Crew mode ${S.crew ? "on" : "off"}`); renderAgentBody(); }],
    ["/model", "Choose the model", () => openModelPopover()],
    ["/values", "Values & rights in this chat", () => { if (S.current) { S.tab = "values"; renderAgentBody(); } }],
    ["/audit", "This chat's audit trail", () => { if (S.current) { S.tab = "audit"; renderAgentBody(); } }],
    ["/files", "Browse the project's files", () => go("files")],
    ["/changes", "See what changed", () => go("changes")],
    ["/apps", "Connected apps", () => go("apps")],
    ["/settings", "Settings", () => go("settings")],
  ];
  function slash(text) {
    const cmd = SLASH.find(([name]) => name === text.split(/\s/)[0]);
    if (cmd) cmd[2](); else toast(`Unknown command ${text.split(/\s/)[0]}. Type / to see them.`, true);
  }
  function autosize(t) { t.style.height = "auto"; t.style.height = Math.min(t.scrollHeight, 260) + "px"; }

  function composer(opts) {
    const running = !!(S.live && S.live.running);
    const input = h("textarea", { id: "goal", rows: "1", placeholder: running ? "The agent is working…" : opts.fresh ? "Ask the agent anything, or type / for commands, @ for files" : "Reply, or give the next goal",
      disabled: running ? true : null, "aria-label": "Message the agent" });
    const send = h("button", { type: "button", class: "send" + (running ? " stop" : ""), "aria-label": running ? "Stop" : "Send",
      onclick: () => running ? attempt(() => api("POST", `/sessions/${S.current}/cancel`)) : submit() }, icon(running ? "stop" : "up"));
    const pop = h("div", { class: "popover", hidden: true, role: "listbox" });
    let items = [];
    let sel = 0;
    const submit = () => { const goal = input.value; input.value = ""; autosize(input); send.classList.remove("ready"); hidePop(); submitGoal(goal); };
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
        return showPop(SLASH.filter(([n]) => n.startsWith(before)).map(([n, d]) => [n, d, n]), (name) => { input.value = ""; hidePop(); slash(name); });
      }
      const at = /(^|\s)@([\w./\\-]*)$/.exec(before);
      if (at) {
        const files = await loadIndex();
        const q = at[2].toLowerCase();
        sel = 0;
        return showPop(files.filter((f) => f.toLowerCase().includes(q)).slice(0, 40).map((f) => [f, null, f]), (path) => {
          input.value = before.slice(0, before.length - at[2].length) + path + " " + v.slice(caret);
          hidePop(); input.focus();
        });
      }
      hidePop();
    };
    input.addEventListener("input", () => { autosize(input); send.classList.toggle("ready", !!input.value.trim()); refreshPop(); });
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
        if (e.key === "Enter" || e.key === "Tab") { e.preventDefault(); items[sel].pick(); return; }
        if (e.key === "Escape") { e.preventDefault(); hidePop(); return; }
      }
      if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); submit(); }
    });
    input.addEventListener("blur", () => setTimeout(hidePop, 150));
    const plus = h("button", { type: "button", class: "cbtn", "aria-label": "Mention a file", title: "Mention a file (@)", onclick: () => {
      input.value += (input.value && !/\s$/.test(input.value) ? " " : "") + "@"; input.focus(); refreshPop(); } }, icon("at"));
    const crew = h("button", { type: "button", class: "cbtn pill" + (S.crew ? " on" : ""), title: "A planner splits the goal between scoped agents", onclick: () => { S.crew = !S.crew; crew.classList.toggle("on", S.crew); } }, icon("users"), "Crew");
    const model = h("button", { type: "button", class: "cbtn pill model-chip", id: "model-chip", title: "Choose the model", onclick: () => openModelPopover() },
      h("span", { class: "d" + ((S.models ? S.models.local : S.project && S.project.model_local) ? " local" : "") }), h("span", {}, modelName()), icon("chevDown"));
    return h("div", { class: "composer" }, pop, input,
      h("div", { class: "composer-foot" }, plus, crew, model, h("span", { class: "grow" }),
        h("span", { class: "muted small" }, running ? "" : "Enter to send · Shift+Enter for a new line"), send));
  }

  async function openModelPopover() {
    if (!S.models) await loadModels();
    const chip = $("model-chip");
    const composerBox = chip ? chip.closest(".composer") : null;
    if (!composerBox || !S.models) return go("settings");
    const pop = composerBox.querySelector(".popover");
    clear(pop);
    const providers = Array.isArray(S.models.providers) ? S.models.providers : [];
    const groups = [["local", "On this computer"], ["free_tier", "Cloud, free tier"], ["paid", "Cloud, paid"], ["demo", "No AI"]];
    for (const [g, label] of groups) {
      const list = providers.filter((p) => p.group === g && p.id !== "custom");
      if (!list.length) continue;
      pop.append(h("div", { class: "grp" }, label));
      for (const p of list) {
        const ready = p.allowed && p.key !== "missing";
        pop.append(h("button", { type: "button", onmousedown: async (e) => {
          e.preventDefault();
          pop.hidden = true;
          if (!ready) { toast(p.allowed ? `${p.label} needs an API key. Add it in Settings.` : "Paranoid mode allows models on this computer only.", !p.allowed); return go("settings"); }
          await switchModel(p.id === "demo" ? "demo" : `${p.id}:${p.default_model}`);
        } }, h("b", {}, p.label), h("span", {}, p.allowed ? (p.key === "missing" ? "needs an API key" : p.note) : "not allowed in paranoid mode")));
      }
    }
    pop.append(h("button", { type: "button", onmousedown: (e) => { e.preventDefault(); pop.hidden = true; go("settings"); } }, h("b", {}, "More model settings…"), h("span", {}, "Model names, keys, custom endpoints")));
    pop.hidden = false;
    const close = (e) => { if (!pop.contains(e.target)) { pop.hidden = true; document.removeEventListener("mousedown", close); } };
    setTimeout(() => document.addEventListener("mousedown", close), 0);
  }
  async function switchModel(spec, base) {
    const r = await attempt(() => api("POST", "/model", { spec, base }));
    if (!r) return false;
    await loadModels();
    toast(`Model: ${r.current}`);
    render();
    return true;
  }

  /** Pair the model's calls with the results that came back, in order. */
  function turnsFromMessages(messages) {
    const items = [];
    const queue = [];
    for (const m of messages) {
      if (m.role === "user") items.push({ kind: "user", text: m.content });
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
    if (S.live && S.live.goal) items.push({ kind: "user", text: S.live.goal });
    if (S.live) for (const st of S.live.steps || []) items.push({ kind: "step", step: st });
    if (!items.length && !S.live) frag.append(h("div", { class: "empty" }, S.data ? "Give the agent a goal below." : "Loading…"));
    let steps = null;
    items.forEach((it, i) => {
      if (it.kind === "step") {
        if (!steps) { steps = h("div", { class: "steps" }); frag.append(steps); }
        steps.append(stepCard(it.step, `s${i}`));
        return;
      }
      steps = null;
      frag.append(it.kind === "user" ? h("div", { class: "msg-user" }, h("div", {}, withRefs(it.text)))
        : h("div", { class: "msg-agent" }, h("span", { class: "who" }, icon("spark")), h("div", { class: "text" }, withRefs(it.text))));
    });
    if (S.live && S.live.pending) frag.append(approvalCard(S.live.pending));
    else if (S.live && S.live.running) frag.append(h("div", { class: "working", role: "status" }, h("span", { class: "dots" }, h("i"), h("i"), h("i")), "Working…"));
    return frag;
  }
  function stepLabel(step) {
    const a = step.arguments || {};
    const t = step.tool || "";
    const mcp = /^mcp__([^_]+(?:_[^_]+)*?)__(.+)$/.exec(t);
    if (mcp) return ["plug", `${mcp[1]} · ${mcp[2].replace(/_/g, " ")}`, Object.keys(a).slice(0, 3).join(", ")];
    const map = {
      read_file: ["file", "Read", a.path], write_file: ["pencil", "Wrote", a.path], edit_file: ["pencil", "Edited", a.path],
      list_directory: ["folder", "Listed", a.path || "."], search_code: ["search", "Searched code", a.pattern || a.query],
      search_files: ["search", "Found files", a.pattern || a.glob], run_command: ["term", "Ran", a.command],
      git_status: ["diff", "Git status", ""], git_diff: ["diff", "Git diff", ""], git_log: ["diff", "Git log", ""],
      git_add: ["diff", "Staged", Array.isArray(a.paths) ? a.paths.join(", ") : a.path], git_commit: ["diff", "Committed", a.message],
      assign: ["users", "Delegated", a.role ? `${a.role}: ${String(a.task || "").slice(0, 80)}` : ""],
    };
    return map[t] || ["spark", t.replace(/_/g, " "), Object.keys(a).join(", ")];
  }
  function stepCard(step, key) {
    const status = !step.permitted ? "refused" : step.ok ? "ran" : "failed";
    const [ic, label, arg] = stepLabel(step);
    const isOpen = S.open.has(key) || (status === "refused" && !S.open.has(key + ":closed"));
    const a = step.arguments || {};
    let detail;
    if (step.tool === "edit_file" && (a.old != null || a.new != null)) {
      detail = h("pre", { class: "diff" }, String(a.old ?? "").split("\n").map((l) => h("div", { class: "del" }, withRefs(l))), String(a.new ?? "").split("\n").map((l) => h("div", { class: "add" }, withRefs(l))));
    } else if (step.tool === "write_file" && a.content != null) {
      detail = h("pre", { class: "code" }, withRefs(String(a.content).slice(0, 8000)));
    } else if (step.tool === "run_command") {
      detail = h("pre", { class: "term" }, h("span", { class: "cmd" }, "$ " + (a.command || "")), "\n", withRefs(step.observed || ""));
    } else {
      detail = [Object.keys(a).length ? kv(a) : null, step.observed ? h("pre", { class: "code" }, withRefs(String(step.observed).slice(0, 8000))) : null];
    }
    const body = h("div", { class: "step-body", hidden: !isOpen },
      step.denial_reason ? h("div", { class: "reason" }, "Refused: ", withRefs(step.denial_reason)) : null,
      (step.injection_signals || []).map((sig) => h("div", { class: "signal" }, `Instruction-shaped content in this result (${sig.kind}): `, withRefs(sig.excerpt))),
      detail);
    const head = h("div", { class: "step-head", role: "button", tabindex: "0", "aria-expanded": isOpen ? "true" : "false" },
      icon(ic, "ic"), h("span", { class: "label" }, label), h("span", { class: "arg" }, withRefs(arg || "")),
      (step.injection_signals || []).length ? h("span", { class: "badge warn" }, "injection flagged") : null,
      status !== "ran" ? h("span", { class: "badge " + (status === "refused" ? "bad" : "warn") }, status) : null,
      h("span", { class: "state", title: status }));
    const card = h("div", { class: `step ${status === "ran" ? "" : status}` }, head, body);
    const toggle = () => {
      const now = body.hidden;
      body.hidden = !now;
      head.setAttribute("aria-expanded", now ? "true" : "false");
      if (now) { S.open.add(key); S.open.delete(key + ":closed"); } else { S.open.delete(key); S.open.add(key + ":closed"); }
    };
    head.addEventListener("click", toggle);
    head.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } });
    return card;
  }
  function kv(args) {
    const dl = h("dl", { class: "kv" });
    for (const [k, v] of Object.entries(args || {})) {
      const text = typeof v === "string" ? v : JSON.stringify(v, null, 2);
      dl.append(h("dt", {}, k), h("dd", {}, withRefs(text.length > 2000 ? text.slice(0, 2000) + "…" : text)));
    }
    return dl;
  }
  function verbFor(tool) {
    const verbs = { write_file: "write a file", edit_file: "edit a file", run_command: "run a command", git_add: "stage files", git_commit: "make a commit",
      read_file: "read a file", search_code: "search the code" };
    const mcp = /^mcp__(.+?)__(.+)$/.exec(tool);
    return verbs[tool] || (mcp ? `use ${mcp[1]}: ${mcp[2].replace(/_/g, " ")}` : `use ${tool}`);
  }
  function approvalCard(p) {
    let sent = false;
    const buttons = h("div", { class: "row" });
    const choose = (decision) => async () => {
      if (sent) return;
      sent = true;
      buttons.querySelectorAll("button").forEach((b) => { b.disabled = true; });
      await decide(p.id, decision);
    };
    buttons.append(
      h("button", { type: "button", class: "btn primary", onclick: choose("once") }, "Allow once"),
      h("button", { type: "button", class: "btn", onclick: choose("session") }, `Allow ${p.tool} for this chat`),
      h("button", { type: "button", class: "btn danger", onclick: choose("deny") }, "Deny"));
    if (!S.open.has(`pending-${p.id}:closed`)) S.open.add(`pending-${p.id}`);
    return h("div", { class: "approval", role: "alertdialog", "aria-label": `Approval needed for ${p.tool}` },
      h("h4", {}, icon("alert"), `Allow the agent to ${verbFor(p.tool)}?`, h("span", { class: "badge warn" }, String(p.risk).toUpperCase())),
      h("div", { class: "muted small" }, "These are exactly the arguments the model wrote. References stay references until the gate restores them for this one tool."),
      p.tool === "edit_file" || p.tool === "write_file" || p.tool === "run_command" ? stepCard({ tool: p.tool, arguments: p.arguments, permitted: true, ok: true, observed: "" }, `pending-${p.id}`) : kv(p.arguments),
      buttons);
  }

  // ---- values & rights ----------------------------------------------------------------
  function stats(summary) {
    const s = summary || {};
    const stat = (n, label, extra) => h("div", { class: "stat" + (extra ? " " + extra : "") }, h("b", {}, String(n ?? 0)), h("span", {}, label));
    return h("div", { class: "stats" },
      stat(s.raw_values_exposed, "raw values sent to a model", (s.raw_values_exposed || 0) === 0 ? "clean" : "dirty"),
      stat(s.protected, "values protected"), stat(s.minimized, "dropped as unnecessary"),
      stat(s.capabilities_issued, "grants issued"), stat(s.rehydrations, "values restored for a tool or you"),
      stat((s.refusals || 0) + (s.blocked || 0), "refused or blocked"), stat(s.injections_blocked, "injection attempts flagged"));
  }
  function toolPicker(name, checked) {
    const tools = (S.project && S.project.tools) || [];
    return h("div", { class: "picker" }, tools.map((t) => h("label", {}, h("input", { type: "checkbox", name, value: t.name, checked: checked(t) }), t.name)));
  }
  function valuesView() {
    if (S.live) return h("div", { class: "notice" }, "A run is in progress. Values and rights are shown when it finishes.");
    if (!S.data || !S.data.privacy.summary) return h("div", { class: "muted" }, "Loading…");
    const { privacy, rights } = S.data;
    const refs = [...S.known].sort();
    const kindFor = (ref) => { const t = (privacy.traces[ref] || []).find((r) => r.event.kind); return t ? tag(t.event.kind) : kindOf(ref); };
    const rows = refs.map((ref) => {
      const lineage = (rights.passports || {})[ref] || [];
      const p = lineage[lineage.length - 1];
      const revoked = S.revoked.has(ref);
      return h("tr", {}, h("td", {}, refChip(ref)), h("td", {}, kindFor(ref)),
        h("td", {}, revoked ? h("span", { class: "badge bad" }, "revoked") : p ? h("span", { class: "badge " + (p.status === "live" ? "ok" : "warn") }, `${p.status} · ${p.acts}/${p.max_acts} acts`)
          : h("span", { class: "muted" }, rights.require_passports ? "none: cannot be acted on" : "none")),
        h("td", {}, p && p.act.length ? h("div", { class: "chips" }, p.act.map((t) => h("span", { class: "chip" }, t))) : h("span", { class: "muted" }, "–")),
        h("td", {}, h("div", { class: "row" }, h("button", { type: "button", class: "btn small", onclick: () => openDrawer(ref) }, "Details"),
          revoked ? null : h("button", { type: "button", class: "btn small danger", onclick: () => revoke(ref) }, "Revoke"))));
    });
    return h("div", { class: "stack" }, stats(privacy.summary), intentCard(rights),
      h("div", { class: "card" }, h("div", { class: "card-head" }, icon("key"), "Protected values in this chat", h("span", { class: "muted small grow" }), h("span", { class: "muted small" }, "the agent only ever saw the references")),
        refs.length ? h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Reference"), h("th", {}, "Kind"), h("th", {}, "Passport"), h("th", {}, "May act on it"), h("th", {}, ""))), h("tbody", {}, rows))
          : h("div", { class: "card-body empty" }, "No protected values yet. Ask the agent to read a file with a secret in it.")));
  }
  function intentCard(rights) {
    const i = rights.intent;
    if (!i) {
      const purpose = h("input", { type: "text", value: "coding", list: "purposes2" });
      const forbid = toolPicker("forbid2", (t) => t.name === "git_commit");
      return h("div", { class: "card" }, h("div", { class: "card-head" }, icon("shield"), "Intent", h("span", { class: "badge" }, "not sealed")),
        h("div", { class: "card-body stack" },
          h("p", { class: "muted" }, "Seal this chat to an intent and every tool call is checked against it, before the gate and before you are asked. An intent is sealed once."),
          h("label", { class: "field" }, "Purpose", purpose, h("datalist", { id: "purposes2" }, ["coding", "code_review", "payment", "scheduling"].map((p) => h("option", { value: p })))),
          h("div", { class: "field" }, h("span", {}, "Forbidden tools"), forbid),
          h("div", {}, h("button", { type: "button", class: "btn primary", onclick: async () => {
            const body = { purpose: purpose.value.trim(), forbid: [...forbid.querySelectorAll("input")].filter((x) => x.checked).map((x) => x.value) };
            if (await attempt(() => api("POST", `/sessions/${S.current}/intent`, body))) { toast("Intent sealed"); await attempt(loadSession); await attempt(loadSessions); renderAgentBody(); }
          } }, "Seal intent"))));
    }
    return h("div", { class: "card" }, h("div", { class: "card-head" }, icon("shield"), "Intent", h("span", { class: "badge accent" }, `sealed · ${i.purpose}`)),
      h("div", { class: "card-body stack" },
        h("dl", { class: "kv" }, h("dt", {}, "purpose"), h("dd", {}, i.purpose), h("dt", {}, "lock"), h("dd", {}, i.fingerprint)),
        h("div", {}, h("div", { class: "muted small" }, "May use"), h("div", { class: "chips" }, i.allow.map((t) => h("span", { class: "chip" }, t)))),
        i.forbid.length ? h("div", {}, h("div", { class: "muted small" }, "Forbidden, whatever is approved"), h("div", { class: "chips" }, i.forbid.map((t) => h("span", { class: "chip bad" }, t)))) : null,
        i.bound ? h("div", {}, h("div", { class: "muted small" }, "May act only on"), h("div", { class: "chips" }, i.bound.map(refChip))) : null));
  }
  async function revoke(ref) {
    modal(`Revoke ${ref}?`, h("div", { class: "stack" },
      h("p", {}, "Every right over this value is withdrawn: no tool can have it restored again in this chat, not after re-reading the file and not after a restart."),
      h("div", { class: "notice warn" }, "This cannot be undone.")), [
      h("button", { type: "button", class: "btn", onclick: closeModal }, "Cancel"),
      h("button", { type: "button", class: "btn danger", onclick: async () => {
        const r = await attempt(() => api("POST", `/sessions/${S.current}/revoke`, { reference: ref }));
        closeModal();
        if (!r) return;
        toast(`${ref} revoked`);
        await attempt(loadSession);
        renderAgentBody();
        if ($("drawer").dataset.ref === ref) openDrawer(ref);
      } }, "Revoke for good")]);
  }
  function sessionAudit() {
    if (S.live) return h("div", { class: "notice" }, "A run is in progress. The trail is shown when it finishes.");
    if (!S.data) return h("div", { class: "muted" }, "Loading…");
    const records = S.data.audit;
    const check = h("span", {});
    if (S.project && S.project.trails_saved) attempt(() => api("GET", `/trails/${S.current}`)).then((t) => { if (t) check.append(receiptBadge(t.receipts)); });
    const download = () => {
      const blob = new Blob([records.map((r) => JSON.stringify(r)).join("\n") + "\n"], { type: "application/x-ndjson" });
      const a = h("a", { href: URL.createObjectURL(blob), download: `${S.current}.jsonl` });
      document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    };
    return h("div", { class: "stack" },
      h("div", { class: "row" }, h("span", { class: "muted" }, `${records.length} events. No event can hold a protected value: only references, kinds, counts and decisions.`),
        h("span", { class: "grow" }), check, h("button", { type: "button", class: "btn small", onclick: download }, icon("download"), "JSONL")),
      h("div", { class: "card" }, h("div", { class: "card-body" }, timeline(records))));
  }
  function receiptBadge(r) {
    if (!r) return null;
    if (r.status === "intact") return h("span", { class: "badge ok", title: `head ${r.head}` }, `receipts intact · ${r.receipts}`);
    if (r.status === "no_receipts") return h("span", { class: "badge" }, "no receipts");
    if (r.status === "differs") return h("span", { class: "badge bad" }, `trail edited at line ${r.line}`);
    return h("span", { class: "badge bad", title: r.reason }, `chain broken at ${r.at}`);
  }

  // ---- the value drawer ---------------------------------------------------------------
  function closeDrawer() { const d = $("drawer"); delete d.dataset.ref; clear(d).hidden = true; }
  function openDrawer(ref) {
    const d = clear($("drawer"));
    d.dataset.ref = ref;
    d.hidden = false;
    const data = S.data;
    const trace = (data && data.privacy.traces && data.privacy.traces[ref]) || [];
    const lineage = (data && (data.rights.passports || {})[ref]) || [];
    const revoked = S.revoked.has(ref);
    const valueBox = h("div", {});
    const drawValue = () => {
      clear(valueBox);
      const v = S.revealed.get(`${S.current}:${ref}`);
      if (v == null) valueBox.append(h("button", { type: "button", class: "btn", onclick: reveal }, icon("eye"), "Reveal the real value"),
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
    d.append(h("div", { class: "drawer-head" }, refChip(ref), h("span", { class: "grow muted" }, kindOf(ref).toLowerCase()),
        h("button", { type: "button", class: "icon-btn", "aria-label": "Close", onclick: closeDrawer }, icon("x"))),
      h("div", { class: "drawer-body" },
        revoked ? h("div", { class: "notice bad" }, "Revoked. No tool may act on this value again in this chat.") : null,
        h("div", { class: "card" }, h("div", { class: "card-head" }, "Value"), h("div", { class: "card-body stack" }, valueBox)),
        h("div", { class: "card" }, h("div", { class: "card-head" }, "Rights passports"),
          h("div", { class: "card-body stack" }, lineage.length ? lineage.map((p) => h("dl", { class: "kv" },
            h("dt", {}, "passport"), h("dd", {}, `#${p.id}${p.parent ? ` (from #${p.parent})` : ""}`), h("dt", {}, "status"), h("dd", {}, p.status),
            h("dt", {}, "may act"), h("dd", {}, p.act.join(", ") || "nothing"), h("dt", {}, "purposes"), h("dd", {}, p.purposes.join(", ")),
            h("dt", {}, "acts"), h("dd", {}, `${p.acts} of ${p.max_acts} used`), h("dt", {}, "expires"), h("dd", {}, new Date(p.expires_at * 1000).toLocaleTimeString())))
            : h("div", { class: "muted" }, "No passport. The gate's grants alone govern it."))),
        h("div", { class: "card" }, h("div", { class: "card-head" }, "Where it has been"), h("div", { class: "card-body" }, timeline(trace, { filters: false }))),
        revoked ? null : h("button", { type: "button", class: "btn danger", onclick: () => revoke(ref) }, "Revoke every right over it")));
  }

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
    const goal = h("textarea", { class: "input", rows: "2", placeholder: "Optional: the first goal" });
    const body = h("div", { class: "stack" },
      h("p", { class: "muted" }, "The chat is sealed to this intent: the agent is held to it whatever it asks for, even if you approve."),
      h("label", { class: "field" }, "Purpose: what values may be used for", purpose,
        h("datalist", { id: "purposes" }, ["coding", "code_review", "payment", "scheduling", "communication", "customer_support"].map((p) => h("option", { value: p })))),
      h("div", { class: "field" }, h("span", {}, "Allowed tools (anything unticked is refused)"), allow),
      h("div", { class: "field" }, h("span", {}, "Forbidden tools (refused even when approved)"), forbid),
      h("label", { class: "check" }, require, "Require rights passports: refuse to act on any value no passport rule covers"),
      h("label", { class: "field" }, "First goal", goal));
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
    modal("New chat with an intent", body, [h("button", { type: "button", class: "btn", onclick: closeModal }, "Cancel"),
      h("button", { type: "button", class: "btn primary", onclick: create }, "Create chat")]);
  }
  async function resumeDialog() {
    const r = await attempt(() => api("GET", "/saved"));
    if (!r) return;
    const body = h("div", { class: "stack" });
    if (!r.enabled) body.append(h("div", { class: "notice" }, "Chats are not saved for this project. Run `cipher init` in it to keep them, sealed with your vault key."));
    else if (!r.sessions.length) body.append(h("div", { class: "muted" }, "No saved chats yet."));
    else body.append(h("div", { class: "card" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Chat"), h("th", {}, "Messages"), h("th", {}, "Last used"), h("th", {}, ""))),
      h("tbody", {}, r.sessions.map((s) => h("tr", {}, h("td", {}, new Date(stampOf(s.id) || s.updated * 1000).toLocaleString()), h("td", {}, String(s.messages)),
        h("td", {}, ago(s.updated * 1000)),
        h("td", {}, s.expired ? h("span", { class: "badge" }, "expired") : s.open ? h("button", { type: "button", class: "btn small", onclick: () => { closeModal(); openSession(s.id); } }, "Open")
          : h("button", { type: "button", class: "btn small primary", onclick: async () => {
            const opened = await attempt(() => api("POST", "/sessions", { resume: s.id }));
            if (!opened) return;
            closeModal(); await attempt(loadSessions); openSession(opened.id);
          } }, "Resume"))))))));
    body.append(h("p", { class: "muted small" }, "Resuming brings back the conversation and the vault. Grants start empty, and revocations stay revoked."));
    modal("Saved chats", body, [h("button", { type: "button", class: "btn", onclick: closeModal }, "Close")]);
  }

  // ---- files --------------------------------------------------------------------------
  async function loadDir(path) {
    const r = await attempt(() => api("POST", "/files/list", { path }));
    S.files.entries.set(path, r ? r.entries : []);
    return r;
  }
  async function openFile(path) {
    S.files.selected = path;
    S.files.content = { loading: true };
    if (S.view === "files") render();
    const r = await attempt(() => api("POST", "/files/read", { path }));
    S.files.content = r || { error: true };
    if (S.view === "files") render();
  }
  function filesView() {
    const F = S.files;
    if (!F.entries.has("")) loadDir("").then(() => { if (S.view === "files") render(); });
    const tree = h("div", { class: "tree" });
    const draw = (path, depth) => {
      for (const e of F.entries.get(path) || []) {
        const open = F.expanded.has(e.path);
        const row = h("button", { type: "button", class: "tree-row" + (e.denied ? " denied" : ""), "aria-current": F.selected === e.path ? "true" : null,
          title: e.denied ? "Never read: closed to the agent, and to this view" : e.path,
          onclick: async () => {
            if (e.denied) return toast(`${e.path} is never read: closed to every route, this one included.`);
            if (e.dir) { open ? F.expanded.delete(e.path) : F.expanded.add(e.path); if (!F.entries.has(e.path)) await loadDir(e.path); render(); }
            else openFile(e.path);
          } },
          h("span", { class: "indent" }, " ".repeat(depth * 3)), icon(e.denied ? "lock" : e.dir ? (open ? "chevDown" : "chev") : "file"), h("span", { class: "nm" }, e.name));
        tree.append(row);
        if (e.dir && open) draw(e.path, depth + 1);
      }
    };
    draw("", 0);
    if (!F.entries.has("")) tree.append(h("div", { class: "empty" }, "Loading…"));
    const c = F.content;
    let viewer;
    if (!F.selected) viewer = h("div", { class: "card-body empty" }, "Choose a file. Secrets in it are masked before they reach this page.");
    else if (!c || c.loading) viewer = h("div", { class: "card-body empty" }, "Loading…");
    else if (c.error) viewer = h("div", { class: "card-body empty" }, "Could not open this file.");
    else if (c.binary) viewer = h("div", { class: "card-body empty" }, "A binary file, not shown.");
    else {
      const lines = h("pre", { class: "lines" });
      let line = h("div");
      for (const seg of c.segments) {
        if (seg.secret != null) { line.append(segments([seg])); continue; }
        const parts = seg.t.split("\n");
        parts.forEach((part, i) => { if (i > 0) { lines.append(line); line = h("div"); } if (part) line.append(part); });
      }
      lines.append(line);
      viewer = lines;
    }
    return h("div", { class: "page" },
      h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Files"),
        h("p", {}, "The project as the agent can see it. Files marked never read are closed to every route, and secrets are masked before they reach this page."))),
      h("div", { class: "browser" },
        h("div", { class: "card" }, h("div", { class: "card-head" }, icon("folder"), (S.project && S.project.workspace.split(/[\\/]/).filter(Boolean).pop()) || "Project",
          h("button", { type: "button", class: "icon-btn", "aria-label": "Refresh", title: "Refresh", onclick: async () => { F.entries.clear(); S.index = null; await loadDir(""); for (const p of F.expanded) if (p) await loadDir(p); render(); } }, icon("refresh"))), tree),
        h("div", { class: "card" },
          F.selected ? h("div", { class: "viewer-head" }, icon("file"), h("span", { class: "path" }, F.selected),
            c && c.secrets ? h("span", { class: "badge warn" }, `${c.secrets} secret(s) masked`) : null,
            c && c.truncated ? h("span", { class: "badge" }, "first 1 MB") : null,
            h("button", { type: "button", class: "btn small", onclick: () => askAbout(`Explain ${F.selected}`) }, icon("spark"), "Ask the agent")) : null,
          viewer)));
  }
  function askAbout(goal) { S.current = null; S.data = null; S.live = null; startChat(goal); }

  // ---- changes ------------------------------------------------------------------------
  function changesView() {
    const C = S.changes;
    if (!C) loadChanges().then(() => { if (S.view === "changes") render(); });
    const head = h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Changes"),
      h("p", {}, "What has changed in this project's working tree, from git. Secrets in a diff are masked before they reach this page.")),
      h("div", { class: "row" },
        h("button", { type: "button", class: "btn", onclick: async () => { S.changes = null; await loadChanges(); render(); } }, icon("refresh"), "Refresh"),
        C && C.files && C.files.length ? h("button", { type: "button", class: "btn primary", onclick: () => askAbout("Review my uncommitted changes and point out anything risky") }, icon("spark"), "Review with the agent") : null));
    if (!C) return h("div", { class: "page" }, head, h("div", { class: "muted" }, "Loading…"));
    if (!C.git) return h("div", { class: "page" }, head, h("div", { class: "card" }, h("div", { class: "card-body stack" },
      h("p", {}, C.error ? `git could not read this project: ${C.error}` : "This project is not a git repository, so there is nothing to compare against."),
      h("pre", { class: "cmdline" }, "git init"))));
    if (!C.files.length) return h("div", { class: "page" }, head, h("div", { class: "card" }, h("div", { class: "card-body empty" }, `The working tree is clean on ${C.branch || "this branch"}.`)));
    const added = C.files.reduce((n, f) => n + f.added, 0);
    const removed = C.files.reduce((n, f) => n + f.removed, 0);
    return h("div", { class: "page" }, head,
      h("div", { class: "card" },
        h("div", { class: "card-head" }, icon("diff"), `${C.files.length} file(s) changed on ${C.branch || "this branch"}`, h("span", { class: "grow" }), h("span", { class: "plus" }, `+${added}`), h("span", { class: "minus" }, `−${removed}`)),
        C.files.map((f) => {
          const open = S.diffOpen.has(f.path);
          return h("div", { class: "diff-file" },
            h("button", { type: "button", class: "diff-head", "aria-expanded": open ? "true" : "false", onclick: () => { open ? S.diffOpen.delete(f.path) : S.diffOpen.add(f.path); render(); } },
              icon(open ? "chevDown" : "chev"), h("span", { class: "st " + f.status }, f.status), h("span", { class: "p" }, f.path),
              f.denied ? h("span", { class: "badge" }, "never read") : [h("span", { class: "plus" }, `+${f.added}`), h("span", { class: "minus" }, `−${f.removed}`)]),
            open ? (f.denied ? h("div", { class: "card-body empty" }, "This file is never read, so its diff is not shown.")
              : h("pre", { class: "diff" }, f.lines.map((l) => h("div", { class: l.k }, segments(l.s))))) : null);
        })));
  }

  // ---- connected apps -----------------------------------------------------------------
  function appsView() {
    const A = S.apps;
    if (!A) loadApps().then(() => { if (S.view === "apps") render(); });
    const head = h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Connected apps"),
      h("p", {}, "Let the agent use other programs through MCP: Blender, a browser, GitHub, a database. No app is ever handed a protected value, and every action asks first. Changes apply to the next project you open.")));
    if (!A) return h("div", { class: "page" }, head, h("div", { class: "muted" }, "Loading…"));
    if (!A.enabled) return h("div", { class: "page" }, head, h("div", { class: "notice" }, "Connected apps are not managed by this engine."));
    const change = async (body, done) => { const r = await attempt(() => api("POST", "/apps", body)); if (r) { if (done) toast(done); (r.notes || []).filter((n) => !/^(added|imported) /.test(n)).forEach((n) => toast(n)); await loadApps(); render(); } };
    const servers = A.servers || [];
    const installed = h("div", { class: "app-grid" }, servers.length ? servers.map((s) => h("div", { class: "app-card" },
      h("div", { class: "top-row" }, h("span", { class: "app-ic" }, icon(s.remote ? "globe" : "plug")), h("h3", {}, s.label),
        h("label", { class: "switch", title: s.enabled ? "On: starts with each project" : "Off" },
          h("input", { type: "checkbox", checked: s.enabled, "aria-label": `${s.label} on or off`, onchange: (e) => change({ action: "toggle", name: s.name, enabled: e.target.checked }) }), h("i"))),
      h("p", {}, s.description || s.how),
      h("div", { class: "row" }, s.active ? h("span", { class: "badge ok" }, "active in this project") : s.enabled ? h("span", { class: "badge" }, "starts with the next project") : h("span", { class: "badge" }, "off"),
        h("span", { class: "badge" }, s.remote ? "remote" : "on this PC"), h("span", { class: "grow" }),
        h("button", { type: "button", class: "btn small danger", onclick: () => change({ action: "remove", name: s.name }, `Removed ${s.label}`) }, icon("trash"), "Remove"))))
      : h("div", { class: "card" }, h("div", { class: "card-body empty" }, "No apps connected yet. Add one below.")));
    const have = new Set(servers.map((s) => s.name));
    const presets = h("div", { class: "app-grid" }, (A.presets || []).map((p) => {
      const inputs = p.params.map((q) => h("label", { class: "field" }, q.label, h("input", { type: q.secret ? "password" : "text", "data-key": q.key, autocomplete: "off", spellcheck: "false" })));
      return h("div", { class: "app-card" },
        h("div", { class: "top-row" }, h("span", { class: "app-ic" }, icon(p.url ? "globe" : "plug")), h("h3", {}, p.label), have.has(p.id) ? h("span", { class: "badge ok" }, "added") : null),
        h("p", {}, p.description), h("p", { class: "small" }, `Needs ${p.requires}.`), inputs,
        h("div", {}, h("button", { type: "button", class: "btn small primary", onclick: (e) => {
          const values = {};
          e.target.closest(".app-card").querySelectorAll("input[data-key]").forEach((i) => { values[i.dataset.key] = i.value; });
          change({ action: "add", preset: p.id, values }, `Added ${p.label}. It starts with the next project you open.`);
        } }, icon("plus"), have.has(p.id) ? "Update" : "Add")));
    }));
    const json = h("textarea", { class: "input", rows: "6", spellcheck: "false", placeholder: '{"mcpServers": {"name": {"command": "npx", "args": ["..."]}}}' });
    return h("div", { class: "page" }, head,
      h("div", { class: "stack" }, h("h2", { class: "serif" }, "Your apps"), installed,
        h("h2", { class: "serif" }, "Add an app"), presets,
        h("div", { class: "card" }, h("div", { class: "card-head" }, icon("download"), "Import from Claude Desktop or Cursor"),
          h("div", { class: "card-body stack" }, h("p", { class: "muted" }, "Paste their mcpServers JSON. Tokens in it are moved to Windows Credential Manager, not kept in a file."), json,
            h("div", {}, h("button", { type: "button", class: "btn", onclick: () => change({ action: "import", json: json.value }, "Imported") }, "Import"))))));
  }

  // ---- protection ---------------------------------------------------------------------
  function protectionView() {
    const p = S.project;
    const t = totals();
    const about = (p && p.about) || {};
    const risk = (r) => h("span", { class: "badge " + ({ safe: "ok", low: "ok", medium: "warn", high: "bad", destructive: "bad" }[r] || "") }, r);
    return h("div", { class: "page" },
      h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Protection"),
        h("p", {}, "What CIPHER has kept from the model across every chat in this project, the policy it works under, and every tool it may call."))),
      h("div", { class: "stack" },
        stats({ ...t, capabilities_issued: S.sessions.reduce((n, s) => n + ((s.privacy || {}).capabilities_issued || 0), 0) }),
        h("div", { class: "split" },
          h("div", { class: "card" }, h("div", { class: "card-head" }, icon("cpu"), "This engine"), h("div", { class: "card-body" }, h("dl", { class: "kv" },
            h("dt", {}, "version"), h("dd", {}, p.version), h("dt", {}, "model"), h("dd", {}, modelName()),
            h("dt", {}, "runs"), h("dd", {}, (S.models ? S.models.local : p.model_local) ? "on this device" : "off-device rules (references only)"),
            about.privacy ? [h("dt", {}, "privacy"), h("dd", {}, String(about.privacy).toLowerCase())] : null,
            h("dt", {}, "chats"), h("dd", {}, p.sessions_saved ? "sealed to .cipher/sessions" : "in memory only"),
            h("dt", {}, "trails"), h("dd", {}, p.trails_saved ? ".cipher/audit, with receipts" : "not saved")))),
          h("div", { class: "card" }, h("div", { class: "card-head" }, icon("shield"), "Policy"), h("div", { class: "card-body stack" },
            (about.notes || []).length ? h("ul", {}, about.notes.map((n) => h("li", {}, n))) : h("div", { class: "muted" }, "Defaults: no project policy file changes them."),
            p.rights.intent ? h("div", {}, "Every chat is sealed to an intent for ", h("b", {}, p.rights.intent.purpose || "?"), ".") : null,
            p.rights.require_passports ? h("div", {}, "A protected value without a rights passport cannot be acted on.") : null))),
        h("div", { class: "card" }, h("div", { class: "card-head" }, icon("tasks"), `Tools (${p.tools.length})`, h("span", { class: "grow" }), h("span", { class: "muted small" }, "what the model can call, and the only protected kinds each may have restored")),
          h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Tool"), h("th", {}, "Risk"), h("th", {}, "Asks first"), h("th", {}, "May restore"), h("th", {}, "What it does"))),
            h("tbody", {}, p.tools.map((tl) => h("tr", {}, h("td", { class: "mono" }, tl.name), h("td", {}, risk(tl.risk)), h("td", {}, tl.asks_first ? "always" : "by risk"),
              h("td", {}, tl.may_resolve.length ? h("div", { class: "chips" }, tl.may_resolve.map((k) => h("span", { class: "chip" }, k))) : h("span", { class: "muted" }, "nothing")),
              h("td", { class: "muted" }, tl.description.split("\n")[0]))))))));
  }

  // ---- audit trails -------------------------------------------------------------------
  async function loadTrails() { S.trails = (await attempt(() => api("GET", "/trails"))) || { enabled: false, trails: [] }; if (S.view === "audit") render(); }
  function auditPage() {
    const r = S.trails;
    const page = h("div", { class: "page" }, h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Audit trails"),
      h("p", {}, "Every chat's trail in .cipher/audit, each sealed with a SHA-256 receipt chain. Editing a trail after the fact shows here."))));
    if (!r) return page.append(h("div", { class: "muted" }, "Loading…")), page;
    if (!r.enabled) return page.append(h("div", { class: "notice" }, "Trails are not saved for this project. Run `cipher init` in it to turn them on.")), page;
    if (S.trail) {
      const t = S.trail;
      page.append(h("div", { class: "stack" },
        h("div", { class: "row" }, h("button", { type: "button", class: "btn small", onclick: () => { S.trail = null; render(); } }, "All trails"),
          h("b", {}, new Date(stampOf(t.id) || Date.now()).toLocaleString()), h("span", { class: "muted mono" }, t.id), h("span", { class: "grow" }), receiptBadge(t.receipts)),
        t.receipts && t.receipts.head ? h("div", { class: "muted small" }, "Chain head (keep it somewhere the writer cannot edit): ", h("span", { class: "mono" }, t.receipts.head)) : null,
        h("div", { class: "card" }, h("div", { class: "card-body" }, timeline(t.records)))));
      return page;
    }
    if (!r.trails.length) return page.append(h("div", { class: "card" }, h("div", { class: "card-body empty" }, "No trails yet."))), page;
    page.append(h("div", { class: "card" }, h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "Chat"), h("th", {}, "Events"), h("th", {}, "Protected"), h("th", {}, "Refused"), h("th", {}, "Raw to a model"), h("th", {}, "Receipts"))),
      h("tbody", {}, r.trails.map((t) => h("tr", {},
        h("td", {}, h("button", { type: "button", class: "btn small", onclick: async () => { const d = await attempt(() => api("GET", `/trails/${t.id}`)); if (d) { S.trail = d; render(); } } },
          new Date(stampOf(t.id) || Date.now()).toLocaleString())),
        h("td", {}, String(t.events)), h("td", {}, String(t.summary.protected)), h("td", {}, String(t.summary.refusals + t.summary.blocked)),
        h("td", {}, h("span", { class: "badge " + (t.summary.raw_values_exposed === 0 ? "ok" : "bad") }, String(t.summary.raw_values_exposed))),
        h("td", {}, receiptBadge(t.receipts))))))));
    return page;
  }

  // ---- playground ---------------------------------------------------------------------
  function playgroundView() {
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
        h("div", { class: "row" }, h("span", { class: "badge accent" }, `read as: ${r.intent.name.replace(/_/g, " ")}`), h("span", { class: "badge" }, r.purpose ? `purpose: ${r.purpose}` : "no purpose applies"), h("span", { class: "badge" }, `stage: ${r.stage}`)),
        h("div", { class: "card" }, h("div", { class: "card-head" }, "What CIPHER found", h("span", { class: "grow" }), h("span", { class: "muted small" }, "values live only in a throwaway vault")),
          r.entities.length ? h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Reference"), h("th", {}, "Kind"), h("th", {}, "Value"), h("th", {}, "Sensitivity"), h("th", {}, "Necessity"))),
            h("tbody", {}, r.entities.map((e) => h("tr", {}, h("td", {}, refChip(e.ref)), h("td", {}, e.kind), h("td", { class: "mono" }, e.value || ""), h("td", {}, e.sensitivity),
              h("td", {}, h("span", { class: "badge " + ({ required: "accent", unnecessary: "warn", prohibited: "bad" }[e.relevance] || "") }, e.relevance))))))
            : h("div", { class: "card-body empty" }, "Nothing sensitive found in that sentence.")),
        h("div", { class: "targets" }, r.exposures.map(({ target, exposed }) => h("div", { class: "card" },
          h("div", { class: "card-head" }, target, h("span", { class: "grow" }), exposed.permitted ? h("span", { class: "badge ok" }, "may proceed") : h("span", { class: "badge bad" }, "refused")),
          h("div", { class: "card-body" },
            exposed.denial_reason ? h("div", { class: "notice bad small" }, exposed.denial_reason) : null,
            exposed.entities.map((e) => h("div", { class: "exposed-line" }, refChip(e.reference), h("span", { class: `act-${e.action}` }, e.action), h("span", { class: "mono" }, e.shown == null ? "–" : e.shown))),
            exposed.minimized_away.map((ref) => h("div", { class: "exposed-line" }, refChip(ref), h("span", { class: "act-minimized" }, "minimized"), h("span", { class: "muted" }, "not sent: not needed"))),
            exposed.prohibited.map((ref) => h("div", { class: "exposed-line" }, refChip(ref), h("span", { class: "act-prohibited" }, "prohibited"), h("span", { class: "muted" }, "this purpose may not use it"))),
            exposed.blocked.map((ref) => h("div", { class: "exposed-line" }, refChip(ref), h("span", { class: "act-block" }, "blocked"), h("span", { class: "muted" }, "may not reach this target"))))))));
      S.known = saved;
    }
    draw();
    text.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });
    return h("div", { class: "page" },
      h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Privacy playground"),
        h("p", {}, "One sentence, every target. See what CIPHER would hand a remote model, a local model and each tool, and how purpose and stage change it. Nothing here is saved."))),
      h("div", { class: "card" }, h("div", { class: "card-body stack" }, text,
        h("div", { class: "prompts" }, examples.map((x) => h("button", { type: "button", class: "prompt", onclick: () => { text.value = x; run(); } }, x))),
        h("div", { class: "row" }, purpose, stage, h("span", { class: "grow" }), h("button", { type: "button", class: "btn primary", onclick: run }, "Analyse")))),
      h("div", { class: "stack" }, h("span"), out));
  }

  // ---- settings -----------------------------------------------------------------------
  function settingsView() {
    if (!S.models) loadModels().then(() => { if (S.view === "settings") render(); });
    const M = S.models;
    const providers = M && Array.isArray(M.providers) ? M.providers : [];
    const pick = h("select", { class: "input", "aria-label": "Provider" });
    const groups = [["local", "On this computer: nothing leaves it"], ["free_tier", "Cloud with a free tier: sees references only"], ["paid", "Cloud: sees references only"], ["demo", "No AI"]];
    for (const [g, label] of groups) pick.append(h("optgroup", { label }, providers.filter((p) => p.group === g).map((p) => h("option", { value: p.id, disabled: p.allowed ? null : true }, p.label + (p.key === "missing" ? " (needs a key)" : "")))));
    const current = M ? String(M.current).split("/")[0] : "";
    const preset = (id) => providers.find((p) => p.id === id);
    const name = h("input", { class: "input", spellcheck: "false", "aria-label": "Model name" });
    const base = h("input", { class: "input", spellcheck: "false", placeholder: "https://your-endpoint/v1", "aria-label": "Server address" });
    const baseRow = h("label", { class: "field" }, "Server address", base);
    const nameRow = h("label", { class: "field" }, "Model name", name);
    const keyBox = h("div", { class: "stack" });
    const note = h("p", { class: "muted small" });
    const show = () => {
      const p = preset(pick.value);
      if (!p) return;
      name.value = p.id === "demo" ? "" : p.default_model;
      name.disabled = p.id === "demo";
      nameRow.hidden = p.id === "demo";
      base.value = p.base || "";
      baseRow.hidden = !(p.group === "local" && p.id !== "ollama") && p.id !== "custom";
      note.textContent = p.note;
      clear(keyBox);
      if (p.key === "missing") {
        const k = h("input", { class: "input", type: "password", autocomplete: "off", spellcheck: "false", placeholder: "Paste your API key" });
        keyBox.append(h("label", { class: "field" }, "API key", h("div", { class: "row" }, h("span", { class: "grow" }, k),
          h("button", { type: "button", class: "btn", onclick: async () => {
            if (await attempt(() => api("POST", "/models/key", { provider: p.id, key: k.value }))) { toast(`Key stored for ${p.label}`); await loadModels(); render(); }
          } }, "Save key"))),
          h("p", { class: "muted small" }, "Stored in Windows Credential Manager, never in a file.", p.get ? " Get one at " + p.get : ""));
      } else if (p.key) keyBox.append(h("div", { class: "badge ok" }, p.key === "environment" ? "key found in the environment" : "key stored in Windows Credential Manager"));
    };
    pick.addEventListener("change", show);
    if (providers.length) { pick.value = (providers.find((p) => p.id === current) || providers.find((p) => p.id === "demo") || providers[0]).id; show(); }
    const themeSel = h("select", { class: "input", "aria-label": "Theme", onchange: (e) => { document.documentElement.dataset.theme = e.target.value; local("cipher.theme", e.target.value); renderChrome(); } },
      [["light", "Light"], ["dark", "Dark"]].map(([v, l]) => h("option", { value: v, selected: (isDark() ? "dark" : "light") === v ? true : null }, l)));
    const keys = [["Ctrl K", "Search chats, files and commands"], ["Enter", "Send a message"], ["Shift Enter", "New line in a message"], ["/", "Commands in the message box"], ["@", "Mention a file"], ["Esc", "Close a dialog or panel"]];
    return h("div", { class: "page" },
      h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Settings"), h("p", {}, "The model the agent uses, how the console looks, and what this engine is."))),
      h("div", { class: "split" },
        h("div", { class: "card" }, h("div", { class: "card-head" }, icon("cpu"), "Model"),
          h("div", { class: "card-body stack" },
            !M ? h("div", { class: "muted" }, "Loading…") : !M.switchable ? h("div", { class: "notice" }, "This engine was started with a fixed model.") : [
              h("div", { class: "row" }, h("span", { class: "muted" }, "Now:"), h("b", {}, modelName()), h("span", { class: "badge " + (M.local ? "ok" : "violet") }, M.local ? "on this device" : "references only")),
              h("label", { class: "field" }, "Provider", pick), note,
              nameRow, baseRow, keyBox,
              h("div", {}, h("button", { type: "button", class: "btn primary", onclick: async () => {
                const p = preset(pick.value);
                if (!p) return;
                if (await switchModel(p.id === "demo" ? "demo" : `${p.id}:${name.value.trim() || p.default_model}`, baseRow.hidden ? undefined : base.value.trim())) go("settings");
              } }, "Use this model")),
              h("p", { class: "muted small" }, "Applies to the next message. A run already going keeps its model. A cloud model is only ever handed references; free tiers often keep what they are sent, which is why CIPHER sends them nothing real.")])),
        h("div", { class: "stack" },
          h("div", { class: "card" }, h("div", { class: "card-head" }, icon(isDark() ? "moon" : "sun"), "Appearance"), h("div", { class: "card-body" }, h("label", { class: "field" }, "Theme", themeSel))),
          h("div", { class: "card" }, h("div", { class: "card-head" }, icon("tasks"), "Keyboard"), h("div", { class: "card-body" },
            h("dl", { class: "kv plain" }, keys.map(([k, d]) => [h("dt", {}, h("kbd", { class: "key" }, k)), h("dd", {}, d)])))),
          h("div", { class: "card" }, h("div", { class: "card-head" }, icon("shield"), "About"), h("div", { class: "card-body" }, h("dl", { class: "kv plain" },
            h("dt", {}, "version"), h("dd", {}, S.project.version), h("dt", {}, "project"), h("dd", {}, S.project.workspace),
            h("dt", {}, "privacy"), h("dd", {}, String((S.project.about || {}).privacy || "standard").toLowerCase()),
            h("dt", {}, "listens on"), h("dd", {}, `${location.host} (this machine only)`)))))));
  }

  // ---- command palette ----------------------------------------------------------------
  async function openPalette() {
    const back = $("palette");
    const input = h("input", { type: "text", placeholder: "Search chats, files and commands…", "aria-label": "Search" });
    const list = h("div", { class: "palette-list", role: "listbox" });
    clear(back).append(h("div", { class: "palette", role: "dialog", "aria-label": "Search" }, input, list));
    back.hidden = false;
    input.focus();
    let files = S.index || [];
    loadIndex().then((f) => { files = f; draw(); });
    const commands = [
      ["spark", "New chat", () => { S.current = null; S.data = null; go("agent"); }], ["shield", "New chat with an intent", newSessionDialog],
      ["grid", "Go to Home", () => go("home")], ["folder", "Go to Files", () => go("files")], ["diff", "Go to Changes", () => go("changes")],
      ["plug", "Go to Connected apps", () => go("apps")], ["shield", "Go to Protection", () => go("protection")], ["receipt", "Go to Audit trails", () => go("audit")],
      ["flask", "Go to Privacy playground", () => go("playground")], ["sliders", "Go to Settings", () => go("settings")],
      ["cpu", "Change the model", () => go("settings")], [isDark() ? "sun" : "moon", "Switch light or dark", toggleTheme],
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
      add("Commands", commands.filter(([, l]) => match(l)).slice(0, q ? 8 : 6).map(([ic, l, fn]) => [ic, l, null, fn]));
      add("Chats", S.sessions.filter((s) => match(s.title || "Untitled chat")).slice(0, 6).map((s) => ["spark", s.title || "Untitled chat", ago(stampOf(s.id)), () => openSession(s.id)]));
      if (q) add("Files", files.filter((f) => f.toLowerCase().includes(q)).slice(0, 8).map((f) => ["file", f, null, () => { go("files"); openFile(f); }]));
      if (q) add("Ask the agent", [["spark", `“${input.value.trim()}”`, "start a chat", () => askAbout(input.value.trim())]]);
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
    if (e.key !== "Escape") return;
    if (!$("palette").hidden) closePalette();
    else if (!$("modal").hidden) closeModal();
    else if (!$("new-menu").hidden || !$("bell-menu").hidden) closeMenus();
    else if (!$("drawer").hidden) closeDrawer();
  });
  document.addEventListener("click", (e) => { if (!e.target.closest(".menu-wrap")) closeMenus(); });
  $("modal").addEventListener("click", (e) => { if (e.target === $("modal")) closeModal(); });
  $("palette").addEventListener("click", (e) => { if (e.target === $("palette")) closePalette(); });
  $("search").addEventListener("click", () => S.project && openPalette());
  $("brand").addEventListener("click", () => S.project && go("home"));
  $("new-btn").addEventListener("click", (e) => { e.stopPropagation(); if (!S.project) return; const open = !$("new-menu").hidden; closeMenus(); if (!open) openNewMenu(); });
  $("bell").addEventListener("click", (e) => { e.stopPropagation(); if (!S.project) return; const open = !$("bell-menu").hidden; closeMenus(); if (!open) openBell(); });
  // A fresh link opened in this same tab changes only the fragment: sign in with it here.
  window.addEventListener("hashchange", () => { if (/code=/.test(location.hash)) boot(); else if (S.project) route(); });
  window.addEventListener("popstate", () => { if (S.project && !/code=/.test(location.hash)) route(); });

  // Keep the chat list and the activity bell current without disturbing what is on screen.
  setInterval(async () => {
    if (!S.token || !S.project || document.hidden) return;
    try { await loadSessions(); } catch { return; }
    renderChrome();
    const recents = $("recents");
    if (recents && !(S.live && S.live.running)) clear(recents).append(...[].concat(recentsList()));
  }, 5000);

  async function boot() {
    const asked = new URLSearchParams(location.search).get("theme") || ((/[#&]theme=(light|dark)/.exec(location.hash) || [])[1]);
    const saved = asked === "light" || asked === "dark" ? asked : local("cipher.theme");
    document.documentElement.dataset.theme = saved || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    try { await signIn(); } catch (e) { return renderSignedOut(e.message); }
    if (!S.token) return renderSignedOut();
    try {
      S.project = await api("GET", "/project");
      await loadSessions();
    } catch (e) { if (e.status !== 401) renderSignedOut(e.message); return; }
    loadModels().then(() => renderChrome());
    if (!route()) render();
  }
  boot();
})();
