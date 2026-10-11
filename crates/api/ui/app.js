// CIPHER console. Plain JavaScript, no build step, no dependencies.
//
// Everything that came from a model, a tool or a file is put on the page with textContent —
// never innerHTML — because on this page it is data, exactly as it is to the model. The token
// lives in sessionStorage (this tab only) and is obtained by trading a one-time code from the
// link `cipher ui` prints; it is never in the page source or the URL.
"use strict";
(() => {
  const REF = /\b[A-Z][A-Z0-9_]*_\d{2,}\b/g;
  const KINDS = new Set(["CREDENTIAL", "PERSON", "ACCOUNT", "AADHAAR", "PHONE", "EMAIL", "ADDRESS",
    "LOCATION", "ORG", "AMOUNT", "DATE", "TIME", "DOCUMENT", "HEALTH"]);
  const TOKEN_KEY = "cipher.console.token";
  // Opened by the CIPHER desktop app rather than a browser tab: talk about its menus.
  const HOSTED = new URLSearchParams(location.search).get("host") === "app";

  const S = {
    token: read(TOKEN_KEY),
    project: null,
    sessions: [],
    view: "welcome",
    current: null,
    tab: "conversation",
    data: null,
    live: null,
    known: new Set(),
    revoked: new Set(),
    drawerRef: null,
    revealed: new Map(),
    open: new Set(),
    filters: new Set(),
    trail: null,
    playground: { text: "Send ₹25,000 to Ravi's account ending 8832.", purpose: "", stage: "execute", result: null },
    crew: false,
  };

  // ---- small helpers ------------------------------------------------------------------
  function read(key) { try { return sessionStorage.getItem(key); } catch { return null; } }
  function write(key, value) { try { value == null ? sessionStorage.removeItem(key) : sessionStorage.setItem(key, value); } catch { /* private window */ } }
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
      else if (k === "text") el.textContent = v;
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

  function toast(message, bad) {
    const t = h("div", { class: "toast" + (bad ? " bad" : ""), role: bad ? "alert" : "status" }, message);
    $("toasts").append(t);
    setTimeout(() => t.remove(), bad ? 7000 : 3500);
  }

  class ApiError extends Error { constructor(status, message) { super(message); this.status = status; } }

  async function api(method, path, body) {
    const options = { method, headers: { Authorization: `Bearer ${S.token}` } };
    if (body !== undefined) {
      options.headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(body);
    }
    let response;
    try { response = await fetch(path, options); } catch {
      throw new ApiError(0, HOSTED ? "the CIPHER engine is not answering — try View → Reload" : "the CIPHER server is not answering — is `cipher ui` still running?");
    }
    let data = null;
    try { data = await response.json(); } catch { /* empty body */ }
    if (response.status === 401) { signOut("Your sign-in ended. Open a new link from the terminal."); throw new ApiError(401, "signed out"); }
    if (!response.ok) throw new ApiError(response.status, (data && data.error) || response.statusText);
    return data;
  }

  /** Run an action and report a failure instead of throwing it at the console. */
  async function attempt(fn) {
    try { return await fn(); } catch (e) { if (e.status !== 401) toast(e.message || String(e), true); return undefined; }
  }

  // ---- references ---------------------------------------------------------------------
  const kindOf = (ref) => ref.replace(/_\d+$/, "");
  const isRef = (token) => S.known.has(token) || KINDS.has(kindOf(token));

  /** Text with every protected reference turned into a chip that opens its details. */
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
    const kind = kindOf(ref).toLowerCase();
    return h("button", {
      type: "button",
      class: `ref k-${kind}${S.revoked.has(ref) ? " revoked" : ""}`,
      title: S.view === "playground" ? ref : `${ref} — open what CIPHER knows about this value`,
      onclick: (e) => { e.stopPropagation(); if (S.current && S.view === "session") openDrawer(ref); },
    }, ref);
  }

  // ---- audit events in words ----------------------------------------------------------
  const tag = (kind) => typeof kind === "string" ? kind.toUpperCase() : (kind && kind.other ? String(kind.other).toUpperCase() : "?");
  function denialText(d) {
    if (!d) return "";
    const map = {
      no_grant: "no grant was issued for it here", expired: "the grant had expired", exhausted: "the grant was spent",
      unknown_reference: "no such reference", no_passport: "it carries no rights passport", revoked: "its rights were revoked",
    };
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
      case "minimized": return `dropped ${e.reference} — the task did not need it`;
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
  function idDate(id) {
    const api = /^api-(\d+)-/.exec(id);
    if (api) return new Date(Number(api[1]) * 1000).toLocaleString();
    const cli = /^(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})(\d{2})$/.exec(id);
    if (cli) return new Date(Date.UTC(+cli[1], cli[2] - 1, +cli[3], +cli[4], +cli[5], +cli[6])).toLocaleString();
    return id;
  }

  function timeline(records, opts = {}) {
    const groups = [...new Set(records.map((r) => group(r.event)))];
    const list = h("ul", { class: "timeline" });
    const draw = () => {
      clear(list);
      const shown = records.filter((r) => S.filters.size === 0 || S.filters.has(group(r.event)));
      if (!shown.length) list.append(h("li", {}, h("span"), h("span"), h("span", { class: "muted" }, "Nothing recorded yet.")));
      for (const r of shown) {
        const g = group(r.event);
        list.append(h("li", { class: `g-${g}` }, h("time", {}, clock(r.at)), h("span", { class: "dot", "aria-hidden": "true" }), h("span", {}, withRefs(summarize(r.event)))));
      }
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
  function signOut(message) {
    S.token = null;
    write(TOKEN_KEY, null);
    renderSignedOut(message);
  }

  function renderSignedOut(message) {
    clear($("sidebar"));
    clear($("topbar-meta"));
    $("drawer").hidden = true;
    clear($("main")).append(h("div", { class: "signed-out" }, h("div", { class: "card" },
      h("div", { class: "card-head" }, h("span", {}, "Sign in to this CIPHER console")),
      h("div", { class: "card-body stack" },
        message ? h("div", { class: "notice warn" }, message) : null,
        HOSTED
          ? h("p", { class: "u-m0" }, "Choose View → Reload in the CIPHER menu to sign in again.")
          : [h("p", { class: "u-m0" }, "This console has no password and keeps no token in the page. Open it with the link printed by the command that started it:"),
            h("pre", {}, "cipher ui        # or: cipher demo"),
            h("p", { class: "muted u-m0" }, "Each link works once, in one tab, for ten minutes. Press Enter in that terminal for a fresh one.")]))));
  }

  async function signIn() {
    const m = /[#&]code=([0-9a-f]{16,64})/.exec(location.hash);
    if (!m) return;
    history.replaceState(null, "", location.pathname);
    try {
      const r = await fetch("/ui/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code: m[1] }) });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(data.error || "the sign-in link was not accepted");
      S.token = data.token;
      write(TOKEN_KEY, S.token);
    } catch (e) {
      S.token = null;
      write(TOKEN_KEY, null);
      throw e;
    }
  }

  // ---- data ---------------------------------------------------------------------------
  async function loadSessions() {
    const r = await api("GET", "/sessions");
    const stamp = (s) => { const m = /^api-(\d+)-/.exec(s.id); return m ? Number(m[1]) : 0; };
    S.sessions = (r.sessions || []).sort((a, b) => stamp(b) - stamp(a) || String(b.id).localeCompare(String(a.id)));
  }

  async function loadSession() {
    const id = S.current;
    const [messages, privacy, rights, audit] = await Promise.all([
      api("GET", `/sessions/${id}/messages`), api("GET", `/sessions/${id}/privacy`),
      api("GET", `/sessions/${id}/rights`), api("GET", `/sessions/${id}/audit`),
    ]);
    S.data = { messages: messages.messages || [], privacy, rights, audit: audit.records || [] };
    S.known = new Set([...Object.keys(privacy.traces || {}), ...Object.keys(rights.passports || {}), ...(rights.revoked || [])]);
    S.revoked = new Set(rights.revoked || []);
  }

  async function openSession(id) {
    S.current = id; S.view = "session"; S.tab = "conversation"; S.data = null; S.live = null; S.open.clear();
    closeDrawer();
    render();
    const live = await attempt(() => api("GET", `/sessions/${id}/live`));
    if (live && live.running) { S.live = { goal: null, ...live }; render(); return poll(); }
    await attempt(loadSession);
    render();
    scrollTranscript();
  }

  // ---- live runs ----------------------------------------------------------------------
  async function runGoal(goal) {
    const id = S.current;
    const started = await attempt(() => api("POST", `/sessions/${id}/run`, { goal, interactive: true, crew: S.crew }));
    if (!started) return;
    S.live = { goal, running: true, steps: [], pending: null, result: null };
    render();
    poll();
  }

  async function poll() {
    const id = S.current;
    if (!S.live || !id) return;
    const v = await attempt(() => api("GET", `/sessions/${id}/live`));
    if (!v || S.current !== id || !S.live) return;
    const hadPending = S.live.pending && S.live.pending.id;
    Object.assign(S.live, v);
    if (v.running) {
      renderTranscriptOnly(hadPending !== (v.pending && v.pending.id));
      setTimeout(poll, v.pending ? 600 : 350);
      return;
    }
    const result = v.result || {};
    S.live = null;
    if (result.error) toast(result.error, true);
    else if (result.stopped && result.stopped !== "done") toast(`The run stopped: ${String(result.stopped).replace(/_/g, " ")}`);
    await attempt(loadSession);
    await attempt(loadSessions);
    render();
    scrollTranscript();
  }

  async function decide(approval, decision) {
    await attempt(() => api("POST", `/sessions/${S.current}/approve`, { approval, decision }));
  }

  // ---- layout -------------------------------------------------------------------------
  function render() {
    renderTopbar();
    renderSidebar();
    const main = clear($("main"));
    if (S.view === "session") main.append(sessionView());
    else if (S.view === "playground") main.append(playgroundView());
    else if (S.view === "history") main.append(historyView());
    else if (S.view === "project") main.append(projectView());
    else main.append(welcomeView());
  }

  function modelBadge() {
    const p = S.project;
    if (!p) return null;
    if (/^demo/.test(p.model)) return h("span", { class: "badge violet", title: "A scripted stand-in: no AI is used. Everything else is real." }, "demo model · no AI");
    return h("span", { class: "badge " + (p.model_local ? "ok" : "warn"), title: p.model_local ? "Runs on this device" : "Leaves this device — it only ever sees references" }, p.model);
  }

  function renderTopbar() {
    const meta = clear($("topbar-meta"));
    if (!S.project) return;
    const raw = S.sessions.reduce((n, s) => n + ((s.privacy && s.privacy.raw_values_exposed) || 0), 0);
    const privacy = S.project.about && S.project.about.privacy;
    meta.append(
      modelBadge(),
      privacy ? h("span", { class: "badge" }, `privacy: ${String(privacy).toLowerCase()}`) : null,
      h("span", { class: "badge " + (raw === 0 ? "ok" : "bad"), title: "Raw protected values sent to any model, across every session on this server" }, `${raw} raw values to any model`),
      h("span", { class: "path", title: S.project.workspace }, S.project.workspace));
  }

  function renderSidebar() {
    const side = clear($("sidebar"));
    const navItem = (view, glyph, label) => h("button", { type: "button", "aria-current": S.view === view ? "page" : null, onclick: () => { S.view = view; S.current = null; closeDrawer(); render(); if (view === "history") loadHistory(); } },
      h("span", { class: "glyph", "aria-hidden": "true" }, glyph), label);
    side.append(
      h("div", { class: "nav" },
        h("button", { type: "button", class: "btn primary u-newbtn", onclick: newSessionDialog }, "+ New session"),
        navItem("welcome", "◇", "Start here"),
        navItem("playground", "⌁", "Privacy playground"),
        navItem("history", "≡", "Saved trails"),
        navItem("project", "⚙", "Project & tools")),
      h("div", { class: "side-head" }, h("span", {}, "Sessions"), h("button", { type: "button", class: "btn small", title: "Refresh", onclick: async () => { await attempt(loadSessions); renderSidebar(); renderTopbar(); } }, "↻")));
    const list = h("div", { class: "sessions" });
    if (!S.sessions.length) list.append(h("div", { class: "empty-note" }, "No sessions yet. Start one to give CIPHER a goal."));
    for (const s of S.sessions) {
      const summary = s.privacy || {};
      list.append(h("button", { type: "button", class: "session-item", "aria-current": S.current === s.id ? "page" : null, onclick: () => openSession(s.id) },
        h("span", { class: "title" }, s.title || "New session"),
        h("span", { class: "meta" },
          s.busy ? h("span", { class: "u-accent" }, "running") : h("span", {}, idDate(s.id)),
          h("span", {}, `${summary.protected || 0} protected`),
          s.intent ? h("span", {}, `intent: ${s.intent.purpose}`) : null)));
    }
    list.append(h("button", { type: "button", class: "btn small u-mt6", onclick: resumeDialog }, "Resume a saved session…"));
    side.append(list);
  }

  async function resumeDialog() {
    const r = await attempt(() => api("GET", "/saved"));
    if (!r) return;
    const body = h("div", { class: "stack" });
    if (!r.enabled) body.append(h("div", { class: "notice" }, "Sessions are not saved for this project. Run `cipher init` in it to keep them, sealed with your vault key."));
    else if (!r.sessions.length) body.append(h("div", { class: "muted" }, "No saved sessions yet."));
    else body.append(h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Session"), h("th", {}, "Messages"), h("th", {}, "Last used"), h("th", {}, ""))),
      h("tbody", {}, r.sessions.map((s) => h("tr", {},
        h("td", {}, idDate(s.id)), h("td", {}, String(s.messages)), h("td", {}, new Date(s.updated * 1000).toLocaleString()),
        h("td", {}, s.expired ? h("span", { class: "badge" }, "expired")
          : s.open ? h("button", { type: "button", class: "btn small", onclick: () => { closeModal(); openSession(s.id); } }, "Open")
            : h("button", { type: "button", class: "btn small primary", onclick: async () => {
              const opened = await attempt(() => api("POST", "/sessions", { resume: s.id }));
              if (!opened) return;
              closeModal();
              await attempt(loadSessions);
              openSession(opened.id);
            } }, "Resume")))))));
    body.append(h("p", { class: "muted u-m0 u-small" }, "Resuming brings back the conversation and the vault. Grants start empty, and revocations stay revoked."));
    modal("Saved sessions", body, [h("button", { type: "button", class: "btn", onclick: closeModal }, "Close")]);
  }

  // ---- welcome ------------------------------------------------------------------------
  function welcomeView() {
    const demo = S.project && /^demo/.test(S.project.model);
    return h("div", { class: "page welcome" },
      h("div", { class: "page-head" }, h("div", {},
        h("h1", {}, "An agent that never needs to see your secrets"),
        h("p", {}, "CIPHER gives every protected value machine-enforced rights: what an AI may know, use and act on, for which purpose, until when."))),
      demo ? h("div", { class: "notice demo u-mb16" }, h("span", {}, "◆"), h("div", {},
        h("b", {}, "Demo mode. "), "The model is a scripted stand-in — no AI is involved. Everything around it is real: the files, the tools, the gate, approvals, intents, passports and the audit trail.")) : null,
      h("div", { class: "card" }, h("div", { class: "card-head" }, h("span", {}, "Try it")), h("div", { class: "card-body" },
        h("ol", {},
          h("li", {}, "Start a ", h("b", {}, "new session"), " and ask about a file — the agent sees ", refChip("CREDENTIAL_01"), " where a key is, never the key."),
          h("li", {}, "Ask for a change. Risky tools ", h("b", {}, "ask you first"), "; the real value is restored only on the way to disk."),
          h("li", {}, "Open ", h("b", {}, "Values & rights"), " to see each value's passport, reveal it (recorded), or revoke it for good."),
          h("li", {}, "Use the ", h("b", {}, "privacy playground"), " to see what a remote model, a local model and a tool would each be handed for one sentence.")),
        h("div", { class: "row u-mt10" },
          h("button", { type: "button", class: "btn primary", onclick: newSessionDialog }, "+ New session"),
          h("button", { type: "button", class: "btn", onclick: () => { S.view = "playground"; render(); } }, "Open the playground")))));
  }

  // ---- new session --------------------------------------------------------------------
  function modal(title, body, actions) {
    const back = $("modal");
    clear(back).append(h("div", { class: "modal", role: "dialog", "aria-modal": "true", "aria-label": title },
      h("h2", {}, title), h("div", { class: "modal-body" }, body), h("div", { class: "modal-foot" }, actions)));
    back.hidden = false;
    const first = back.querySelector("input, textarea, select, button");
    if (first) first.focus();
  }
  function closeModal() { clear($("modal")).hidden = true; }

  function toolPicker(name, checked) {
    const tools = (S.project && S.project.tools) || [];
    return h("div", { class: "picker" }, tools.map((t) => h("label", {}, h("input", { type: "checkbox", name, value: t.name, checked: checked(t) }), t.name)));
  }

  function newSessionDialog() {
    const useIntent = h("input", { type: "checkbox" });
    const purpose = h("input", { type: "text", placeholder: "coding", value: "coding", list: "purposes" });
    const allow = toolPicker("allow", () => true);
    const forbid = toolPicker("forbid", (t) => t.name === "git_commit");
    const require = h("input", { type: "checkbox" });
    const fields = h("div", { class: "stack", hidden: true },
      h("label", { class: "field" }, "Purpose — what values may be used for", purpose,
        h("datalist", { id: "purposes" }, ["coding", "code_review", "payment", "scheduling", "communication", "customer_support"].map((p) => h("option", { value: p })))),
      h("div", { class: "field" }, h("span", {}, "Allowed tools — anything unticked is refused"), allow),
      h("div", { class: "field" }, h("span", {}, "Forbidden tools — refused even when approved"), forbid));
    useIntent.addEventListener("change", () => { fields.hidden = !useIntent.checked; });
    const body = h("div", { class: "stack" },
      h("p", { class: "muted u-m0" }, "A session is one conversation with its own vault. Optionally seal it to an intent: the agent is then held to it whatever it asks for."),
      h("label", { class: "check" }, useIntent, "Seal an intent for this session"),
      fields,
      h("label", { class: "check" }, require, "Require rights passports — refuse to act on any value no passport rule covers"));
    const create = async () => {
      const req = {};
      if (useIntent.checked) {
        const all = [...allow.querySelectorAll("input")];
        const on = all.filter((i) => i.checked).map((i) => i.value);
        req.intent = { purpose: purpose.value.trim(), forbid: [...forbid.querySelectorAll("input")].filter((i) => i.checked).map((i) => i.value) };
        if (on.length !== all.length) req.intent.allow = on;
      }
      if (require.checked) req.require_passports = true;
      const s = await attempt(() => api("POST", "/sessions", req));
      if (!s) return;
      closeModal();
      await attempt(loadSessions);
      openSession(s.id);
    };
    modal("New session", body, [
      h("button", { type: "button", class: "btn", onclick: closeModal }, "Cancel"),
      h("button", { type: "button", class: "btn primary", onclick: create }, "Create session")]);
  }

  // ---- a session ----------------------------------------------------------------------
  function currentInfo() { return S.sessions.find((s) => s.id === S.current) || { id: S.current }; }

  function sessionView() {
    const info = currentInfo();
    const tabs = [["conversation", "Conversation"], ["values", "Values & rights"], ["audit", "Audit trail"]];
    const head = h("div", { class: "convo-head" },
      h("div", { class: "row" }, h("h1", { class: "grow" }, info.title ? withRefs(info.title) : "New session"),
        info.intent ? h("span", { class: "badge accent", title: `lock ${info.intent.fingerprint}` }, `intent: ${info.intent.purpose}`) : null),
      h("div", { class: "tabs", role: "tablist" }, tabs.map(([key, label]) => h("button", {
        type: "button", role: "tab", "aria-selected": S.tab === key ? "true" : "false",
        onclick: async () => { S.tab = key; if (!S.live) await attempt(loadSession); render(); },
      }, label))));
    if (S.tab === "values") return h("div", {}, head, h("div", { class: "page u-pt0" }, valuesView()));
    if (S.tab === "audit") return h("div", {}, head, h("div", { class: "page u-pt0" }, auditView()));
    return h("div", { class: "convo" }, head, h("div", { class: "transcript", id: "transcript" }, transcript()), composer());
  }

  function renderTranscriptOnly(pendingChanged) {
    const box = $("transcript");
    if (!box || S.view !== "session" || S.tab !== "conversation") return render();
    const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 80;
    clear(box).append(transcript());
    const composerBox = document.querySelector(".composer");
    if (composerBox) composerBox.replaceWith(composer());
    if (atBottom || pendingChanged) scrollTranscript();
  }

  function scrollTranscript() {
    const box = $("transcript");
    if (box) box.scrollTop = box.scrollHeight;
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
    if (!items.length && !S.live) {
      frag.append(h("div", { class: "muted u-empty" },
        h("p", {}, "Give the agent a goal below. Every tool call appears here as it happens, and anything risky waits for you.")));
    }
    items.forEach((it, i) => frag.append(renderItem(it, `m${i}`)));
    if (S.live) {
      if (S.live.goal) frag.append(renderItem({ kind: "user", text: S.live.goal }, "live-goal"));
      (S.live.steps || []).forEach((st, i) => frag.append(renderItem({ kind: "step", step: st }, `l${i}`)));
      if (S.live.pending) frag.append(approvalCard(S.live.pending));
      else if (S.live.running) frag.append(h("div", { class: "running", role: "status" }, h("span", { class: "spinner", "aria-hidden": "true" }), "Working…"));
    }
    return frag;
  }

  function renderItem(it, key) {
    if (it.kind === "user") return h("div", { class: "turn-user" }, withRefs(it.text));
    if (it.kind === "reply") return h("div", { class: "turn-reply" }, h("span", { class: "who" }, "agent"), withRefs(it.text));
    return stepCard(it.step, key);
  }

  function argSummary(args) {
    if (!args || typeof args !== "object") return "";
    if (args.path) return String(args.path);
    if (args.pattern) return `/${args.pattern}/`;
    if (args.command) return String(args.command);
    if (args.role) return `${args.role}: ${String(args.task || "").slice(0, 80)}`;
    const keys = Object.keys(args);
    return keys.length ? keys.join(", ") : "";
  }

  function kv(args) {
    const dl = h("dl", { class: "kv" });
    for (const [k, v] of Object.entries(args || {})) {
      const text = typeof v === "string" ? v : JSON.stringify(v, null, 2);
      dl.append(h("dt", {}, k), h("dd", {}, withRefs(text.length > 1200 ? text.slice(0, 1200) + "…" : text)));
    }
    return dl;
  }

  function stepCard(step, key) {
    const status = !step.permitted ? "refused" : step.ok ? "ran" : "failed";
    const isOpen = S.open.has(key) || (status === "refused" && !S.open.has(key + ":closed"));
    const body = h("div", { class: "step-body", hidden: !isOpen },
      Object.keys(step.arguments || {}).length ? kv(step.arguments) : null,
      step.denial_reason ? h("div", { class: "reason" }, "Refused: ", withRefs(step.denial_reason)) : null,
      (step.injection_signals || []).map((sig) => h("div", { class: "signal" }, `⚠ Instruction-shaped content in this result (${sig.kind}): `, withRefs(sig.excerpt))),
      step.observed ? h("pre", {}, withRefs(step.observed)) : null);
    const card = h("div", { class: `step ${status === "ran" ? "" : status}` },
      h("div", { class: "step-head", role: "button", tabindex: "0", "aria-expanded": isOpen ? "true" : "false",
        onclick: () => toggle(), onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } } },
        h("span", { "aria-hidden": "true" }, status === "ran" ? "✓" : status === "refused" ? "⃠" : "!"),
        h("span", { class: "tool" }, step.tool),
        h("span", { class: "args" }, withRefs(argSummary(step.arguments))),
        h("span", { class: "badge " + (status === "ran" ? "ok" : status === "refused" ? "bad" : "warn") }, status),
        (step.injection_signals || []).length ? h("span", { class: "badge warn" }, "injection flagged") : null),
      body);
    function toggle() {
      const now = body.hidden;
      body.hidden = !now;
      card.querySelector(".step-head").setAttribute("aria-expanded", now ? "true" : "false");
      if (now) { S.open.add(key); S.open.delete(key + ":closed"); } else { S.open.delete(key); S.open.add(key + ":closed"); }
    }
    return card;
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
      h("button", { type: "button", class: "btn", onclick: choose("session") }, `Allow ${p.tool} for this session`),
      h("button", { type: "button", class: "btn danger", onclick: choose("deny") }, "Deny"));
    return h("div", { class: "approval", role: "alertdialog", "aria-label": `Approval needed for ${p.tool}` },
      h("h4", {}, "⚠ Approval needed", h("span", { class: "mono" }, p.tool), h("span", { class: "badge warn" }, String(p.risk).toUpperCase())),
      h("div", { class: "muted u-small" }, "The arguments are exactly what the model wrote. References stay references until the gate restores them for this tool."),
      kv(p.arguments), buttons);
  }

  function suggestions() {
    const demo = S.project && /^demo/.test(S.project.model);
    const list = demo
      ? ["What is in config.py?", "Set TIMEOUT to 30 in config.py", "Summarise notes/meeting.md", "What is in this project?", "find API_KEY"]
      : ["What does this project do?", "Find where secrets are configured", "Explain config.py"];
    return h("div", { class: "suggestions" }, list.map((s) => h("button", { type: "button", onclick: () => { const t = $("goal"); t.value = s; t.focus(); } }, s)));
  }

  function composer() {
    const running = !!(S.live && S.live.running);
    const input = h("textarea", { id: "goal", placeholder: running ? "The agent is working…" : "Give the agent a goal  (Ctrl+Enter to run)", disabled: running ? true : null, "aria-label": "Goal" });
    const submit = () => {
      const goal = input.value.trim();
      if (!goal || running) return;
      input.value = "";
      runGoal(goal);
    };
    input.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); submit(); } });
    return h("div", { class: "composer" },
      running ? null : suggestions(),
      input,
      h("div", { class: "row" },
        h("label", { class: "check", title: "A planner splits the goal between scoped workers" }, h("input", { type: "checkbox", checked: S.crew, onchange: (e) => { S.crew = e.target.checked; } }), "Crew mode"),
        h("span", { class: "grow" }),
        running
          ? h("button", { type: "button", class: "btn danger", onclick: () => attempt(() => api("POST", `/sessions/${S.current}/cancel`)) }, "■ Stop")
          : h("button", { type: "button", class: "btn primary", onclick: submit }, "Run ▸")));
  }

  // ---- values & rights ----------------------------------------------------------------
  function stats(summary) {
    const s = summary || {};
    const stat = (n, label, extra) => h("div", { class: "stat" + (extra ? " " + extra : "") }, h("b", {}, String(n ?? 0)), h("span", {}, label));
    return h("div", { class: "stats" },
      stat(s.raw_values_exposed, "raw values sent to a model", "headline " + ((s.raw_values_exposed || 0) === 0 ? "clean" : "dirty")),
      stat(s.protected, "values protected"),
      stat(s.minimized, "dropped as unnecessary"),
      stat(s.capabilities_issued, "grants issued"),
      stat(s.rehydrations, "values restored — for a tool, or shown to you"),
      stat((s.refusals || 0) + (s.blocked || 0), "refused or blocked"),
      stat(s.injections_blocked, "injection attempts flagged"));
  }

  function valuesView() {
    if (S.live) return h("div", { class: "notice" }, "A run is in progress — values and rights are shown when it finishes.");
    if (!S.data) return h("div", { class: "muted" }, "Loading…");
    const { privacy, rights } = S.data;
    const refs = [...S.known].sort();
    const kindFor = (ref) => {
      const t = (privacy.traces[ref] || []).find((r) => r.event.kind);
      return t ? tag(t.event.kind) : kindOf(ref);
    };
    const rows = refs.map((ref) => {
      const lineage = (rights.passports || {})[ref] || [];
      const p = lineage[lineage.length - 1];
      const revoked = S.revoked.has(ref);
      return h("tr", {},
        h("td", {}, refChip(ref)),
        h("td", {}, kindFor(ref)),
        h("td", {}, revoked ? h("span", { class: "badge bad" }, "revoked")
          : p ? h("span", { class: "badge " + (p.status === "live" ? "ok" : "warn") }, `${p.status} · ${p.acts}/${p.max_acts} acts`)
            : h("span", { class: "muted" }, rights.require_passports ? "none — cannot be acted on" : "none")),
        h("td", {}, p && p.act.length ? h("div", { class: "chips" }, p.act.map((t) => h("span", { class: "chip" }, t))) : h("span", { class: "muted" }, "—")),
        h("td", {}, h("div", { class: "row" },
          h("button", { type: "button", class: "btn small", onclick: () => openDrawer(ref) }, "Details"),
          revoked ? null : h("button", { type: "button", class: "btn small danger", onclick: () => revoke(ref) }, "Revoke"))));
    });
    return h("div", { class: "stack" },
      stats(privacy.summary),
      intentCard(rights),
      h("div", { class: "card" },
        h("div", { class: "card-head" }, h("span", {}, "Protected values in this session"), h("span", { class: "muted" }, "the agent only ever saw the references")),
        refs.length ? h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Reference"), h("th", {}, "Kind"), h("th", {}, "Passport"), h("th", {}, "May act on it"), h("th", {}, ""))), h("tbody", {}, rows))
          : h("div", { class: "card-body muted" }, "No protected values yet. Ask the agent to read a file with a secret in it.")),
      rights.rules && rights.rules.length ? h("div", { class: "card" }, h("div", { class: "card-head" }, h("span", {}, "Passport rules")),
        h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Kinds"), h("th", {}, "Purposes"), h("th", {}, "May act"), h("th", {}, "Acts"), h("th", {}, "Lifetime"))),
          h("tbody", {}, rights.rules.map((r) => h("tr", {}, h("td", {}, r.kinds.map(tag).join(", ")), h("td", {}, r.purposes.join(", ")),
            h("td", {}, r.act.join(", ") || "nothing"), h("td", {}, String(r.acts)), h("td", {}, `${Math.round(r.ttl_secs / 60)} min`)))))) : null);
  }

  function intentCard(rights) {
    const i = rights.intent;
    if (!i) {
      const purpose = h("input", { type: "text", value: "coding", list: "purposes2" });
      const forbid = toolPicker("forbid2", (t) => t.name === "git_commit");
      return h("div", { class: "card" }, h("div", { class: "card-head" }, h("span", {}, "Intent"), h("span", { class: "badge" }, "not sealed")),
        h("div", { class: "card-body stack" },
          h("p", { class: "muted u-m0" }, "Seal this session to an intent and every tool call is checked against it — before the gate, before you are asked. An intent is sealed once."),
          h("label", { class: "field" }, "Purpose", purpose, h("datalist", { id: "purposes2" }, ["coding", "code_review", "payment", "scheduling"].map((p) => h("option", { value: p })))),
          h("div", { class: "field" }, h("span", {}, "Forbidden tools"), forbid),
          h("div", {}, h("button", { type: "button", class: "btn primary", onclick: async () => {
            const body = { purpose: purpose.value.trim(), forbid: [...forbid.querySelectorAll("input")].filter((x) => x.checked).map((x) => x.value) };
            if (await attempt(() => api("POST", `/sessions/${S.current}/intent`, body))) { toast("Intent sealed"); await attempt(loadSession); await attempt(loadSessions); render(); }
          } }, "Seal intent"))));
    }
    return h("div", { class: "card" },
      h("div", { class: "card-head" }, h("span", {}, "Intent"), h("span", { class: "badge accent" }, `sealed · ${i.purpose}`)),
      h("div", { class: "card-body stack" },
        h("div", { class: "kv" }, h("dt", {}, "purpose"), h("dd", {}, i.purpose), h("dt", {}, "lock"), h("dd", {}, i.fingerprint)),
        h("div", {}, h("div", { class: "muted u-label" }, "May use"), h("div", { class: "chips" }, i.allow.map((t) => h("span", { class: "chip" }, t)))),
        i.forbid.length ? h("div", {}, h("div", { class: "muted u-label" }, "Forbidden, whatever is approved"), h("div", { class: "chips" }, i.forbid.map((t) => h("span", { class: "chip bad" }, t)))) : null,
        i.bound ? h("div", {}, h("div", { class: "muted u-label" }, "May act only on"), h("div", { class: "chips" }, i.bound.map(refChip))) : null,
        i.pinned && i.pinned.length ? h("div", {}, h("div", { class: "muted u-label" }, "Pinned arguments"), i.pinned.map((p) => h("div", { class: "mono" }, `${p.tool}.${p.argument} = `, refChip(p.ref)))) : null));
  }

  async function revoke(ref) {
    modal(`Revoke ${ref}?`, h("div", { class: "stack" },
      h("p", { class: "u-m0" }, "Every right over this value is withdrawn: no tool can have it restored again in this session — not after re-reading the file, and not after a restart."),
      h("div", { class: "notice warn" }, "This cannot be undone.")), [
      h("button", { type: "button", class: "btn", onclick: closeModal }, "Cancel"),
      h("button", { type: "button", class: "btn danger", onclick: async () => {
        const r = await attempt(() => api("POST", `/sessions/${S.current}/revoke`, { reference: ref }));
        closeModal();
        if (!r) return;
        toast(`${ref} revoked`);
        await attempt(loadSession);
        render();
        if (S.drawerRef === ref) openDrawer(ref);
      } }, "Revoke for good")]);
  }

  // ---- the value drawer ---------------------------------------------------------------
  function closeDrawer() { S.drawerRef = null; const d = $("drawer"); clear(d).hidden = true; }

  function openDrawer(ref) {
    S.drawerRef = ref;
    const d = clear($("drawer"));
    d.hidden = false;
    const data = S.data;
    const trace = (data && data.privacy.traces[ref]) || [];
    const lineage = (data && (data.rights.passports || {})[ref]) || [];
    const revoked = S.revoked.has(ref);
    const revealed = S.revealed.get(`${S.current}:${ref}`);
    const valueBox = h("div", {});
    const drawValue = () => {
      clear(valueBox);
      const v = S.revealed.get(`${S.current}:${ref}`);
      if (v == null) {
        valueBox.append(h("button", { type: "button", class: "btn", onclick: reveal }, "Reveal the real value"),
          h("div", { class: "muted u-xsmall u-mt6" }, "Shown only to you, and recorded in the audit trail as an exposure."));
      } else {
        valueBox.append(h("div", { class: "secret" }, v), h("div", { class: "row u-mt6" },
          h("button", { type: "button", class: "btn small", onclick: () => { S.revealed.delete(`${S.current}:${ref}`); drawValue(); } }, "Hide"),
          h("button", { type: "button", class: "btn small", onclick: () => navigator.clipboard && navigator.clipboard.writeText(v).then(() => toast("Copied")) }, "Copy")));
      }
    };
    async function reveal() {
      const r = await attempt(() => api("POST", `/sessions/${S.current}/reveal`, { reference: ref }));
      if (!r) return;
      S.revealed.set(`${S.current}:${ref}`, r.value);
      drawValue();
      await attempt(loadSession);
    }
    drawValue();
    void revealed;
    d.append(
      h("div", { class: "drawer-head" }, refChip(ref), h("span", { class: "grow muted" }, kindOf(ref).toLowerCase()),
        h("button", { type: "button", class: "icon-btn", "aria-label": "Close", onclick: closeDrawer }, "✕")),
      h("div", { class: "drawer-body" },
        revoked ? h("div", { class: "notice bad" }, "Revoked. No tool may act on this value again in this session.") : null,
        h("div", { class: "card" }, h("div", { class: "card-head" }, h("span", {}, "Value")), h("div", { class: "card-body" }, valueBox)),
        h("div", { class: "card" }, h("div", { class: "card-head" }, h("span", {}, "Rights passports")),
          h("div", { class: "card-body stack" }, lineage.length ? lineage.map((p) => h("div", { class: "kv" },
            h("dt", {}, "passport"), h("dd", {}, `#${p.id}${p.parent ? ` (from #${p.parent})` : ""}`),
            h("dt", {}, "status"), h("dd", {}, p.status),
            h("dt", {}, "may act"), h("dd", {}, p.act.join(", ") || "nothing"),
            h("dt", {}, "purposes"), h("dd", {}, p.purposes.join(", ")),
            h("dt", {}, "acts"), h("dd", {}, `${p.acts} of ${p.max_acts} used`),
            h("dt", {}, "expires"), h("dd", {}, new Date(p.expires_at * 1000).toLocaleTimeString())))
            : h("div", { class: "muted" }, "No passport — the gate's grants alone govern it."))),
        h("div", { class: "card" }, h("div", { class: "card-head" }, h("span", {}, "Where it has been")), h("div", { class: "card-body" }, timeline(trace, { filters: false }))),
        revoked ? null : h("button", { type: "button", class: "btn danger", onclick: () => revoke(ref) }, "Revoke every right over it")));
  }

  // ---- audit --------------------------------------------------------------------------
  function auditView() {
    if (S.live) return h("div", { class: "notice" }, "A run is in progress — the trail is shown when it finishes.");
    if (!S.data) return h("div", { class: "muted" }, "Loading…");
    const records = S.data.audit;
    const check = h("span", {});
    if (S.project && S.project.trails_saved) {
      attempt(() => api("GET", `/trails/${S.current}`)).then((t) => { if (t) check.append(receiptBadge(t.receipts)); });
    }
    const download = () => {
      const blob = new Blob([records.map((r) => JSON.stringify(r)).join("\n") + "\n"], { type: "application/x-ndjson" });
      const a = h("a", { href: URL.createObjectURL(blob), download: `${S.current}.jsonl` });
      document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    };
    return h("div", { class: "stack" },
      h("div", { class: "row" }, h("span", { class: "muted" }, `${records.length} events. No event can hold a protected value — only references, kinds, counts and decisions.`),
        h("span", { class: "grow" }), check, h("button", { type: "button", class: "btn small", onclick: download }, "Download JSONL")),
      h("div", { class: "card" }, h("div", { class: "card-body" }, timeline(records))));
  }

  function receiptBadge(r) {
    if (!r) return null;
    if (r.status === "intact") return h("span", { class: "badge ok", title: `head ${r.head}` }, `receipts intact · ${r.receipts}`);
    if (r.status === "no_receipts") return h("span", { class: "badge" }, "no receipts");
    if (r.status === "differs") return h("span", { class: "badge bad" }, `trail edited at line ${r.line}`);
    return h("span", { class: "badge bad", title: r.reason }, `chain broken at ${r.at}`);
  }

  // ---- playground ---------------------------------------------------------------------
  function playgroundView() {
    const P = S.playground;
    const text = h("textarea", { rows: "3", value: P.text, "aria-label": "A sentence to analyse" });
    const purpose = h("select", { "aria-label": "Purpose" }, [["", "purpose: from the intent"], ["payment", "payment"], ["scheduling", "scheduling"], ["communication", "communication"], ["legal_review", "legal_review (no table)"]]
      .map(([v, l]) => h("option", { value: v, selected: P.purpose === v ? true : null }, l)));
    const stage = h("select", { "aria-label": "Workflow stage" }, ["plan", "verify", "execute"].map((s) => h("option", { value: s, selected: P.stage === s ? true : null }, `stage: ${s}`)));
    const out = h("div", { class: "stack" });
    const go = async () => {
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
      const known = new Set(r.entities.map((e) => e.ref));
      const saved = S.known; S.known = known;
      out.append(
        h("div", { class: "row" }, h("span", { class: "badge accent" }, `intent: ${r.intent.name}`), r.purpose ? h("span", { class: "badge" }, `purpose: ${r.purpose}`) : h("span", { class: "badge" }, "no purpose table applies"), h("span", { class: "badge" }, `stage: ${r.stage}`)),
        h("div", { class: "card" }, h("div", { class: "card-head" }, h("span", {}, "What the context engine found"), h("span", { class: "muted" }, "raw values live only in a throwaway vault")),
          r.entities.length ? h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Reference"), h("th", {}, "Kind"), h("th", {}, "Value"), h("th", {}, "Sensitivity"), h("th", {}, "Necessity"))),
            h("tbody", {}, r.entities.map((e) => h("tr", {}, h("td", {}, refChip(e.ref)), h("td", {}, e.kind), h("td", { class: "mono" }, e.value || ""), h("td", {}, e.sensitivity),
              h("td", {}, h("span", { class: "badge " + ({ required: "accent", helpful: "", unnecessary: "warn", prohibited: "bad" }[e.relevance] || "") }, e.relevance))))))
            : h("div", { class: "card-body muted" }, "Nothing sensitive found in that sentence.")),
        h("div", { class: "targets" }, r.exposures.map(({ target, exposed }) => h("div", { class: "card target" },
          h("div", { class: "card-head" }, h("span", {}, target), exposed.permitted ? h("span", { class: "badge ok" }, "may proceed") : h("span", { class: "badge bad" }, "refused")),
          h("div", { class: "card-body" },
            exposed.denial_reason ? h("div", { class: "notice bad u-small" }, exposed.denial_reason) : null,
            exposed.entities.map((e) => h("div", { class: "exposed-line" }, refChip(e.reference), h("span", { class: `act-${e.action}` }, e.action), h("span", { class: "shown" }, e.shown == null ? "—" : e.shown))),
            exposed.minimized_away.map((ref) => h("div", { class: "exposed-line" }, refChip(ref), h("span", { class: "act-minimized" }, "minimized"), h("span", { class: "muted" }, "not sent: the task does not need it"))),
            exposed.prohibited.map((ref) => h("div", { class: "exposed-line" }, refChip(ref), h("span", { class: "act-prohibited" }, "prohibited"), h("span", { class: "muted" }, "this purpose may not use it"))),
            exposed.blocked.map((ref) => h("div", { class: "exposed-line" }, refChip(ref), h("span", { class: "act-block" }, "blocked"), h("span", { class: "muted" }, "may not reach this target")))))))
      );
      S.known = saved;
    }
    draw();
    text.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); go(); } });
    return h("div", { class: "page" },
      h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Privacy playground"),
        h("p", {}, "One sentence, every target. See what CIPHER would hand a remote model, the on-device model and each tool — and how purpose and workflow stage change it. Nothing here is saved."))),
      h("div", { class: "card" }, h("div", { class: "card-body stack" },
        text,
        h("div", { class: "suggestions" }, examples.map((x) => h("button", { type: "button", onclick: () => { text.value = x; go(); } }, x))),
        h("div", { class: "row" }, purpose, stage, h("span", { class: "grow" }), h("button", { type: "button", class: "btn primary", onclick: go }, "Analyse ▸")))),
      h("div", { class: "u-gap" }), out);
  }

  // ---- history ------------------------------------------------------------------------
  async function loadHistory() {
    const r = await attempt(() => api("GET", "/trails"));
    S.trails = r;
    if (S.view === "history") render();
  }

  function historyView() {
    const r = S.trails;
    const page = h("div", { class: "page" }, h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Saved trails"),
      h("p", {}, "Every session's audit trail in .cipher/audit, each with a SHA-256 receipt chain. Editing a trail after the fact shows here."))));
    if (!r) return page.append(h("div", { class: "muted" }, "Loading…")), page;
    if (!r.enabled) return page.append(h("div", { class: "notice" }, "Trails are not saved for this project. Run `cipher init` in it to turn them on.")), page;
    if (S.trail) {
      const t = S.trail;
      page.append(h("div", { class: "stack" },
        h("div", { class: "row" }, h("button", { type: "button", class: "btn small", onclick: () => { S.trail = null; render(); } }, "← All trails"),
          h("b", {}, idDate(t.id)), h("span", { class: "muted mono" }, t.id), h("span", { class: "grow" }), receiptBadge(t.receipts)),
        t.receipts && t.receipts.head ? h("div", { class: "muted u-xsmall" }, "Chain head (anchor this somewhere the writer cannot edit): ", h("span", { class: "mono" }, t.receipts.head)) : null,
        h("div", { class: "card" }, h("div", { class: "card-body" }, timeline(t.records)))));
      return page;
    }
    if (!r.trails.length) return page.append(h("div", { class: "muted" }, "No trails yet.")), page;
    page.append(h("div", { class: "card" }, h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "Session"), h("th", {}, "Events"), h("th", {}, "Protected"), h("th", {}, "Refused"), h("th", {}, "Raw to a model"), h("th", {}, "Receipts"))),
      h("tbody", {}, r.trails.map((t) => h("tr", {},
        h("td", {}, h("button", { type: "button", class: "btn small", onclick: async () => { const d = await attempt(() => api("GET", `/trails/${t.id}`)); if (d) { S.trail = d; render(); } } }, idDate(t.id))),
        h("td", {}, String(t.events)), h("td", {}, String(t.summary.protected)), h("td", {}, String(t.summary.refusals + t.summary.blocked)),
        h("td", {}, h("span", { class: "badge " + (t.summary.raw_values_exposed === 0 ? "ok" : "bad") }, String(t.summary.raw_values_exposed))),
        h("td", {}, receiptBadge(t.receipts))))))));
    return page;
  }

  // ---- project ------------------------------------------------------------------------
  function projectView() {
    const p = S.project;
    const about = (p && p.about) || {};
    const notes = about.notes || [];
    const risk = (r) => h("span", { class: "badge " + ({ safe: "ok", low: "ok", medium: "warn", high: "bad", destructive: "bad" }[r] || "") }, r);
    return h("div", { class: "page" },
      h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Project & tools"), h("p", { class: "mono" }, p.workspace))),
      h("div", { class: "split" },
        h("div", { class: "card" }, h("div", { class: "card-head" }, h("span", {}, "This server")), h("div", { class: "card-body" }, h("dl", { class: "kv" },
          h("dt", {}, "version"), h("dd", {}, p.version),
          h("dt", {}, "model"), h("dd", {}, p.model),
          h("dt", {}, "runs"), h("dd", {}, p.model_local ? "on this device" : "off-device rules (references only)"),
          about.privacy ? [h("dt", {}, "privacy"), h("dd", {}, about.privacy)] : null,
          h("dt", {}, "sessions"), h("dd", {}, p.sessions_saved ? "sealed to .cipher/sessions" : "in memory only"),
          h("dt", {}, "trails"), h("dd", {}, p.trails_saved ? ".cipher/audit, with receipts" : "not saved")))),
        h("div", { class: "card" }, h("div", { class: "card-head" }, h("span", {}, "Policy")), h("div", { class: "card-body stack" },
          notes.length ? h("ul", { class: "u-list" }, notes.map((n) => h("li", {}, n))) : h("div", { class: "muted" }, "Defaults — no project policy file changes them."),
          p.rights.intent ? h("div", {}, "Every session is sealed to an intent for ", h("b", {}, p.rights.intent.purpose || "?"), ".") : null,
          p.rights.require_passports ? h("div", {}, "A protected value without a rights passport cannot be acted on.") : null))),
      h("div", { class: "u-gap" }),
      h("div", { class: "card" }, h("div", { class: "card-head" }, h("span", {}, `Tools (${p.tools.length})`), h("span", { class: "muted" }, "what the model can call, and the only protected kinds each may have restored")),
        h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Tool"), h("th", {}, "Risk"), h("th", {}, "Asks first"), h("th", {}, "May restore"), h("th", {}, "What it does"))),
          h("tbody", {}, p.tools.map((t) => h("tr", {}, h("td", { class: "mono" }, t.name), h("td", {}, risk(t.risk)), h("td", {}, t.asks_first ? "always" : "by risk"),
            h("td", {}, t.may_resolve.length ? h("div", { class: "chips" }, t.may_resolve.map((k) => h("span", { class: "chip" }, k))) : h("span", { class: "muted" }, "nothing")),
            h("td", { class: "muted" }, t.description.split("\n")[0])))))));
  }

  // ---- start --------------------------------------------------------------------------
  function theme() {
    const saved = local("cipher.theme");
    if (saved) document.documentElement.dataset.theme = saved;
    $("theme-toggle").addEventListener("click", () => {
      const dark = getComputedStyle(document.documentElement).colorScheme.includes("dark");
      const next = dark ? "light" : "dark";
      document.documentElement.dataset.theme = next;
      local("cipher.theme", next);
    });
  }

  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    if (!$("modal").hidden) closeModal(); else if (!$("drawer").hidden) closeDrawer();
  });
  $("modal").addEventListener("click", (e) => { if (e.target === $("modal")) closeModal(); });
  // A fresh link opened in this same tab (say, after restarting `cipher ui`) changes only the
  // fragment, which does not reload the page: sign in with the new code here instead.
  window.addEventListener("hashchange", () => { if (/code=/.test(location.hash)) boot(); });

  async function boot() {
    try { await signIn(); } catch (e) { return renderSignedOut(e.message); }
    if (!S.token) return renderSignedOut();
    try {
      S.project = await api("GET", "/project");
      await loadSessions();
    } catch (e) {
      if (e.status !== 401) renderSignedOut(e.message);
      return;
    }
    render();
  }
  theme();
  boot();
})();
