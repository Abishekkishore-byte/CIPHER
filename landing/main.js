// The live demo: CIPHER's own engine, compiled to WebAssembly, running in this tab.
// Nothing typed here is sent anywhere — there is no request to a server in this file.
// Everything is rendered with textContent: the input is data, here as everywhere in CIPHER.
import init, { inspect } from "/pkg/cipher_wasm.js";

const $ = (id) => document.getElementById(id);
const text = $("demo-text");
const purpose = $("demo-purpose");
const stage = $("demo-stage");
const out = $("demo-out");
const status = $("demo-status");

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v; else el.setAttribute(k, v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  return el;
}

const RELEVANCE = { required: "needed for the task", helpful: "may help", unnecessary: "not needed", prohibited: "forbidden for this purpose" };
const KIND = { AADHAAR: "Aadhaar number", ACCOUNT: "bank account", AMOUNT: "amount", PERSON: "person", PHONE: "phone number",
  EMAIL: "email", ADDRESS: "address", ORG: "organization", ORGANIZATION: "organization", LOCATION: "place" };
const kindOf = (k) => KIND[k] || String(k).toLowerCase().replace(/_/g, " ");
const ACTION = { allow: "real value", pseudonymize: "reference", generalize: "coarse stand-in", redact: "withheld",
  minimized: "not needed", prohibited: "forbidden", block: "blocked" };

const ICON = {
  cloud: "M7 18h10a4 4 0 0 0 .5-7.97A6 6 0 0 0 6.1 9.5 4.25 4.25 0 0 0 7 18z",
  chip: "M8 8h8v8H8zM10 3v3M14 3v3M10 18v3M14 18v3M3 10h3M3 14h3M18 10h3M18 14h3M6 6h12v12H6z",
  card: "M3 6h18v12H3zM3 10h18M7 15h4",
  chat: "M4 5h16v11H9l-5 4z",
  calendar: "M4 6h16v14H4zM4 10h16M8 3v5M16 3v5",
};
const TARGETS = {
  "remote model": { name: "Remote model", icon: "cloud", note: "A model on someone else's servers. Gets references and coarse stand-ins, never identifiers." },
  "local model": { name: "Local model", icon: "chip", note: "A model on this machine. Trusted with more, but not with what the purpose forbids." },
  "payments tool": { name: "Payments tool", icon: "card", note: "Moves money. Gets the account and amount it needs, nothing else." },
  "messaging tool": { name: "Messaging tool", icon: "chat", note: "Sends messages. Gets who to reach, not their finances." },
  "calendar tool": { name: "Calendar tool", icon: "calendar", note: "Books time. Gets people, dates and places, no identifiers of record." },
};

const svg = (d) => {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
  p.setAttribute("d", d);
  s.append(p);
  return s;
};

// The engine returns each value as it was typed, so it can be found again in the sentence and
// marked there. Each value is matched once, left to right, without overlaps.
function marked(sentence, entities) {
  const spans = [];
  for (const e of entities) {
    if (!e.value) continue;
    let from = 0;
    for (;;) {
      const at = sentence.indexOf(e.value, from);
      if (at < 0) break;
      const end = at + e.value.length;
      if (!spans.some((s) => at < s.end && s.start < end)) { spans.push({ start: at, end, e }); break; }
      from = at + 1;
    }
  }
  spans.sort((a, b) => a.start - b.start);
  const parts = [];
  let i = 0;
  for (const s of spans) {
    parts.push(sentence.slice(i, s.start));
    parts.push(h("mark", { class: `ent rel-${s.e.relevance}`, title: `${s.e.ref}: ${kindOf(s.e.kind)}, ${RELEVANCE[s.e.relevance] || s.e.relevance}` },
      h("span", { class: "ent-val" }, s.e.value), h("span", { class: "ent-ref" }, s.e.ref)));
    i = s.end;
  }
  parts.push(sentence.slice(i));
  return parts;
}

function give(action, value, shown) {
  const withheld = !["allow", "pseudonymize", "generalize"].includes(action);
  return h("span", { class: `give act-${action}` },
    h("span", { class: "give-val" }, withheld ? value : shown == null ? "—" : shown),
    h("span", { class: "give-how" }, ACTION[action] || action));
}

function render(r, sentence) {
  const byRef = Object.fromEntries(r.entities.map((e) => [e.ref, e]));
  out.replaceChildren();

  out.append(h("div", { class: "read-as" },
    h("span", { class: "ra-item" }, "Read as ", h("b", {}, r.intent.name.replace(/_/g, " "))),
    h("span", { class: "ra-item" }, "purpose ", h("b", {}, r.purpose || "none applies")),
    h("span", { class: "ra-item" }, "stage ", h("b", {}, r.stage))));

  if (!r.entities.length) {
    out.append(h("div", { class: "lab-empty" }, "Nothing sensitive found in that request. Try one of the examples, or add a name, an amount, an account or a phone number."));
    return;
  }

  out.append(h("div", { class: "lab-panel" },
    h("div", { class: "lab-panel-head" }, h("h3", {}, "What CIPHER found"), h("span", {}, "values live only in a throwaway vault in this tab")),
    h("p", { class: "sentence" }, marked(sentence, r.entities)),
    h("ul", { class: "found-list" }, r.entities.map((e) => h("li", {},
      h("span", { class: "ref" }, e.ref),
      h("span", { class: "fl-kind" }, kindOf(e.kind)),
      h("span", { class: `sens sens-${e.sensitivity}` }, e.sensitivity),
      h("span", { class: `badge ${e.relevance}` }, RELEVANCE[e.relevance] || e.relevance))))));

  out.append(h("div", { class: "lab-panel" },
    h("div", { class: "lab-panel-head" }, h("h3", {}, "What each part of the system is handed"),
      h("span", { class: "legend" }, ["allow", "pseudonymize", "generalize", "redact"].map((a) => h("span", { class: `lg act-${a}` }, ACTION[a])))),
    h("div", { class: "targets" }, r.exposures.map(({ target, exposed }) => {
      const t = TARGETS[target] || { name: target, icon: "chip", note: "" };
      const gets = [];
      for (const e of exposed.entities) gets.push(give(e.action, byRef[e.reference]?.value ?? e.reference, e.shown));
      for (const ref of exposed.minimized_away) gets.push(give("minimized", byRef[ref]?.value ?? ref));
      for (const ref of exposed.prohibited) gets.push(give("prohibited", byRef[ref]?.value ?? ref));
      for (const ref of exposed.blocked) gets.push(give("block", byRef[ref]?.value ?? ref));
      return h("article", { class: `tgt ${exposed.permitted ? "ok" : "refused"}` },
        h("div", { class: "tgt-who" },
          h("span", { class: "tgt-ico" }, svg(ICON[t.icon])),
          h("div", { class: "tgt-name" }, h("b", {}, t.name), h("span", {}, t.note))),
        h("div", { class: "tgt-gets" },
          exposed.permitted
            ? h("span", { class: "badge ok" }, "may proceed")
            : h("span", { class: "badge bad" }, "refused · nothing is sent"),
          exposed.permitted ? h("div", { class: "gives" }, gets.length ? gets : h("span", { class: "explain" }, "Nothing to hand over."))
            : h("p", { class: "denied" }, exposed.denial_reason || "This target may not take part in this task.")));
    }))));
}

function run() {
  const sentence = text.value;
  try {
    const t0 = performance.now();
    const result = JSON.parse(inspect(sentence, purpose.value, stage.value));
    const ms = performance.now() - t0;
    render(result, sentence);
    status.textContent = `Ran in this tab in ${ms < 1 ? "under 1" : Math.round(ms)} ms. Nothing was sent anywhere.`;
  } catch (e) {
    out.replaceChildren();
    status.textContent = String(e && e.message ? e.message : e);
  }
}

let typing;
const setExample = (b) => {
  document.querySelectorAll(".examples button").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
};
document.querySelectorAll(".examples button").forEach((b) => b.addEventListener("click", () => { text.value = b.dataset.text; setExample(b); run(); }));
$("demo-run").addEventListener("click", run);
purpose.addEventListener("change", run);
stage.addEventListener("change", run);
text.addEventListener("input", () => { setExample(null); clearTimeout(typing); typing = setTimeout(run, 350); });
text.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });

init().then(() => { run(); }).catch((e) => {
  status.textContent = "The engine could not load in this browser: " + (e && e.message ? e.message : e);
});

// Visitors not on Windows get told so beside the download, rather than a file they cannot run.
const os = /iPhone|iPad|iPod/.test(navigator.userAgent) ? "an iPhone or iPad"
  : /Android/.test(navigator.userAgent) ? "an Android device"
  : /Mac OS X|Macintosh/.test(navigator.userAgent) ? "a Mac"
  : /CrOS/.test(navigator.userAgent) ? "a Chromebook"
  : /Linux/.test(navigator.userAgent) ? "Linux" : null;
if (os) {
  const note = $("os-note");
  note.replaceChildren(`You're on ${os}. CIPHER runs on Windows 10 and 11 for now — you can still download it for a Windows PC, or `,
    h("a", { href: "#demo" }, "try the engine in your browser"), ".");
  note.hidden = false;
}

// The hero's file flips between what is on disk and what the model is shown. Motion is
// decoration: with reduced motion the tabs still work, and the values simply swap.
const win = $("hv-window");
if (win) {
  const tabs = { disk: $("hv-disk"), model: $("hv-model") };
  const values = [...win.querySelectorAll(".sv")];
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const GLYPHS = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789abcdef";
  const timers = new Map();
  let view = "model";
  let auto = !still;

  const scramble = (el, target) => {
    clearInterval(timers.get(el));
    if (still) { el.textContent = target; return; }
    let frame = 0;
    const frames = 16;
    timers.set(el, setInterval(() => {
      frame += 1;
      const settled = Math.floor((frame / frames) * target.length);
      let out = target.slice(0, settled);
      for (let i = settled; i < target.length; i++) out += target[i] === "…" ? "…" : GLYPHS[Math.floor(Math.random() * GLYPHS.length)];
      el.textContent = out;
      if (frame >= frames) { clearInterval(timers.get(el)); el.textContent = target; }
    }, 30));
  };

  const show = (next) => {
    view = next;
    win.dataset.view = next;
    for (const [name, tab] of Object.entries(tabs)) tab.setAttribute("aria-selected", String(name === next));
    for (const el of values) scramble(el, next === "disk" ? el.dataset.real : el.dataset.ref);
  };

  for (const [name, tab] of Object.entries(tabs)) {
    tab.addEventListener("click", () => { auto = false; show(name); });
  }
  win.addEventListener("keydown", (e) => {
    if (e.key === "ArrowLeft" || e.key === "ArrowRight") { auto = false; show(view === "model" ? "disk" : "model"); tabs[view].focus(); }
  });

  if (auto) {
    // Open on the real file, then show what CIPHER hands the model, and keep alternating.
    show("disk");
    let paused = false;
    win.addEventListener("mouseenter", () => { paused = true; });
    win.addEventListener("mouseleave", () => { paused = false; });
    setTimeout(() => { if (auto) show("model"); }, 1600);
    setInterval(() => { if (auto && !paused && !document.hidden) show(view === "model" ? "disk" : "model"); }, 4200);
  }
}

// Visitors not on Windows are pointed at what they can use here and now.
if (os) {
  const download = $("hero-download");
  const tryIt = $("hero-try");
  download.classList.replace("btn-primary", "btn-ghost");
  tryIt.classList.replace("btn-ghost", "btn-primary");
  tryIt.after(download);
  $("hero-fine").textContent = `CIPHER is for Windows 10 and 11. On ${os}, try its engine right here in your browser.`;
}

// The app tour: three steps, one screen. Arrow keys move between steps, as in any tab list.
const tabs = [...document.querySelectorAll(".tour-tabs [role=tab]")];
const caption = $("tour-caption");
const select = (tab, focus) => {
  for (const t of tabs) {
    const on = t === tab;
    t.setAttribute("aria-selected", String(on));
    t.tabIndex = on ? 0 : -1;
    $(t.getAttribute("aria-controls")).hidden = !on;
  }
  if (caption) caption.textContent = tab.querySelector(".tour-copy > span").textContent;
  if (focus) tab.focus();
};
tabs.forEach((tab, i) => {
  tab.addEventListener("click", () => select(tab));
  tab.addEventListener("keydown", (e) => {
    const step = { ArrowDown: 1, ArrowRight: 1, ArrowUp: -1, ArrowLeft: -1 }[e.key];
    if (step) { e.preventDefault(); select(tabs[(i + step + tabs.length) % tabs.length], true); }
    if (e.key === "Home") { e.preventDefault(); select(tabs[0], true); }
    if (e.key === "End") { e.preventDefault(); select(tabs[tabs.length - 1], true); }
  });
});
if (tabs.length) select(tabs[0]);
