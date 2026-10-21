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

const RELEVANCE = { required: "needed for the task", helpful: "may help", unnecessary: "not needed — dropped", prohibited: "forbidden for this purpose" };
const TARGET_NOTE = {
  "remote model": "A model on someone else's servers. Sees references and coarse stand-ins, never the identifiers.",
  "local model": "A model running on this machine. Trusted with more — but still not with what the purpose forbids.",
  "payments tool": "A tool that moves money. Gets the account and the amount it needs, and nothing else.",
  "messaging tool": "A tool that sends messages. Gets who to reach, not their finances.",
  "calendar tool": "A tool that books time. Gets people, dates and places — no identifiers of record.",
};

function render(r) {
  out.replaceChildren();

  const header = h("div", { class: "explain" },
    `CIPHER read this as ${r.intent.name.replace(/_/g, " ")}`,
    r.purpose ? `, for the purpose "${r.purpose}"` : " (no purpose table applies)",
    `, at the ${r.stage} stage.`);
  out.append(header);

  if (!r.entities.length) {
    out.append(h("div", { class: "explain" }, "Nothing sensitive found in that sentence. Try one of the examples."));
    return;
  }

  out.append(h("div", { class: "found" },
    h("h4", {}, h("span", {}, "What the context engine found"), h("span", {}, "values live only in a throwaway vault in this tab")),
    h("div", { class: "table-scroll" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Reference", "Kind", "Value", "Sensitivity", "Necessity"].map((t) => h("th", {}, t)))),
      h("tbody", {}, r.entities.map((e) => h("tr", {},
        h("td", {}, h("span", { class: "ref" }, e.ref)),
        h("td", {}, e.kind),
        h("td", {}, h("code", {}, e.value || "")),
        h("td", {}, e.sensitivity),
        h("td", {}, h("span", { class: `badge ${e.relevance}` }, RELEVANCE[e.relevance] || e.relevance)))))))));

  out.append(h("div", { class: "targets" }, r.exposures.map(({ target, exposed }) => {
    const lines = [];
    for (const e of exposed.entities) {
      lines.push(h("div", { class: "line" }, h("span", { class: "ref" }, e.reference), h("span", { class: `act act-${e.action}` }, e.action),
        h("span", { class: "shown" }, e.shown == null ? "—" : e.shown)));
    }
    for (const ref of exposed.minimized_away) lines.push(h("div", { class: "line" }, h("span", { class: "ref" }, ref), h("span", { class: "act act-minimized" }, "minimized"), h("span", { class: "shown" }, "not sent: not needed")));
    for (const ref of exposed.prohibited) lines.push(h("div", { class: "line" }, h("span", { class: "ref" }, ref), h("span", { class: "act act-prohibited" }, "prohibited"), h("span", { class: "shown" }, "this purpose may not use it")));
    for (const ref of exposed.blocked) lines.push(h("div", { class: "line" }, h("span", { class: "ref" }, ref), h("span", { class: "act act-block" }, "blocked"), h("span", { class: "shown" }, "may not reach this target")));
    if (!lines.length) lines.push(h("div", { class: "explain" }, "Nothing to hand over."));

    return h("div", { class: "target" },
      h("h4", {}, h("span", {}, target), exposed.permitted ? h("span", { class: "badge ok" }, "may proceed") : h("span", { class: "badge bad" }, "refused")),
      h("div", { class: "target-body" },
        h("div", { class: "explain" }, TARGET_NOTE[target] || ""),
        exposed.denial_reason ? h("div", { class: "denied" }, exposed.denial_reason) : null,
        lines));
  })));
}

function run() {
  try {
    const result = JSON.parse(inspect(text.value, purpose.value, stage.value));
    render(result);
    status.textContent = "Ran in this tab — nothing was sent anywhere.";
  } catch (e) {
    out.replaceChildren();
    status.textContent = String(e && e.message ? e.message : e);
  }
}

document.querySelectorAll(".examples button").forEach((b) => b.addEventListener("click", () => { text.value = b.dataset.text; run(); }));
$("demo-run").addEventListener("click", run);
purpose.addEventListener("change", run);
stage.addEventListener("change", run);
text.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });

init().then(() => { status.textContent = "Engine loaded."; run(); }).catch((e) => {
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
