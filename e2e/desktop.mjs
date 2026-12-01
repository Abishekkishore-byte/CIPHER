// End-to-end suite for the desktop app (release build): the welcome screen over IPC, opening a
// project, the console inside the window, no IPC for the console, reopening, one instance, and
// no engine left behind. Everything in a scratch profile (APPDATA, CIPHER_HOME, connections).
import { attach } from "./cdp.mjs";
import { WORK, BIN, APP as BUILT_APP } from "./paths.mjs";
import { spawn, execFileSync, execSync } from "node:child_process";
import { rmSync, mkdirSync, writeFileSync, existsSync, readFileSync, cpSync } from "node:fs";

const A = `${WORK}/desktop`;
const S = A;
const APP = process.argv[2] || BUILT_APP;
const PROJ = `${A}/proj`;
const results = [];
const check = (name, ok, detail = "") => { results.push({ area: "desktop app", name, ok: !!ok, detail: String(detail).slice(0, 500) }); console.log(`${ok ? "PASS" : "FAIL"} ${name}${ok ? "" : "  -- " + String(detail).slice(0, 300)}`); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

rmSync(`${A}/appdata-desktop`, { recursive: true, force: true });
mkdirSync(`${A}/appdata-desktop`, { recursive: true });
mkdirSync(A, { recursive: true });
writeFileSync(`${A}/conn-desktop.json`, JSON.stringify({ servers: [] }));
rmSync(PROJ, { recursive: true, force: true });
// A project to open: the demo scaffold, made by the engine and left as soon as it is up.
await new Promise((resolve) => {
  const scaffold = spawn(BIN, ["demo", PROJ, "--no-open", "--port", "4799"], { env: { ...process.env, CIPHER_HOME: `${A}/home-desktop`, CIPHER_CONNECTIONS: `${A}/conn-desktop.json` }, stdio: ["pipe", "pipe", "ignore"] });
  let out = "";
  scaffold.stdout.on("data", (d) => { out += d; if (out.includes("sign in")) { scaffold.kill(); resolve(); } });
  setTimeout(() => { scaffold.kill(); resolve(); }, 30000);
});
const env = { ...process.env, APPDATA: `${A}/appdata-desktop`, CIPHER_HOME: `${A}/home-desktop`, CIPHER_CONNECTIONS: `${A}/conn-desktop.json`,
  WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: "--remote-debugging-port=9350" };
const procs = (pattern) => {
  const out = execSync(`powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { $_.Name -match '${pattern}' } | ForEach-Object { $_.ProcessId.ToString() + ' ' + $_.CommandLine }"`, { encoding: "utf8" });
  return out.split(/\r?\n/).filter(Boolean);
};
const killAll = () => { for (const l of procs("CIPHER Desktop")) { try { process.kill(Number(l.split(" ")[0])); } catch { /* gone */ } } };
killAll();

let app = spawn(APP, [], { env, stdio: "ignore" });
let page;
try {
  page = await attach(9350, (t) => /tauri|localhost/.test(t.url), 40000);
  await sleep(2500);
  const js = (code) => page.eval(code);
  const text = (sel) => js(`return [...document.querySelectorAll(${JSON.stringify(sel)})].map(e => e.textContent).join('\\n')`);

  // ---- the welcome screen --------------------------------------------------------------
  check("the window opens on the welcome screen", (await text("h1")).includes("Where are we working?"), await text("body"));
  check("it shows its version", (await text("#version")).includes("0.4.0"), await text("#version"));
  const options = await js(`return [...document.querySelectorAll('#provider option')].map(o => o.value)`);
  check("the provider list has local, cloud and demo choices", ["demo", "ollama", "lmstudio", "groq", "openai", "custom"].every((v) => options.includes(v)), options);
  await js(`const s = document.getElementById('provider'); s.value = 'groq'; s.dispatchEvent(new Event('change'))`);
  check("a cloud provider without a key cannot open a folder yet", await js(`return document.getElementById('open').disabled && !document.getElementById('key-need').hidden`));
  await js(`const s = document.getElementById('provider'); s.value = 'ollama'; s.dispatchEvent(new Event('change'))`);
  check("Ollama not running is said plainly", /isn't running|not running/i.test(await text("#provider-note")), await text("#provider-note"));
  await js(`const s = document.getElementById('provider'); s.value = 'demo'; s.dispatchEvent(new Event('change'))`);
  check("the demo can open a folder", await js(`return !document.getElementById('open').disabled`));
  await js(`document.querySelector('details.apps').open = true`);
  const presets = await js(`return [...document.querySelectorAll('#app-preset option')].map(o => o.value)`);
  check("connected apps offers the presets", ["blender", "browser", "github"].every((p) => presets.includes(p)), presets);
  await js(`const s = document.getElementById('app-preset'); s.value = 'fetch'; s.dispatchEvent(new Event('change')); document.getElementById('app-add').click()`);
  await sleep(1200);
  check("an app added on the welcome screen is saved", readFileSync(`${A}/conn-desktop.json`, "utf8").includes('"fetch"'));
  check("…and listed", (await text("#app-list")).includes("Web fetch") || (await text("#app-list")).includes("fetch"), await text("#app-list"));
  await js(`[...document.querySelectorAll('#app-list li')].find(l => l.textContent.includes('fetch')).querySelector('.btn').click()`);
  await sleep(1000);
  check("…and removed", !readFileSync(`${A}/conn-desktop.json`, "utf8").includes('"fetch"'));

  // ---- opening a project ---------------------------------------------------------------
  // Started a moment later so this evaluation returns before the page navigates away: an
  // evaluation the navigation interrupts never answers.
  await js(`setTimeout(() => window.__TAURI__.core.invoke('open_project', { path: ${JSON.stringify(PROJ.replace(/\//g, "\\"))}, model: 'demo', base: null, init: false }).catch(e => window.__err = String(e)), 200); return true;`);
  let inConsole = false;
  for (let i = 0; i < 60 && !inConsole; i++) {
    await sleep(500);
    try { inConsole = await js(`return location.host.startsWith('127.0.0.1') && !!document.querySelector('.side-title')`); } catch { /* navigating */ }
  }
  check("opening a project shows the console in the window", inConsole, await js(`return location.href + ' ' + (window.__err || '')`).catch((e) => e.message));
  check("the console runs hosted (?host=app)", await js(`return new URLSearchParams(location.search).get('host') === 'app'`));
  const ipc = await js(`
    if (!window.__TAURI__ || !window.__TAURI__.core) return 'no ipc object';
    const out = [];
    for (const [cmd, args] of [['state', {}], ['connections_state', {}], ['save_key', { provider: 'cerebras', key: 'x' }], ['open_project', { path: 'C:/', model: 'demo', base: null, init: false }]]) {
      try { await window.__TAURI__.core.invoke(cmd, args); out.push(cmd + ': ALLOWED'); } catch (e) { out.push(cmd + ': ' + (/not allowed/.test(String(e)) ? 'refused' : String(e))); }
    }
    return out.join('; ');`);
  check("the console cannot call any of the app's commands (refused by the ACL)", !/ALLOWED/.test(ipc) && /refused|no ipc/.test(ipc), ipc);
  const engines = procs("^cipher\\.exe$").filter((l) => l.includes("--hosted"));
  check("one hidden engine serves it", engines.length === 1, engines);
  await js(`const t = document.getElementById('goal'); t.focus(); t.value = 'What is in config.py?'; t.dispatchEvent(new Event('input')); t.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }))`);
  let replied = false;
  for (let i = 0; i < 40 && !replied; i++) { await sleep(300); replied = await js(`return [...document.querySelectorAll('#thread .ref')].some(r => r.textContent === 'CREDENTIAL_01') && !document.querySelector('#thread .working')`); }
  check("the agent answers inside the app", replied);
  await page.shot(S, "desktop-console");

  // ---- one instance --------------------------------------------------------------------
  const second = spawn(APP, [], { env, stdio: "ignore" });
  const code = await new Promise((r) => { const t = setTimeout(() => r("still running"), 15000); second.on("exit", (c) => { clearTimeout(t); r(c); }); });
  check("opening the app again hands over to the running one and exits", code === 0, code);
  check("…and the first window keeps running", procs("CIPHER Desktop").length >= 1);
  page.close();

  // ---- closing leaves nothing behind, and the next start reopens the project --------------
  killAll();
  await sleep(3000);
  const orphans = procs("^cipher\\.exe$").filter((l) => l.includes("--hosted"));
  check("closing the app stops its engine (no orphan)", orphans.length === 0, orphans);
  const prefs = JSON.parse(readFileSync(`${A}/appdata-desktop/CIPHER/desktop.json`, "utf8"));
  const norm = (p) => String(p || "").replace(/\\/g, "/").replace(/^\/\/\?\//, "").replace(/\/+/g, "/").toLowerCase();
  const same = (a, b) => norm(a) === norm(b);
  check("the project is remembered in recent projects", same(prefs.last, PROJ) && (prefs.recent || []).some((r) => same(r.path, PROJ)), JSON.stringify(prefs).slice(0, 300));
  app = spawn(APP, [], { env, stdio: "ignore" });
  page = await attach(9350, () => true, 40000);
  let reopened = false;
  for (let i = 0; i < 60 && !reopened; i++) {
    await sleep(500);
    try { reopened = await page.eval(`return location.host.startsWith('127.0.0.1') && !!document.querySelector('.side-title')`); } catch { /* navigating */ }
  }
  check("starting again reopens the last project", reopened);
} catch (e) {
  check("desktop audit crashed", false, e.stack || e.message);
} finally {
  try { page && page.close(); } catch { /* gone */ }
  killAll();
  await sleep(1500);
  writeFileSync(`${A}/results.json`, JSON.stringify(results, null, 1));
  console.log(`\n${results.filter((r) => r.ok).length}/${results.length} passed`);
}
