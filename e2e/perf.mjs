// Desktop performance, measured on the packaged app in a scratch profile:
//   * cold start: process launch → the Home page has rendered (window and WebView2 up);
//   * open a project: the Home page asks → the console inside the window is ready;
//   * memory: working set of the app, its WebView2 processes and the engine, at rest;
//   * idle CPU: CPU time all of them use over 10 s of doing nothing.
// Usage: node e2e/perf.mjs  (after scripts/package.ps1). Prints a table; writes perf.json.
import { spawn, execSync } from "node:child_process";
import { writeFileSync, mkdirSync } from "node:fs";
import { attach } from "./cdp.mjs";
import { WORK, APP as BUILT_APP, BIN } from "./paths.mjs";

const APP = process.argv[2] || BUILT_APP;
const A = `${WORK}/perf`;
mkdirSync(A, { recursive: true });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ps = (cmd) => execSync(`powershell -NoProfile -Command "${cmd}"`, { encoding: "utf8" }).trim();
const tree = (rootPid) => JSON.parse(ps(`$all = Get-CimInstance Win32_Process; $ids = @(${rootPid}); $more = $true; while ($more) { $more = $false; foreach ($p in $all) { if ($ids -contains $p.ParentProcessId -and -not ($ids -contains $p.ProcessId)) { $ids += $p.ProcessId; $more = $true } } }; $out = foreach ($id in $ids) { $q = Get-Process -Id $id -ErrorAction SilentlyContinue; if ($q) { [pscustomobject]@{ name = $q.ProcessName; ws = $q.WorkingSet64; cpu = $q.TotalProcessorTime.TotalMilliseconds } } }; @($out) | ConvertTo-Json -Compress`) || "[]");

// A demo project to open.
const proj = `${A}/proj`;
const scaffold = spawn(BIN, ["demo", proj, "--no-open", "--port", "4795"], { env: { ...process.env, CIPHER_HOME: `${A}/home` }, stdio: ["pipe", "pipe", "ignore"] });
await new Promise((ok) => { scaffold.stdout.on("data", (d) => { if (String(d).includes("sign in")) ok(); }); setTimeout(ok, 30000); });
scaffold.kill();

const env = { ...process.env, CIPHER_NO_CREDENTIAL_STORE: "1", CIPHER_NO_UPDATE_CHECK: "1", APPDATA: `${A}/appdata`, CIPHER_HOME: `${A}/home`, CIPHER_CONNECTIONS: `${A}/conn.json`,
  WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: "--remote-debugging-port=9356" };
const results = {};
const t0 = Date.now();
const app = spawn(APP, [], { env, stdio: "ignore" });
try {
  const page = await attach(9356, (t) => /tauri|localhost/.test(t.url), 40000);
  for (let i = 0; i < 200; i++) { if (await page.eval(`return !!document.querySelector('.view:not([hidden]) h1')`).catch(() => false)) break; await sleep(50); }
  results.cold_start_ms = Date.now() - t0;
  const t1 = Date.now();
  await page.eval(`setTimeout(() => window.__TAURI__.core.invoke('open_project', { path: ${JSON.stringify(proj.replace(/\//g, "\\"))}, model: 'demo', base: null, init: false }), 0); return true;`);
  let ready = false;
  for (let i = 0; i < 400 && !ready; i++) { await sleep(50); try { ready = await page.eval(`return location.host.startsWith('127.0.0.1') && !!document.getElementById('goal')`); } catch { /* navigating */ } }
  results.open_project_ms = Date.now() - t1;
  await sleep(5000);
  const before = tree(app.pid);
  await sleep(10000);
  const after = tree(app.pid);
  const sum = (list, k) => list.reduce((n, p) => n + p[k], 0);
  results.processes = after.length;
  results.memory_mb = Math.round(sum(after, "ws") / 1048576);
  results.memory_by_process_mb = Object.fromEntries(Object.entries(after.reduce((m, p) => ((m[p.name] = (m[p.name] || 0) + p.ws), m), {})).map(([k, v]) => [k, Math.round(v / 1048576)]));
  results.idle_cpu_percent_of_one_core = Math.round(((sum(after, "cpu") - sum(before, "cpu")) / 10000) * 1000) / 10;
  console.table(results);
  writeFileSync(`${A}/perf.json`, JSON.stringify(results, null, 2));
} finally {
  try { execSync(`taskkill /F /T /PID ${app.pid}`, { stdio: "ignore" }); } catch { /* gone */ }
}
