// A minimal Chrome DevTools Protocol driver for headless Edge: open a page, run JS, press
// keys, take full-resolution screenshots. Node 22+ (global WebSocket and fetch).
import { spawn } from "node:child_process";
import { writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";

const EDGE = process.env.EDGE || "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function launch({ port = 9333, profile, width = 1440, height = 900 } = {}) {
  mkdirSync(profile, { recursive: true });
  const proc = spawn(EDGE, ["--headless=new", "--disable-gpu", "--hide-scrollbars", `--remote-debugging-port=${port}`,
    `--user-data-dir=${profile}`, "--no-first-run", "--no-default-browser-check", `--window-size=${width},${height}`, "about:blank"],
    { stdio: "ignore", detached: false });
  return connect(port, proc, { width, height });
}

/** Attach to a page already being debugged on `port` (an app's WebView2, say). */
export async function attach(port, match = () => true, ms = 30000) {
  return connect(port, null, null, match, ms);
}

async function connect(port, proc, size, match = () => true, ms = 20000) {
  let target;
  for (let i = 0; i < ms / 200 && !target; i++) {
    await sleep(200);
    try { target = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find((t) => t.type === "page" && match(t)); } catch { /* not up yet */ }
  }
  if (!target) throw new Error("no debuggable page on port " + port);
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  let id = 0;
  const waiting = new Map();
  const events = [];
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    if (msg.id && waiting.has(msg.id)) { const { res, rej } = waiting.get(msg.id); waiting.delete(msg.id); msg.error ? rej(new Error(JSON.stringify(msg.error))) : res(msg.result); }
    else if (msg.method) events.push(msg);
  };
  const send = (method, params = {}) => new Promise((res, rej) => { const n = ++id; waiting.set(n, { res, rej }); ws.send(JSON.stringify({ id: n, method, params })); });
  await send("Page.enable");
  await send("Runtime.enable");
  const page = {
    send, events, sleep,
    async size(w, h, mobile = false) {
      await send("Emulation.setDeviceMetricsOverride", { width: w, height: h, deviceScaleFactor: 1, mobile });
    },
    async go(url, wait = 1500) { await send("Page.navigate", { url }); await sleep(wait); },
    async eval(expression) {
      const r = await send("Runtime.evaluate", { expression: `(async () => { ${expression} })()`, awaitPromise: true, returnByValue: true });
      if (r.exceptionDetails) throw new Error("page error: " + (r.exceptionDetails.exception?.description || r.exceptionDetails.text));
      return r.result.value;
    },
    async key(key, { shift = false, ctrl = false, code, text } = {}) {
      const modifiers = (shift ? 8 : 0) | (ctrl ? 2 : 0);
      const vk = { Tab: 9, Enter: 13, Escape: 27, ArrowDown: 40, ArrowUp: 38 }[key] ?? (key.length === 1 ? key.toUpperCase().charCodeAt(0) : 0);
      const base = { key, code: code || (key.length === 1 ? (/\d/.test(key) ? `Digit${key}` : `Key${key.toUpperCase()}`) : key), modifiers, windowsVirtualKeyCode: vk };
      await send("Input.dispatchKeyEvent", { type: "keyDown", ...base, ...(text != null ? { text } : {}) });
      await send("Input.dispatchKeyEvent", { type: "keyUp", ...base });
      await sleep(150);
    },
    async type(text) { await send("Input.insertText", { text }); await sleep(150); },
    async shot(dir, name) {
      const r = await send("Page.captureScreenshot", { format: "png" });
      const file = join(dir, name + ".png");
      writeFileSync(file, Buffer.from(r.data, "base64"));
      return file;
    },
    target,
    async close() { if (proc) { try { await send("Browser.close"); } catch { /* gone */ } } ws.close(); try { proc && proc.kill(); } catch { /* gone */ } },
  };
  if (size) await page.size(size.width, size.height);
  return page;
}
