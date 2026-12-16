// Windows-native attachment checks, in the packaged desktop app (not a browser):
//
//  * a real screenshot-style image placed on the Windows clipboard, pasted with Ctrl+V;
//  * files copied in Explorer (a CF_HDROP file list on the clipboard), pasted with Ctrl+V;
//  * a native drag of files from disk into the window.
//
// The clipboard is set with .NET's System.Windows.Forms.Clipboard, exactly as a screenshot tool or
// Explorer would set it, and the keystroke is a real key event carrying Chromium's "paste"
// command, which reads the OS clipboard. The owner's clipboard is saved first and put back after.
//
// Usage: node e2e/desktop_clipboard.mjs   (Windows, after scripts/package.ps1)
import { spawn, execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync, rmSync, existsSync } from "node:fs";
import { attach } from "./cdp.mjs";
import { WORK, APP as BUILT_APP } from "./paths.mjs";

const APP = process.argv[2] || BUILT_APP;
const A = `${WORK}/clipboard`;
const PROJ = `${A}/proj`;
const results = [];
const check = (name, ok, detail = "") => { results.push({ area: "desktop clipboard", name, ok: !!ok }); console.log(`${ok ? "PASS" : "FAIL"} ${name}${ok ? "" : "  -- " + String(detail).slice(0, 300)}`); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ps = (script) => execFileSync("powershell", ["-NoProfile", "-STA", "-Command", script], { encoding: "utf8" }).trim();

rmSync(A, { recursive: true, force: true });
mkdirSync(PROJ, { recursive: true });
writeFileSync(`${PROJ}/README.md`, "# Clipboard test project\n");
writeFileSync(`${A}/copied-notes.txt`, "Copied in Explorer.\nAPI_KEY=sk-live-9c1d2e3f4a5b6c7d8e9f\n");

// The owner's clipboard: kept, and restored at the end, whatever happens.
const SAVE = `${A}/saved-clipboard`;
ps(`Add-Type -AssemblyName System.Windows.Forms; $d = [System.Windows.Forms.Clipboard]::GetDataObject();
  if ($d -and $d.ContainsText()) { [IO.File]::WriteAllText('${SAVE}.txt', [System.Windows.Forms.Clipboard]::GetText()) }
  elseif ($d -and $d.ContainsImage()) { [System.Windows.Forms.Clipboard]::GetImage().Save('${SAVE}.png') }`);
const restore = () => {
  try {
    if (existsSync(`${SAVE}.txt`)) ps(`Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Clipboard]::SetText([IO.File]::ReadAllText('${SAVE}.txt'))`);
    else if (existsSync(`${SAVE}.png`)) ps(`Add-Type -AssemblyName System.Windows.Forms,System.Drawing; [System.Windows.Forms.Clipboard]::SetImage([System.Drawing.Image]::FromFile('${SAVE}.png'))`);
    else ps(`Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Clipboard]::Clear()`);
  } catch (e) { console.log("could not restore the clipboard: " + e.message); }
};

const env = { ...process.env, CIPHER_NO_CREDENTIAL_STORE: "1", CIPHER_NO_UPDATE_CHECK: "1", APPDATA: `${A}/appdata`, CIPHER_HOME: `${A}/home`, CIPHER_CONNECTIONS: `${A}/conn.json`,
  WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: "--remote-debugging-port=9352" };
const app = spawn(APP, [], { env, stdio: "ignore" });
try {
  let page = await attach(9352, (t) => /tauri|localhost/.test(t.url), 40000);
  await sleep(2500);
  await page.eval(`setTimeout(() => window.__TAURI__.core.invoke('open_project', { path: ${JSON.stringify(PROJ.replace(/\//g, "\\"))}, model: 'demo', base: null, init: false }).catch(e => window.__err = String(e)), 200); return true;`);
  let inConsole = false;
  for (let i = 0; i < 60 && !inConsole; i++) {
    await sleep(500);
    try { inConsole = await page.eval(`return location.host.startsWith('127.0.0.1') && !!document.getElementById('goal')`); } catch { /* navigating */ }
  }
  check("the project opens in the console inside the app", inConsole);
  // The window may be in the background (or the screen locked); paste needs a focused page.
  await page.send("Emulation.setFocusEmulationEnabled", { enabled: true });
  const js = (code) => page.eval(code);
  const count = (sel) => js(`return document.querySelectorAll(${JSON.stringify(sel)}).length`);
  const ctrlV = async () => {
    await js(`document.getElementById('goal').focus()`);
    const base = { key: "v", code: "KeyV", modifiers: 2, windowsVirtualKeyCode: 86 };
    await page.send("Input.dispatchKeyEvent", { type: "rawKeyDown", ...base, commands: ["paste"] });
    await page.send("Input.dispatchKeyEvent", { type: "keyUp", ...base });
    await sleep(1200);
  };

  // 1. A screenshot on the Windows clipboard (a bitmap, as Win+Shift+S or PrintScreen puts it).
  ps(`Add-Type -AssemblyName System.Windows.Forms,System.Drawing;
    $b = New-Object System.Drawing.Bitmap 640, 360; $g = [System.Drawing.Graphics]::FromImage($b);
    $g.Clear([System.Drawing.Color]::FromArgb(30, 30, 46)); $f = New-Object System.Drawing.Font 'Segoe UI', 28;
    $g.DrawString('CIPHER clipboard test', $f, [System.Drawing.Brushes]::White, 40, 150); $g.Dispose();
    [System.Windows.Forms.Clipboard]::SetImage($b)`);
  await ctrlV();
  check("Ctrl+V with a screenshot on the Windows clipboard attaches a picture", (await count(".tray .att-img")) === 1, await js(`return document.querySelector('.composer').textContent`));
  const size = await js(`const i = document.querySelector('.tray .att-img img'); return i ? i.naturalWidth + 'x' + i.naturalHeight : ''`);
  check("…at its real size (640×360)", size === "640x360", size);

  // 2. Files copied in Explorer: a file list on the clipboard.
  const png = `${A}/diagram.png`;
  ps(`Add-Type -AssemblyName System.Drawing; $b = New-Object System.Drawing.Bitmap 200, 120; $b.Save('${png.replace(/\//g, "\\")}', [System.Drawing.Imaging.ImageFormat]::Png)`);
  ps(`Add-Type -AssemblyName System.Windows.Forms; $l = New-Object System.Collections.Specialized.StringCollection;
    [void]$l.Add('${`${A}/copied-notes.txt`.replace(/\//g, "\\")}'); [void]$l.Add('${png.replace(/\//g, "\\")}');
    [System.Windows.Forms.Clipboard]::SetFileDropList($l)`);
  await ctrlV();
  const names = await js(`return [...document.querySelectorAll('.tray .att')].map(a => a.title).join(' | ')`);
  check("Ctrl+V after copying files in Explorer attaches them (a text file and a picture)", names.includes("copied-notes.txt") && names.includes("diagram.png"), names);

  // 3. Plain text still pastes as text.
  ps(`Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Clipboard]::SetText('plain words')`);
  const before = await count(".tray .att");
  await ctrlV();
  check("Ctrl+V with text pastes text, not an attachment", (await js(`return document.getElementById('goal').value`)).includes("plain words") && (await count(".tray .att")) === before);

  // 4. A native drag of a file from disk (the browser's own drag pipeline, files by path).
  await js(`document.getElementById('goal').value = ''`);
  const box = await js(`const r = document.querySelector('.composer').getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]`);
  const data = { items: [], files: [`${PROJ}/README.md`.replace(/\//g, "\\")], dragOperationsMask: 1 };
  for (const type of ["dragEnter", "dragOver", "drop"]) await page.send("Input.dispatchDragEvent", { type, x: box[0], y: box[1], data });
  await sleep(1000);
  check("dragging a file from disk onto the composer attaches it", (await js(`return [...document.querySelectorAll('.tray .att')].map(a => a.title).join(' ')`)).includes("README.md"));

  // 5. Send it all: the secret in the pasted file reaches the model as a reference.
  await js(`document.getElementById('goal').focus()`);
  await page.send("Input.insertText", { text: "What is in these?" });
  await page.send("Input.dispatchKeyEvent", { type: "rawKeyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
  await page.send("Input.dispatchKeyEvent", { type: "char", key: "Enter", text: "\r" });
  await page.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
  const asked = await (async () => { for (let i = 0; i < 20; i++) { if (await js(`return !!document.querySelector('.modal h2')`)) return true; await sleep(200); } return false; })();
  check("pictures for a cloud model need the owner's yes", asked);
  await js(`[...document.querySelectorAll('.modal .btn')].find(b => b.textContent.includes('Send pictures')).click()`);
  let shown = false;
  for (let i = 0; i < 40 && !shown; i++) { await sleep(500); shown = await js(`return document.querySelectorAll('#thread .u-msg .u-img').length >= 2 && !document.querySelector('#thread .working')`); }
  check("the message is sent with both pictures and the files", shown, await js(`return document.getElementById('thread').textContent.slice(0, 300)`));
  check("the key in the pasted file never appears on the page", !(await js(`return document.body.textContent`)).includes("sk-live-9c1d2e3f4a5b6c7d8e9f"));
  await page.shot(A, "desktop-attachments");
} catch (e) {
  check("the run finished without an error", false, e.message);
} finally {
  app.kill();
  restore();
}
console.log(`\n${results.filter((r) => r.ok).length}/${results.length} passed`);
process.exitCode = results.every((r) => r.ok) ? 0 : 1;
