// End-to-end suite for the web console: every feature driven in headless Edge against a real
// engine on a fresh demo project, each checked against what actually happened on disk.
import { launch } from "./cdp.mjs";
import { WORK, BIN, FIXTURE } from "./paths.mjs";
import { spawn, execFileSync } from "node:child_process";
import { readFileSync, writeFileSync, rmSync, existsSync, mkdirSync } from "node:fs";
import http from "node:http";
import { join } from "node:path";

const A = `${WORK}/console`;
const S = A;
const PROJ = `${A}/proj`;
const CONN = `${A}/conn.json`;
const env = { ...process.env, CIPHER_HOME: `${A}/home`, CIPHER_CONNECTIONS: CONN, NO_COLOR: "1" };
const results = [];
const check = (name, ok, detail = "") => { results.push({ area: "console", name, ok: !!ok, detail: String(detail).slice(0, 500) }); console.log(`${ok ? "PASS" : "FAIL"} ${name}${ok ? "" : "  -- " + String(detail).slice(0, 300)}`); };

rmSync(PROJ, { recursive: true, force: true });
rmSync(`${A}/home`, { recursive: true, force: true });
mkdirSync(A, { recursive: true });
writeFileSync(CONN, JSON.stringify({ servers: [{ name: "notes", command: "python", args: [FIXTURE], confirm: true, timeout_secs: 60, enabled: true }] }));

// A fake local model server (OpenAI format), for switching models from the console.
const fakeRequests = [];
let fakeStep = 0;
const fake = http.createServer((req, res) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    // A model listing (GET /models) is answered as a server would, and never advances the script.
    if (req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ data: [{ id: "fake" }] }));
    }
    if (req.method === "POST") fakeRequests.push(body);
    const msg = fakeStep++ % 2 === 0
      ? { role: "assistant", content: "", tool_calls: [{ id: "c1", type: "function", function: { name: "read_file", arguments: JSON.stringify({ path: "config.py" }) } }] }
      : { role: "assistant", content: "The fake local model read it." };
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ choices: [{ index: 0, message: msg, finish_reason: msg.tool_calls ? "tool_calls" : "stop" }] }));
  });
});
await new Promise((r) => fake.listen(0, "127.0.0.1", r));
const fakeBase = `http://127.0.0.1:${fake.address().port}/v1`;

// The engine: `cipher demo` on a fresh folder, as a new user would start it.
const engine = spawn(BIN, ["demo", PROJ, "--no-open", "--port", String(4810 + Math.floor(Math.random() * 80))], { env, stdio: ["pipe", "pipe", "pipe"] });
let log = "";
engine.stdout.on("data", (d) => (log += d));
engine.stderr.on("data", (d) => (log += d));
const links = () => [...log.matchAll(/http:\/\/127\.0\.0\.1:\d+\/#code=[0-9a-f]+/g)].map((m) => m[0]);
const freshLink = async () => { const n = links().length; engine.stdin.write("\n"); for (let i = 0; i < 50 && links().length === n; i++) await new Promise((r) => setTimeout(r, 100)); return links().pop(); };
for (let i = 0; i < 100 && !links().length; i++) await new Promise((r) => setTimeout(r, 200));
const first = links()[0];
const base = first.split("/#")[0];
const config = () => readFileSync(`${PROJ}/config.py`, "utf8");
const key = /API_KEY = "([^"]+)"/.exec(config())[1];
check("cipher demo makes the sample project a git repository", existsSync(`${PROJ}/.git`), log.slice(0, 300));

rmSync(`${S}/cdpprof-audit`, { recursive: true, force: true });
const p = await launch({ profile: `${S}/cdpprof-audit`, port: 9344 });
rmSync(`${S}/cdpprof-audit2`, { recursive: true, force: true });
const js = (code) => p.eval(code);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const waitFor = async (cond, ms = 15000) => { const end = Date.now() + ms; while (Date.now() < end) { try { if (await js(`return !!(${cond})`)) return true; } catch { /* navigating */ } await sleep(200); } return false; };
const idle = () => waitFor(`document.querySelector('#thread') && !document.querySelector('#thread .working, #thread .ask-card')`);
const asking = () => waitFor(`document.querySelector('#thread .ask-card')`);
const send = async (text) => { await js(`document.getElementById('goal').focus()`); await p.type(text); await p.key("Enter"); await sleep(500); };
const click = (sel, text) => js(`const el = [...document.querySelectorAll(${JSON.stringify(sel)})].find(e => ${text ? `e.textContent.includes(${JSON.stringify(text)})` : "true"}); if (!el) return false; el.click(); return true;`);
const text = (sel) => js(`return [...document.querySelectorAll(${JSON.stringify(sel)})].map(e => e.textContent).join('\\n')`);
const toasts = () => text("#toasts .toast");

try {
  // ---- signing in ----------------------------------------------------------------------
  await p.go(base + "/", 1500);
  // The first load is the engine's coldest: wait for the page rather than a fixed time.
  check("without a sign-in link the console asks for one", await waitFor(`document.getElementById('main') && document.getElementById('main').textContent.includes('Sign in to CIPHER')`, 10000), await text("#main"));
  await p.go(base + "/#code=" + "0".repeat(32), 1500);
  check("a wrong code is refused with a message", /not accepted|invalid|expired|unknown/i.test(await text("#main")), await text("#main"));
  await p.go(first + "&theme=light", 2500);
  check("the sign-in link opens the workspace", (await js(`return document.querySelector(".side-top .brand-wordmark") ? "yes" : "no"`)) === "yes" && (await text(".start h2")).includes("What are we working on"));
  await p.go(first + "&theme=light", 2500);
  check("opening the same (spent) link again keeps this tab signed in", (await js(`return document.querySelector(".side-top .brand-wordmark") ? "yes" : "no"`)) === "yes", await text("#main"));

  // ---- the composer --------------------------------------------------------------------
  await js(`document.getElementById('goal').focus()`);
  await p.type("/pla");
  await sleep(300);
  await p.key("Enter");
  await sleep(300);
  check("/plan switches to plan mode", (await text(".composer .c-foot")).includes("Plan mode"));
  await js(`document.getElementById('goal').focus()`);
  await p.type("/ask");
  await sleep(300);
  await p.key("Enter");
  check("/ask switches back", (await text(".composer .c-foot")).includes("Ask first"));
  await js(`document.getElementById('goal').focus()`);
  await p.type("Explain @conf");
  await sleep(700);
  await p.key("Enter");
  check("@ mention completes a file path", (await js(`return document.getElementById('goal').value`)).includes("config.py"));
  await js(`const t = document.getElementById('goal'); t.value=''; t.dispatchEvent(new Event('input'))`);

  // ---- a conversation ------------------------------------------------------------------
  await send("What is in config.py?");
  await idle();
  check("a reply shows protected values as reference chips", (await text("#thread .ref")).includes("CREDENTIAL_01"));
  check("the session appears in the sidebar under its first message", (await text("#sessions .session .t")).includes("What is in config.py?"));
  check("no raw secret anywhere on the page", !(await text("body")).includes(key));

  await send("Set TIMEOUT to 30 in config.py");
  check("a write waits for approval", await asking());
  await p.key("3", { text: "3" });
  await idle();
  check("3 denies: the step is refused and the file is unchanged", (await text("#thread .step.refused")).includes("Write") && config().includes("TIMEOUT = 3\n"));
  await send("Set TIMEOUT to 30 in config.py");
  await asking();
  await p.key("2", { text: "2" });
  await idle();
  check("2 allows it", config().includes("TIMEOUT = 30") && config().includes(key));
  await send("Set RETRIES to 4 in config.py");
  await sleep(1500);
  await idle();
  check("…and does not ask again for that tool in this session", config().includes("RETRIES = 4"), await text("#thread .ask-card"));

  // ---- Esc on a waiting approval, in a new session --------------------------------------
  await click(".new-session");
  await sleep(500);
  await send("Set TIMEOUT to 32 in config.py");
  await asking();
  await js(`document.getElementById('goal').focus()`);
  await p.key("Escape");
  await idle();
  check("Esc while an approval waits stops the turn, and nothing is written", !config().includes("TIMEOUT = 32") && /Stopp/.test(await toasts()), await toasts());

  // ---- the side panel ------------------------------------------------------------------
  await click(".head .toggle", "Changes");
  await waitFor(`document.querySelector('#panel .diff-file')`);
  await click("#panel .diff-file .file-row");
  await sleep(500);
  const diff = await text("#panel .diff");
  check("Changes shows the git diff of the edit", diff.includes("TIMEOUT = 30") && diff.includes("RETRIES = 4"), diff);
  check("…with secrets masked, never the value", (await js(`return document.querySelectorAll('#panel .diff .lock').length`)) >= 1 && !(await text("#panel")).includes(key));
  await click("#panel .tab", "Files");
  await waitFor(`[...document.querySelectorAll('#panel .file-row')].some(b => b.textContent.trim() === 'notes')`);
  await js(`[...document.querySelectorAll('#panel .file-row')].find(b => b.textContent.trim() === 'notes').click()`);
  await sleep(600);
  check("Files expands a folder", (await text("#panel .tree")).includes("meeting.md"));
  await js(`[...document.querySelectorAll('#panel .file-row')].find(b => b.textContent.trim() === '.env').click()`);
  await sleep(300);
  check(".env is locked: never read, not even by this view", /never read/.test(await toasts()) && (await js(`return [...document.querySelectorAll('#panel .file-row.denied')].some(b => b.textContent.includes('.env'))`)));
  await js(`[...document.querySelectorAll('#panel .file-row')].find(b => b.textContent.trim() === 'config.py').click()`);
  await waitFor(`document.querySelector('#panel pre.lines')`);
  check("a file opens with its secrets masked", (await js(`return document.querySelectorAll('#panel pre.lines .lock').length`)) === 2 && !(await text("#panel")).includes(key));
  await click("#panel .btn", "Mention");
  check("Mention puts the file in the message box", (await js(`return document.getElementById('goal').value`)).includes("@config.py"));
  await js(`const t = document.getElementById('goal'); t.value=''; t.dispatchEvent(new Event('input'))`);

  // Values: reveal and revoke, in the first session (it read the file).
  await click("#sessions .session", "What is in config.py?");
  await idle();
  await click("#panel .tab", "Values");
  await waitFor(`document.querySelector('#panel .stats')`);
  await click("#panel .file-row", "CREDENTIAL_01");
  await sleep(500);
  await click("#panel .btn", "Reveal");
  await waitFor(`document.querySelector('#panel .secret')`);
  check("Reveal shows the owner the real value", (await text("#panel .secret")) === key, await text("#panel .secret"));
  await click("#panel .tab", "Audit");
  await waitFor(`document.querySelector('#panel .timeline')`);
  check("…and the reveal is recorded in the audit trail", /resolved CREDENTIAL_01 for (the )?(user|owner)/i.test(await text("#panel .timeline")), (await text("#panel .timeline")).slice(-600));
  await click("#panel .tab", "Values");
  await waitFor(`document.querySelector('#panel .stats')`);
  await click("#panel .file-row", "CREDENTIAL_02");
  await sleep(400);
  await click("#panel .btn.danger", "Revoke");
  await sleep(300);
  await click("#modal .btn.danger", "Revoke for good");
  await sleep(1000);
  check("Revoke withdraws every right over a value", (await text("#panel")).includes("Revoked"), await text("#panel"));

  // ---- crew, queue, plan ---------------------------------------------------------------
  await click(".new-session");
  await sleep(400);
  await js(`document.querySelector('.composer .c-foot .cbtn[title^="Crew"]').click()`);
  await send("Set TIMEOUT to 33 in config.py");
  for (let i = 0; i < 8; i++) {
    await waitFor(`document.querySelector('#thread .ask-card') || (document.querySelector('#thread') && !document.querySelector('#thread .working'))`, 20000);
    if (!(await js(`return !!document.querySelector('#thread .ask-card')`))) break;
    await p.key("1", { text: "1" });
    await sleep(800);
  }
  await idle();
  check("Crew: a planner delegates to a worker", (await text("#thread .step-row b")).includes("Delegate"), await text("#thread"));
  await js(`document.querySelector('.composer .c-foot .cbtn[title^="Crew"]').click()`);
  await js(`document.getElementById('goal').focus()`);
  await p.key("Tab", { shift: true });
  await p.key("Tab", { shift: true });
  await send("Set RETRIES to 6 in config.py");
  await idle();
  check("plan mode: a read, no write, and the go-ahead choices", !config().includes("RETRIES = 6") && (await waitFor(`document.querySelector('.plan-next')`, 3000)));
  await click(".plan-next .btn", "Keep planning");
  await sleep(300);
  check("Keep planning dismisses the choices", !(await js(`return !!document.querySelector('.plan-next')`)));
  await js(`document.getElementById('goal').focus()`);
  await p.key("Tab", { shift: true });
  check("Shift+Tab cycles back to ask first", (await text(".composer .c-foot")).includes("Ask first"));

  // ---- attachments: a pasted screenshot, a dropped file -----------------------------------
  await js(`
    const c = document.createElement('canvas'); c.width = 64; c.height = 40;
    const g = c.getContext('2d'); g.fillStyle = '#c33'; g.fillRect(0, 0, 64, 40);
    const blob = await new Promise((r) => c.toBlob(r, 'image/png'));
    const dt = new DataTransfer(); dt.items.add(new File([blob], 'image.png', { type: 'image/png' }));
    document.getElementById('goal').dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true }));`);
  check("a pasted screenshot appears in the tray", await waitFor(`document.querySelectorAll('.tray .att-img').length === 1`), await text(".composer"));
  check("…named as a screenshot", (await js(`return document.querySelector('.tray .att-img').title`)).startsWith("screenshot-"));
  const drop = (name, body, type) => js(`
    const dt = new DataTransfer(); dt.items.add(new File([${JSON.stringify(body)}], ${JSON.stringify(name)}, { type: ${JSON.stringify(type)} }));
    document.querySelector('.composer').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));`);
  await drop("notes.md", "# Notes\nDeploy on Friday.\n", "text/markdown");
  check("a dropped text file appears in the tray", await waitFor(`[...document.querySelectorAll('.tray .att-file')].some(e => e.textContent.includes('notes.md'))`));
  await drop("report.pdf", "%PDF-1.7", "application/pdf");
  await sleep(300);
  check("a PDF is refused with a reason, not silently dropped", (await toasts()).includes("PDF") && (await js(`return document.querySelectorAll('.tray .att').length`)) === 2);
  await drop("extra.txt", "remove me", "text/plain");
  await waitFor(`document.querySelectorAll('.tray .att').length === 3`);
  await js(`[...document.querySelectorAll('.tray .att-file')].find(e => e.textContent.includes('extra.txt')).querySelector('.att-x').click()`);
  check("× removes an attachment", (await js(`return document.querySelectorAll('.tray .att').length`)) === 2);
  await js(`document.getElementById('goal').focus()`);
  await p.type("What is in this screenshot?");
  await p.key("Enter");
  check("before a picture goes to a cloud model, CIPHER asks", await waitFor(`document.querySelector('.modal h2') && document.querySelector('.modal h2').textContent.includes('Send pictures')`, 4000));
  await click(".modal .btn", "Cancel");
  await sleep(300);
  check("Cancel sends nothing and keeps the message and attachments", (await js(`return document.querySelectorAll('.tray .att').length`)) === 2 && (await js(`return document.getElementById('goal').value`)) === "What is in this screenshot?");
  await js(`document.getElementById('goal').focus()`);
  await p.key("Enter");
  await waitFor(`document.querySelector('.modal h2')`, 4000);
  await click(".modal .btn", "Send pictures");
  await idle();
  check("the sent message shows the picture and the file", await waitFor(`document.querySelector('#thread .u-msg .u-img img') && [...document.querySelectorAll('#thread .u-msg .u-file')].some(e => e.textContent.includes('notes.md'))`, 8000), await text("#thread"));
  check("the tray is empty after sending", (await js(`return document.querySelectorAll('.tray .att').length`)) === 0);
  await drop("again.png", "x", "image/png");
  await sleep(200);
  await js(`document.querySelectorAll('.tray .att').forEach(a => a.querySelector('.att-x').click())`);

  // ---- sessions: search, close, resume --------------------------------------------------
  const before = await js(`return document.querySelectorAll('#sessions .session').length`);
  await js(`const i = document.querySelector('.side-search input'); i.value = 'What is in'; i.dispatchEvent(new Event('input'))`);
  check("searching filters the sessions", (await js(`return document.querySelectorAll('#sessions .session').length`)) < before);
  await js(`const i = document.querySelector('.side-search input'); i.value = ''; i.dispatchEvent(new Event('input'))`);
  const victim = await js(`return [...document.querySelectorAll('#sessions .session')].pop().getAttribute('title')`);
  await js(`[...document.querySelectorAll('#sessions .session')].pop().querySelector('.close').click()`);
  await sleep(800);
  check("closing a session removes it from the list", (await js(`return document.querySelectorAll('#sessions .session').length`)) === before - 1, victim);
  await click(".side-label .icon-btn");
  await waitFor(`!document.getElementById('modal').hidden && document.querySelector('#modal table')`);
  check("saved sessions are listed by their first message", (await text("#modal tbody")).includes("What is in config.py?"), (await text("#modal tbody")).slice(0, 300));
  const resumable = await js(`return [...document.querySelectorAll('#modal .btn')].filter(b => b.textContent === 'Resume').length`);
  await click("#modal .btn", "Resume");
  await sleep(1500);
  check("Resume brings a saved session back", resumable > 0 && (await js(`return document.querySelectorAll('#thread .u-msg').length`)) > 0, `${resumable} resumable`);

  // ---- History: every saved session, searchable and filed ------------------------------
  await js(`location.hash = '#/history'`);
  check("History lists saved sessions by their first message", await waitFor(`[...document.querySelectorAll('.hist-row .hist-title')].some(e => e.textContent.includes('What is in config.py?'))`, 8000), await text("#main"));
  check("…grouped by when they were used", (await text(".hist-group")).includes("Today"));
  check("…and marked as Lab work", (await text(".hist-row .hist-kind")).includes("Lab"));
  await js(`const i = document.querySelector('.hist-bar input'); i.value = 'RETRIES'; i.dispatchEvent(new Event('input'))`);
  check("search finds a session by what was said in it", await waitFor(`document.querySelector('.hist-row .hist-match') && document.querySelector('.hist-row .hist-match').textContent.includes('RETRIES')`, 5000), await text("#main"));
  check("…and leaves out sessions that do not mention it", (await js(`return document.querySelectorAll('.hist-row').length`)) >= 1 && !(await text(".hist-title")).includes("What is in this screenshot"));
  await js(`const i = document.querySelector('.hist-bar input'); i.value = 'sk-live'; i.dispatchEvent(new Event('input'))`);
  await sleep(900);
  check("a secret's real value finds nothing: History only holds references", (await js(`return document.querySelectorAll('.hist-row').length`)) === 0);
  await js(`const i = document.querySelector('.hist-bar input'); i.value = ''; i.dispatchEvent(new Event('input'))`);
  await sleep(900);
  const row = (t) => `[...document.querySelectorAll('.hist-row')].find(r => r.textContent.includes(${JSON.stringify(t)}))`;
  await js(`${row("What is in config.py?")}.querySelector('[title="Rename"]').click()`);
  await waitFor(`document.querySelector('.modal input')`);
  await js(`document.querySelector('.modal input').value = 'Config review'`);
  await click(".modal .btn", "Save");
  check("rename gives a session a name", await waitFor(`${row("Config review")}`, 5000));
  await js(`${row("Config review")}.querySelector('[title="Pin"]').click()`);
  check("pin moves it under Pinned", await waitFor(`document.querySelector('.hist-group') && document.querySelector('.hist-group').textContent === 'Pinned'`, 5000));
  await js(`${row("Config review")}.querySelector('[title="Unpin"]').click()`);
  await waitFor(`document.querySelector('.hist-group').textContent !== 'Pinned'`, 5000);
  await js(`${row("Config review")}.querySelector('[title="Archive"]').click()`);
  await sleep(900);
  check("archive takes it out of the list", !(await js(`return !!${row("Config review")}`)));
  await click(".chips .chip-btn", "Archived");
  check("…and it is under Archived", await waitFor(`${row("Config review")}`, 3000));
  await js(`${row("Config review")}.querySelector('[title="Unarchive"]').click()`);
  await click(".chips .chip-btn", "All");
  check("unarchive brings it back", await waitFor(`${row("Config review")}`, 4000));
  const exported = await js(`const auth = { headers: { Authorization: 'Bearer ' + sessionStorage.getItem('cipher.console.token') } };
    const list = await (await fetch('/history', auth)).json();
    const r = await fetch('/history/' + list.sessions[0].id + '/export', auth);
    return r.ok ? (await r.json()).markdown : 'HTTP ' + r.status;`);
  check("export gives Markdown with references, not values", typeof exported === "string" && exported.startsWith("# ") && !exported.includes(key), String(exported).slice(0, 200));

  // ---- Chat: a conversation, with no tools unless the project is added ---------------------
  await js(`location.hash = '#/chat'`);
  await sleep(300);
  await click(".spaces .space", "Chat");
  check("the Chat space opens on a conversation start", await waitFor(`document.querySelector('.start h2') && document.querySelector('.start h2').textContent.includes('on your mind')`, 4000), await text("#main"));
  check("…saying it has no tools", (await text("#head .pill")).includes("no tools"));
  check("…without the Lab's permission mode, crew or power buttons", await js(`return ['Ask first', 'Crew', 'Power'].every(t => ![...document.querySelectorAll('.composer .cbtn')].some(b => !b.hidden && b.textContent.includes(t)))`));
  await click("#head .toggle", "Context");
  await waitFor(`document.querySelector('#panel textarea')`);
  await js(`document.querySelector('#panel textarea').value = 'Answer in one short paragraph.'`);
  await click("#panel .btn", "Save");
  await send("What is in config.py?");
  await idle();
  const chatThread = await text("#thread");
  check("a chat with no tools cannot read the project, even when asked", !chatThread.includes("orders service") && !(await js(`return !!document.querySelector('#thread .step:not(.refused)')`)), chatThread.slice(0, 300));
  const chatInfo = await js(`const auth = { headers: { Authorization: 'Bearer ' + sessionStorage.getItem('cipher.console.token') } };
    const all = await (await fetch('/sessions', auth)).json(); return all.sessions.find(s => s.kind === 'chat') || null;`);
  check("the engine records it as a chat, with the instructions saved", chatInfo && chatInfo.kind === "chat" && chatInfo.instructions === "Answer in one short paragraph.", JSON.stringify(chatInfo).slice(0, 200));
  await js(`[...document.querySelectorAll('.composer .cbtn')].find(b => !b.hidden && b.textContent.includes('Project')).click()`);
  await sleep(600);
  check("Project context lets it read", (await text("#head .pill")).includes("reads the project"));
  await send("What is in config.py?");
  await idle();
  check("…and now it reads the file, references only", (await text("#thread .step-row b")).includes("Read") && !(await text("body")).includes(key));
  const users = () => js(`return document.querySelectorAll('#thread .u-msg').length`);
  const before2 = await users();
  await click("#thread .msg-act", "Regenerate");
  await sleep(500);
  await idle();
  check("Regenerate asks the last question again without adding a message", (await users()) === before2, `${before2} → ${await users()}`);
  await js(`document.querySelector('#thread .u-msg .msg-edit').click()`);
  check("Edit puts the message back in the box", (await js(`return document.getElementById('goal').value`)) === "What is in config.py?" && !(await js(`return document.querySelector('.composer .editing').hidden`)));
  await js(`document.getElementById('goal').value = ''`);
  await send("Describe this project in one line");
  await idle();
  check("…and sending replaces that message and everything after it", (await users()) === 1 && (await text("#thread .u-msg")).includes("Describe this project in one line"), await text("#thread .u-msg"));
  check("a reply has Copy", (await text("#thread .msg-act")).includes("Copy"));
  await click(".spaces .space", "Lab");
  await sleep(400);
  check("the Lab space lists project sessions, not chats", !(await text("#sessions")).includes("Describe this project") && (await js(`return document.querySelectorAll('#sessions .session').length`)) > 0);
  await js(`location.hash = '#/history'`);
  check("History shows the chat as a Chat", await waitFor(`[...document.querySelectorAll('.hist-row')].some(r => r.textContent.includes('Chat') && r.textContent.includes('Describe this project'))`, 6000));
  await click(".spaces .space", "Lab");

  // ---- Agent Studio ----------------------------------------------------------------------
  await js(`location.hash = '#/agents'`);
  check("Agent Studio starts with a way in", await waitFor(`document.querySelector('.studio-empty')`, 5000), await text("#main"));
  await click(".studio-empty .btn", "Start from a template");
  check("fifteen templates to start from", await waitFor(`document.querySelectorAll('.tpl').length === 15`, 5000));
  await click(".tpl", "Senior Code Reviewer");
  check("a template opens in the builder, ready to edit", await waitFor(`document.querySelector('[data-field=name]') && document.querySelector('[data-field=name]').value === 'Senior Code Reviewer'`, 4000));
  check("…read only, as the template says", await js(`return document.querySelector('[data-approval=readonly]').checked && document.querySelector('[data-cap=write]').disabled`));
  await js(`document.querySelector('[data-field=test]').value = 'Set TIMEOUT to 61 in config.py'`);
  await click("[data-action=test]");
  check("Test runs it on the model and reports what happened", await waitFor(`document.querySelector('.test-out')`, 20000) && (await text(".test-out")).includes("Model:"), await text(".studio-test"));
  check("…and a test changes nothing", !config().includes("TIMEOUT = 61"));
  await click("[data-action=save]");
  check("saving lists it", await waitFor(`document.querySelector('.ag-card[data-agent=senior-code-reviewer]')`, 5000), await text("#main"));
  await click(".hist-bar .btn", "Create new agent");
  await click(".create-opt", "Quick create");
  await waitFor(`document.querySelector('.modal input')`);
  await js(`const [n, w] = [document.querySelector('.modal input'), document.querySelector('.modal textarea')]; n.value = 'Trip Planner'; w.value = 'Plan weekend trips and suggest a day-by-day itinerary.'`);
  await click(".modal .btn", "Prepare");
  check("Quick create prepares a configuration to review", await waitFor(`document.querySelector('[data-field=name]') && document.querySelector('[data-field=name]').value === 'Trip Planner'`, 4000));
  check("…a chat agent with no tools, for this kind of job", await js(`return document.querySelector('[data-space=chat]').checked && !document.querySelector('[data-space=lab]').checked && ![...document.querySelectorAll('[data-cap]')].some(c => c.checked)`));
  await click("[data-action=save]");
  await waitFor(`document.querySelector('.ag-card[data-agent=trip-planner]')`, 5000);
  await js(`[...document.querySelectorAll('.ag-card[data-agent=trip-planner] .btn')].find(b => b.textContent === 'Use in Chat').click()`);
  check("Use in Chat opens a chat that it will answer", await waitFor(`document.querySelector('.composer .cbtn.on') && document.querySelector('.composer').textContent.includes('Trip Planner')`, 4000), await text(".composer"));
  await send("Plan a day in Kyoto");
  await idle();
  const tripInfo = await js(`const auth = { headers: { Authorization: 'Bearer ' + sessionStorage.getItem('cipher.console.token') } };
    const all = await (await fetch('/sessions', auth)).json(); return all.sessions.find(s => s.agent === 'trip-planner') || null;`);
  check("…and the engine runs that chat as the agent", tripInfo && tripInfo.kind === "chat", JSON.stringify(tripInfo).slice(0, 200));
  await click(".spaces .space", "Lab");
  await sleep(300);
  await click(".composer .cbtn", "Default");
  check("the Lab's agent picker offers Lab agents only", await waitFor(`document.querySelector('.ag-pick')`, 3000) && (await text(".ag-pick")).includes("Senior Code Reviewer") && !(await text(".ag-pick")).includes("Trip Planner"));
  await click(".modal .btn", "Close");

  // ---- Lab files: create, edit (secrets stay references), rename, delete and undo ---------
  await click(".new-session");
  await sleep(300);
  await js(`location.hash = '#/files'`);
  await waitFor(`document.querySelector('#panel .p-body')`, 5000);
  await js(`document.querySelector('#panel [aria-label="Back to the files"]')?.click()`);
  check("the Files panel opens", await waitFor(`document.querySelector('#panel .tree')`, 8000), await text("#panel"));
  await js(`document.querySelector('#panel [aria-label="New file"]').click()`);
  await waitFor(`document.querySelector('.modal input')`);
  await js(`document.querySelector('.modal input').value = 'scratch.txt'`);
  await click(".modal .btn", "OK");
  check("New file creates it and opens the editor", await waitFor(`document.querySelector('.editor-area')`, 5000) && existsSync(join(PROJ, "scratch.txt")));
  await js(`const a = document.querySelector('.editor-area'); a.value = 'first line\\nsecond line'; a.dispatchEvent(new Event('input'))`);
  await click("#panel .btn", "Save");
  await sleep(800);
  check("Save writes the file", readFileSync(join(PROJ, "scratch.txt"), "utf8") === "first line\nsecond line");
  await click("#panel [aria-label='Close the editor']");
  await sleep(500);
  await js(`document.querySelector('#panel [aria-label="Back to the files"]').click()`);
  await waitFor(`document.querySelector('#panel .file-line[data-path="config.py"]')`);
  await js(`document.querySelector('#panel .file-line[data-path="config.py"] [title="Edit"]').click()`);
  check("editing a file with secrets shows references, never the values", await waitFor(`document.querySelector('.editor-area')`, 5000) && (await js(`return document.querySelector('.editor-area').value`)).includes("CREDENTIAL_01") && !(await text("body")).includes(key));
  check("…and says so", (await text("#panel .notice")).includes("reference"));
  await js(`const a = document.querySelector('.editor-area'); a.value = a.value.replace(/TIMEOUT = \\d+/, 'TIMEOUT = 77'); a.dispatchEvent(new Event('input'))`);
  await click("#panel .btn", "Save");
  await sleep(800);
  check("saving puts the real secret back: the key on disk is intact", config().includes("TIMEOUT = 77") && config().includes(key));
  await click("#panel [aria-label='Close the editor']");
  await sleep(400);
  await js(`document.querySelector('#panel [aria-label="Back to the files"]')?.click()`);
  await waitFor(`document.querySelector('#panel .file-line[data-path="scratch.txt"]')`);
  await js(`document.querySelector('#panel .file-line[data-path="scratch.txt"] [title="Rename or move"]').click()`);
  await waitFor(`document.querySelector('.modal input')`);
  await js(`document.querySelector('.modal input').value = 'notes/scratch-moved.txt'`);
  await click(".modal .btn", "OK");
  await sleep(900);
  check("Rename moves it into another folder", existsSync(join(PROJ, "notes", "scratch-moved.txt")) && !existsSync(join(PROJ, "scratch.txt")));
  await js(`const row = document.querySelector('#panel .file-line[data-path="notes"] .file-row'); if (row.getAttribute('aria-expanded') !== 'true') row.click()`);
  await waitFor(`document.querySelector('#panel .file-line[data-path="notes/scratch-moved.txt"]')`);
  await js(`document.querySelector('#panel .file-line[data-path="notes/scratch-moved.txt"] [title="Delete"]').click()`);
  await click(".modal .btn", "Delete");
  await sleep(900);
  check("Delete moves it to the project's trash", !existsSync(join(PROJ, "notes", "scratch-moved.txt")) && existsSync(join(PROJ, ".cipher", "trash")));
  await click("#toasts .linkish", "Undo");
  await sleep(900);
  check("…and Undo brings it back", existsSync(join(PROJ, "notes", "scratch-moved.txt")));
  const escape = await js(`const r = await fetch('/api/v1/files/create', { method: 'POST', headers: { Authorization: 'Bearer ' + sessionStorage.getItem('cipher.console.token'), 'Content-Type': 'application/json' }, body: JSON.stringify({ path: '../outside.txt' }) }); return r.status`);
  check("a path outside the project is refused", escape === 403 && !existsSync(join(PROJ, "..", "outside.txt")));
  check("every operation is in the activity log, without contents", (() => { const log = readFileSync(join(PROJ, ".cipher", "activity.log"), "utf8"); return ["create_file", "save", "move", "delete", "restore"].every((op) => log.includes(`"${op}"`)) && !log.includes(key); })());
  await click("#panel [aria-label='Close the panel']");

  // ---- the terminal: a real shell in the project --------------------------------------------
  await js(`location.hash = '#/terminal'`);
  await click("#panel .btn", "Open a terminal");
  check("a terminal opens in the project", await waitFor(`document.querySelector('.term-in') && !document.querySelector('.term-in').disabled`, 10000), await text("#panel"));
  await js(`document.querySelector('.term-in').focus()`);
  await p.type("Get-Content config.py; Write-Output ('ran-' + (6*7))");
  await p.key("Enter");
  check("a command runs and its output appears", await waitFor(`document.querySelector('.term-out').textContent.includes('ran-42')`, 15000), await text(".term-out"));
  check("…with the secret in it masked", !(await text(".term-out")).includes(key) && (await text(".term-out")).includes("«credential»"));
  await p.key("ArrowUp");
  check("Up brings back the last command", (await js(`return document.querySelector('.term-in').value`)).startsWith("Get-Content config.py"));
  await js(`document.querySelector('.term-in').value = ''`);
  await js(`document.querySelector('#panel [aria-label="Stop"]').click()`);
  check("Stop ends it", await waitFor(`document.querySelector('.term-in').disabled`, 8000));
  check("the commands are recorded without the secret", (() => { const log = readFileSync(join(PROJ, ".cipher", "activity.log"), "utf8"); return log.includes("terminal_command") && log.includes("Get-Content config.py") && !log.includes(key); })());
  await click("#panel [aria-label='Close the panel']");

  // ---- preview: a real dev server ---------------------------------------------------------
  writeFileSync(join(PROJ, "index.html"), "<!doctype html><title>Preview test</title><h1 id=hello>Hello from the preview</h1>");
  const previewPort = await new Promise((ok) => { const srv = http.createServer(); srv.listen(0, "127.0.0.1", () => { const p2 = srv.address().port; srv.close(() => ok(p2)); }); });
  await js(`location.hash = '#/preview'`);
  await waitFor(`document.querySelector('#panel input[aria-label="Dev server command"]')`, 5000);
  await js(`document.querySelector('#panel input[aria-label="Dev server command"]').value = 'python -m http.server ${previewPort} --bind 127.0.0.1'`);
  await click("#panel .btn", "Start preview");
  check("a dev server starts and its address is found", await waitFor(`document.querySelector('#panel .pill.ok') && document.querySelector('#panel code').textContent.includes(':${previewPort}/')`, 30000), await text("#panel"));
  check("…and the page is shown in the panel", await js(`return document.querySelector('.preview-frame')?.getAttribute('src')`) === `http://127.0.0.1:${previewPort}/`);
  await click("#panel .btn", "Screenshot");
  check("Screenshot captures the page", await waitFor(`document.querySelector('.preview-shot img') && document.querySelector('.preview-shot img').src.startsWith('data:image/png;base64,')`, 45000), await text("#panel"));
  await js(`document.querySelector('#panel [aria-label="Stop the preview"]').click()`);
  check("Stop ends the dev server", await waitFor(`!document.querySelector('#panel .pill.ok')`, 15000) && await (async () => { for (let i = 0; i < 20; i++) { const up = await new Promise((ok) => { const r = http.get({ host: "127.0.0.1", port: previewPort, path: "/", timeout: 500 }, () => ok(true)); r.on("error", () => ok(false)); r.on("timeout", () => { r.destroy(); ok(false); }); }); if (!up) return true; await sleep(300); } return false; })());
  await js(`document.querySelector('#panel [aria-label="Close the preview"]').click()`);
  await click("#panel [aria-label='Close the panel']");

  // ---- workflows and teams ---------------------------------------------------------------
  await js(`location.hash = '#/workflows'`);
  check("Workflows shows the templates", await waitFor(`[...document.querySelectorAll('.wf-tpls .tpl')].some(t => t.textContent.includes('Review, then fix'))`, 8000), await text("#main"));
  await click(".wf-tpls .tpl", "Review, then fix");
  check("a template opens in the builder with its steps", await waitFor(`document.querySelectorAll('.wf-step').length === 3`, 5000));
  await click("[data-action=save-workflow]");
  check("saving lists it", await waitFor(`[...document.querySelectorAll('.ag-card h3')].some(h => h.textContent === 'Review, then fix')`, 5000));
  await js(`[...document.querySelectorAll('.ag-card')].find(c => c.textContent.includes('Review, then fix')).querySelector('.btn.primary').click()`);
  await waitFor(`document.querySelector('.modal textarea')`);
  await js(`document.querySelector('.modal textarea').value = 'Look at config.py'`);
  await click(".modal .btn", "Run");
  check("a run starts and waits for your approval after the review", await waitFor(`[...document.querySelectorAll('.run-step.waiting')].length === 1`, 60000), await text("#main"));
  check("…the review step links to its session", (await text(".run-step.done .btn")).includes("Open session"));
  await click(".run-step.waiting .btn", "Continue");
  check("Continue runs the rest to the end", await waitFor(`document.querySelectorAll('.run-step.done').length === 3`, 90000), await text("#main"));
  check("…and no secret is on the page", !(await text("body")).includes(key));
  await js(`location.hash = '#/workflows'`);
  check("the run is in the list", await waitFor(`[...document.querySelectorAll('.hist-row')].some(r => r.textContent.includes('Review, then fix') && r.textContent.includes('done'))`, 8000));
  await js(`location.hash = '#/chat'`);
  await sleep(400);

  // ---- memory --------------------------------------------------------------------------
  await js(`location.hash = '#/memory'`);
  await waitFor(`document.querySelector('[aria-label="New memory"]')`, 6000);
  await js(`document.querySelector('[aria-label="New memory"]').value = 'We deploy with GitHub Actions'`);
  await click(".box .btn", "Remember");
  check("a memory can be written on the Memory page", await waitFor(`[...document.querySelectorAll('.mem-text')].some(t => t.textContent === 'We deploy with GitHub Actions')`, 5000));
  await js(`document.querySelector('[aria-label="New memory"]').value = 'Remember that the admin password is hunter2'`);
  await click(".box .btn", "Remember");
  await sleep(600);
  check("…but nothing secret", !(await text(".mem-list")).includes("hunter2") && (await toasts()).includes("not saved"));
  await js(`location.hash = '#/chat'`);
  await sleep(300);
  await click(".spaces .space", "Lab");
  await click(".new-session");
  await send("Always use pytest for tests");
  await idle();
  await js(`location.hash = '#/memory'`);
  check("a lasting statement turns into a suggestion to keep", await waitFor(`document.querySelector('.mem-row.suggested') && document.querySelector('.mem-row.suggested').textContent.includes('Always use pytest for tests')`, 6000), await text("#main"));
  await click(".mem-row.suggested .btn", "Keep");
  check("Keep switches it on", await waitFor(`!document.querySelector('.mem-row.suggested') && [...document.querySelectorAll('.mem-row:not(.off) .mem-text')].some(t => t.textContent.includes('pytest'))`, 5000));
  await js(`location.hash = '#/chat'`);
  await sleep(300);

  // ---- preferences ----------------------------------------------------------------------
  await js(`location.hash = '#/settings'`);
  check("Settings lists the engine's preferences with their source", await waitFor(`document.querySelector('[data-setting="terminal.shell"]') && document.querySelector('.prefs').textContent.includes('from the default')`, 8000));
  await js(`const s = document.querySelector('[data-setting="preview.default_command"]'); s.value = 'python -m http.server 9000'; s.dispatchEvent(new Event('input'))`);
  await js(`[...document.querySelector('[data-setting="preview.default_command"]').closest('.pref-row').querySelectorAll('[data-save]')].find(b => b.dataset.save === 'project').click()`);
  check("saving for this project shows the new source", await waitFor(`[...document.querySelectorAll('.pref-row')].some(r => r.textContent.includes('Dev server command') && r.textContent.includes('from this project'))`, 5000));
  check("…and it is written to the project's settings file", readFileSync(join(PROJ, ".cipher", "settings.json"), "utf8").includes("python -m http.server 9000"));
  await js(`[...document.querySelectorAll('.pref-row')].find(r => r.textContent.includes('Dev server command')).querySelector('button[title^="Remove"]').click()`);
  check("Reset removes it again", await waitFor(`[...document.querySelectorAll('.pref-row')].some(r => r.textContent.includes('Dev server command') && r.textContent.includes('from the default'))`, 5000) && !readFileSync(join(PROJ, ".cipher", "settings.json"), "utf8").includes("http.server 9000"));
  await js(`const i = document.querySelector('[aria-label="Search settings"]'); i.value = 'shell'; i.dispatchEvent(new Event('input'))`);
  check("settings can be searched", await waitFor(`document.querySelectorAll('.pref-row').length === 1`, 3000));
  await js(`location.hash = '#/chat'`);
  await sleep(300);

  // ---- search palette ------------------------------------------------------------------
  await p.key("k", { ctrl: true });
  await sleep(300);
  await p.type("meeting");
  await sleep(600);
  await p.key("Enter");
  await waitFor(`document.querySelector('#panel pre.lines')`);
  check("Ctrl+K finds a file and opens it in the Files panel", (await text("#panel .p-sub .path")).includes("meeting.md"));

  // ---- connected apps ------------------------------------------------------------------
  await js(`location.hash = '#/apps'`);
  await waitFor(`document.querySelector('.app-card')`);
  await js(`[...document.querySelectorAll('.app-card')].find(c => c.textContent.includes('notes')).querySelector('.switch input').click()`);
  await sleep(1000);
  check("an app can be switched off", JSON.parse(readFileSync(CONN, "utf8")).servers.find((s) => s.name === "notes").enabled === false);
  await js(`[...document.querySelectorAll('.app-card')].find(c => c.textContent.includes('notes')).querySelector('.switch input').click()`);
  await sleep(1000);
  check("…and on again", JSON.parse(readFileSync(CONN, "utf8")).servers.find((s) => s.name === "notes").enabled === true);
  await js(`[...document.querySelectorAll('.app-card')].find(c => c.querySelector('h3')?.textContent === 'Web fetch').querySelector('.btn.primary').click()`);
  await sleep(1000);
  check("an app can be added from a preset", JSON.parse(readFileSync(CONN, "utf8")).servers.some((s) => s.name === "fetch"));
  await js(`[...document.querySelectorAll('.app-card')].find(c => c.querySelector('h3')?.textContent === 'Web fetch' && c.querySelector('.switch')).querySelector('.btn.danger').click()`);
  await sleep(1000);
  check("…and removed", !JSON.parse(readFileSync(CONN, "utf8")).servers.some((s) => s.name === "fetch"));
  await js(`const t = document.querySelector('.box textarea'); t.value = JSON.stringify({ mcpServers: { memo: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-memory'] } } });`);
  await click(".box .btn", "Import");
  await sleep(1000);
  check("a Claude Desktop config can be imported", JSON.parse(readFileSync(CONN, "utf8")).servers.some((s) => s.name === "memo"));

  // ---- settings: switch the model to a local server, and back ---------------------------
  await js(`location.hash = '#/settings'`);
  await waitFor(`document.querySelector('select[aria-label="Provider"] option[value="lmstudio"]')`);
  await js(`const s = document.querySelector('select[aria-label="Provider"]'); s.value = 'lmstudio'; s.dispatchEvent(new Event('change'));`);
  await js(`const b = document.querySelector('input[aria-label="Server address"]'); b.value = ${JSON.stringify(fakeBase)};`);
  await click(".btn.primary", "Use this model");
  await sleep(1200);
  check("the model can be switched to a local server", /Model:.*lmstudio/i.test(await toasts()), await toasts());
  await js(`location.hash = '#/settings'`);
  await waitFor(`document.querySelector('select[aria-label="Provider"] option[value="lmstudio"]')`);
  await js(`const s = document.querySelector('select[aria-label="Provider"]'); s.value = 'lmstudio'; s.dispatchEvent(new Event('change'));`);
  await js(`const b = document.querySelector('input[aria-label="Server address"]'); b.value = ${JSON.stringify(fakeBase)}; b.dispatchEvent(new Event('change'));`);
  let offered = false;
  for (let i = 0; i < 20 && !offered; i++) { await sleep(250); offered = await js(`return [...document.querySelectorAll('#settings-models option')].some(o => o.value === 'fake')`); }
  check("settings offers the models the server really has", offered, await text("#settings-models"));
  await click(".new-session");
  await sleep(400);
  await send("What is in config.py?");
  await idle();
  check("…and the next message goes to it", fakeRequests.length >= 2 && (await text("#thread .a-msg")).includes("fake local model"), `${fakeRequests.length} requests`);
  await js(`document.querySelector('.composer .c-foot .cbtn[title="Choose the model"]').click()`);
  await sleep(400);
  await js(`[...document.querySelectorAll('.composer .pop button')].find(b => b.textContent.includes('Demo')).dispatchEvent(new MouseEvent('mousedown', { bubbles: true }))`);
  await sleep(1200);
  check("the model picker switches back to the demo", (await text(".side-meta .model")).includes("demo"), await text(".side-meta"));

  // ---- a key, stored and removed (Windows Credential Manager) ---------------------------
  const status = () => execFileSync(BIN, ["models"], { env, encoding: "utf8" }).split("\n").find((l) => l.trim().startsWith("cerebras")) || "";
  if (/needs a key/.test(status())) {
    await js(`location.hash = '#/settings'`);
    await waitFor(`document.querySelector('select[aria-label="Provider"] option[value="cerebras"]')`);
    await js(`const s = document.querySelector('select[aria-label="Provider"]'); s.value = 'cerebras'; s.dispatchEvent(new Event('change'));`);
    await js(`document.querySelector('input[type=password]').value = 'csk-audit-test-not-a-real-key';`);
    // A key with another provider's shape is asked about before it is stored.
    await js(`const k = document.querySelector('input[type="password"][placeholder="Paste your API key"]'); k.value = 'sk-ant-audit-not-cerebras';`);
    await click(".btn", "Save key");
    await sleep(800);
    const asked = await text(".key-ask");
    check("a key with another provider's shape is questioned before it is stored", /looks like an Anthropic key/.test(asked) && /needs a key/.test(status()), asked);
    await js(`const k = document.querySelector('input[type="password"][placeholder="Paste your API key"]'); k.value = 'csk-audit-test';`);
    await click(".btn", "Save key");
    await sleep(1200);
    const stored = status();
    check("an API key is stored in Credential Manager, and never shown again", /key stored/.test(stored) && !(await text("body")).includes("csk-audit-test"), stored);
    execFileSync(BIN, ["models", "remove-key", "cerebras"], { env, encoding: "utf8" });
    check("…and removed again (test cleanup)", /needs a key/.test(status()), status());
  } else {
    check("API key storage (skipped: a cerebras key already exists here, not touched)", true);
  }

  // ---- pages -----------------------------------------------------------------------------
  await js(`location.hash = '#/audit'`);
  await waitFor(`document.querySelector('.box td .linkish')`);
  check("#/audit is the Audit trails page", (await text(".head h1")) === "Audit trails");
  await click(".box td .linkish");
  await waitFor(`document.querySelector('.timeline')`);
  check("a trail's receipts verify", (await text(".pill.ok")).includes("receipts intact"));
  await js(`location.hash = '#/playground'`);
  await waitFor(`document.querySelector('.box textarea')`);
  await js(`const t = document.querySelector('.box textarea'); t.value = 'Email anita@example.com the invoice';`);
  await click(".box .btn.primary", "Analyse");
  await waitFor(`document.querySelector('.targets')`);
  check("the playground finds an email and shows each target's view", (await text(".box")).includes("EMAIL_01"));
  await js(`location.hash = '#/protection'`);
  await sleep(800);
  check("Protection lists every tool with its risk", (await js(`return document.querySelectorAll('.box tbody tr').length`)) >= 12);
  await js(`history.back()`);
  await sleep(800);
  check("back returns to the previous view", (await text(".head h1")) === "Privacy playground", await text(".head h1"));

  // ---- theme, persisted -----------------------------------------------------------------
  await click(".side-meta .icon-btn");
  const after = await js(`return document.documentElement.dataset.theme`);
  const fresh = await freshLink();
  await p.go(fresh, 2500);
  check("the theme choice survives a reload", (await js(`return document.documentElement.dataset.theme`)) === after, after);
  await click(".side-meta .icon-btn");

  // ---- a second browser tab with a used code -------------------------------------------
  const q = await launch({ profile: `${S}/cdpprof-audit2`, port: 9345 });
  await q.go(fresh, 2000);
  check("a sign-in link works once: a second browser cannot reuse it", (await q.eval(`return document.getElementById('main').textContent`)).includes("Sign in"));
  await q.close();
} catch (e) {
  check("console audit crashed", false, e.stack || e.message);
  await p.shot(S, "console-audit-failure").catch(() => {});
} finally {
  await p.close();
  engine.stdin.end();
  engine.kill();
  fake.close();
  writeFileSync(`${A}/results.json`, JSON.stringify(results, null, 1));
  console.log(`\n${results.filter((r) => r.ok).length}/${results.length} passed`);
}
