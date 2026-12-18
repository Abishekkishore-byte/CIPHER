// Walk the CIPHER console through every view and state and screenshot each one, on a fresh
// demo project with the demo model. Writes target/e2e/screenshots/*.png.
//
//     node e2e/screenshots.mjs
import { launch } from "./cdp.mjs";
import { WORK, BIN } from "./paths.mjs";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { spawn } from "node:child_process";

const S = `${WORK}/screenshots`;
const OUT = S;
rmSync(S, { recursive: true, force: true });
mkdirSync(S, { recursive: true });
writeFileSync(`${S}/conn.json`, JSON.stringify({ servers: [] }));
const engine = spawn(BIN, ["demo", `${S}/proj`, "--no-open", "--port", String(4890 + Math.floor(Math.random() * 60))],
  { env: { ...process.env, CIPHER_HOME: `${S}/home`, CIPHER_CONNECTIONS: `${S}/conn.json` }, stdio: ["pipe", "pipe", "pipe"] });
let engineLog = "";
engine.stdout.on("data", (d) => (engineLog += d));
for (let i = 0; i < 150 && !/#code=/.test(engineLog); i++) await new Promise((r) => setTimeout(r, 200));
const link = /http:\/\/127\.0\.0\.1:\d+\/#code=[0-9a-f]+/.exec(engineLog)[0];
const p = await launch({ profile: `${S}/cdpprof` });
const log = (...a) => console.log(...a);
const shot = async (name) => log("shot", await p.shot(OUT, name));
const js = (code) => p.eval(code);
const waitFor = async (cond, ms = 15000) => {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await js(`return !!(${cond})`)) return true; await p.sleep(250); }
  throw new Error("timed out waiting for " + cond);
};
const idle = () => waitFor(`!document.querySelector('#thread .working, #thread .ask-card') && document.querySelector('#thread')`);
const asking = () => waitFor(`document.querySelector('#thread .ask-card')`);
const clear = () => js(`const t = document.getElementById('goal'); t.value = ''; t.dispatchEvent(new Event('input'));`);
const send = async (text) => { await js(`document.getElementById('goal').focus()`); await p.type(text); await p.key("Enter"); await p.sleep(600); };
const click = (sel, text) => js(`const el = [...document.querySelectorAll(${JSON.stringify(sel)})].find(e => ${text ? `e.textContent.includes(${JSON.stringify(text)})` : "true"}); if (!el) throw new Error('no ' + ${JSON.stringify(sel + " " + (text || ""))}); el.click();`);

try {
  await p.go(link + "&theme=light", 3000);

  // 1. A new session, and the composer's menus.
  await shot("01-new-session");
  await js(`document.getElementById('goal').focus()`);
  await p.type("/");
  await p.sleep(400);
  await shot("02-slash-commands");
  await clear();
  await p.type("Explain @con");
  await p.sleep(800);
  await shot("03-mention-a-file");
  await clear();
  await js(`document.querySelector('.composer .c-foot .cbtn[title="Choose the model"]').click()`);
  await p.sleep(800);
  await shot("04-model-picker");
  await p.key("Escape");

  // 2. A conversation: a read, an edit waiting for approval, then an injection caught.
  await send("What is in config.py?");
  await idle();
  const sessionA = await js(`return location.hash`);
  await send("Set TIMEOUT to 45 in config.py");
  await asking();
  await p.sleep(400);
  await shot("05-approval-waiting");
  await p.key("1", { text: "1" });
  await idle();
  await send("Summarise notes/meeting.md");
  await idle();
  await click("#thread .step-row", "Write");
  await click(".head .toggle", "Changes");
  await waitFor(`document.querySelector('#panel .diff-file')`);
  await click("#panel .diff-file .file-row");
  await p.sleep(500);
  await shot("06-conversation-and-changes");

  // 3. The side panel's other tabs.
  await click("#panel .tab", "Files");
  await waitFor(`[...document.querySelectorAll('#panel .file-row')].some(b => b.textContent.trim() === 'config.py')`);
  await js(`[...document.querySelectorAll('#panel .file-row')].find(b => b.textContent.trim() === 'config.py').click()`);
  await waitFor(`document.querySelector('#panel pre.lines')`);
  await shot("07-files-secrets-masked");
  await click("#panel .tab", "Values");
  await waitFor(`document.querySelector('#panel .stats')`);
  await shot("08-values");
  await click("#panel .file-row", "CREDENTIAL_01");
  await p.sleep(600);
  await shot("09-value-detail");
  await click("#panel .tab", "Audit");
  await waitFor(`document.querySelector('#panel .timeline')`);
  await shot("10-audit-panel");
  await click("#panel .icon-btn[aria-label='Close the panel']");

  // 4. Plan mode, then go ahead with auto-accepted edits.
  await js(`document.getElementById('goal').focus()`);
  await p.key("Tab", { shift: true });
  await p.key("Tab", { shift: true });
  await send("Set RETRIES to 5 in config.py");
  await idle();
  await waitFor(`document.querySelector('.plan-next')`);
  await p.sleep(300);
  await shot("11-plan-mode");
  await click(".plan-next .btn", "auto-accept");
  await idle();
  await send("Set RETRIES to 5 in config.py");
  await idle();
  await shot("12-auto-accept-edits");

  // 5. A message queued while an approval waits.
  await js(`document.getElementById('goal').focus()`);
  await p.key("Tab", { shift: true }); // auto_edits -> plan
  await p.key("Tab", { shift: true }); // plan -> ask
  await send("Set TIMEOUT to 50 in config.py");
  await asking();
  await send("Summarise notes/meeting.md");
  await p.sleep(300);
  await shot("13-message-queued");
  await click("#thread .choice", "Yes");
  await idle();
  await p.sleep(1500);
  await idle();

  // 6. Search, dialogs.
  await p.key("k", { ctrl: true });
  await p.sleep(300);
  await p.type("conf");
  await p.sleep(600);
  await shot("14-search-palette");
  await p.key("Escape");
  await click(".new-session");
  await p.sleep(500);
  await click(".start .linkish", "intent");
  await p.sleep(500);
  await shot("15-session-sealed-to-an-intent");
  await p.key("Escape");
  await click(".side-label .icon-btn");
  await waitFor(`!document.getElementById('modal').hidden`);
  await p.sleep(400);
  await shot("16-resume-saved-session");
  await p.key("Escape");

  // 7. The pages.
  for (const [page, name] of [["apps", "17-connected-apps"], ["protection", "18-protection"], ["audit", "19-audit-trails"]]) {
    await js(`location.hash = '#/${page}'`);
    await p.sleep(1200);
    await shot(name);
  }
  await click(".box td .linkish");
  await p.sleep(1000);
  await shot("20-audit-trail-detail");
  await js(`location.hash = '#/playground'`);
  await p.sleep(800);
  await click(".box .btn.primary", "Analyse");
  await waitFor(`document.querySelector('.targets')`);
  await shot("21-privacy-playground");
  await js(`location.hash = '#/settings'`);
  await p.sleep(1200);
  await shot("22-settings");

  // 7b. History, and Chat.
  await js(`location.hash = '#/history'`);
  await p.sleep(1500);
  await shot("27-history");
  await click(".spaces .space", "Chat");
  await p.sleep(600);
  await shot("28-chat-start");
  await click(".composer .cbtn", "Project");
  await send("What is in config.py?");
  await idle();
  await click(".head .toggle", "Context");
  await p.sleep(700);
  await shot("29-chat-with-context");
  await click("#panel .icon-btn[aria-label='Close the panel']");
  await click(".spaces .space", "Lab");
  await p.sleep(400);

  // 7c. Agent Studio.
  await js(`location.hash = '#/agents'`);
  await waitFor(`document.querySelector('.studio-empty')`);
  await click(".studio-empty .btn", "Start from a template");
  await waitFor(`document.querySelectorAll('.tpl').length`);
  await shot("30-agent-templates");
  await click(".tpl", "Senior Code Reviewer");
  await waitFor(`document.querySelector('[data-field=test]')`);
  await js(`document.querySelector('[data-field=test]').value = 'Review my uncommitted changes'`);
  await click("[data-action=test]");
  await waitFor(`document.querySelector('.test-out')`);
  await shot("31-agent-builder-and-test");
  await click("[data-action=save]");
  await waitFor(`document.querySelector('.ag-card')`);
  await click(".hist-bar .btn", "Create new agent");
  await click(".create-opt", "From a template");
  await waitFor(`document.querySelectorAll('.tpl').length`);
  await click(".tpl", "Software Engineer");
  await waitFor(`document.querySelector('[data-action=save]')`);
  await click("[data-action=save]");
  await waitFor(`document.querySelectorAll('.ag-card').length >= 2`);
  await shot("32-agent-studio");

  // 7d. Lab terminal, workflows and a run.
  await js(`location.hash = '#/chat'`);
  await click(".spaces .space", "Lab");
  await click(".new-session");
  await js(`location.hash = '#/terminal'`);
  await click("#panel .btn", "Open a terminal");
  await waitFor(`document.querySelector('.term-in') && !document.querySelector('.term-in').disabled`);
  await js(`document.querySelector('.term-in').focus()`);
  await p.type("Get-ChildItem | Select-Object Name, Length; Get-Content config.py");
  await p.key("Enter");
  await waitFor(`document.querySelector('.term-out').textContent.includes('TIMEOUT')`);
  await p.sleep(400);
  await shot("33-terminal");
  await js(`document.querySelector('#panel [aria-label="Stop"]').click()`);
  await click("#panel [aria-label='Close the panel']");
  await js(`location.hash = '#/workflows'`);
  await waitFor(`document.querySelectorAll('.wf-tpls .tpl').length`);
  await click(".wf-tpls .tpl", "Research team");
  await waitFor(`document.querySelector('.wf-step')`);
  await shot("34-team-builder");
  await click("[data-action=save-workflow]");
  await waitFor(`document.querySelector('.ag-card')`);
  await js(`document.querySelector('.ag-card .btn.primary').click()`);
  await waitFor(`document.querySelector('.modal textarea')`);
  await js(`document.querySelector('.modal textarea').value = 'Should we add offline mode?'`);
  await click(".modal .btn", "Run");
  await waitFor(`document.querySelectorAll('.run-step.done').length === 2`, 60000);
  await p.sleep(500);
  await shot("35-team-run");

  // 8. Dark.
  await click(".side-meta .icon-btn");
  await js(`location.hash = '${sessionA}'`);
  await idle();
  await click(".head .toggle", "Changes");
  await waitFor(`document.querySelector('#panel .diff-file')`);
  await click("#panel .diff-file .file-row");
  await p.sleep(600);
  await shot("23-dark-conversation");
  await click(".new-session");
  await p.sleep(600);
  await shot("24-dark-new-session");
  await click(".side-meta .icon-btn");

  // 9. Phone width.
  await click("#panel .icon-btn[aria-label='Close the panel']").catch(() => {});
  await p.size(390, 844, true);
  await js(`location.hash = '${sessionA}'`);
  await idle();
  await p.sleep(600);
  await shot("25-phone-conversation");
  await click(".head .side-toggle");
  await p.sleep(500);
  await shot("26-phone-sessions");
  log("done");
} catch (e) {
  console.error("FAILED:", e.message);
  await shot("zz-failure").catch(() => {});
  process.exitCode = 1;
} finally {
  await p.close();
  engine.stdin.end();
  engine.kill();
}
