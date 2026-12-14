# CIPHER — Status audit snapshot (2026-12-10, v0.5.0)

This test ledger is the historical v0.5.0 snapshot. For later changes and regression checks,
see [CHANGELOG.md](CHANGELOG.md).

What is real, what is not, and what was not verified.

## Test results

`cargo test --workspace`: **499 passed, 0 failed** (2026-12-10, v0.5.0, the desktop shell
included). Before: 457 without the desktop (2026-12-01). The end-to-end suites in `e2e/` drive
the shipped binaries on top of that; see AUDIT.md.

| suite | tests |
|---|---|
| cipher-core unit (incl. rights, passport policy, necessity, intent lock and spec, receipts, provider errors explained) | 139 |
| core `agent_loop` (scripted model; progress observer, cancel) | 17 |
| core `boundary`, `proof`, `semantic` | 15 |
| core `detection` (benchmark floors) | 4 |
| core `leaks` (every part of a request, every disguise) | 6 |
| core `rights` (blueprint §34 payment lifecycle through the agent loop) | 7 |
| cipher-tools unit (incl. real git repos, real process timeouts) | 65 |
| tools `end_to_end` (real files, real tools) | 10 |
| tools `crew` (planner + scoped workers, built-in and project roles, sealed intent) | 5 |
| cipher-model unit (incl. the demo model, presets, prompted tool calls, key shapes) | 63 |
| model `wire` (real HTTP to a local stand-in server; model listings, no redirect followed) | 13 |
| cipher-mcp unit (incl. connections and presets) | 16 |
| mcp `gateway` (a real MCP server process over stdio) | 16 |
| mcp `http` (Streamable HTTP against an in-process server) | 2 |
| cipher-store unit (sealing, tamper, expiry, removal, key wrapping, trails + receipts) | 29 |
| store `resume` (a session across a simulated restart; a revocation surviving one) | 5 |
| cipher-api unit | 6 |
| api `http` (a real listener, real client, raw TCP; intents, passports, revocation; the console: origin, sign-in, live runs, approvals, permission modes, mid-turn history, reveal, playground, trails, resume and saved-session titles, files, changes, models, apps) | 34 |
| cipher-cli unit (config merge, init, report, mcp, sessions, key policy, roles, intent, rights, demo project and its git repository, permission modes, key hints) | 41 |
| cipher-desktop unit (incl. what is kept about a check never carrying a key) | 6 |

`cargo check -p cipher-wasm --target wasm32-unknown-unknown`: clean.

## Master build directive — progress ledger (started 2026-12-04)

The owner's "MASTER BUILD PROMPT — CIPHER" asks for a complete, verifiable flagship product.
Each item is marked as the directive requires: **verified** (exercised end to end),
**partly verified**, or **not verified**. Nothing is marked from implementation alone.

| area | item | state | how it was checked |
|---|---|---|---|
| AI | OpenRouter Free as the default provider (`openrouter/free`, free router, tool-capable models only) | partly verified | the model id exists in OpenRouter's public model list; desktop first run defaults to it; **no real OpenRouter request yet: needs the owner's key** |
| AI | "Connected" only after a real answer (`cipher models test/connect`, POST /models/test, console *Test connection*, desktop *Test connection*) | verified | against a real provider (the owner's Gemini key: refused, reason shown), the demo (never "connected"), and local stand-ins (connected, refused) |
| AI | Retries with backoff on 429/502/503/504, `Retry-After` honoured up to 20 s | verified | transport test: 429 → 503 → 200 succeeds on the third attempt; exhausted retries report the provider's reason |
| AI | Provider errors explained (refused key, unknown model, rate limit, provider error) | verified | real Gemini 403 and stand-ins |
| AI | A real model driving the agent end to end | **not verified** | needs a working key; `cipher models connect openrouter` then a real task |
| Coding | Checkpoints and undo/redo for every file write and edit; journal sealed with the session; undo refuses to overwrite a file changed since | verified | unit tests; resume test across a simulated restart; live CLI (`cipher checkpoints/undo/redo`) and console (*Undo* in Changes) on a demo project, real key preserved |
| Coding | Shell-command changes undoable | not done | by design for now: git and the sandbox bound those |
| UX | Desktop first run (0.5.0): opens on **API keys**; a key is tested when saved; a project opens only after a fresh answer; the scripted demo is not offered anywhere in the app | verified | release app driven over CDP (`e2e/desktop.mjs`, 24/24); the shell in both themes with a stand-in for IPC |
| UX | Black and white across the app, the console and the website; states by shape, not hue | verified | 26 console views, the shell and the site reviewed light, dark and at phone width |
| AI | A key pasted under the wrong provider is recognised (`sk-ant-`, `sk-or-`, `sk-proj-`, `gsk_`, `csk-`, `AIza`) and the owner is asked before it is stored | verified | unit tests; app over IPC; console in Edge; the terminal prints a note |
| AI | The models a key can use, from the provider itself (`cipher models available`, the app's and console's model fields); never redirected with the key | verified | wire tests against stand-ins (OpenAI-style, Ollama, a refusal, a redirect); `e2e/cli_api.py`; console; **against real Google: refused for this key, explained** |
| AI | Google key refusals say what to do (`API_KEY_SERVICE_BLOCKED`, `SERVICE_DISABLED`, `API_KEY_INVALID`) | verified | unit tests; **real Google 403 for the owner's stored key, for a completion and a listing** |
| UX | The app remembers each provider's last real check (no key kept; error text scrubbed) and still asks again before opening a project | partly verified | unit test of the scrubbing; the shell with a stand-in; not yet exercised in the release app with a working key |
| UX | Failed turns explain themselves in the conversation | verified | console against a stand-in that refuses keys |
| Privacy | Final outbound guard inspects every part of a request (system, messages, tool-call arguments, tool definitions) and every disguise: invisible-character splits, full-width letters, JSON/percent/hex spellings, base64 alone or inside a larger blob, over-percent-encoding | verified | `core/tests/leaks.rs` (6 tests, mutation-checked: weakening detection makes them fail; the suite found the over-encoding gap, now fixed) and a socket-level test in `model/tests/wire.rs` |
| Privacy | Output protection replaces disguised copies of known values with a reference, each vaulted as its exact text so a write-back restores the same bytes | verified | same suite: a run with every disguise continues safely instead of stopping |
| Privacy | Detection benchmark reports precision, recall and F1 per category | verified | `cipher bench`: tuning set F1 98.4%; held-out no longer blind, last blind recall 77.4% |
| Audit | Evidence packs: `cipher audit pack [ID]` → trail, receipts, events by kind, policy, file changes, verification, SHA-256 manifest; refuses if any file carries a protected value | verified | live on a demo project; a value planted in the trail made the self-check refuse |
| AI | Vertex AI provider (Gemini on Google Cloud, API-key access, native generateContent, key in a header) | partly verified | unit tests and the full flagship task over HTTP against a stand-in speaking Vertex's format; **no real Vertex request yet: needs the owner's key** |

Everything else in the directive (security modes Observe/Protect/Enforce/Sovereign, approval
centre, vault screen, evidence packs, leak-test suite, AGENTS.md/skills, streaming, DPAPI,
documentation set, code signing) is **not started** unless listed in the sections below.

## Flagship roadmap, round 1 (2026-12-01)

The ranked build list in the research report *CIPHER flagship feature roadmap* (2026-12-01).
Items 1–5 and 8 are built; none needs a live model.

| # | feature | where |
|---|---|---|
| 2 | **Self-protection.** Files that run or steer code (`.git/` hooks and config, `.cipher/`, other agents' settings and MCP configs, editor folders, `AGENTS.md`/`CLAUDE.md`, direnv, pre-commit) are read-only to tools; `run_command` is checked by result, the files put back and the step refused. `--unprotect PATTERN` (owner only). `--yes` needs a sealed intent. | `tools/workspace.rs`, `tools/terminal.rs`, cli |
| 3 | **MCP tool pinning.** Name, description and schema fingerprinted on first sight in the owner's profile (`$CIPHER_HOME/mcp-pins.json`); a changed tool is refused with the change shown until `cipher connections trust NAME`. Tool shadowing (a description naming another origin's tool) is refused. | `mcp/pins.rs`, cli |
| 8 | **Identifier pack.** Aadhaar (Verhoeff; grouped, or run together with the word nearby; masked; Virtual ID), PAN, GSTIN (mod-36), card numbers (network prefix + Luhn), UPI handles. New kinds `TAX_ID`, `CARD`, `UPI`. IFSC deliberately not protected. | `core/identifiers.rs` |
| 1 | **Detector recall.** 23 catalog token formats, webhook URLs (secret segment only), program-specific password arguments (`curl -u`, `sshpass -p`, `redis-cli -a`, `mysql -p…`, `docker login -p`), secret-named setters. All seven misses of the 2026-10-20 held-out set are caught with no false alarms; those cases moved to the tuning corpus, so the **last blind recall figure is still 77.4%** until a fresh set by another author replaces it. | `core/secrets.rs` |
| 4 | **Information flow / Rule of Two.** Untrusted content = what a connected app returns, or a result with instruction-shaped text. Once a session holds untrusted content and protected values, `run_command` and MCP calls need a person's answer (`Approver::approve_forced`, default deny: `--yes`, auto-accept and API allowlists refuse). A destination (URL, host, email) seen only in untrusted content cannot be used without that answer. Recorded as `flow_guarded`; crew workers carry the flow state. | `core/flow.rs`, `core/agent.rs` |
| 5 | **Passports finished (part).** Saved with the session, spent acts included (a resume no longer re-issues a full passport); `basis` (consent or contract reference) on rules, passports and the API; erasure: `Session::erase`, `/erase REF`, `POST /sessions/{id}/erase`. | `core/rights.rs`, `core/vault.rs`, store, cli, api |

**#6, the Windows sandbox — write half built (2026-12-01).** `cipher --sandbox` (or
`tools.terminal.sandbox: true`) runs each command under a write-restricted copy of the owner's
token whose restricting SIDs are CIPHER's sandbox SID (`S-1-9-1-3263826473-1717656659-2024-1201`),
the logon SID and Everyone (NUL grants write only to Everyone). The project folder and a private
`%TEMP%` grant the sandbox SID write; `.git/hooks`, `.git/config`, `.cipher` and agent/editor
config deny it. Each command runs in a kill-on-close Job object. No administrator needed;
`cipher sandbox [status|remove]`. Verified through the real CLI: git, cargo and pip work inside;
writes to the profile, another folder and a git hook are refused by Windows.

**Network half, built the same day as an AppContainer** instead of Codex's account + firewall
(no administrator, no stored password): `--sandbox=offline` / `sandbox: offline` runs commands in
the `cipher.sandbox.offline` AppContainer with no capabilities: no internet, private network or
loopback. Its SID is granted write on the project and temp folder, denied the protected paths,
and granted read on the profile-resident toolchains on PATH plus `~/.rustup`, `~/.cargo`,
`~/.gitconfig`. Verified: curl and a Python socket get no connection inside (the same request
outside: HTTP 200); Python and cargo run; writes outside the project are refused. Git for
Windows cannot start in it (it opens NUL read-write, and NUL grants that only to Everyone, which
excludes AppContainers); `run_command` says so and points to the built-in git tools. Preparing
offline mode on this machine took about 30 s (Windows copies the read grants through the
toolchain trees); `cipher sandbox remove` takes everything off and deletes the container.
Still true of both modes: a folder
that grants Everyone write stays writable; first preparation of a very large tree is slow
(Windows copies the entry onto every file); not on by default; no switch in the desktop app yet
(the project file's setting applies there).

Not done from that list yet: the network half of #6, the published policy language and safe-action
auto-approval (#7), checkpoints/worktrees (#9), AGENTS.md/skills/hooks interop (#10), evidence
packaging and split retention (#11), the adversarial leak-test suite (#12), TPM/Hello vault key
(#13), surrogates (#14), headless/ACP (#15), DPDP breach templates (#16), the cost meter (#17).
Rights other than ACT are still not enforced in the loop.

## Implemented

- Model-driven agent loop with budgets (steps, tool calls, failures, repeats), approval,
  unknown-tool recovery.
- Secret detection in source/config; `protect` on every tool result and on the goal.
- Capability store (scoped, counted, expiring, revocable) and the re-hydration gate.
- `assert_clean`: refuses to send any request carrying a vaulted value to a non-local model.
- Provenance, nonce-fenced envelopes, instruction-shaped-content scan.
- Audit trail with per-ref `trace` and counter `summary`; no free-text field.
- 12 real tools: read/write/edit file, list, search code/files, git status/diff/log/add/commit,
  run_command with risk classification, ceiling and timeout.
- Workspace confinement (absolute, traversal, symlink).
- Providers: Ollama, OpenAI-compatible (OpenAI, DeepSeek, any `/v1/chat/completions`),
  Anthropic Messages.
- `cipher` CLI: one-shot and REPL, `--model`, `--privacy standard|strict|paranoid`,
  `--dir`, `--yes`, `init`, `audit`, `tools`, `doctor`, `/audit`, `/trace REF`, `/vault`.

Phase 2 added:

- `cipher init` and `.cipher/config.yaml`, merged **tighten-only** — a project file cannot
  choose a remote model or raise the shell ceiling. Verified live against a hostile config.
- Never-read paths (globs), enforced by the workspace, search, `git_diff` and the shell.
- Project secret patterns (regex, optional capture group), used by `protect` and the
  pre-commit scan.
- `git_add`, `git_commit` with a pre-commit scan of added lines.
- Enforced command timeout with process-tree kill; 64 KB output cap.
- Session trails saved to `.cipher/audit/*.jsonl`; `cipher audit [latest|ID]`.
- Fixes found along the way: refs for multi-word kinds (`EMPLOYEE_ID_01`) did not
  round-trip because three separate ref regexes disagreed — now one `REF_PATTERN`;
  `reference_count` was inflated by the example refs in the system prompt.

Phase 3 added:

- **Wire-level tests** (`crates/model/tests/wire.rs`): the real adapters and HTTP client
  talk to a local server playing each provider's side; the flagship task runs through all
  three formats and the assertions read the raw request bytes. Mutation-checked — with
  protection disabled, all three fail.
- **A live run of the actual `cipher` binary** over HTTP (a scripted stand-in for Ollama,
  `OLLAMA_HOST=127.0.0.1:11499`): 7 requests, the key in none of them, the never-read
  file's content in none of them, the fix on disk with the real key, the README injection
  flagged, the shell refused the credential.
- **`cipher report`** → `.cipher/report.html`: totals, per-session timeline with filters,
  and a per-reference **trace view** (stored → granted → spent → resolved). Verified in a
  browser against that live run: interactions work, no console errors, no horizontal
  scroll at 375px. Screenshot not captured (the app window was hidden).
- `OLLAMA_HOST` honoured; "local" now means a loopback host, so an Ollama on another
  machine is governed as remote. `0.0.0.0` (the bind-all value set on this machine) maps to
  loopback, as Ollama's own client does.
- Metric fixes found by building the report: `raw_values_exposed` was hardcoded to 0 and
  is now measured on every request; each gate refusal was recorded twice; the per-turn line
  printed "0 refused" under a refused call.
- The gate is checked **before** the owner is asked to approve a call, so nobody is asked to
  approve something that will be refused anyway.

Phase 4 added the **MCP tool gateway** (`crates/mcp`): JSON-RPC 2.0 over a child
process's stdio — initialize handshake, paginated `tools/list`, `tools/call`, per-call
deadline. Third-party tools obey every rule a built-in does, plus:

- they can never receive a protected value (`may_resolve` is empty, with no setting to widen it);
- they are registered as `mcp__{server}__{tool}` and cannot shadow a built-in;
- a description containing instructions aimed at the model (override, role change, false
  authority, policy talk) is refused registration and audited as an injection attempt —
  while an honest "List secrets in the vault" is not mistaken for poison;
- the server gets a minimal environment, plus only the variables the owner names;
- a project config can *declare* a server; only `--mcp NAME` starts one, and paranoid mode
  starts none.

Verified against `crates/mcp/tests/fixtures/server.py`, a real server process built to
misbehave (non-JSON banner, unsolicited notifications, pagination, a shadowing name, poisoned
and false-authority descriptions, an invalid name, a hang, an error, a leaked secret, an
environment dump), and live through the CLI. Not tested against a published third-party
MCP server.

## The desktop app (phase 15)

CIPHER as a Windows app rather than a terminal and a browser tab.

- **`CIPHER Desktop`** (`crates/desktop`, Tauri 2) — its own window, icon, taskbar and Start-menu
  entry; no terminal anywhere. A welcome screen (*Try the demo*, *Open a project folder…* with a
  native folder picker, the model to use with what is available on this machine, recent projects,
  reopen-last on start) and native menus: File (Open Project, Demo, Show in Explorer, Close
  Project, Quit), Model (Demo / Ollama / OpenAI / Anthropic — keyless ones disabled with a hint;
  switching restarts the project on that model), View (Reload, Open in Browser), Help (Quickstart,
  About).
- **One engine, not two UIs.** The window shows the console `cipher ui` serves, run as a hidden
  child (`cipher.exe ui --hosted`); the app reads its one-time sign-in link and navigates to it.
  `--hosted` ends the engine when its stdin closes. The console, when hosted (`?host=app`), talks
  about menus instead of terminals.
- **Boundaries:** the console page has no IPC (T57); the webview is pinned to the app's pages and
  its engine's port (T58); the engine never outlives the app (T59).
- **Builds with the GNU toolchain** — the old note that the desktop crate needed MSVC was wrong
  for Tauri 2. It links `WebView2Loader.dll`, shipped beside it; the WebView2 runtime is part of
  Windows 10/11 (the installer can fetch it if missing).
- **Installer** — `CIPHER_0.3.0_x64-setup.exe` (NSIS, 5.7 MB): per-user, no admin, Start-menu
  shortcut, uninstall entry "CIPHER 0.3.0 by Deep Pebble", with `cipher.exe` beside the app. Plus a
  portable zip. `scripts/package.ps1` builds both.

**Verified on this machine:**
- Dev and release builds launched; the window driven through WebView2 DevTools and the native
  menus driven by `WM_COMMAND`. The welcome screen; *Try the demo* → the console in the window,
  signed in; a goal that waited for approval, approved in the window, landed on disk with the real
  key intact; Close Project → back to the welcome screen with the engine stopped; Reload; Model →
  Ollama and back (engine restarted, title and checks updated); About dialog; reopen-last.
- The installer, silent per-user install: files, Start-menu shortcut and uninstall entry present;
  launched from the shortcut; child processes only WebView2 and the hidden engine; File → Quit
  left nothing running. Force-killing the app left no engine and closed the port.
- The portable zip, extracted and launched: it found and ran its own bundled engine.

Not verified: a machine without the WebView2 runtime; DPI scaling above 100% by eye; the GNU
linker drops Tauri's application manifest in favour of the toolchain's (long-path aware, no
common-controls declaration). Native dialogs and DPI still work (the runtime sets DPI awareness),
but this is noted rather than resolved.

## The product: console, demo, package (phase 14)

CIPHER as something a person can download, open and use — `cipher demo` to `cipher ui` to a zip.

- **Web console** (`cipher ui`, `crates/api/ui`, served from the binary — no build step, no
  dependencies). Sessions; a live conversation where every tool call appears as it happens and
  risky tools wait for *Allow once / Allow for this session / Deny*, with *Stop*; **Values &
  rights** (counters, the sealed intent, each value's passport, reveal — recorded — and revoke);
  the audit trail with filters and JSONL download; the **privacy playground** (one sentence, every
  target, by purpose and stage); **Saved trails** with receipt status; **Project & tools**;
  resume a saved session. Light and dark; works at phone width.
- **Console security** — one-time sign-in code in the URL fragment (works once, ten minutes,
  Enter for a new one); the console's own origin is the only browser origin accepted;
  `Sec-Fetch-Site` checked; strict CSP with no inline script or style; `textContent` only.
  `cipher serve` is unchanged and still refuses browsers. THREAT_MODEL T49–T56.
- **Live runs** in the core: `Session::observer` (each step as it finishes, protected) and
  `Session::cancel`; the API runs a live turn on its own thread with approvals answered from the
  page (`/live`, `/approve`, `/cancel`).
- **Demo model** (`--model demo`, `cipher_model::demo`) — a scripted stand-in, labelled "no AI"
  everywhere it appears and on every reply; held to the remote-model rules. Reads the file a goal
  names, makes `set KEY to VALUE` edits, searches, lists, delegates as a crew planner, reports
  refusals and failures.
- **`cipher demo [DIR]`** — a sample project with freshly generated fake secrets (a key, a DB
  password in a URL, a never-read `.env`, a note carrying a prompt injection), an intent, a
  passport rule, and the console on it. Refuses to write into a folder that holds other things.
- **Receipts on disk** — every trail (CLI and API) is saved with its SHA-256 chain
  (`cipher_store::trail`); `cipher audit verify [ID|all]` (non-zero exit on an edit or a broken
  chain); `cipher audit` shows receipt status; resuming warns about an edited trail.
- **Package** — version 0.2.0; `scripts/package.ps1` builds `dist/cipher-0.2.0-windows-x86_64.zip`
  (4 MB): one stripped `cipher.exe` that links only Windows system libraries, `QUICKSTART.md`,
  the docs, the clients, and a double-clickable `Start CIPHER demo.cmd`. `cipher --version`.

**Defects found while building this, fixed:**
- Resuming over the API started the audit empty, so the next save **replaced the saved trail**
  with a shorter one. It now continues the trail, and resuming a session that is already open is
  refused (`a_resumed_session_continues_its_trail_instead_of_replacing_it`).
- A tool error reached the model as plain text with no marker, indistinguishable from content;
  failed results are now prefixed `ERROR:` in the conversation.
- Console bugs caught in the browser: CSS `display` overriding `hidden`; a same-tab sign-in link
  (fragment change only) not signing in; the injection flag lost when a transcript was reloaded.

**Verified live, not just in tests:**
- The console driven in a real browser (the desktop app's browser pane), every view.
  Sign-in; a goal that read `config.py` (two secrets, shown only as references); an edit that
  waited for approval, then landed on disk with the real key intact; the meeting-note injection
  flagged; reveal; revoke, then a later edit touching the revoked value refused before any
  prompt; resume after a server restart with the revocation intact; light theme; phone width
  (no horizontal overflow); zero CSP violations.
- The **packaged** binary, extracted from the zip and run with only `C:\Windows` on `PATH`:
  `cipher demo`, sign-in, live run, approval, edit on disk, never-read `.env`, trail with intact
  receipts (15/15 checks), `cipher audit verify all` (intact; exit 1 after an edit).

Still true: no real model has driven CIPHER end to end — the demo model and stand-in servers
have. The console is single-user by design (one machine, one owner).

## Rights in the CLI and the API (phase 13)

The phase-12 rights layer, reachable from everything a person or program actually uses:

- **Project file** — `intent:` (`purpose`, `allow`, `forbid`, `bind`, `pin`) and `rights:`
  (`require`, `passports: [{kinds, purposes, act, ttl_secs, acts}]`), both `deny_unknown_fields`.
  Both only restrict (a passport is checked *in addition to* the gate), so the tighten-only rule
  lets the file set them freely.
- **CLI** — `--purpose`, `--allow a,b`, `--forbid a,b`, `--require-passports`. The project's
  intent and the flags combine so both apply (`IntentSpec::narrow`: allow lists intersect, forbid
  lists add, two purposes are an error). The lock is sealed against the real registry at start; a
  name that is not a tool (`git_comit`) is printed, because a misspelt forbid is a missing
  protection. Banner line, and REPL `/intent`, `/rights REF`, `/revoke REF` (saves at once).
- **API** — `POST /sessions` takes `intent`, `passports`, `require_passports`; new
  `POST …/intent` (seal once), `POST …/passports` (one root per value), `POST …/revoke`,
  `GET …/rights`. A request only narrows the server's rights: intents combine, request rules
  apply only to kinds the server's do not cover, `require_passports` can be switched on, not
  off. Unknown tool names in a request are a 400.
- **Clients** — `rights()`, `seal_intent`/`sealIntent`, `issue_passport`/`issuePassport`,
  `revoke`, and `intent`/`passports` on `session()`, in both the Python and Node clients.
- **Core changes this needed:**
  - `PassportRule`/`PassportPolicy`: passports minted as values are vaulted.
  - A value gets **one root passport**: `issue` refuses a second (`AlreadyIssued`) or a revoked
    value, because replacing a root could restore spent acts or undo a revocation.
  - Re-reading a value never buys more acts. An *expired* root is renewed on the next read with
    only the acts it had left; a spent or revoked one is not renewed.
  - **Revocation is now final for the session.** The gate's capability re-grant on re-read is
    skipped for a revoked value, which was a hole: before this, re-reading the file a revoked key
    came from quietly re-granted it. Revocations are also sealed into the saved session
    (`Contents.revoked`, `#[serde(default)]`, so older files still open) and restored on
    `--resume` and API resume.
  - `Store::save_session` saves revocations; `Store::save` keeps its old meaning.

**Verified live:**
- `cipher` REPL on a project with an intent and a passport rule: banner, `/intent` and
  `/rights` output.
- `cipher serve` driven with curl. Read a key, so a passport was issued. Wrote it back (one act
  spent, real value on disk). Forbidden `git_commit` refused despite approval. Revoked the key,
  re-read it, and the write was refused. No `sk-live` in any audit or rights response.
- Both client live checks (`test_client.py`, `test.mjs`) against `cipher serve` and a stand-in
  Ollama server (not a model): 35/35 checks each, including the eight new rights checks.

**A defect found on the way (phase 9 code):** `keyfile::is_wrapped` judged a key file protected
by its first byte being `{`. A plain key is 32 random bytes, so **1 in 256 newly created keys**
was misread as passphrase-protected. Every save and resume then failed with "needs a
passphrase" the owner had never set, and `cipher key status` called it protected. It surfaced as
an intermittent test failure; running eight copies of the resume suite at once reproduced it
(`NeedsPassphrase` from a fresh key). Fix: a plain key is exactly 32 bytes, the wrapped form is a
JSON object, so the length decides first. Existing keys are unaffected, and an unlucky key opens
again. Regression test added; 80 concurrent stress runs after the fix: 0 failures.

## CIPHER-H rights slice (phase 12)

[BLUEPRINT.md](BLUEPRINT.md) is now the master architecture. This phase builds the parts of its
Phase 1–3 that are enforceable without a model, on top of the existing capability gate:

- **Rights Engine** (`core/src/rights.rs`, §11/§21/§22) — a Rights Passport per ref: the six
  rights (KNOW, USE, INFER, REMEMBER, SHARE, ACT), each scoped to named targets; purposes;
  expiry; a count of acts. `PassportStore::delegate` refuses any child broader than its parent
  (extra right, target, purpose, lifetime or acts) — the §2 design law, as a type-level path:
  there is no method that widens a passport. Revocation cascades to every descendant.
- **Purpose** (§9) — a validated policy key (`[a-z][a-z0-9_]{0,31}`), safe to audit. A value
  authorised for `payment` is refused for `marketing`.
- **Necessity Engine** (`core/src/necessity.rs`, §8) — `Relevance::Prohibited`, withheld from
  every AI target including the local model (the owner still sees their own data), and
  stage-conditional necessity: the account is `Unnecessary` at `Stage::Verify` and `Required` at
  `Stage::Execute`. `govern_for(input, target, purpose, stage, vault)`.
- **Intent Lock** (`core/src/intent_lock.rs`, §15/§16) — sealed once per session
  (`Session::lock_intent`; a second lock is refused), SHA-256 fingerprinted into the trail.
  Allowed actions (default-deny), forbidden actions (beat allowed), bound refs, and pinned
  arguments ("amount must be exactly AMOUNT_01"). Checked before the gate and before the owner
  is asked; crew workers inherit it.
- **Rights at the execution boundary** (§17) — a call naming a ref with a passport needs
  `Act` for `tool:<name>` and the locked purpose; one act is spent per re-hydration.
  `Session::require_passports` makes a passport mandatory. `Session::revoke` closes passports
  and capabilities together. Crew workers share the planner's passports, so spent acts and
  revocations are shared, never copied.
- **CIPHER Receipts** (`core/src/receipt.rs`, §24) — the audit trail as a SHA-256 hash chain;
  `verify` names the first altered, dropped, inserted or reordered record; `head` is the value
  to anchor externally (a chain alone is tamper-evident, not tamper-proof).
- Six new audit events (`intent_locked`, `intent_refused`, `passport_issued`,
  `rights_exercised`, `rights_refused`, `passport_revoked`), shown by `cipher audit`/`report`.

Not built in this slice: CLI/config/API wiring and policy-minted passports (both done in phase
13, below); `cipher audit --verify`; KNOW/USE/INFER/REMEMBER/SHARE are recorded and checkable but
only ACT is enforced in the loop so far; semantic comparison of actions to intent (needs a model).

## API clients, and the two defects they found (phase 11)

`clients/python/cipher_client.py` and `clients/node/cipher.mjs`: dependency-free clients with the
same surface, each with a live check that runs against a real `cipher serve` and, given
`CIPHER_TEST_SECRET`, searches every response for that value.

Two rules are the client's own, because once a request is on the wire it is too late for either:
a token is never sent to a non-loopback URL (the API is unencrypted, so a stale `api.json` could
otherwise walk an operator token off the machine), and scope is explicit - `operator` or `viewer`,
no default. They also mirror the API's defaults instead of smoothing them over: empty `approve`,
`rehydrate` off.

Writing them found two real defects in the server, both fixed here, each now covered by a Rust
test that fails without the fix:

- **An unapproved write ran.** Only tools that set `requires_confirmation` (`run_command`,
  `git_commit`, MCP) ever consulted the approver, so over the API a caller sending `approve: []`
  still got `write_file` - it truncated the test project's `config.py`. API.md had already
  promised "unattended means deny"; the code was narrower than the document. Sessions now carry
  `confirm_from: Option<Risk>`, and the API sets it to `Medium`: anything that can change the
  project or run a command must be named. The CLI leaves it `None`, where a person watches each
  step and a harness that stopped before every edit would not be used.
  (`an_unattended_write_has_to_be_named_in_approve`, `a_read_still_needs_no_approval`,
  `a_confirmation_floor_makes_an_unflagged_tool_ask`, `a_floor_leaves_tools_below_it_alone`)
- **An exposure went unrecorded.** `rehydrate: true` returned real values and the trail said
  nothing - the one operation that takes a secret out of the vault and puts it on a socket was
  the one with no record of having happened. `output::rehydrate_for` records one `Rehydrated`
  event per distinct reference resolved; the API uses it for both `observed` and `reply`. Plain
  `rehydrate` stays pure, because the agent computes an owner-facing reply every turn whether or
  not anyone asks for it, and recording there would log exposures that never occurred.
  (`asking_for_the_real_value_is_recorded_as_an_exposure`,
  `handing_a_value_out_records_it_once_per_reference`,
  `a_reference_nobody_holds_is_left_alone_and_not_recorded`)

Verified live: both clients against a real `cipher serve` driven by a stand-in model, 24 checks
each, including that the refused write left the file byte-identical and that the secret appears in
no reply, step, audit record or privacy report. Both exit non-zero when a check fails.

## Project-declared crew roles (phase 10)

`.cipher/config.yaml` can declare crew roles: a role replaces a built-in of the same name or
adds a new one. `cipher roles` prints each role with the tools it can actually use *here*,
after the privacy mode and `tools.disabled` have had their say.

- **A role can only narrow.** Its tools are an allowlist filtered by the registry, so it never
  reaches past the mode — in paranoid mode the built-in coder and tester simply lose their
  writers and shell, and the listing shows that.
- **A brief is scanned like an MCP tool description.** It becomes a worker's *system prompt*
  and the config is repository content, so a brief that instructs the model (override, role
  reassignment, false authority, policy talk) is refused by name and the whole config fails.
  An honest "List the secret names this service reads" is still fine — that judgement now has
  one definition, `trust::directs_the_model`, shared with the MCP gateway.
- The `Role: {name}.` header is generated, not authored, so a brief cannot pass itself off as
  another role. Names are bounded; `planner` and `assign` are reserved; at most 12 roles and
  32 tasks per run.

Verified live: built-ins listed, a project role added, `reviewer` narrowed to `read_file`,
paranoid mode stripping tools from the listing, and a false-authority brief refused with
`exit 1`.

## Passphrase-protected vault key (phase 9)

`cipher key status | protect | change | plain`. Protecting wraps the existing data key —
XChaCha20-Poly1305 under an Argon2id-derived key (64 MiB, 3 passes, random 16-byte salt) —
so every saved session keeps opening and changing the passphrase rewrites one small file.
The cost parameters and salt are bound into the associated data, so they cannot be edited
down. The key file is only ever replaced atomically. A project can set
`sessions.require_passphrase: true`; with an unprotected key, sessions are then not saved at all.

The passphrase is typed without echo, or read from `CIPHER_PASSPHRASE` (`CIPHER_NEW_PASSPHRASE`
for `protect`/`change`) for unattended runs. Listing, removing and pruning sessions need no key.

Verified live: protect (238 ms at full cost in the dev build) → the earlier session still
resumed with the right passphrase; the wrong one refused; `change` rotated it; `plain` removed
it; `require_passphrase` made `doctor` fail and sessions stop saving.

Found while testing: `cipher sessions` asked for the passphrase just to list, and with no
terminal the prompt blocked forever — which would hang any CI job or scripted `serve`. Listing
is now keyless, and the prompt is skipped when there is no terminal. The resume error also
pointed at `cipher init` when the real problem was the passphrase; it now names the cause.

## Scoped multi-agent runs (phase 8)

`cipher --crew "goal"` (or `"crew": true` in the API) runs a planner that assigns tasks to a
researcher, coder, tester or reviewer. All of them — planner included — go through the same
`agent::run`, so protection, the leak check and the gate have one implementation.

| scope | enforced by |
|---|---|
| context | each worker's conversation starts with only the task text; the planner sees reports, not transcripts |
| tools | a per-session allowlist: tools outside a role are neither offered nor callable; the planner has none |
| authority | each worker has its own capability store — a researcher's read does not let the coder write |
| meaning | the vault is shared, so a ref means the same value to every agent |
| depth | workers cannot delegate; the crew has a task budget and each worker a step budget |

Verified by `tools/tests/crew.rs`, which reads back what each agent's model was actually
sent, and live with `--crew` on the real binary (researcher → coder; the fix landed with the
real key; no worker request contained the owner's goal; 0 key occurrences in 8 requests).

Found while building it: text that already contained a ref in a secret position
(`API_KEY = "CREDENTIAL_01"`, as a planner writes into a task) was being vaulted as a *new*
secret — a ref for a ref, caught by the leak check as a false alarm. `protect` now never
vaults a value that is a ref the vault already knows (not crew-specific: an owner quoting a
ref hit the same path). And "values protected" counted protection events, so a key read by
two agents showed as 2; it now counts distinct values.

## Local HTTP API (phase 7)

`cipher serve` exposes the same harness on `127.0.0.1` — see [API.md](API.md). Loopback only
with no option to bind elsewhere; operator and viewer tokens, fresh per start, in
`~/.cipher/api.json`; `Origin` or a foreign `Host` → 403 (DNS rebinding, browsers); JSON-only
bodies ≤ 1 MB; references not values unless the operator asks; tools needing approval are
refused unless the request names them; one turn per session at a time (409).

Verified with 12 tests over real HTTP (and raw TCP for the forged-`Host` case), and live:
`cipher serve` driven with `curl` — 401 without a token, 403 for the viewer creating a session
and for a browser `Origin`, the reply carrying `CREDENTIAL_01` and not the key, the viewer's
trace free of the key, and 0 key occurrences in the 2 requests to the (stand-in) model.

## Sessions sealed at rest (phase 6)

`cipher --resume` continues the latest session, `--resume=ID` a named one; `cipher sessions`
lists them, `sessions rm ID` overwrites and deletes one, `sessions prune` removes expired ones.

- Each session (messages **and** vault) is one XChaCha20-Poly1305 ciphertext in
  `.cipher/sessions/ID.session`, with a fresh random nonce per save and the plaintext header
  as associated data — an edited header (e.g. to dodge expiry) or a transplanted ciphertext
  fails to decrypt. Saves are atomic.
- The key is 32 random bytes in `~/.cipher/vault.key` (or `$CIPHER_HOME`), never in the
  project, so a copied, synced or committed project folder carries only ciphertext.
- **Grants are not saved.** After a resume a ref from history is refused until the file is
  re-read, which re-grants it the ordinary way. Refs keep their meaning: numbering continues,
  so no ref is reused for a different value.
- Vault values and sealed buffers are zeroized on drop (best-effort, see THREAT_MODEL.md).
- Retention defaults to 7 days (project file may set 1–30); an expired session is refused.

Verified live across two real processes of the `cipher` binary: run 1 read `config.py`; run 2
resumed, its immediate write-back was refused, the re-read re-granted it, the write landed
with the real key intact; the first request of run 2 carried the full history; the key
appeared in none of 6 requests and not in the session file.

## Secret detection — measured (phase 5)

`cipher bench` (or `cargo run --release -p cipher-core --example bench`) scores the detector
against two labeled sets in `crates/core/benchdata/`. Synthetic tokens are stored with `§`
breaks so repository secret scanners do not flag them; the loader removes them.

| set | cases | precision | recall |
|---|---|---|---|
| tuning corpus, **before** this phase | 74 | 100% | 44.2% |
| tuning corpus, after | 74 | 100% | 88.4% |
| **held-out** (written after tuning, never tuned against) | 23 | **90.0%** | **64.3%** |

**The held-out row is the number to believe.** The detector was fitted to the tuning corpus,
and the corpus was written by the same hands as the detector; the gap between 88% and 64% is
the overfitting, shown rather than hidden.

The baseline showed the detector missed every unquoted value — `.env`, YAML, INI, compose,
Kubernetes — and every HTTP credential, and had a regex bug that meant a field named just
`password`/`token`/`secret` could never match (only prefixed names like `DB_PASSWORD`). That
same bug had been *hiding* false positives on `author`, `secretary`, `tokenizer`; fixing it
required a rule for names that describe a secret (`_url`, `_file`, `_ttl`, `_field`…).
Unquoted values must mix letters and digits and not read as code, so `password = get_password()`
and `token = self.token` stay clean.

The misses and the one false alarm this phase left are fixed in round 2 below.

### Round 2: the known misses (2026-10-20)

Method, in commit order:
1. `0ad97c8`: a **new** held-out set (31 secrets, 16 negatives) was written and scored against
   the unchanged detector before any detector code was touched.
2. The first held-out set had now been used to choose the fixes, so it stopped being a
   held-out set. It moved into the tuning corpus as `formats` plus negatives.
3. The fixes were made against the tuning corpus only, and the new held-out set was scored
   once afterwards.

| set | cases | precision | recall |
|---|---|---|---|
| tuning corpus, after round 2 (now includes the old held-out set) | 97 | 100% | 96.5% |
| **new held-out, before** round 2 | 47 | 100% | 71.0% |
| **new held-out, after** round 2 | 47 | **100%** | **77.4%** |

Fixed:
- XML `<password>` elements.
- `--password=` / `--token …` flags.
- `NAME=value` inside a command (`docker run -e`, `env`, libpq strings). It must end at a word
  boundary, so `connect(host, password=db_pass2)` stays clean.
- `.netrc` entries, keyed on `machine`.
- GitLab `glpat-` tokens.
- Secret-named HTTP headers (`PRIVATE-TOKEN:`, `X-API-Key:`).
- Version strings no longer count as values, which fixes the `"jsonwebtoken": "^9.0.2"` false
  alarm.
- Two of the four `hard` cases:
  - a base64 blob is decoded, and flagged only when the whole decoded string is a known key
    shape;
  - a key split across `"…" + "…"` is joined, and every piece is protected when the join is a
    known key shape.

**A caveat on the held-out gain.** The "before" run printed the new set's misses, so they were
seen before the fixes were written. No rule was written for any of them. The two that are now
caught (`X-API-Key` header, libpq `password=`) were picked up by the header and inline rules,
which were written for the tuning cases `ho-gitlab-header` and `ho-docker-run`. Read +6 points
as an upper bound on what was learned, not a clean blind number. The next round needs a third
held-out set.

Still missed, left as misses:
- Tuning `hard`: a shapeless value in an innocently named variable, and a value in a comment.
  Both need entropy and context judgement that the current rules cannot make without false
  alarms.
- Held-out:
  - short flags (`curl -u user:pass`, `sshpass -p`, `redis-cli -a`);
  - webhook tokens in URL paths (Discord, Slack);
  - Vault `hvs.` tokens;
  - setter calls (`setPassword("…")`).

Throughput fell from ≈ 29 to ≈ 19 MB/s (release, same held-out corpus) with the eight extra
passes. For a harness that scans files on read, that is still fast.

The flagship claim is proven by
`tools/tests/end_to_end.rs::the_model_fixes_a_file_it_was_never_allowed_to_read_the_secret_of`:
a model reads `config.py`, rewrites it with a fix, the file on disk keeps the real API key
and database password, and the model's transcript contains neither.

## Bring your own model, and connected apps (v0.4.0)

**Models.**
- Presets:
  - this computer: Ollama, LM Studio, llama.cpp, vLLM
  - free tier: OpenRouter, Groq, Gemini, Mistral, Cerebras
  - paid: OpenAI, Anthropic, DeepSeek, Together
  - any OpenAI-compatible endpoint
- A local preset counts as on-device only at a loopback address. A custom endpoint is always
  treated as remote, since loopback can be a proxy.
- Keys come from the environment, else Windows Credential Manager.
- Providers that reject native tools switch to prompted tool calls.

**Apps over MCP.**
- Remote servers over Streamable HTTP, with bearer tokens from the credential store.
- Server secrets from the credential store.
- Images and audio saved, not replayed. Resources as tools. Per-tool auto-approve and disable.
- A per-user connections file with eight presets and import from Claude Desktop / Cursor
  configs, in the CLI (`cipher connections`) and on the app's welcome screen.

**The console as a coding-agent workspace.**
- Sessions sidebar (search, new, close, resume), a centred conversation with tool steps as
  compact expandable rows, and a side panel for Changes, Files, Values and Audit.
- Permission modes, enforced by the engine (`mode` on a live run): *Ask first*; *Auto-accept
  edits* (write tools are approved, everything else still asks); *Plan mode* (the session's
  tools are narrowed to read-only ones for that turn, and the plan-mode note given to the model
  is removed from the conversation afterwards). Shift+Tab cycles them.
- Approvals answer to 1/2/3, Esc stops a turn, a message typed while CIPHER works is queued.
- The desktop welcome screen uses the same layout: recent projects in a sidebar.
- Fixed on the way: *Stop* sent no request body and was refused with 415; a masked secret in
  the file viewer showed as `[object HTMLSpanElement]`.

**Verified:**
- Against stand-ins: a stdio fixture server and an in-process HTTP server, plus mock model
  servers.
- The console, in a browser against the demo model: an approval answered with `1`, a plan-mode
  turn (read only, the write refused), *Go ahead* with auto-accept, the Changes, Files and
  Values panels, light and dark, phone width.
- The Blender preset connected for real on the build machine (`uvx blender-mcp`, 11 tools)
  without Blender itself running.

**Not verified:**
- No real model has driven any of this.
- No real remote MCP server (GitHub's) has been called.
- No Blender scene was changed.
- `notifications/tools/list_changed` is deliberately not acted on: the tool list is read once
  per session, and a tool that changed by the next session is refused by its pin.
- OAuth sign-in for remote servers is not supported; only bearer tokens are.

## Not verified

- **No live *model* run.** The binary has run end to end over real HTTP, but against a
  scripted stand-in, not a model. Ollama is not installed on this machine and no API keys were
  used. Every agent test uses the `Scripted` provider. The three HTTP adapters are
  tested at the serialize/parse level only; they have never talked to a real endpoint.
  First thing to do: `ollama pull qwen2.5-coder:7b`, then `cipher doctor`, then
  `cipher "list the files and summarise the project"`.
- **cipher-desktop** source was ported to the new API but **not compiled** (the
  MSVC/Tauri check was skipped).
- **site/** (the browser demo) was not rebuilt. `crates/wasm` compiles and keeps the
  field names `site/main.js` reads, but `site/pkg/` still holds the old build and needs
  `wasm-pack build crates/wasm --target web --out-dir ../../site/pkg`.

## Not implemented

Listed so nobody mistakes them for features:

- Rights other than ACT enforced in the loop; `cipher audit --verify` over saved receipts;
  delegating narrower passports to crew workers (they share the planner's)
- Per-target YAML policy rows (e.g. "remote_llm: location: pseudonymize") — the config sets
  modes, ceilings, paths and patterns, not the firewall's per-kind actions
- OS keychain / DPAPI storage for the key (the passphrase is the stronger option that exists)
- Streaming responses from a model provider (a turn is one request and one reply)
- Published packages for the clients - no pip or npm entry, no versioning; each client is one
  file you copy. No async Python client, and no TypeScript types beyond the JSDoc
- Project / semantic memory beyond the existing `memory::evaluate` decision
- Sandboxing beyond workspace cwd and the risk ceiling
- git branch/stash/checkout as dedicated tools (reachable only via `run_command`)
- TLS, or any non-loopback bind for the API; streaming responses from the API
- MCP over HTTP/SSE transports (stdio only), MCP resources and prompts (tools only)
- Parallel workers (tasks run one at a time); per-role step budgets
- A *live* dashboard (the report is regenerated on demand, not streamed during a session)
- A larger, independently-written detection corpus (the current one is ~100 cases, same author)
- Benchmarks beyond detection: agent task success, token overhead, model performance with protected context
- Semantic-equivalence guard

## Design decisions worth knowing

- **One tool trait with structured JSON arguments.** The old `(EntityKind, String)` trait and
  the intent→tool lookup-table planner were removed; a model plans now.
- **Absolute paths are refused**, not canonicalized and compared.
- **A ref-shaped token not in the vault is ordinary text** — otherwise `SHA_256` breaks.
- **Command substitution is refused**, not classified.
- **Capability ids are a counter**; unforgeability is structural (no input channel), and
  the docs say so.

## Known limitations

See THREAT_MODEL.md § Residual risks.
