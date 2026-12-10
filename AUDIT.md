# Functional audit — 2026-12-11 (v0.5.0)

Every suite run against the release build in `dist/` (`CIPHER_0.5.0_x64-setup.exe`, sha256
`45a4785b…7d12`; the zip `9c8540c9…9810`), after the fixes listed below. Run again with the
suites in `e2e/` (see `e2e/README.md`).

## Result

| what | how | checks | result |
|---|---|---|---|
| Rust tests, every crate, the desktop shell included | `cargo test --workspace` | 499 | all pass |
| CLI and HTTP API: every command, permission modes, sessions, trails, keys, connected apps, `cipher serve`, the wire formats against fake servers (every request searched for the project's secrets), **`cipher models available`** | `python -I e2e/cli_api.py` | 114 | all pass |
| Web console, every feature, checked against the files on disk; **the key question before saving, the model list from the provider** | `node e2e/console.mjs` | 53 | all pass |
| Desktop app: **opens on API keys, no demo offered, a key under the wrong provider recognised over IPC**, opening a project, the console in the window, the IPC boundary (seven commands, the two new ones included, refused to the console), one instance, no orphaned engine, reopening | `node e2e/desktop.mjs` | 24 | all pass |
| Package: checksums, contents, the engine with a bare PATH, no machine paths in any binary | `e2e/package.ps1` | 12 | all pass |
| Every console view and state, light, dark and phone width | `node e2e/screenshots.mjs` | 26 views | rendered and reviewed |
| The desktop shell in both themes, every state (no key, stored, connected, refused, a key under the wrong provider, the model list, keyboard navigation) | the real `ui/` files with a stand-in for IPC, in a browser | by hand | reviewed |
| The landing page, dark and light, desktop and phone (no horizontal overflow at 390 px), with and without motion | a local server | by hand | reviewed |
| **A real provider**: the owner's stored Google key against Google's API, for a completion and for a model listing | `cipher models test gemini`, `cipher models available gemini` | 2 | refused by Google (`API_KEY_SERVICE_BLOCKED`), and both now say what to do about it |

## Defects found and fixed

| # | what was wrong | why it mattered | fixed |
|---|---|---|---|
| 1 | With no project open, *File → Open Project…* fell back to the scripted demo model. | A project could open on a model with no AI behind it, silently. | the provider used last, else Ollama when running, else OpenRouter — and it says so if that does not answer |
| 2 | The scripted demo was offered in the app: a first-screen card, *File → Open the Demo Project*, *Model → Demo*, and the console's model lists. | The owner wants working mode from the first minute. | removed from the app; the console lists it only in a session started with `cipher demo` |
| 3 | A key pasted under the wrong provider was stored, then failed with a generic refusal. | The commonest first-run failure, and the one the owner hit: a Google Cloud key filed under Gemini. | the key's shape is checked first — "This looks like an Anthropic key, not an OpenAI one" — in the app, the console and the terminal |
| 4 | Google's `API_KEY_SERVICE_BLOCKED` was explained as "wrong, expired, or not allowed". | True, but no help: the fix is almost always that AI Studio and Cloud keys are not interchangeable. | each Google reason (`…SERVICE_BLOCKED`, `SERVICE_DISABLED`, `API_KEY_INVALID`) says what to do; verified against Google |
| 5 | Model names were typed from memory. | Providers rename and retire models; a stale default fails at the first request. | the model field lists what the provider reports for this key (`cipher models available`); a listing never follows a redirect with the key |
| 6 | After a restart the app forgot which keys had answered. | Every provider looked equally untested. | the last real check is kept (never a key; error text scrubbed of anything key-shaped), shown as "checked 2 h ago"; opening a project still needs a fresh answer |
| 7 | An error raised on one view of the old welcome page appeared inside another, hidden one. | Failures could be invisible. | one notice area above every view |
| 8 | The console's settings fell back to the demo when the current provider was not in the list. | Same as 2. | falls back to the first ready provider |
| 9 | The landing page's social card cut its own text off ("…for a tool you approved   ed"). | Every shared link showed it. | redrawn, black and white |
| 10 | QUICKSTART.md (shipped inside the installer) named the 0.3.0 installer and a welcome screen two versions old; the README and the download page told people to press *Try the demo*. | The first document a new owner opens was wrong. | rewritten for the keys-first app |
| 11 | `e2e/cli_api.py` could not run twice: git's read-only object files stopped its clean-up. | The suite only worked on a fresh checkout. | clean-up clears the read-only flag |
| 12 | The console suite's stand-in server answered `GET /models` with a chat reply, and each such request shifted its scripted replies. | A listing would have quietly reordered the conversation under test. | it answers listings as a server would, outside the script |

Found while making the black-and-white versions and fixed before release, so not counted above: a
doubled border on warning pills, a legend whose four swatches became identical without colour,
a refusal reason struck through so it was hard to read, and "a Anthropic" in the new question.

## Behaviour worth knowing

- **Black and white is the design, not a theme.** States are told apart by shape: filled (ok),
  half or dashed (warning), inverted (refused, failed), hatched (blocked), boxed (a reference).
- **A remembered check is shown, never trusted.** The keys screen says "connected · checked 2 h
  ago"; *Choose a folder* asks the model again before anything opens.
- **The key question is a hint, not a gate.** "Keep it under …" stores it where the owner said.
  Custom endpoints are never questioned: a proxy may take another provider's keys.
- **Panels wait for the turn.** While an approval is pending, the console's Values and Audit
  panels load once it is answered — reads wait for the turn, by design.
- **8 GB machines:** `cargo test --workspace` at full parallelism stalls in the linker (six
  debug links at once exhausted memory here); `-j 2` runs it cleanly. Desktop and installer builds
  need a path without spaces: see the build note in the repo's scripts.

## Not tested, and why

- **A real model driving CIPHER end to end.** The only key on this machine (Google) is refused
  by Google for this API. Every wire format was driven against stand-ins, every request searched
  for secrets. One working free-tier key — Gemini from aistudio.google.com, Groq or OpenRouter —
  closes this.
- **Secret detection's seven known misses** (webhook URLs, `curl -u`, `sshpass -p`, `redis-cli -a`,
  a Vault token, a Java setter): they come from the held-out benchmark set, which is never tuned
  against; fixing them by name would make the reported recall meaningless.
- **The Windows resource merge warning** at link time (".rsrc merge failure: multiple
  non-default manifests"): 0.4.0 shipped with the same; the app runs and passes its suite.
- **Other machines**, high DPI, no WebView2, macOS and Linux (no builds are provided for those).

---

# Earlier audit — 2026-11-13 (v0.4.0)

v0.4.0, every function and capability, each one exercised against the shipped binaries. Run
again with the suites in `e2e/` (see `e2e/README.md`).

## Result

Everything below passes on the release build in `dist/`, after the fixes listed further down.

| what | how | checks | result |
|---|---|---|---|
| Rust tests, every crate | `cargo test --workspace` | 434 | all pass |
| CLI: every command, the three permission modes, sessions, trails, keys, connected apps | `e2e/cli_api.py` | 72 | all pass |
| HTTP API (`cipher serve`): auth, scopes, origin and host checks, approvals, rehydration, intents, passports, revocation, resume | `e2e/cli_api.py` | 30 | all pass |
| Model wire formats against fake servers (custom endpoint, prompted tool calls, LM Studio, Ollama, a connected app's tool) — every request searched for the project's secrets | `e2e/cli_api.py` | 11 | all pass |
| Web console, every feature, checked against the files on disk | `e2e/console.mjs` | 51 | all pass |
| Desktop app: welcome screen, opening a project, the console in the window, IPC boundary, one instance, no orphaned engine, reopening | `e2e/desktop.mjs` | 20 | all pass |
| Package: checksums, contents, runs with a bare PATH, no machine paths in the binaries | `e2e/package.ps1` | 12 | all pass |
| Python and Node API clients | their own test suites, against a live `cipher serve` | every check | all pass |
| Browser build (the landing page's live demo) | `cargo check -p cipher-wasm --target wasm32-unknown-unknown` | — | compiles |
| A real third-party MCP server | `cipher connections test blender` (`uvx blender-mcp`) | — | connects, 12 tools, none refused |
| Every view, light and dark, desktop and phone width | `e2e/screenshots.mjs` | 26 views | rendered and reviewed |

## Defects found and fixed

| # | what was wrong | why it mattered | fixed in |
|---|---|---|---|
| 1 | **The terminal never asked before writing a file.** The CLI set no approval floor, so only tools marked "always ask" (commands, commits, apps) waited; `write_file` and `edit_file` ran unasked. | The app and the console promise that changes wait for approval. The terminal broke that promise silently. | `13b6d76`: the CLI asks before anything at medium risk or above, and gains the console's modes (`--mode ask \| auto-edits \| plan`, `/mode`) |
| 2 | `#/audit` opened the session's Audit *panel*, not the Audit trails *page*. | A reload, back/forward or a link landed on the wrong view. | `a39acc3` |
| 3 | On a phone, opening the sessions drawer blanked the conversation behind it. | The main view slid into the drawer's zero-width column. | `a39acc3` |
| 4 | Dialogs with long content pushed their buttons out of view (the intent dialog's *Create* was unreachable without scrolling the whole dialog). | Looked broken; easy to think the dialog had no action. | `a39acc3` |
| 5 | Toasts covered the message box; switching mode and queueing a message each raised one. | Covered what you were typing; noise. | `a39acc3` |
| 6 | Timeline times wrapped onto two lines; the playground's dropdowns stretched full width. | Cosmetic. | `a39acc3` |
| 7 | `cipher models` said Ollama, LM Studio, llama.cpp and vLLM were "ready" whether or not they were running (`cipher doctor` said otherwise). | Sent people to a model that would fail on the first message. | `13b6d76`: probes the loopback address |
| 8 | The demo project was not a git repository, so the Changes panel said "nothing to compare against". | The demo's best moment — an edit that keeps the real key — never showed as a diff. | `13b6d76`: committed to a fresh repository (`.env` ignored); older demos are upgraded on open |
| 9 | `@conf` offered `.cipher/config.yaml` before `config.py`; Ctrl+K the same. | File matches were alphabetical, not by how well they matched. | `13b6d76`: ranked by file name, then path length |
| 10 | Saved sessions were listed only by date and time. | Impossible to tell which one to resume. | `13b6d76`: listed by first message, read by unsealing with the engine's key; nothing added to the plaintext header on disk |
| 11 | `cipher connections help` printed the general help. | Minor. | `13b6d76` |

Found during the redesign the day before, and fixed then: the console's Stop sent no request body
and was refused with 415 (Stop had never worked), and a masked secret in the file viewer showed as
`[object HTMLSpanElement]`.

## Behaviour worth knowing (by design, now documented)

- **The terminal shows you real values; the console does not.** The CLI restores values in the
  reply it prints, because the terminal is the owner's. The console keeps references until you
  press *Reveal*, which is recorded in the trail. In both, the model was sent references only
  ("0 raw values sent to a model").
- **Paranoid mode allows the demo model.** It runs on this device and sends nothing anywhere.
  A remote endpoint is refused.
- **The console page inside the app can see `window.__TAURI__`, but cannot use it.** Every app
  command called from the console's origin is refused by the access control list (`state`,
  `connections_state`, `save_key`, `open_project`, `open_link` all checked).
- **Secret detection:** 100% precision, 77.4% recall on the held-out set. The seven known misses:
  a `curl -u user:pass`, Discord and Slack webhook URLs, a Vault token, `sshpass -p`, a Java
  setter call and `redis-cli -a`.

## Not tested, and why

- **A real model.** By decision, only the harness for now. Every wire format was driven against
  fake servers instead, and every request was checked for secrets.
- **Anthropic's wire format end to end.** Covered by unit and wire tests only.
- **A real remote MCP server** (GitHub's): it needs a token, and OAuth is not supported.
- **Changing a Blender scene.** Blender itself was not running; the server connected.
- **Running the installer.** It would install over the 0.3.0 on this machine. Its checksum and
  contents were checked; the same files run from the zip.
- **The app's native menus.** The WebView cannot reach them; they were checked in 0.3.0.
- **Other machines.** Another Windows version, high DPI, a machine without WebView2, macOS and
  Linux (no builds are provided for those).
