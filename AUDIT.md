# Functional audit — 2026-11-13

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
