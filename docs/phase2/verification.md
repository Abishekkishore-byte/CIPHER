# CIPHER-H Phase 2 — Phase A verification matrix

Date: 16 December 2026. Build inspected: 0.6.6 (`1d97bf5`) plus uncommitted Phase 2 fixes.

## How to read this

- **Evidence** names where the behaviour lives in the code, or which automated check exercises it.
- Each status rests on code inspection, a test that ran, or a live run. Nothing is marked
  VERIFIED on a unit test alone when the feature needs a native desktop workflow.
- **Suites** referred to below, all run against the 0.6.6 release build on 16 Dec 2026:
  - `e2e/cli_api.py` — 116/116
  - `e2e/console.mjs` — 53/53
  - `e2e/desktop.mjs` — 25/25
  - `e2e/package.ps1` — 12/12
  - `cargo test --workspace` — green
- **Live Gemini run** (0.6.5, 16 Dec 2026): 29 requests, 0 signature errors, 0 secrets on the wire.

Statuses: VERIFIED · PARTIAL · NOT IMPLEMENTED · BROKEN · BLOCKED · UNSAFE.

## A. Branding and desktop experience

| Feature | Status | Evidence | Test performed | Problems | Required action |
|---|---|---|---|---|---|
| CIPHER-H logo | BROKEN → fixed | `brand.svg` draws its wordmark in a fixed dark colour | Screenshot in the dark theme | Wordmark invisible on dark backgrounds (app and console) | **Fixed:** H mark plus live text in the theme colour |
| Windows app icon | VERIFIED | `crates/desktop/icons` | Installed 0.6.6; taskbar and shortcut checked | — | — |
| Desktop app launches | VERIFIED | `desktop.mjs` | Launch, IPC, single instance | — | — |
| No browser demo as primary | VERIFIED | `main.rs` never starts demo sessions | `desktop.mjs` | Console still *offers* the demo model as an option | Remove demo from pickers in Phase C |
| No fake sample data | VERIFIED | — | Inspection | — | — |
| Navigation and controls | BROKEN → fixed | `style.css` `.busy` | Your screenshot | In-progress statuses shared the `.busy` class with the full-screen overlay, so every "Trying…" or "checking…" blurred the whole window | **Fixed:** overlay renamed `.overlay` |
| Light and dark modes | PARTIAL | Console: theme toggle. App: follows the OS only | Screenshots | No theme choice inside the app | Phase C design system |
| Persistent preferences | PARTIAL | `desktop.json` (model picks), `localStorage` (console theme) | `desktop.mjs` | Split across two stores | Phase C |
| Keyboard shortcuts | VERIFIED | Console: Ctrl K, Shift Tab, Esc, 1/2/3 | `console.mjs` | Desktop Home has none beyond Enter | Phase C |
| Command palette | PARTIAL | Console Ctrl K: sessions, files, pages | `console.mjs` | Cannot switch project or model, connect apps, or run workflows | Phase D, universal palette |

## B. Chat and attachments

| Feature | Status | Evidence | Test performed | Problems | Required action |
|---|---|---|---|---|---|
| Real model-backed chat | VERIFIED | Live Gemini run | Live, 29 requests | — | — |
| Streaming responses | NOT IMPLEMENTED | No `stream: true` in any adapter. Console polls step events | Inspection | Tool steps appear live; model text arrives whole | Streaming adapters (OpenAI-compatible, Anthropic, Gemini) |
| File attachments | **VERIFIED (0.7.0)** | `agent::with_attachments`, `POST …/run` `attachments` | `core/tests/attachments.rs`; `cli_api.py` (11 checks); `console.mjs` (11 checks); `desktop_clipboard.mjs` | PDF and Office files are refused with a reason | PDF text extraction later |
| Image attachments / multimodal input | **VERIFIED (0.7.0)**, live provider BLOCKED | `Message::User.images`. Wire format per adapter | Unit tests for OpenAI, Vertex, Anthropic and Ollama wire formats | Not yet sent to a live vision model from this machine | Run once with a live key |
| Multi-file attachments | **VERIFIED** | Up to 10 per message | e2e | — | — |
| Clipboard text paste | VERIFIED | Plain text field | Manual | — | — |
| Clipboard image / screenshot / Explorer-file paste | **VERIFIED (native)** | `paste` handler | `e2e/desktop_clipboard.mjs`: the real Windows clipboard (bitmap, CF_HDROP file list) and a real Ctrl+V in the packaged app | — | — |
| Drag and drop | **VERIFIED** | `disable_drag_drop_handler` plus the composer drop | CDP native drag in the packaged app. A drag from Explorer by hand was not done (screen locked) | — | Manual check |
| Session persistence | VERIFIED | Sealed sessions (`store`) | `cli_api.py` resume checks | — | — |

## C. Workspace and projects

| Feature | Status | Evidence | Test performed | Problems | Required action |
|---|---|---|---|---|---|
| Open folder / recent projects | VERIFIED | `open_project`, `recent` | `desktop.mjs` | — | — |
| Multiple projects at once | PARTIAL | One engine per window | Inspection | Switching closes the current project | Phase G |
| File explorer | PARTIAL | `api/browse.rs`: list, read, index, changes | `console.mjs` | Read-only | — |
| Create / rename / copy / move / delete | NOT IMPLEMENTED (UI) | The agent can write files; the owner cannot from the UI | Inspection | — | Explorer operations through the workspace boundary and audit |
| File search | VERIFIED | `search_files`, palette | `console.mjs` | — | — |
| Project instructions | NOT IMPLEMENTED | No `CIPHER.md` / `AGENTS.md` loading | Inspection | — | Load into the system prompt, scanned and protected |
| Workspace boundaries | VERIFIED | `tools/workspace.rs` | `cargo test` (path escape tests) | — | — |

## D. Models and providers

| Feature | Status | Evidence | Test performed | Problems | Required action |
|---|---|---|---|---|---|
| Gemini (AI Studio) | VERIFIED | Live run | Live | — | — |
| Gemini thought_signature recovery | VERIFIED | `openai.rs` resend on refusal | Live: 0 errors in 29 requests | — | — |
| Multiple Gemini profiles | PARTIAL | Named API profiles (0.6.1) in the CLI config | `cli_api.py` | Not reachable from the desktop app | Phase D connections |
| OpenAI-compatible, Anthropic, Ollama, Vertex, custom | PARTIAL / BLOCKED | Adapters plus fake-server tests | `cli_api.py` fake servers | No live keys here for OpenAI or Anthropic | BLOCKED on credentials |
| Connection testing | VERIFIED | `test_model`, `/models/test` | e2e | — | — |
| Model discovery | VERIFIED | `list_models` | Live (Gemini), fake servers | — | — |
| Paste-any-key | VERIFIED | `connect_any_key` | `cli_api.py` unknown-shape and scope checks; live in 0.6.0 | — | — |
| Favourites / searchable picker / per-project and per-agent models | NOT IMPLEMENTED | — | — | — | Phase E routing |
| Provider fallback | NOT IMPLEMENTED | — | Inspection | Only the 429 retry and retired-model successor | Phase E routing |
| Secure credential storage | VERIFIED | `keyring` (Credential Manager / Keychain) | `desktop.mjs`, manual | — | — |

## E. Integrations and MCP

| Feature | Status | Evidence | Test performed | Problems | Required action |
|---|---|---|---|---|---|
| Local MCP (stdio) | VERIFIED | `mcp/lib.rs`, fixture server | `cli_api.py` | — | — |
| Remote MCP (HTTP) | PARTIAL | `connections.rs` URL entries | Inspection | Not tested live | Test against a real remote server |
| Tool discovery / execution | VERIFIED | fixture | e2e | — | — |
| Tool pinning (rug-pull guard) | VERIFIED | `mcp/pins.rs` | `cargo test` | — | — |
| Per-tool permissions | PARTIAL | Rights passports scope tools per session | Inspection | No per-tool on/off in the UI | Phase E integrations |
| Real services (GitHub, Slack, …) | BLOCKED | — | — | No credentials | — |

## F. Agent

| Feature | Status | Evidence | Test performed | Problems | Required action |
|---|---|---|---|---|---|
| Ask / Auto-edits / Plan modes | VERIFIED | `MODES`, engine gate | `console.mjs`, live | — | — |
| Separate Agent and Review modes | PARTIAL | "Review with CIPHER" button; Crew mode | `console.mjs` | Not modes of their own | Phase E agent profiles |
| Multi-step execution and approvals | VERIFIED | Engine | Live run | — | — |
| Cancellation (Esc) | VERIFIED | `/sessions/:id/stop` | `console.mjs` | — | — |
| Retry on 429 | VERIFIED | Live run (one 429 retried) | Live | — | — |
| Diff view / undo an edit | VERIFIED | Changes panel, `Undo config.py` | `console.mjs` | — | — |
| Checkpoints | PARTIAL | `core/checkpoint.rs` per write | `cargo test` | Per file only; no task-level restore | Phase E checkpoints |

## G. Privacy and security

| Feature | Status | Evidence | Test performed | Problems | Required action |
|---|---|---|---|---|---|
| Secret detection and references | VERIFIED | `core/secrets.rs`, `vault.rs` | Live: 0 secrets on the wire | — | — |
| Rights passports / capabilities / scoped restore | VERIFIED | `rights.rs`, `capability.rs` | `cargo test`, e2e | — | — |
| Injection flagging (flow / trifecta) | VERIFIED | `flow.rs` | Live run flagged the planted note | — | — |
| Audit trail | VERIFIED | `audit.rs`, `store/trail.rs` | e2e | — | — |
| XChaCha20-Poly1305 sealed sessions | VERIFIED | `store/keyfile.rs` | `cargo test` | — | — |
| Destructive-operation gate | VERIFIED | `gate.rs` | e2e | — | — |

## H. Updater and packaging

| Feature | Status | Evidence | Test performed | Problems | Required action |
|---|---|---|---|---|---|
| Windows installer (NSIS) | VERIFIED | `package.ps1` | `e2e/package.ps1` 12/12; installed 0.6.6 over 0.6.5 | — | — |
| Portable zip | VERIFIED | `dist/cipher-0.6.6-windows-x86_64.zip` | `package.ps1` | — | — |
| Upgrade keeps keys and settings | VERIFIED | 0.6.5 → 0.6.6 on this PC: keys and recent projects kept | Manual | — | — |
| In-app update check / download / signature / restart | **VERIFIED live except the reopen (0.7.0)** | Another author's `tauri-plugin-updater` change was never wired up | Inspection | Needs a signing key pair and a hosted `latest.json` | Phase I. The signing key is the owner's to create |
| macOS app | PARTIAL | Universal `.dmg` built in CI | CI build plus engine tests | Never opened on a real Mac | BLOCKED on hardware |

## Not present at all (Phase 2 new work)

- Task center
- Workflow builder and engine
- Agent profiles and teams (beyond Crew)
- Task-aware model routing
- Project memory and index
- Unified cross-project search
- Adaptive panels and saved layouts

## Updater, live test (16 Dec 2026, `e2e/updater.ps1`, 8/9)

The installed 0.7.0 read `https://cipher-agent-drab.vercel.app/updates/latest.json`, downloaded the
installer from the site, verified its signature against the built-in public key and installed it:

- PASS — the app file was replaced.
- PASS — no reinstall loop.
- PASS — the version is correct.
- PASS — `desktop.json` is byte-identical.
- PASS — the stored keys are unchanged.

**Reopening by itself: root cause found and fixed in 0.8.1.** The earlier guess (a locked screen)
was wrong. The installer stopped at "Error opening file for writing: cipher.exe" (read from its
dialog with UI Automation): a process started by the engine survived and held the file, so the
installer never reached its reopen step. With the file free, the installer finished and reopened
CIPHER-H by itself (verified by pressing Retry). 0.8.1 stops the engine's whole process tree,
blocks new engines while updating, and waits until the file is free. The live re-test is in the
0.8.1 notes.

### Updater, 0.8.2 (17 Dec 2026)

0.8.1's fix was not enough. A process trace at 0.2 s showed engines this window had not
registered, and an orphan from an earlier run, still holding cipher.exe when the installer
started.

0.8.2 stops every process whose executable is this install's cipher.exe, matched by exact path,
and installs only once none is left.

Live test with an orphan engine deliberately running: the installed 0.8.2 read the live feed,
stopped the orphan, downloaded and verified the installer, and installed it. It reopened by
itself in 21 s, with no installer left waiting.
