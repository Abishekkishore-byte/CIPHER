# CIPHER-H Phase 4 — platform audit and gateway re-engineering

Date: 17 December 2026. Base: 0.8.2. All work in this round is local: no commit, push or deploy
(as the Phase 4 brief requires).

## What this round delivered

### 1. The API gateway, re-engineered

**One route table** (`crates/api/src/gateway.rs`, `ROUTES`) declares every route:
- method and path,
- scope (`public`, `viewer` or `operator`),
- domain and summary,
- whether it is *heavy* (calls a model or runs tools),
- whether it *streams*.

**The table is the contract, enforced before any handler runs.** Every request goes through one
path, in this order:
1. request id;
2. the door (Host and Origin);
3. the route table — unknown path or wrong method;
4. the token;
5. the route's scope;
6. the rate limit;
7. the in-flight cap;
8. the handler;
9. the standard error model;
10. metrics and the request log.

A handler cannot forget an authorization check. The scattered `need()` checks inside the arms
remain as a second layer.

**Versioning.**
- `/api/v1/...` is the stable surface.
- The unprefixed 0.x paths are the same routes and stay supported: the console, CLI and 0.x SDKs
  are unchanged.
- Legacy error bodies keep `"error": "message"` and gain `code`, `category`, `retryable` and
  `request_id` beside it. This is an additive migration with no breaking change.

**Request correlation.**
- Every response carries `X-Request-Id`: the caller's if it is safe (1–64 of
  `[A-Za-z0-9._-]`), otherwise a generated `req_…`.
- v1 responses also carry `X-API-Version: 1`.

**One error model.**
- Shape: `{"error": {"code", "message", "category", "retryable", "request_id", "retry_after"?}}`.
- Categories: `validation`, `authentication`, `authorization`, `not_found`, `conflict`, `limits`,
  `provider`, `internal`.
- Every error message is scrubbed of the home directory and of anything the secret detector
  recognises.

**Authentication and authorization.**
- Loopback bind, Host and Origin checks, and `Sec-Fetch-Site` — all as before.
- An unknown route without a token is 401, so nobody learns which routes exist.
- Scope is enforced from the table.
- **Token rotation:** `POST /tokens/rotate {scope: viewer|operator|both}`. The old token stops
  working at once.

**Limits.**
- Per-caller token buckets (operator, viewer, the public door): 1200 requests a minute in bursts
  of 300.
- Heavy routes have their own bucket: 120 a minute in bursts of 30.
- Both are configurable: `CIPHER_API_RATE`, `CIPHER_API_HEAVY_RATE`.
- Over the limit: 429 with `Retry-After`.
- At most 64 requests in flight and 16 open streams; beyond that, 503 (retryable).
- Body limits as before: 1 MB, or 24 MB for a turn with attachments.

**Streaming.**
- `GET /sessions/{id}/events` sends `text/event-stream` on the raw connection, one chunked frame
  per event, flushed as it happens.
- Event types: `step`, `approval`, `done`, `idle`.
- Each event has an id (`steps:approval`, e.g. `4:1`). `Last-Event-ID` (or `?after=`) resumes
  after the last event received, with no duplicates.
- A keep-alive comment every 15 s.

**Observability.**
- `GET /metrics` reports:
  - requests, errors, 401/403s, rate-limited and overloaded counts;
  - status counts;
  - per-route counts and errors;
  - latency p50/p95/p99/max over the last 2000 requests;
  - in-flight requests, open streams, open sessions, active runs;
  - the model and connected-app tools.
- `CIPHER_API_LOG=1` writes one JSON line per request (time, request id, method, route, status,
  ms). No body, token or value is ever logged.

**Contract.**
- `GET /openapi.json` serves OpenAPI 3.1, generated from the same table.
- The copy in the repository (`docs/api/openapi.json`) is checked by a test: changing a route
  without regenerating the document fails the build.

**Clients.**
- The Python and Node SDKs:
  - use `/api/v1` and send request ids;
  - read both error shapes and expose `code`, `request_id`, `retryable` and `retry_after`;
  - retry 429/503 **only for GETs**, honouring `Retry-After` (they never retry anything that may
    already have happened);
  - gain `start`, `events` (streaming), `answer`, `cancel`, `metrics`, `openapi` and `rotate`.

### 2. A real authorization defect, found and fixed

`POST /history/search` returns lines of conversation, and `GET /history/{id}/export` returns a
whole conversation. Both accepted the **viewer** token, while `GET /sessions/{id}/messages`
(the same data) correctly required the operator. They were introduced in 0.8.0. Both now
require the operator, enforced from the route table. A test asserts that every route which
returns conversation is operator-only.

### 3. Evidence

| Suite | Result | What it proves |
|---|---|---|
| `e2e/gateway.py` (new) | **44/44** | v1 and legacy are the same route; request ids; the error model (no secret in errors); every declared route has a handler; every operator route refuses the viewer token; 429 with Retry-After; heavy limits refill; rotation; metrics carry no token or value; SSE ordering, resume and approval events; 400 concurrent requests; **both SDK suites (38 checks each) pass through the gateway** |
| `cipher-api` unit tests | 17/17 | table lookup, uniqueness, the contract-file check, the error model and scrubbing, request-id sanitising, buckets |
| `crates/api/tests/http.rs` | 35/35 | the existing integration tests, unchanged, through the new gateway |
| `e2e/cli_api.py` | 151/151 | the whole engine over HTTP (run with the heavy limit raised: it is a load generator) |
| `e2e/console.mjs` | 99/99 | the console, unchanged, over the legacy paths |

**Performance, measured on this laptop** (8 GB RAM, release build):
- 400 concurrent GETs, 32 at a time: **0.26–0.30 s, 1,300–1,500 requests/s**.
- Server-side latency p50/p95/p99: **under 1 ms**.
- Stream latency (from a step finishing to its event arriving) was **not measured**. Events are
  written and flushed as each step is recorded, so no polling interval is involved.

## The 37 areas

Statuses:
- **Upgraded** — improved this round, with tests.
- **Verified** — working and tested before this round; re-tested now.
- **Partial** — works, with known gaps.
- **Missing** — not built.

| # | Area | Status | Evidence / finding | What remains |
|---|---|---|---|---|
| 1 | Chat | Verified | 0.8.0: chat kind enforced by the engine, rewind, instructions; `console.mjs` | Token streaming in the console (the API now streams run events; model text still arrives whole); typeset maths |
| 2 | Lab | **Upgraded** | File create, rename, move, copy, delete (reversible, to `.cipher/trash`) and undo; an editor that sees secrets as references and writes the real values back; a real terminal; dev-server preview. `console.mjs` | Build/Agent/Review as separate modes; editor tabs and syntax highlighting |
| 3 | Agent Studio | Verified | 0.8.0; 16 API and 12 UI checks | Agent memory |
| 4 | Agent teams | **Upgraded** | Teams are workflows of agents: sequential and parallel (up to 4), real sessions per agent, approval points, cancel. `gateway.py` (20 checks), `console.mjs` | An execution graph view beyond the step list; per-agent pause |
| 5 | Sessions and history | **Upgraded** | Scope defect fixed; contract tests | History across projects (it is per project) |
| 6 | Model management | Verified | Paste-any-key, list, test, switch | Capability metadata per model |
| 7 | Provider management | Partial | Presets, named profiles in the desktop app (`profile_add`/`activate`) | Profile management in the console and API (rename, disable, health) |
| 8 | Credentials | Verified | OS credential store only; never in files or config | Rotation reminders |
| 9 | Model routing | **Upgraded** | Agent preferred and fallback model; plus the owner's fallback policy (`off` by default, `same_privacy`, `any`) and fallback models. Only a failure before any step ran is retried, never a leak-check refusal; the conversation is not duplicated; every response says which model answered and why (`routing`). Tested live against a model that is not running | Task-aware choice (by capability) — no reliable capability data per model yet |
| 10 | API gateway | **Upgraded** | This document, §1. Request schemas for every route that takes a body, enforced by the gateway before handlers and published in the contract; `gateway.py` 79/79 | WebSocket transport (not needed yet) |
| 11 | MCP gateway | Verified | Pins (rug-pull guard), the flow guard, the same gate as built-in tools | Per-tool on/off in the UI; health and reconnect |
| 12 | External integrations | Partial | Presets (GitHub, browser, Blender…); no live service tested | Live tests need the owner's accounts |
| 13 | Tool execution engine | Verified | One gate for every tool (built-in and MCP); allowlists enforced at call time; agents only narrow | Output schema validation for MCP results |
| 14 | Terminal and processes | **Upgraded** | Real PowerShell sessions over `/terminals`: input, buffered output, long-poll and SSE, stop (whole process tree), exit codes; secrets masked; commands logged. Rust tests and `console.mjs` | ConPTY (full-screen programs like `vim` need a real console) |
| 15 | Browser preview | **Upgraded** | `/previews`: a dev server in a terminal; its address found in its output; readiness checked; shown in a sandboxed frame; screenshots with headless Edge, this machine's addresses only | Browser *automation* (click, type) remains the connected-app preset |
| 16 | Projects and workspaces | Partial | Open, recent, boundaries | Multiple projects open at once; project create from the UI |
| 17 | File explorer and editor | **Upgraded** | See 2. Activity log of every operation (paths only) | Multi-tab editor |
| 18 | Clipboard and attachments | Verified | 0.7.0; native Windows suite 9/9 | PDF and Office files |
| 19 | Project intelligence | Partial | File index and search | Relevance-ranked context with sources |
| 20 | Context management | Partial | Protection, envelopes, the necessity engine | Token budgeting and summarisation |
| 21 | Memory | **Upgraded** | A memory manager: suggestions from lasting statements, off until kept; nothing secret is suggested or saved; sealed with the vault key; project or agent scope; Chat/Lab; edit, switch off, delete; enabled memories reach the model protected. Core, `gateway.py` (12 checks), `console.mjs` | Global (cross-project) memory |
| 22 | Workflow builder | **Upgraded** | A step builder (agent, team, approval, condition), templates, runs with per-step status, results and sessions | A drag-and-drop canvas |
| 23 | Automation engine | **Partial** | The workflow engine runs on demand, cancellable, with limits and history | Scheduled triggers (not built: no persistent scheduler yet) |
| 24 | Privacy engine | Verified | Live: 0 secrets on the wire; now also applied to API error messages | — |
| 25 | Vault and rights passports | Verified | `rights.rs`, the API, tests | — |
| 26 | Permissions and approvals | **Upgraded** | Scope from the route table; agent ceilings (0.8.0) | Per-project policy UI |
| 27 | Audit and activity logs | **Upgraded** | Trails and receipts; gateway request log and metrics | Export of gateway logs |
| 28 | Encrypted session storage | Verified | XChaCha20-Poly1305; sealed history index (0.8.0) | — |
| 29 | Updater | Verified | 0.8.2: verified live with an orphan engine running | Mac update signing |
| 30 | Windows desktop | Verified | `desktop.mjs` 25/25, clipboard 9/9, installer 12/12 | — |
| 31 | CLI | Verified | `cli_api.py` | A `cipher api` command to call the gateway |
| 32 | Local HTTP API | **Upgraded** | §1 | See 10 |
| 33 | Python and Node clients | **Upgraded** | v1, errors, streaming; 38 checks each, through the gateway | Published packages |
| 34 | Settings | **Upgraded** | One settings service (`crates/api/src/settings.rs`): typed declarations, defaults, project over user over default, sources reported, validated atomic writes, a corrupt file falls back to defaults; every setting wired (theme, Lab mode, default agents, chat project context, memory suggestions, terminal shell, preview command, fallback routing, API limits); Preferences in Settings with search and reset. 3 Rust tests, gateway and console checks | The desktop shell's own `desktop.json` (model picks, recent projects) is still separate |
| 35 | Notifications | Partial | Toasts; native dialogs for updates | A notification centre; OS notifications when a run needs approval |
| 36 | Error handling and recovery | **Upgraded** | One error model in the gateway, retryability, SDK retries for GETs | The same model inside the desktop shell's IPC errors |
| 37 | Performance | **Measured** | Gateway: about 1,300–1,500 requests/s, p95 under 1 ms. Desktop (`e2e/perf.mjs`): cold start 1.13 s, open a project 1.73 s, 369 MB at rest (WebView2 321, app 30, engine 11), idle CPU 3.3% of one core | Idle CPU should be near 0: find what the console wakes for when nothing is happening |

## Compatibility and migration

- Every 0.x path still works and returns the same success bodies.
- Error bodies on 0.x paths gained fields; the `error` string is unchanged.
- **Behaviour changes:**
  - `POST /history/search` and `GET /history/{id}/export` now need the operator token. This is a
    security fix.
  - Bursts beyond the rate limits now get 429. The defaults are well above what the console and
    the SDKs do.
- New clients should use `/api/v1`. The SDKs in `clients/` already do.

## Build and run locally

```powershell
# from a path without spaces (C:\cipher-build is a junction to the repository)
$env:CARGO_BUILD_JOBS = "4"
cargo build --release -p cipher-cli
python -I e2e/gateway.py        # the gateway contract, both SDKs included
python -I e2e/cli_api.py        # the engine over HTTP
node e2e/console.mjs            # the console
powershell -ExecutionPolicy Bypass -File scripts\package.ps1   # installer and portable zip, in dist\
```

The contract: `docs/api/openapi.json`, or `GET /api/v1/openapi.json` on a running engine.
Regenerate it after changing a route:

```powershell
$env:UPDATE_API_DOCS = "1"; cargo test -p cipher-api published_contract
```

## Round 2 (same day): the remaining features

No commit, push or deploy; local build only.

| Feature | Where | Evidence |
|---|---|---|
| Lab file operations and editor | `crates/api/src/files.rs`, Files panel | 4 Rust tests; 13 console checks: create, save, edit with secrets as references and the key intact on disk, rename, delete and undo, an escape attempt refused, activity log |
| Terminal | `crates/api/src/terminal.rs`, Terminal panel | 2 Rust tests (real PowerShell, masking, exit codes, cwd confined); 6 console checks |
| Preview | `crates/api/src/preview.rs`, Preview panel | 3 Rust tests (address detection, a real Python server, stop); 4 console checks (frame, Edge screenshot, stop verified by the port going quiet) |
| Workflows and agent teams | `crates/api/src/workflows.rs`, Workflows page | 2 Rust tests; 20 gateway checks; 8 console checks |
| Memory manager | `core/memory.rs` `suggest`, `crates/api/src/memory.rs`, `Store::seal_file`, Memory page | 2 core and 1 prompt test; 12 gateway checks; 5 console checks |
| Typed request contracts | `gateway::body_schema` and `validate` | 1 Rust test; 3 gateway checks; every client suite unchanged |
| Desktop performance | `e2e/perf.mjs` | The numbers above |

**Totals on the final local package:**

| Suite | Result |
|---|---|
| Rust | 569 tests, 0 failures |
| `gateway.py` (both SDK suites inside) | 79/79 |
| `cli_api.py` | 151/151 |
| `console.mjs` | 132/132 |
| `desktop.mjs` | 25/25 |
| `desktop_clipboard.mjs` | 9/9 |
| `package.ps1` | 12/12 |

**Defects found and fixed while building:**
- Python dev servers printed nothing to a pipe (buffered), so their address could not be found. Terminals now run with `PYTHONUNBUFFERED=1`.
- A terminal's processes could outlive a failed test. Terminals now stop everything when dropped.
- The research-team template ran a Chat-only agent as a Lab step.
- Workflow templates did not load when the page was opened by its address.

**Still not built:**
- one settings service (user, project, session and agent precedence);
- model routing with stated reasons;
- a notification centre and OS notifications;
- model text streaming in the console;
- typeset maths;
- History across projects;
- Lab Build/Agent/Review modes;
- multiple projects open at once;
- provider profile management in the console;
- scheduled automations;
- Mac update signing;
- published SDK packages.

## Round 3 (18 December 2026): settings and routing

No commit, push or deploy; installed locally only.

| Feature | Evidence |
|---|---|
| Settings service: precedence, sources, validation, every setting wired | 3 Rust tests; 7 gateway checks (sources, bad values refused, default agent and project context for new chats, terminal shell, memory suggestions); 5 console checks |
| Policy-based model routing | 4 gateway checks against a real unreachable model:<br>• `off` reports the failure<br>• `same_privacy` refuses local-to-cloud<br>• `any` answers through the fallback and says why<br>• the conversation is not duplicated |

**Totals on the final local package:**

| Suite | Result |
|---|---|
| Rust | 572 tests, 0 failures |
| `gateway.py` | 91/91 |
| `cli_api.py` | 151/151 |
| `console.mjs` | 137/137 |
| `desktop.mjs` | 25/25 |
| `desktop_clipboard.mjs` | 9/9 |
| `package.ps1` | 12/12 |

**Still not built:**
- notifications;
- model text streaming in the console;
- typeset maths;
- History across projects;
- Lab Build/Agent/Review modes;
- multiple projects open at once;
- provider profile management in the console;
- scheduled automations;
- Mac update signing;
- published SDK packages;
- the idle-CPU finding (3.3% of one core).
