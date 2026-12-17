# CIPHER-H Phase 3 — Chat · Lab · Agent Studio · History

Status on 17 December 2026 (0.8.0):

| Slice | Status | Evidence |
|---|---|---|
| History store and page | **Done** | `store` tests (sealed index, rebuild, filing); `console.mjs` History checks |
| Chat as its own space | **Done**, except streaming and typeset maths | `core/tests/chat.rs`; `cli_api.py` chat checks; `console.mjs` Chat checks |
| Agent Studio | **Done**, except agent memory | `core::studio` tests; `cli_api.py` (16 agent checks); `console.mjs` (12 Studio checks) |
| Lab additions | Not started | — |
| Teams | Not started (Crew remains) | — |
| Intelligence layer | Not started | — |
| Memory manager | Not started | — |
| Performance | Not started | — |

Nothing below is claimed as built until a slice ships with its tests.

## What already exists to build on

| Phase 3 need | Existing foundation |
|---|---|
| Lab (agentic workspace) | The console: modes (ask / auto-edits / plan), approvals, the diff panel with undo, the audit trail, Crew |
| Chat | The same engine. Text, picture and file attachments as of 0.7.0, with protection and audit |
| Agent profiles and teams | `core/crew.rs` (planner plus scoped roles), rights passports, intent locks, tool allowlists per session |
| History | Sealed sessions (`store`), audit trails with receipts, the saved-sessions list |
| Updates to every user | 0.7.0: signed in-app updater, feed at `/updates/latest.json` |
| Privacy everywhere | Vault, references, rights, flow guard, gate. Every slice below must go through `agent::run_with` |

## Order of work (each slice ships, tested, before the next)

1. **History store v2.**
   - A metadata index next to the sealed sessions: type (chat / lab / team run), title, project,
     model, agent, created, last activity, status, pinned, archived.
   - Migration of existing sessions, with a backup first.
   - Search over titles and owner messages (protected text only).
2. **Chat as its own view.**
   - Conversation list (pin, rename, archive, delete, collections) and a message view with no tool
     chrome.
   - Per-conversation model, instructions and privacy settings.
   - Regenerate, edit and resend, export.
   - **Streaming** (OpenAI-compatible, Gemini, Anthropic): needs chunked leak checks, so it lands
     here and not before.
3. **Lab.**
   - The console grows Explorer operations (create, rename, move, copy, delete with confirmation,
     reveal in Explorer), an editor with tabs, the terminal panel, and resizable, persistent panels.
   - **Build**, **Agent** and **Review** modes, each with a backend policy beside today's three.
4. **Agent Studio.**
   - An agent is a versioned config: instructions, model and fallback, tool allowlist, directories,
     approval policy, limits, memory scope.
   - Enforced by turning it into a session's tool allowlist plus an intent lock plus a passport
     policy, so it can never widen what the backend allows.
   - Templates, a test playground on the real model, and export without secrets.
5. **Teams.**
   - Generalise Crew: roles bound to saved agents, sequential then parallel, per-agent limits.
   - An execution graph in the UI; pause and cancel per agent.
6. **Intelligence layer.**
   - Request classification.
   - Routing with a stated reason (provider health, tool calling, vision, context size).
   - Token-budgeted context with sources.
   - Task state for resumption.
   - Error categories with bounded retry.
7. **Memory manager.**
   - Conversation, project and agent scopes. Only what the owner approves is stored.
   - Every memory can be inspected, edited and deleted.
8. **Performance.**
   - Measure first (startup, memory, idle CPU, history search), then virtualised lists, lazy views,
     and HTTP connection reuse.

## Release rule

Every slice ships as a signed in-app update (`scripts/package.ps1` then
`scripts/landing.ps1 -Deploy`). Installed copies are offered it automatically.
