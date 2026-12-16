# CIPHER-H Phase 2 — delivery plan

This follows the order of the Phase 2 brief. Each stage ends with:

- a build that passes the e2e suites,
- a local install, and
- an update to `verification.md`.

No commits, pushes or deploys happen until the owner asks. Every new capability goes through the
existing vault, rights passports, gate and audit trail; none gets a path around them.

## Done in this session (Phase A and the first Phase B repairs)

1. **Verification matrix** — `docs/phase2/verification.md`.
2. **Full-screen blur on every in-progress status** (BROKEN → fixed). The overlay and the inline
   spinners shared the class `.busy`. The overlay is now `.overlay`.
3. **Wordmark invisible in dark mode** (BROKEN → fixed), in both the app and the console. Both now
   use the H mark from the official `brand.svg` plus live text in the theme colour.

## Phase B — critical repairs and core gaps

The order is set by what users hit first.

1. **Attachments: files, images, clipboard and screenshot paste, drag and drop.**
   - `core::model::Message::User` gains content parts (text, image).
   - Each adapter learns images: OpenAI `image_url`, Gemini `inline_data`, Anthropic `image`.
   - Text attachments pass through secret detection like any file read.
   - Images are never scanned as text, so they are flagged in the outgoing-request inspector and
     need a one-time approval per session.
2. **Streaming model output** for the OpenAI-compatible, Gemini and Anthropic adapters. The
   protection pass works on whole messages, so streaming shows text only after the leak check on
   each sentence-sized chunk.
3. **Project instructions.** Load `CIPHER.md` / `AGENTS.md` into the system prompt. They are scanned
   for injection and secrets like any file.
4. **Explorer operations**: create, rename, move, copy, delete with confirmation. They use the
   workspace boundary and the audit trail.
5. **Gemini profiles in the app**: the CLI's named API profiles, reachable from Connections.

## Phase C/D — new navigation and design system

Home · Work · Projects · Agents · Connections · Automations · Security · Settings, built as **one
app**. Today's desktop shell (Home / Keys / Apps) and the console are two separate UIs; they become
one, served by the engine. The task-first flow is:

- describe the task
- execution preview (model, files, tools, approvals)
- live run
- review (diff, logs, privacy summary)
- continue

It builds on the session and step events the engine already emits.

## Phase E — flagship capabilities

| Capability | Builds on |
|---|---|
| Task center (queued / active / paused / done / failed / cancelled) | Sealed sessions, stop |
| Checkpoints with task-level restore | `core/checkpoint.rs` (per-file today) |
| Agent profiles and teams | `core/crew.rs`, rights passports |
| Task-aware model routing with "why this model" and manual override | `pick_model`, presets, health checks |
| Workflow engine (trigger, input, agent, file, MCP tool, branch, approval, validate, output) | Engine plus gate; persisted as JSON; manual runs only until scheduling is real |
| Project index and memory, owner-approved, local only | `search_code`, `memory.rs` |
| Unified search | Index plus sessions plus audit trail |

## Phase I — updater

`tauri-plugin-updater` (the other author's draft is saved as a patch). The owner must:

- create the signing key pair (the private key never enters this repo), and
- choose where `latest.json` is hosted.

## Blocked on the owner

- Live keys for OpenAI, Anthropic, Vertex and a second Gemini account, to move those rows from
  BLOCKED to VERIFIED.
- A Mac, to open the `.dmg`.
- The updater signing key.
