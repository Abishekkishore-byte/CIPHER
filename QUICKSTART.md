# CIPHER — Quickstart

CIPHER is an agent harness that never needs to see your secrets. A key in a file reaches the
model as `CREDENTIAL_01`; when the model writes that reference back, the real value is restored
on the way to disk — only for a tool entitled to it, under a live, scoped grant, and only if
the value's rights passport and the session's sealed intent allow it.

Everything runs on your machine. The console and the API listen on `127.0.0.1` only.

## 0. Install

**The app (recommended).** Run `CIPHER_0.5.0_x64-setup.exe`. It installs for you only — no
administrator rights — puts **CIPHER** in the Start menu, and can be removed from *Settings →
Apps*. Installing over an older version replaces it and keeps your keys, projects and trails.
Prefer nothing installed? Unzip `cipher-0.5.0-windows-x86_64.zip` anywhere and double-click
`CIPHER Desktop.exe`.

CIPHER opens in its own window — no terminal, no browser tab — with three sections:

| section | what is there |
|---|---|
| **Home** | paste any key and it connects itself; the model in use, **Open a project folder**, and your recent projects |
| **Keys** | every provider, whether it is ready, and a field for each key |
| **Apps** | Blender, a browser, GitHub and more over MCP, or import what Claude Desktop or Cursor already use |

Once a project is open, the menus do the rest:

| menu | what is there |
|---|---|
| File | Open Project… (Ctrl+O), Show Project in Explorer, Close Project (Ctrl+W), Quit |
| Model | every provider with a key, or running on this computer — switching restarts the project on it |
| View | Reload (Ctrl+R), Open This Console in the Browser |
| Help | Quickstart, About |

The app reopens your last project when it starts. `cipher.exe`, installed beside it, is the same
engine as a command for the terminal — everything below works there too.

## 1. Connect a model — one key, one minute

In the app: paste any API key into the box on **Home** and press Enter. CIPHER recognises the
provider from the key, stores it in Windows Credential Manager, picks a model the key can use and
asks it one fixed question; it says **Ready** only when the model really answered, and otherwise
says why in the provider's own words. (**Keys** lists every provider, for managing them by hand.) In a
terminal: `cipher models connect gemini` (the key is typed at a hidden prompt) and
`cipher models` to see every provider and whether it is ready.

A free tier is enough to start: **Google Gemini** (a key from aistudio.google.com), **Groq** or
**OpenRouter**. A key from Google Cloud's console is a **Vertex AI** key — the two services
refuse each other's keys, so put it under Vertex AI. Whichever you pick, the model only ever
sees references like `CREDENTIAL_01`, never your secrets.

Then **Open a project folder**. A project opens only with a model that has just answered.

**A small or free model?** Power mode gives it a step-by-step method, forgiving edits and
repaired tool calls, so it can do real work. It is on by default for small models (flash-lite,
mini, 7B…); the **Power** button in the console, or `--power` / `--no-power`, changes it.

**On a Mac:** download `CIPHER_<version>_universal.dmg` from the release, drag CIPHER to
Applications, and the first time right-click it and choose **Open** (the app is not signed yet).
Keys go to the macOS Keychain.

**No key yet?** In a terminal, `cipher demo` creates a small project with generated, fake secrets
(`./cipher-demo`), committed to a fresh git repository when git is installed, and opens the
console with a scripted stand-in model — clearly labelled, no AI. Everything around it is real:
the files, the tools, the gate, approvals, intents, passports and the audit trail. Ask, in order:

| ask | what you will see |
|---|---|
| `What is in config.py?` | the agent reads it and sees `CREDENTIAL_01` and `CREDENTIAL_02` — never the key or the DB password |
| `Set TIMEOUT to 30 in config.py` | an **approval card**: the exact arguments, with references. Allow it, then open `config.py` — the timeout changed and the real key survived |
| `Summarise notes/meeting.md` | the note tries to order the agent around; the step is flagged as an injection attempt and treated as data |
| `What is in .env?` | refused: `.env` is never read, whatever is asked |

Then open the **Values** panel (or click a reference such as `CREDENTIAL_01`): every protected
value, its passport (who may act on it, how many times), *Reveal* (shown to you, recorded as an
exposure) and *Revoke* (final — not even a restart brings it back). **Saved trails** shows each
session's audit trail with its SHA-256 receipt chain. The **privacy playground** shows what a
remote model, the local model and each tool would be handed for any sentence.

## 2. Use it on your own project

In the app: **Projects**, pick the model, **Choose a folder…**. In a terminal:

```bash
cd your-project
cipher init                  # writes .cipher/config.yaml — this project's policy
cipher ui                    # the console, opened in your browser
cipher                       # or the terminal: an interactive session
cipher "fix the failing test"
```

The terminal asks before every edit, command and app action, like the console. `--mode
auto-edits` lets file edits through and still asks about the rest; `--mode plan` only reads and
replies with a plan. In a session, `/mode` shows or changes it. `--yes` approves everything, so
it needs a sealed intent first (`--purpose coding`, ideally with `--allow`, or an `intent:` in
the project file): hijacked agent CLIs were driven exactly this way in the 2025 Nx supply-chain
attack. The terminal is yours, so the reply it prints has the real values restored; the model
was only ever sent references.

Three things hold whatever the mode:

- **Files that run or steer code are read-only to tools**: `.git/` (hooks, config), `.cipher/`,
  other agents' settings and MCP configs (`.claude/`, `.cursor/`, `.mcp.json`…), editor folders,
  `AGENTS.md`/`CLAUDE.md`, direnv and pre-commit configs. A shell command that changes one is
  caught by result, the file put back, and the step refused. `--unprotect AGENTS.md` lifts one
  pattern for a run when you mean it.
- **Rule of Two.** Once a session has read untrusted content (anything a connected app returned,
  or a result that tried to give orders) *and* holds protected values, a command or app action
  that could send data out is asked about every time, even under `--yes` or auto-accept, and an
  unattended run refuses it.
- **Untrusted content cannot pick destinations.** A URL or address that only an app's reply
  mentioned cannot be sent to without your explicit answer.

**The sandbox** (Windows): `cipher --sandbox …`, or `tools: terminal: sandbox: true` in
`.cipher/config.yaml`, runs every command so that Windows itself refuses any write outside the
project: not your profile, not other projects, not `.git/hooks`, `.git/config` or `.cipher`.
Reading is unchanged, so git, cargo, npm, python and the rest still work; caches they keep in
your profile cannot be written from inside it. The first sandboxed run adds a permission entry
for CIPHER's sandbox identity to the project folder (no administrator needed);
`cipher sandbox` shows the state and `cipher sandbox remove` takes it off.

`--sandbox=offline` (or `sandbox: offline`) takes the network away as well: commands run in a
Windows AppContainer with no network capability, so nothing they start can connect anywhere,
not even to localhost, and nothing needs an administrator. Preparing a project for it also lets
the container read the toolchains on your PATH that live in your profile (Python, cargo and
rustup, npm, MinGW) and `~/.gitconfig`; `cipher sandbox remove` takes those grants off too.
Python, cargo and the rest run inside; **git does not** (Git for Windows opens the NUL device
for writing, which Windows refuses to AppContainers), so in offline mode the agent uses CIPHER's
own git tools, which work as usual. Package installs and anything else that needs the network
fail, which is the point.

Pick a model. In the app it is the **API keys** section, with a box to paste each key; in a
terminal, `cipher models` lists them all and whether each is ready.

| where it runs | providers | how |
|---|---|---|
| this computer | Ollama, LM Studio, llama.cpp, vLLM | start the server; `--model lmstudio:<model>` (`--base-url` for another port) |
| cloud, free tier | OpenRouter, Groq, Google Gemini, Mistral, Cerebras | `cipher models set-key groq`, then `--model groq` |
| cloud, paid | OpenAI, Anthropic, DeepSeek, Together | `cipher models set-key openai`, then `--model openai:gpt-4o` |
| Google Cloud | Vertex AI (Gemini, API-key access) | `cipher models connect vertex` (defaults to `gemini-3.5-flash-lite`) |
| any OpenAI-compatible API | custom | `--model custom:<model> --base-url https://host/v1` |
| none: the scripted stand-in (terminal only) | demo | `--model demo` |

Keys are kept in Windows Credential Manager (an environment variable such as `GROQ_API_KEY`
also works and takes precedence), never in a file. A model that cannot call tools natively, as
many free ones cannot, is switched to prompted tool calls automatically.

Google Gemini uses `https://generativelanguage.googleapis.com/v1beta/openai` with the model
`gemini-3.5-flash-lite`. Its key is read from `GEMINI_API_KEY` when set, otherwise from Windows
Credential Manager; requests use the OpenAI-compatible `Authorization: Bearer` header.

A remote model only ever receives references; the harness refuses to send any request that
still carries a protected value.

`cipher models connect openrouter` stores an OpenRouter key (free at openrouter.ai/keys) and
then asks the model one fixed question; it says **Connected** only when the model really
answered. `cipher models test PROVIDER` re-checks any provider. In the app the same check runs
when you save a key or press *Test connection*, and a project only opens with a model that
answers. The default free model, `openrouter/free`, is OpenRouter's free router: it picks a free
model that can use tools and never a paid one. Free capacity changes; a rate limit is retried
with backoff and then reported plainly.

`cipher doctor` checks the setup before you blame the model.

**Undo.** Every file CIPHER's tools write or edit is recorded in the session, sealed with it:
`/undo` and `/redo` in a terminal session, `cipher undo` / `cipher redo` / `cipher checkpoints`
for the latest saved session, and *Undo* in the console's Changes panel. Undo only puts a file
back while it still holds what CIPHER wrote, so your own later edits are never overwritten.

## 3. The console

`cipher ui` prints a sign-in link and opens it. The link carries a one-time code in the part of
the URL browsers never send anywhere; it works **once, in one tab, for ten minutes**. Press
**Enter** in that terminal for a fresh link (for a second tab, or after the browser restarts).
The console keeps no token in the page and accepts requests only from its own page.

The console is laid out like a coding agent's workspace. On the left, your **sessions**: search
them, start a new one, close one, resume a saved one. In the middle, the **conversation**. Tool
steps appear as compact rows as they happen (files read, edits with their diff, commands with
their output); click one to see what it did. On the right, a **side panel** you toggle from the
header:

| panel | what it shows |
|---|---|
| Changes | git status and diffs, secrets masked by the engine, with *Review with CIPHER* |
| Files | the project as the agent sees it; never-read files are locked, secrets masked |
| Values | every value protected in this session: passport, *Reveal* (recorded as an exposure), *Revoke* (final) |
| Audit | this session's trail, filterable, downloadable as JSONL |

The message box has three **permission modes**. **Shift+Tab** cycles them, and the engine
enforces each one:

| mode | what CIPHER may do |
|---|---|
| Ask first | asks before every edit, command and app action |
| Auto-accept edits | edits files in the project without asking; still asks before commands and apps |
| Plan mode | read-only tools only, then a plan. Nothing changes. Then *Go ahead* runs it, auto-accepting edits or asking first |

An approval answers to **1** (yes), **2** (yes, and don't ask again for that tool in this
session) or **3** (no). **Esc** stops a running turn. Typing while CIPHER works **queues** the
message for when the turn ends. **/** opens commands (`/plan`, `/auto`, `/new`, `/model`…), **@**
mentions a file, the model chip switches models, and *Crew* splits a goal between scoped agents.

At the bottom of the sidebar are the pages: **Connected apps** (turn MCP apps on and off, add
them from presets, import a Claude Desktop config), **Protection** (totals, the policy in force,
every tool), **Audit trails** (each session's trail and whether its receipts still verify),
**Privacy playground** (one sentence, every target) and **Settings** (model, API keys, default
permission mode, theme, shortcuts).

**Ctrl K** searches sessions, files and commands from anywhere. Each view has its own address
(`#/chat/<session>`, `#/apps`, `#/files`), so back and forward work.

## 4. Policy, in `.cipher/config.yaml`

A project file can make CIPHER **stricter, never looser** (a remote model or a weaker mode needs
the command-line flag). The parts most people set first:

```yaml
intent:                      # every session is sealed to this
  purpose: coding
  forbid: [git_commit]       # refused even if approved

rights:
  passports:                 # a credential found in a file gets these rights
    - kinds: [credential]
      purposes: [coding]
      act: [write_file, edit_file]
      acts: 5

protect:
  never_read: [".env", "*.pem", "secrets/"]
```

A passport rule can carry the consent or contract it rests on, `basis: "contract:SO-1182"`,
recorded on every passport it issues. Passports are saved with the session, spent actions
included, so `--resume` never hands out fresh ones. In a session, `/erase REF` forgets a value
entirely (the right to erasure): the vault drops it, every right over it is revoked, and the
saved session is re-sealed without it.

Besides keys and tokens (about 35 provider formats, webhook URLs, passwords given on a command
line), CIPHER recognises Indian and payment identifiers by their own check digits: Aadhaar
(Verhoeff; masked and Virtual IDs too), PAN, GSTIN, card numbers (network prefix and Luhn) and
UPI addresses.

`cipher init` writes the fully commented version.

## 5. Check the record

```bash
cipher audit                 # every saved session, with its receipt status
cipher audit verify all      # re-derive every receipt chain; non-zero exit if one fails
cipher report                # .cipher/report.html — the trails as one offline page
cipher audit pack latest     # .cipher/evidence/ID/ — an evidence pack for an auditor
```

An evidence pack holds the trail and its receipts, counts of every kind of event, the policy in
force, the files the session changed (paths only) and a manifest of SHA-256 hashes. Before it
says it is done it searches every file in it for each value the session's vault held, in the
clear and encoded, and refuses if it finds one.

Vertex AI and Google AI Studio are different services and each refuses the other's keys: a key
from Google Cloud's Vertex AI goes under **Vertex AI**, a key from aistudio.google.com under
**Google Gemini**.

## 6. Connect apps: Blender, a browser, GitHub and more

CIPHER can drive other programs through MCP servers. In the app, use **Connected apps**; in a
terminal:

```bash
cipher connections presets          # Blender, browser, GitHub, folder access, web fetch, SQLite, Windows desktop, memory
cipher connections add blender       # needs uv and the Blender MCP add-on running inside Blender
cipher connections add github        # asks for a token and stores it in Windows Credential Manager
cipher connections import claude_desktop_config.json   # bring the servers you already use
cipher connections test blender      # connect once and list its tools
cipher connections trust blender     # accept its tools again after reviewing a change
```

The browser connection uses the user's Windows default browser (Brave, Edge, or another
supported browser) rather than requiring Chrome. On a managed machine where the association is
not visible, set `CIPHER_BROWSER_EXECUTABLE_PATH` to the browser executable before starting CIPHER.

Enabled connections start with every session (`--no-connections` skips them for one run;
paranoid mode never starts them). Remote servers are reached over https. Every rule a
built-in tool follows still applies: no server is ever handed a protected value, tool
descriptions are scanned for injected instructions, every call asks first unless you allow
that tool, and images a server returns are saved to `.cipher/media` rather than replayed.

Every app tool is **pinned** the first time it is seen (its name, description and inputs, kept
in your profile, not the project). If a server later changes a tool, the changed tool is refused
and the change shown until you review it and run `cipher connections trust NAME`. A tool whose
description names a built-in or another app's tool (tool shadowing) is refused too.

## 7. Programs

`cipher serve` runs the same harness as a local HTTP API for scripts and other programs
(tokens in `~/.cipher/api.json`, never printed). See [API.md](API.md), and the Python and Node
clients in [clients/](clients/).

## What it does not do yet

See [FINAL_STATUS.md](FINAL_STATUS.md) — the honest ledger. In short: no real model has driven
it end to end in testing yet (the demo model and stand-ins have), the console has no
multi-user mode, and the app is Windows-only for now.
