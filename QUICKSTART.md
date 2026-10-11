# CIPHER — Quickstart

CIPHER is an agent harness that never needs to see your secrets. A key in a file reaches the
model as `CREDENTIAL_01`; when the model writes that reference back, the real value is restored
on the way to disk — only for a tool entitled to it, under a live, scoped grant, and only if
the value's rights passport and the session's sealed intent allow it.

Everything runs on your machine. The console and the API listen on `127.0.0.1` only.

## 0. Install

**The app (recommended).** Run `CIPHER_0.3.0_x64-setup.exe`. It installs for you only — no
administrator rights — puts **CIPHER** in the Start menu, and can be removed from *Settings →
Apps*. Prefer nothing installed? Unzip `cipher-0.3.0-windows-x86_64.zip` anywhere and
double-click `CIPHER Desktop.exe`.

CIPHER opens in its own window: no terminal, no browser tab. The welcome screen offers **Try the
demo** and **Open a project folder**, with the model to use and your recent projects; after
that, the menus do the rest:

| menu | what is there |
|---|---|
| File | Open Project… (Ctrl+O), Open the Demo Project, Show Project in Explorer, Close Project (Ctrl+W), Quit |
| Model | Demo (no AI), Ollama (on this device), OpenAI, Anthropic — switching restarts the project on that model |
| View | Reload (Ctrl+R), Open This Console in the Browser |
| Help | Quickstart, About |

The app reopens your last project when it starts. `cipher.exe`, installed beside it, is the same
engine as a command for the terminal — everything below works there too.

## 1. Try it in one minute — no model, no key

In the app: **Try the demo**. In a terminal: `cipher demo`.

This creates a small project with generated, fake secrets in it (`cipher-demo` in your home
folder from the app; `./cipher-demo` from the terminal) and opens the console with the **demo
model** — a scripted stand-in, clearly labelled, that needs no AI. Everything around it is real:
the files, the tools, the gate, approvals, intents, passports and the audit trail.

Things to ask in the console, in order:

| ask | what you will see |
|---|---|
| `What is in config.py?` | the agent reads it and sees `CREDENTIAL_01` and `CREDENTIAL_02` — never the key or the DB password |
| `Set TIMEOUT to 30 in config.py` | an **approval card**: the exact arguments, with references. Allow it, then open `config.py` — the timeout changed and the real key survived |
| `Summarise notes/meeting.md` | the note tries to order the agent around; the step is flagged as an injection attempt and treated as data |
| `What is in .env?` | refused: `.env` is never read, whatever is asked |

Then open **Values & rights**: every protected value, its passport (who may act on it, how many
times), *Reveal* (shown to you, recorded as an exposure) and *Revoke* (final — not even a
restart brings it back). **Saved trails** shows each session's audit trail with its SHA-256
receipt chain. The **privacy playground** shows what a remote model, the local model and each
tool would be handed for any sentence.

`cipher demo PATH` puts the project somewhere else; running it again reuses it.

## 2. Use it on your own project

In the app: **Open a project folder**, pick the model, choose the folder. In a terminal:

```bash
cd your-project
cipher init                  # writes .cipher/config.yaml — this project's policy
cipher ui                    # the console, opened in your browser
cipher                       # or the terminal: an interactive session
cipher "fix the failing test"
```

Pick a model:

| model | how |
|---|---|
| on this device (default) | install [Ollama](https://ollama.com), `ollama pull qwen2.5-coder:7b` |
| OpenAI / DeepSeek / any OpenAI-compatible | `set OPENAI_API_KEY=...` then `cipher ui --model openai:gpt-4o` |
| Anthropic | `set ANTHROPIC_API_KEY=...` then `cipher ui --model anthropic` |
| none — the scripted demo | `--model demo` |

A remote model only ever receives references; the harness refuses to send any request that
still carries a protected value.

`cipher doctor` checks the setup before you blame the model.

## 3. The console

`cipher ui` prints a sign-in link and opens it. The link carries a one-time code in the part of
the URL browsers never send anywhere; it works **once, in one tab, for ten minutes**. Press
**Enter** in that terminal for a fresh link (for a second tab, or after the browser restarts).
The console keeps no token in the page and accepts requests only from its own page.

| part | what it is for |
|---|---|
| Conversation | give a goal; every tool call appears as it happens; risky tools wait for *Allow once / Allow for this session / Deny*; *Stop* ends a run |
| Values & rights | each value's passport, reveal, revoke; the session's sealed intent |
| Audit trail | every decision, filterable, downloadable as JSONL |
| Privacy playground | one sentence, every target, by purpose and workflow stage |
| Saved trails | earlier sessions and whether their receipts still verify |
| Project & tools | the model, the policy in force, every tool and what it may have restored |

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

`cipher init` writes the fully commented version.

## 5. Check the record

```bash
cipher audit                 # every saved session, with its receipt status
cipher audit verify all      # re-derive every receipt chain; non-zero exit if one fails
cipher report                # .cipher/report.html — the trails as one offline page
```

## 6. Programs

`cipher serve` runs the same harness as a local HTTP API for scripts and other programs
(tokens in `~/.cipher/api.json`, never printed). See [API.md](API.md), and the Python and Node
clients in [clients/](clients/).

## What it does not do yet

See [FINAL_STATUS.md](FINAL_STATUS.md) — the honest ledger. In short: no real model has driven
it end to end in testing yet (the demo model and stand-ins have), the console has no
multi-user mode, and the app is Windows-only for now.
