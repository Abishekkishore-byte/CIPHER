# CIPHER — Quickstart

CIPHER is an agent harness that never needs to see your secrets. A key in a file reaches the
model as `CREDENTIAL_01`; when the model writes that reference back, the real value is restored
on the way to disk — only for a tool entitled to it, under a live, scoped grant, and only if
the value's rights passport and the session's sealed intent allow it.

Everything runs on your machine. The console and the API listen on `127.0.0.1` only.

## 1. Try it in one minute — no model, no key

```bash
cipher demo
```

This creates `./cipher-demo` (a small project with generated, fake secrets in it) and opens the
console in your browser with the **demo model** — a scripted stand-in, clearly labelled, that
needs no AI. Everything around it is real: the files, the tools, the gate, approvals, intents,
passports and the audit trail.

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
multi-user mode, and the desktop app needs MSVC to build.
