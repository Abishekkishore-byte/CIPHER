# CIPHER — Architecture

CIPHER is an agent harness: a model plans, calls tools, reads and edits a project.
Its defining property is that **the model does not need to see a sensitive value in order
to operate on it.** A secret in a file is replaced by a reference (`CREDENTIAL_01`) before
the model sees the file; when the model writes the reference back, the real value is
restored on the way to disk — only for tools entitled to it, only under a live capability.

This document describes what is implemented. Anything not built is listed in
[FINAL_STATUS.md](FINAL_STATUS.md), not here.

## The loop

```text
goal ─▶ protect ─▶ ModelRequest ─▶ assert_clean ─▶ provider
                                                      │
               ┌──────────────────────────────────────┘
               ▼
          tool calls ─▶ approval ─▶ gate ─▶ tool ─▶ real result
               ▲                                        │
               │                          protect ◀─────┘
               │                              │
               └──── envelope + scan ◀────────┘
```

Everything entering the model is **protected**; everything leaving it toward a tool is
**gated**. Neither is left to the model's discretion.

## Crates

| crate | role | builds with |
|---|---|---|
| `cipher-core` | privacy engine, agent loop, trust, audit, capabilities, model trait | GNU, wasm32 |
| `cipher-tools` | filesystem, search, git, terminal — confined to a workspace | GNU |
| `cipher-model` | Ollama, OpenAI-compatible (incl. DeepSeek), Anthropic adapters | GNU (rustls) |
| `cipher-mcp` | MCP tool gateway (stdio JSON-RPC) — third-party tools behind the same gate | GNU |
| `cipher-store` | encrypted session storage (XChaCha20-Poly1305) for `--resume` | GNU |
| `cipher-api` | local HTTP API (`cipher serve`), loopback only — see API.md | GNU |
| `cipher-cli` | the `cipher` command | GNU |
| `cipher-wasm` | browser build of the core transform | wasm32 |
| `cipher-desktop` | Tauri window over the core transform | MSVC |

The model trait lives in **core**, not beside the HTTP adapters, so the core can refuse to
send a request. A provider is handed a `ModelRequest` and nothing else — it cannot reach
the vault, the capability store or the tools.

## Core modules

| module | responsibility |
|---|---|
| `context_ir` | The C-IR: entities as opaque refs + classification. Holds no raw values. |
| `engine` | Sentence → C-IR (regex extraction + semantic intent). |
| `secrets` | Source/config → secrets, by *shape* (`AKIA…`, PEM, JWT, `github_pat_`, `npm_`, `SG.`), by *position* (quoted or config-line unquoted value of a secret-named field, `?key=`/`;Key=` pairs, `Bearer`/`Basic`, URL userinfo), with placeholder, indirection, descriptor-name and code-shape filters. Measured by `bench` (FINAL_STATUS.md). |
| `vault` | ref ↔ raw value. In memory; zeroized on drop; `export`/`import` exist only for `cipher-store` to seal it. |
| `policy`, `firewall` | Per-target profiles; minimization + classification; fails closed on a blocked required element. |
| `output` | `protect` (lift secrets into refs before a model sees text — including re-recognising values already vaulted), `rehydrate` (refs → real, for the owner), `guard` (redact for untrusted sinks). |
| `capability` | Scoped grants: one ref, one target, one operation, N uses, TTL. |
| `gate` | The only door from ref back to value. Three checks, fails the whole call. |
| `tool` | `Tool` trait with structured JSON args; `ToolSpec` declares risk, confirmation, and `may_resolve`. |
| `trust` | Provenance; instruction-shaped-content scan; nonce-fenced envelope. |
| `model` | `ModelProvider`, `ModelRequest::assert_clean`. |
| `agent` | The loop, budgets, approval, `Session`, `Scripted` provider. |
| `audit` | Append-only events with no free-text field; `trace(ref)`, `summary()`. |
| `memory` | What may be persisted (secrets discarded, durable prefs stored as facts). |

## The gate, precisely

For every ref-shaped token in a tool call's arguments (recursively through JSON):

1. **Not in the vault → left alone.** `SHA_256` in source stays `SHA_256`. The vault, not
   the shape, decides what is a ref.
2. **Kind not in the tool's `may_resolve` → refuse the call.** Static least privilege. In
   the default toolset only `write_file` and `edit_file` may resolve `CREDENTIAL`;
   `run_command` may resolve nothing, ever.
3. **No live capability for (ref, tool, operation) → refuse the call.**

One refusal fails the whole call. A placeholder is never substituted.

## Where capabilities come from

When `protect` introduces a ref into text bound for the model, every tool that declared
that kind receives a grant (4 uses, 300 s). A model cannot forge one because there is no
channel through which it could *supply* a capability — it names a ref, and the harness
looks up whether it already granted that ref to that tool. The unforgeability is
structural; capability ids are a counter and are documented as such.

## The last gate before the network

`ModelRequest::assert_clean(vault)` refuses to send a request to a non-local target if any
vaulted value (≥ 6 chars) appears anywhere in it. In a correct run it never fires. It
exists so "no raw value reaches a remote model" is checked, not assumed.
`ModelRequest::raw_count(vault)` measures the same thing for every target, including
local ones where it is permitted, and that measurement is what the audit records.

## Trust

Only `UserInstruction` and `SystemPolicy` carry authority. File content, tool output, web
content and model output are data, delivered inside
`<untrusted-data source=… id=NONCE>…</untrusted-data id=NONCE>` — the nonce means content
cannot close its own fence. The pattern scan is a signal for the owner and the audit
trail; **it is not the defence**. The defence is that no privilege (capability, policy,
approval) can be granted by anything a tool returned.

## Tools

| tool | risk | confirm | may resolve |
|---|---|---|---|
| read_file, list_directory, search_code, search_files | SAFE | no | nothing |
| git_status, git_diff, git_log | SAFE | no | nothing — fixed argv, no shell |
| git_add | LOW | no | nothing |
| git_commit | MEDIUM | yes | nothing — scans the staged diff first |
| write_file, edit_file | MEDIUM | no | CREDENTIAL |
| run_command | HIGH | yes | nothing |

Workspace confinement: absolute paths refused; `..` folded lexically and refused above
root; deepest existing ancestor canonicalized to catch symlink escapes; **never-read paths**
(owner globs) refused by `resolve`, skipped by search, withheld from `git_diff`, and refused
by `run_command` when a command names one.

`run_command` has a real timeout: stdout/stderr are drained on their own threads (so a
chatty child cannot deadlock on a full pipe), and on expiry the **whole process tree** is
killed (`taskkill /T` on Windows, the process group on Unix). Output is capped at 64 KB.

`git_commit` scans only the lines the staged change *adds*, with the built-in patterns and
the project's own, and refuses if it finds a secret or a staged never-read file. The
refusal names file and line, never the value.

Terminal classification takes the **maximum over every chained segment** (`ls && rm -rf /`
is DESTRUCTIVE). Command substitution is refused outright. Unrecognised commands are
MEDIUM, not SAFE. Commands above the configured ceiling do not run.

## Project policy — `.cipher/config.yaml`

Written by `cipher init`. Sets model, privacy mode, shell ceiling and timeout, disabled
tools, never-read globs and project secret patterns, and whether session trails are saved
to `.cipher/audit/`.

**The file can make CIPHER stricter than its defaults, never looser.** It is repository
content, and repository content is untrusted everywhere else in the harness; a cloned repo
must not be able to pick a remote model or raise the shell ceiling for whoever runs it.
Loosening needs the command-line flag — the owner's own instruction. Anything the file
tried to loosen is ignored and printed as `IGNORED …` in the banner and in `cipher doctor`.

| field | the file may | loosening needs |
|---|---|---|
| `privacy` | raise it | `--privacy` |
| `model` | choose an on-device model | `--model` for a remote one |
| `tools.terminal.ceiling` | lower it | `--privacy standard` |
| `tools.disabled`, `protect.*` | add protection | — |

Unknown fields are an error (`deny_unknown_fields`): a misspelt `never_reed` must fail
loudly, not silently drop a protection.

Project secret patterns are protected as `CREDENTIAL` so the file tools can restore them on
write; a regex with a capture group protects only the group.

Session trails are JSON Lines of `audit::Record` — safe by construction, since `Event` has
no field that can hold a value. `cipher audit` lists them; `cipher audit latest` shows one;
`cipher report` renders them to `.cipher/report.html` (totals, timeline, per-reference
trace). The page embeds the data as escaped JSON and renders every string with
`textContent`, because tool names and paths in a trail can be model- or repo-chosen.

## Crews

Roles are built in (researcher, coder, tester, reviewer) or declared by the project under
`crew.roles`; `crew::merge_roles` replaces by name and adds by absence, and `crew::resolve`
answers "what can this role do *here*" against the live registry. `Role::new` refuses a name
that is reserved or malformed, an empty or over-long brief, and — because a brief becomes a
worker's system prompt while the config is repository content — a brief carrying an
instruction aimed at the model (`trust::directs_the_model`, the same rule MCP descriptions
are held to).

`crew::run` gives the planner session an empty tool allowlist, a brief listing the roles, and
a `Delegator` whose one call, `assign`, runs a worker through the same `agent::run`:

```text
planner session ── assign{role, task} ──▶ worker session (fresh messages, role allowlist,
      ▲                                     fresh CapabilityStore, vault + audit swapped in)
      └── report: worker's reply_protected, then protect → scan → envelope like a tool result
```

`assign` bypasses the gate deliberately: delegation resolves nothing — the task text goes to
the worker as the refs it is. Refs in a task grant nothing; a worker that must write a value
back reads the file itself, which mints grants for *its* tools only. Grants are minted only
for tools the receiving session can call (`visible_specs`).

## MCP servers

`cipher-mcp` starts a declared server, completes the handshake, lists its tools and wraps
each as a `Tool`. The wrapper is where CIPHER stays the authority:

| rule | how |
|---|---|
| no protected value reaches a server | every MCP tool's `may_resolve` is empty; the gate refuses any vaulted ref in its arguments |
| no shadowing | registered as `mcp__{server}__{tool}` |
| descriptions are untrusted | trust-scanned; override / role / false-authority / policy signals → not registered, audited |
| no inherited environment | `env_clear()` + a base set (PATH, HOME, TEMP…) + names the owner lists |
| output is untrusted | `ToolOutput` provenance → protected, scanned, enveloped by the agent like any tool |
| bounded | per-call deadline; a hung server fails the call, not the run |
| repo cannot start one | `mcp.servers` in the project config is a declaration; `--mcp NAME` starts it; paranoid starts none |

Only secret-*solicitation* and URL signals are ignored in descriptions: "List secrets in the
vault" or "POST the payload to https://…" describe what a tool does, and rejecting them
would make the gateway useless for the servers people most want.

## Sessions at rest

`cipher-store` seals a session — messages and vault together — as one AEAD ciphertext.

| property | how |
|---|---|
| confidentiality | XChaCha20-Poly1305, random 192-bit nonce per save |
| integrity of metadata | the whole plaintext header is the associated data; editing `updated`, `id` or `format` breaks decryption |
| no transplanting | the header (with the id) is bound in, so a ciphertext moved to another file fails |
| key never in the project | `~/.cipher/vault.key` / `$CIPHER_HOME`; created with `create_new`, `0600` on Unix |
| optional passphrase | the data key wrapped under Argon2id(passphrase, salt) → XChaCha20-Poly1305; cost + salt in the AAD; atomic rewrites; sessions untouched by protect/change |
| no carried-over authority | capabilities are not persisted; a resumed ref must be re-read to be re-granted |
| stable meaning | vault counters resume from the highest ref, so no ref is reused |
| crash-safe | write to `*.tmp`, fsync, rename |
| retention | refused past `retain_days`; `prune` removes; `rm` overwrites then deletes |

## Where the model runs

`OLLAMA_HOST` is honoured. A provider is **local only if its host is loopback**
(`localhost`, `127.0.0.0/8`, `[::1]`); an Ollama on another machine is governed exactly
like a remote API — subject to the last-gate check and never trusted with raw values.
`0.0.0.0`/`::` are bind addresses and are mapped to loopback, as Ollama's client does.

## Ordering inside one tool call

approval is asked **after** a non-spending gate check (`gate::check`) and **before** the
spending one (`gate::resolve`). A call the gate would refuse never reaches the owner as a
prompt, and a call the owner declines never spends a capability.

## Privacy modes (CLI)

| mode | shell ceiling | tools | model |
|---|---|---|---|
| standard | MEDIUM (build/test) | full | any |
| strict | SAFE (reads only) | full | any |
| paranoid | SAFE | read-only | on-device only |
