# CIPHER HTTP API

`cipher serve [--port N]` runs the harness — same model, tools, privacy mode, MCP servers and
project policy as the CLI — as an HTTP API on `127.0.0.1` (default port 4717).

## Access

| rule | detail |
|---|---|
| loopback only | binds `127.0.0.1`; there is no option to bind anything else (there is no TLS) |
| tokens | fresh on every start, written to `~/.cipher/api.json` (or `$CIPHER_HOME/api.json`), never printed |
| operator token | everything |
| viewer token | `GET` only: list, session info, audit, privacy |
| no browsers | a request with an `Origin` header → `403`; `Host` must be `127.0.0.1:PORT`, `localhost:PORT` or `[::1]:PORT` → otherwise `403` |
| bodies | `POST` needs `Content-Type: application/json` (`415` otherwise), ≤ 1 MB (`413`), valid JSON (`400`) |

```bash
OPERATOR=$(python -c "import json,os;print(json.load(open(os.path.expanduser('~/.cipher/api.json')))['operator'])")
curl -s -H "Authorization: Bearer $OPERATOR" -H "Content-Type: application/json" \
     -d '{}' http://127.0.0.1:4717/sessions
```

## Endpoints

| method | path | scope | body | returns |
|---|---|---|---|---|
| GET | `/health` | none | — | `{"ok": true}` |
| GET | `/sessions` | viewer | — | `{"sessions": [{id, messages, protected_values, privacy}]}` |
| POST | `/sessions` | operator | `{}` or `{"resume": "latest" \| ID}` | `201` session info |
| GET | `/sessions/{id}` | viewer | — | `{id, messages, protected_values, privacy}` |
| DELETE | `/sessions/{id}` | operator | — | `{"removed": id}` (from memory; the sealed copy stays) |
| POST | `/sessions/{id}/run` | operator | `{"goal", "approve"?: [tool], "rehydrate"?: bool, "crew"?: bool}` | `{reply, rehydrated, stopped, steps, privacy}` |
| POST | `/sessions/{id}/tool` | operator | `{"tool", "arguments", "approve"?, "rehydrate"?}` | one step |
| GET | `/sessions/{id}/audit` | viewer | — | `{"records": [...]}` |
| GET | `/sessions/{id}/privacy` | viewer | — | `{summary, traces: {REF: [records]}}` |

A step is `{tool, permitted, ok, denial_reason, observed, injection_signals}`.

## Semantics worth knowing

- **References by default.** `reply` and each step's `observed` contain `CREDENTIAL_01`, not the
  value. `"rehydrate": true` returns real values; only the operator can send it, and each value
  handed out that way is recorded in the trail as a `rehydrated` event - an exposure over a
  socket is still an exposure.
- **Unattended means deny.** `"approve"` is an allowlist, and an empty one means nothing that
  could change the project or run a command will be used: every tool at `MEDIUM` risk or above
  (`write_file`, `edit_file`, `git_add`, `git_commit`, `run_command`, MCP tools) is refused
  unless named. This is stricter than the interactive CLI, where a person watches each step go
  by and only the loudest tools stop to ask. Reads need no approval. The gate still applies to
  approved tools.
- **Direct tool calls** (`/tool`) go through the same approval, gate and output protection, but
  are not added to the conversation the model is shown later.
- **One turn at a time per session.** A second `run`/`tool` on a busy session → `409`. Reads
  wait for the turn to finish.
- **Persistence.** With sessions enabled (`cipher init`, `sessions.persist`), each `run` seals the
  session to `.cipher/sessions/`; `POST /sessions {"resume": ...}` reopens one. Grants are not
  restored, exactly as with `cipher --resume`.
- Errors are `{"error": "..."}` with `400/401/403/404/405/409/413/415`.

## Clients

`clients/python/cipher_client.py` and `clients/node/cipher.mjs` are dependency-free clients with
the same surface, each about 250 lines. They read `~/.cipher/api.json` (or `$CIPHER_HOME`), and
they keep two rules of their own:

- **A token goes nowhere but loopback.** The API is loopback-only and unencrypted, so a stale or
  edited `api.json` naming another host would put an operator token on the wire in the clear.
  Both clients refuse that URL before any request is made.
- **Scope is explicit.** `from_token_file("operator")` or `("viewer")`; there is no default that
  quietly hands a script the power to run tools.

Each ships a live check - `clients/python/test_client.py`, `clients/node/test.mjs` - which runs
against a real `cipher serve` and, given `CIPHER_TEST_SECRET`, searches every response for that
value. Both found real defects on first run: see FINAL_STATUS.md, phase 11.

## Mapping to the original spec

The spec sketched `POST /session`, `/chat`, `/agent/run`, `/tool/execute`, `GET /session/:id`,
`/audit/:id`, `/privacy/:id`. These are the same operations nested under one resource:
`/sessions`, `/sessions/{id}/run`, `/sessions/{id}/tool`, `/sessions/{id}/audit`,
`/sessions/{id}/privacy`. There is no separate `/chat`: a run with a model that answers without
tool calls is a chat turn.
