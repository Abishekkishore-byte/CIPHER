# CIPHER HTTP API

`cipher serve [--port N]` runs the harness — same model, tools, privacy mode, MCP servers and
project policy as the CLI — as an HTTP API on `127.0.0.1` (default port 4717).

## Access

| rule | detail |
|---|---|
| loopback only | binds `127.0.0.1`; there is no option to bind anything else (there is no TLS) |
| tokens | fresh on every start, written to `~/.cipher/api.json` (or `$CIPHER_HOME/api.json`), never printed |
| operator token | everything |
| viewer token | `GET` only: list, session info, audit, privacy, rights |
| no browsers | a request with an `Origin` header → `403`; `Host` must be `127.0.0.1:PORT`, `localhost:PORT` or `[::1]:PORT` → otherwise `403` |
| bodies | `POST` needs `Content-Type: application/json` (`415` otherwise), ≤ 1 MB (`413`), valid JSON (`400`) |

```bash
OPERATOR=$(python -c "import json,os;print(json.load(open(os.path.expanduser('~/.cipher/api.json')))['operator'])")
curl -s -H "Authorization: Bearer $OPERATOR" -H "Content-Type: application/json" \
     -d '{}' http://127.0.0.1:4717/sessions
```

## The gateway (v1)

Every route is declared once, in `crates/api/src/gateway.rs`. The gateway enforces scope from
that table before any handler runs, and publishes the same table as the contract:
[`docs/api/openapi.json`](docs/api/openapi.json), or `GET /api/v1/openapi.json` on a running
engine.

| | |
|---|---|
| versions | `/api/v1/...` is the stable surface. The unprefixed paths below are the same routes and remain supported. |
| request ids | Every response has `X-Request-Id`: yours, if you send a safe one (1–64 of `A-Za-z0-9._-`), otherwise `req_…`. v1 responses add `X-API-Version: 1`. |
| errors | v1: `{"error": {"code", "message", "category", "retryable", "request_id", "retry_after"?}}`. Unprefixed: `"error": "message"`, with the same fields beside it. Messages never contain secrets or your home folder. |
| codes | `invalid_request`, `unauthenticated`, `forbidden`, `not_found`, `route_not_found`, `method_not_allowed`, `conflict`, `payload_too_large`, `unsupported_media_type`, `rate_limited`, `overloaded`, `provider_error`, `internal` |
| unknown routes | Without a valid token: `401` (route names are not disclosed). With one: `404 route_not_found`, or `405 method_not_allowed` with the methods that work. |
| rate limits | Per token: 1200 requests a minute in bursts of 300. Routes that call a model or run tools: 120 a minute in bursts of 30. Over the limit: `429` with `Retry-After`. Set with `CIPHER_API_RATE` and `CIPHER_API_HEAVY_RATE`. |
| capacity | At most 64 requests in flight and 16 event streams; beyond that, `503` (retryable). |
| streaming | `GET /api/v1/sessions/{id}/events` (operator) is a `text/event-stream` of the current run: `step`, `approval`, `done` (or `idle`). Ids look like `4:1`; send `Last-Event-ID` to resume after the last one you received. A comment every 15 s keeps it alive. |
| tokens | `POST /api/v1/tokens/rotate {"scope": "viewer" \| "operator" \| "both"}` (operator). The old token stops working at once; the response holds the new one. |
| metrics | `GET /api/v1/metrics` (viewer): requests, errors, limits hit, latency percentiles, per-route counts, in-flight requests, streams, sessions, runs. No bodies, tokens or values. |
| logs | `CIPHER_API_LOG=1`: one JSON line per request on stderr (time, request id, method, route, status, ms). Never a body. |

Conversation is operator-only:
- `GET /sessions/{id}/messages`
- `POST /history/search`
- `GET /history/{id}/export`
- `GET /sessions/{id}/events`

```bash
curl -N -H "Authorization: Bearer $OPERATOR" http://127.0.0.1:4717/api/v1/sessions/$ID/events
```

## Endpoints

| method | path | scope | body | returns |
|---|---|---|---|---|
| GET | `/health` | none | — | `{"ok": true}` |
| GET | `/sessions` | viewer | — | `{"sessions": [{id, messages, protected_values, privacy}]}` |
| POST | `/sessions` | operator | `{}`, or any of `{"resume": "latest" \| ID, "intent", "passports", "require_passports"}` | `201` session info |
| GET | `/sessions/{id}` | viewer | — | `{id, messages, protected_values, privacy, intent}` |
| DELETE | `/sessions/{id}` | operator | — | `{"removed": id}` (from memory; the sealed copy stays) |
| POST | `/sessions/{id}/run` | operator | `{"goal", "approve"?: [tool], "rehydrate"?: bool, "crew"?: bool}` | `{reply, rehydrated, stopped, steps, privacy}` |
| POST | `/sessions/{id}/tool` | operator | `{"tool", "arguments", "approve"?, "rehydrate"?}` | one step |
| GET | `/sessions/{id}/audit` | viewer | — | `{"records": [...]}` |
| GET | `/sessions/{id}/privacy` | viewer | — | `{summary, traces: {REF: [records]}}` |
| POST | `/sessions/{id}/intent` | operator | an intent (below) | `201 {purpose, fingerprint}`; `409` if already sealed |
| POST | `/sessions/{id}/passports` | operator | `{"reference", "purposes", "act", "ttl_secs"?, "acts"?, "basis"?}` | `201 {reference, passport}`; `409` if it has one or was revoked. `basis` records the consent or contract reference |
| POST | `/sessions/{id}/revoke` | operator | `{"reference"}` | `{reference, revoked_passports}` |
| POST | `/sessions/{id}/erase` | operator | `{"reference"}` | `{erased}` — the vault forgets the value, its rights are revoked, the saved session is re-sealed without it; `404` if not held |
| GET | `/sessions/{id}/rights` | viewer | — | `{intent, require_passports, rules, revoked, passports: {REF: [passport]}}` |
| GET | `/sessions/{id}/messages` | operator | — | the conversation as the model saw it (references only, fences removed) |
| POST | `/sessions/{id}/reveal` | operator | `{"reference"}` | `{reference, value}` — recorded as an exposure |
| GET | `/project` | viewer | — | version, model, tools (risk, what each may restore), policy |
| GET | `/models` | viewer | — | current model and providers (`key` is `missing`, `stored` or `environment`; key values are never returned) |
| POST | `/models/key` | operator | `{"provider", "key"}` | stores/replaces a key in the OS credential store; response contains only the provider ID |
| POST | `/models/key/remove` | operator | `{"provider"}` | removes that provider's saved key from the OS credential store; environment variables are unchanged |
| POST | `/models/test` | operator | `{"spec", "base"?}` | asks one fixed question and reports whether the model answered |
| POST | `/models/list` | operator | `{"spec", "base"?}` | lists models offered by that provider's configured key |
| POST | `/model` | operator | `{"spec", "base"?}` | selects a model for new runs, after it is built successfully |
| GET | `/saved` | viewer | — | sessions sealed to disk, from their plaintext headers; the 30 most recent also carry a `title` (their first message, references only), read by unsealing them with the engine's key — the title is never written to disk in the clear |
| GET | `/trails`, `/trails/{id}` | viewer | — | saved trails with their receipt check (`intact`, `differs`, `broken`, `no_receipts`) |
| POST | `/inspect` | operator | `{"text", "purpose"?, "stage"?}` | the playground: entities, and what each target would be handed; nothing kept |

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
- **Rule of Two.** When a session has taken in untrusted content (a connected app's reply, or a
  result with instruction-shaped text) and holds protected values, a tool that can send data out
  (`run_command`, MCP calls) is never approved by an `"approve"` list: it needs a person, so an
  unattended run refuses it. So does a call whose destination (URL, host, email) appeared only in
  untrusted content. The console asks the person, marking the approval with the reason. Both are
  recorded as `flow_guarded`.
- **Passports persist.** Saved sessions keep their passports, spent acts included; a resumed
  session cannot act on a value more times than its passport allowed in total.
- **Direct tool calls** (`/tool`) go through the same approval, gate and output protection, but
  are not added to the conversation the model is shown later.
- **One turn at a time per session.** A second `run`/`tool` on a busy session → `409`. Reads
  wait for the turn to finish.
- **Persistence.** With sessions enabled (`cipher init`, `sessions.persist`), each `run` seals the
  session to `.cipher/sessions/`; `POST /sessions {"resume": ...}` reopens one. Grants are not
  restored, exactly as with `cipher --resume`.
- Errors are `{"error": "..."}` with `400/401/403/404/405/409/413/415`.

## The web console (`cipher ui`)

`cipher ui` starts this same server with the console switched on (`Harness::ui`). Three things
change, and nothing else:

- `GET /`, `/ui/app.js`, `/ui/app.css`, `/ui/icon.svg` are served without a token (they hold no
  data), with `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self';
  … frame-ancestors 'none'`.
- A request with an `Origin` header is accepted if — and only if — that origin is this server's
  own (`http://127.0.0.1:PORT` or `http://localhost:PORT`). `Sec-Fetch-Site`, when present, must be
  `same-origin`. A plain `cipher serve` still refuses every browser request.
- `POST /ui/login {"code"}` trades a one-time sign-in code (from the link `cipher ui` prints, in
  its fragment) for the operator token. Each code works once, for ten minutes; Enter in the
  terminal prints a new one. `cipher ui` writes no `api.json`.

The console's runs are **live**: `POST /sessions/{id}/run` with `"interactive": true` returns
`202` at once; the run happens on its own thread. A live run also takes `"mode"`:

| mode | what the run may do |
|---|---|
| `ask` (default) | every tool at or above the floor waits for an answer |
| `auto_edits` | tools whose operation is `write` (file writes and edits) are approved; everything else still waits |
| `plan` | for this turn the model is offered, and may use, only tools that read (`read`, `mcp_read`), narrowed further by any intent or allowlist already on the session. The goal is sent with a note asking for a plan; the note is removed from the stored conversation afterwards |

| method | path | body | returns |
|---|---|---|---|
| GET | `/sessions/{id}/live` | — | `{running, steps, pending, result}` — steps so far (references only), the approval waiting, the final result. With `?history=1`, also `history`: the conversation as it stood when the turn began, as `/messages` shows it (the run holds the session, so `/messages` waits until it ends) |
| POST | `/sessions/{id}/approve` | `{"approval": id, "decision": "once" \| "session" \| "deny"}` | `200`; `404` unless that approval is the one waiting |
| POST | `/sessions/{id}/cancel` | `{}` | stops the run at the next step; a waiting approval resolves to deny |

An approval nobody answers is refused after 15 minutes.

## Rights: intents and passports

The CIPHER-H rights layer (BLUEPRINT.md §11, §15, §22). Both checks run before the gate and
before approval, so `"approve"` cannot get a call past them.

**An intent** is `{"purpose", "allow"?, "forbid"?, "bind"?, "pin"?}`:

```json
{"purpose": "payment",
 "allow": ["verify_beneficiary", "transfer"],
 "forbid": ["export_account"],
 "bind": ["PERSON_01", "ACCOUNT_01"],
 "pin": [{"tool": "transfer", "argument": "amount", "ref": "AMOUNT_01"}]}
```

`allow` absent means every tool on the server. A tool outside `allow`, or in `forbid`, is
refused; `bind` limits which protected values may be acted on; `pin` requires an argument to be
exactly a reference. A session is sealed at most once, at creation (`"intent"` on
`POST /sessions`) or later (`POST /sessions/{id}/intent`, useful once the refs to bind exist).
The server's own intent (the project's `intent:`) is combined with the request's so that both
hold: allow lists intersect, forbid lists add up, and two different purposes are a `400`. A
tool name the server does not have is a `400`, because a misspelt `forbid` is a protection that
is silently missing.

**Passports** decide whether a protected value may be acted on — re-hydrated into a tool call —
by which tools, for which purpose, how many times, until when. A rule is
`{"kinds", "purposes", "act", "ttl_secs"?: 300, "acts"?: 1}`; a value of a covered kind gets a
passport when it is first vaulted. Only ACT is configurable, because it is the right the harness
enforces. `POST /sessions/{id}/passports` issues one for a value the session already holds.

- **One root passport per value.** A second is a `409`: replacing it could restore spent acts or
  undo a revocation. Re-reading a value never resets it; an *expired* passport is renewed on the
  next read with only the acts it had left.
- **Revocation is final** for the session: no new passport, no new gate grant, even after the
  file is read again — and it is sealed into the saved session, so it survives a resume.
- **A request only adds restrictions.** Server rules decide the kinds they cover; a request's
  rules apply to the rest. `"require_passports": true` refuses any value with no passport; a
  request can turn it on, not off.
- Without an intent, passports still enforce tools, expiry, acts and revocation; purpose is
  checked only against a sealed intent's purpose.

The rights view carries references, rule terms and counts — never a value.

## Clients

`clients/python/cipher_client.py` and `clients/node/cipher.mjs` are dependency-free clients with
the same surface, each about 300 lines, including `rights()`, `seal_intent`/`sealIntent`,
`issue_passport`/`issuePassport` and `revoke`, and `intent=`/`passports=` on `session()`. They read `~/.cipher/api.json` (or `$CIPHER_HOME`), and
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
