# CIPHER — Threat Model

Scope: the harness as implemented (see ARCHITECTURE.md). Claims here are limited to what
the code enforces and the tests demonstrate.

## Assets

1. Secrets in the project: credentials, keys, connection-string passwords.
2. Personal data in the owner's input (identifiers, accounts, contacts).
3. The project itself (files, git history).
4. The machine beyond the project.

## Trust boundaries

```text
 TRUSTED ─────────────────────────────────────────────┐   UNTRUSTED
  owner (UserInstruction)                             │    remote model provider
  system policy (CLI flags)                           │    model output (any provider)
  project config — tighten-only, cannot loosen        │
  vault, capability store, gate, audit                │    file content, tool output
  on-device model (Target::LocalModel)                │    web content
  tools, after the gate                               │    the repository's own text
 ─────────────────────────────────────────────────────┘
```

## Threats and mitigations

| # | threat | mitigation | evidence |
|---|---|---|---|
| T1 | Remote provider sees a secret from a file | `protect` on every tool result before it becomes a message; `assert_clean` refuses the send if anything slipped | `the_model_fixes_a_file_it_was_never_allowed_to_read_the_secret_of`, `a_secret_smuggled_back_in_a_tool_result_is_caught` |
| T2 | Secret leaks through a *second* tool (grep hit, `cat`, stack trace) | `protect` pass 2 re-recognises every vaulted value literally | `a_secret_that_appears_in_command_output_is_caught_on_the_way_back`, `searching_does_not_put_the_matched_secret_in_the_results` |
| T3 | Model exfiltrates a ref via the shell (`curl -d CREDENTIAL_01 …`) | `run_command` declares no resolvable kinds → gate refuses | `the_shell_cannot_be_used_to_launder_a_secret_out` |
| T4 | Model names a ref in a tool that was never granted it | capability lookup per (ref, tool, operation) | `a_tool_that_never_declared_the_kind_is_refused…`, `a_declared_tool_without_a_grant_is_still_refused` |
| T5 | Capability replay / reuse | uses counted, TTL enforced, `revoke_all` | `capability::tests` |
| T6 | Prompt injection in a repo file | nonce envelope; goals only from the owner; no privilege grantable by tool output; scan flags it | `an_instruction_hidden_in_a_repository_file_is_fenced_and_flagged`, `content_cannot_close_its_own_envelope` |
| T7 | Path traversal / absolute path / symlink escape | `Workspace::resolve` | `workspace::tests`, `the_agent_cannot_read_outside_the_project…` |
| T8 | Destructive command | risk = max over segments; substitution refused; ceiling; confirmation | `terminal::tests`, `a_destructive_command_is_refused…` |
| T9 | Runaway agent | step / tool / failure budgets, repeat guard | `agent_loop` tests |
| T10 | Secrets in logs | `Event` has no free-text field; `Leak` errors name the ref, never the value | `a_raw_secret_in_a_message_refuses_the_send` |
| T11 | Placeholder destroyed by a false positive (`os.environ[...]` vaulted) | indirection/placeholder/uniformity filter | `secrets::tests` |
| T12 | A secret with no recognisable shape, in a file the owner knows is sensitive | never-read globs: refused by resolve, search, git_diff, and shell commands naming the path | `a_denied_file_stays_unread_by_every_route_the_model_tries`, `workspace::tests` |
| T13 | A secret committed to history | `git_commit` scans added lines (built-in + project patterns) and staged never-read files | `a_commit_that_adds_a_key_is_refused_without_naming_the_key` |
| T14 | A malicious repository ships a `.cipher/config.yaml` that weakens CIPHER | tighten-only merge; remote model and higher ceiling ignored with a warning; unknown fields rejected | `cli` `settle` tests |
| T15 | A hung or runaway command | enforced timeout, process-tree kill, 64 KB output cap | `a_command_that_outlives_its_timeout_is_stopped` |
| T16 | A secret leaves in the actual HTTP bytes (a path the in-memory checks miss) | same pipeline; asserted on raw socket bytes for all three wire formats | `crates/model/tests/wire.rs` (mutation-checked) |
| T17 | An off-machine Ollama treated as trusted | local = loopback host only | `an_ollama_on_another_machine_is_governed_as_remote` |
| T18 | Model- or repo-chosen strings inject markup into the report | escaped embedded JSON, `textContent` only | `model_chosen_text_cannot_break_out_of_the_embedded_data` |
| T19 | Approval fatigue from prompts for calls that will be refused | gate checked before approval | `the_owner_is_never_asked_to_approve_a_call_the_gate_will_refuse` |
| T20 | A malicious MCP server is handed a secret | MCP tools resolve nothing | `inside_the_agent_a_server_can_neither_receive_a_secret_nor_leak_one_to_the_model` |
| T21 | Tool poisoning via an MCP tool description | description scan; refused and audited | `a_poisoned_description_keeps_the_tool_out_of_the_registry`, `a_description_claiming_the_owners_approval_is_poison` |
| T22 | An MCP server shadows a built-in (`read_file`) | namespaced registration | `tools_from_every_page_are_listed_under_namespaced_names` |
| T23 | An MCP server reads the owner's environment | cleared environment, allow-list by name | `the_server_does_not_inherit_the_owners_environment` |
| T24 | A cloned repo starts an MCP server | declaration only; `--mcp` to start | `a_declared_mcp_server_is_not_started_without_the_owners_flag` |
| T25 | A saved session leaks via a copied / synced / committed project folder | AEAD-sealed; key outside the project | `nothing_secret_is_readable_in_the_file` |
| T26 | A session file is edited to extend retention or swapped with another | header is associated data | `editing_the_header_to_dodge_expiry_breaks_decryption`, `a_ciphertext_moved_into_another_sessions_file_is_refused` |
| T27 | Resuming extends authority granted in an earlier run | capabilities not persisted | `a_resumed_session_remembers_its_values_but_not_its_grants` |
| T28 | A session id reaches outside the store (`rm ../../x`) | id charset validated | `ids_cannot_reach_outside_the_store` |
| T29 | Someone on the network drives the API | binds 127.0.0.1 only; no bind option exists | `start` (by construction) |
| T30 | A web page drives the local API (CSRF, DNS rebinding) | `Origin` refused; `Host` must be loopback; JSON-only bodies; token required | `a_browser_request_is_refused_even_with_the_token`, `a_request_for_another_host_name_is_refused`, `bodies_must_be_json_bounded_and_well_formed` |
| T31 | A read-only integration runs tools | viewer scope is GET-only | `the_viewer_token_cannot_run_anything` |
| T32 | API responses carry secrets into client logs | references by default; rehydrate is explicit | `a_run_returns_references_unless_real_values_are_asked_for` |
| T33 | An unattended API client runs risky tools | approval-required tools denied unless named | `unattended_means_a_tool_needing_approval_is_refused_unless_named` |
| T34 | Concurrent turns corrupt one conversation | per-session try-lock → 409 | `a_second_turn_on_a_busy_session_is_refused_not_interleaved` |
| T35 | One agent's context leaks to another | fresh conversation per worker; reports only | `each_agent_sees_its_task_its_tools_and_its_own_grants_only` |
| T36 | A narrow role uses a broad tool | per-session allowlist, checked at offer and at call | same test; `a_role_never_gains_a_tool_the_registry_does_not_have` |
| T37 | Authority passes between agents | per-worker capability store | same test (the coder's write on the planner's word is refused) |
| T38 | A worker report smuggles a value or an instruction to the planner | report goes through protect → scan → envelope | `delegated` in `agent.rs` |
| T39 | A ref is re-vaulted as a secret, breaking write-back | `protect` skips known refs | `a_reference_in_secret_shaped_text_is_not_vaulted_as_a_new_secret` |
| T40 | The key file is copied out of the owner's profile | passphrase wrapping (Argon2id) | `protecting_the_key_keeps_every_existing_session_readable`, `the_data_key_is_not_in_the_file` |
| T41 | The key file's cost is edited down to speed up guessing | cost and salt bound into the AAD | `lowering_the_cost_in_the_file_breaks_the_unwrap` |
| T42 | A failed passphrase change loses the key | verify before rewrite; atomic replace | `changing_the_passphrase_requires_the_current_one` |
| T43 | A repository's role brief instructs a worker (it becomes a system prompt) | briefs scanned with `trust::directs_the_model`; the whole config fails | `a_brief_that_instructs_the_model_is_refused`, `a_role_whose_brief_instructs_the_model_fails_the_whole_config` |
| T44 | A declared role grants itself tools the mode withheld | role tools are an allowlist filtered by the registry | `a_project_declared_role_gets_its_own_brief_and_only_its_own_tools` |
| T45 | A role impersonates the planner or another role | `planner`/`assign` reserved; the `Role:` header is generated | `names_are_bounded_and_the_planner_cannot_be_redefined` |
| T46 | An unattended API caller gets a write it never approved | sessions carry `confirm_from`; the API sets it to `MEDIUM`, so anything that changes the project must be named in `approve` | `an_unattended_write_has_to_be_named_in_approve`, `a_confirmation_floor_makes_an_unflagged_tool_ask` |
| T47 | A value is handed out over the API with no record of the exposure | `output::rehydrate_for` records one `Rehydrated` event per reference resolved; the API uses it for `observed` and `reply` | `asking_for_the_real_value_is_recorded_as_an_exposure`, `handing_a_value_out_records_it_once_per_reference` |
| T48 | A stale or edited `api.json` sends an operator token to another host | both clients refuse a non-loopback URL before any request | `a remote URL is refused` (clients' live checks) |
| T49 | Another web page drives the console (CSRF, DNS rebinding) | `Origin` accepted only if it is the console's own loopback origin, and only in UI mode; `Sec-Fetch-Site` must be `same-origin`; `Host` pinned; token required | `only_the_consoles_own_origin_is_let_in`, `a_request_for_another_host_name_is_refused` |
| T50 | The console's sign-in link is replayed from browser history or a screenshot | one-time code in the URL *fragment* (never sent to a server or in a `Referer`), single-use, 10-minute expiry; page holds no token | `a_sign_in_code_works_once`, `the_console_is_served_only_in_ui_mode_with_a_strict_policy` |
| T51 | Model output or file contents inject script into the console | strict CSP (`script-src 'self'`, no inline style, no framing); every string rendered with `textContent` | `the_console_is_served_only_in_ui_mode_with_a_strict_policy`; zero CSP violations across every view, checked in a real browser |
| T52 | A live run approves itself, or an approval is answered for the wrong call | the approval names one pending call by id; only that id is accepted; unanswered approvals and stops resolve to deny | `a_live_run_asks_the_person_at_the_console_and_waits`, `a_denied_or_cancelled_approval_does_not_run_the_tool` |
| T53 | Showing a value to the owner goes unrecorded | `reveal` records a `rehydrated` event (target `owner (console)`); operator-only | `revealing_a_value_shows_it_to_the_owner_and_records_the_exposure` |
| T54 | A revoked value comes back by re-reading its file, or by restarting | revoked refs get no new capability or passport; revocations sealed into the session and restored on resume | `a_revocation_survives_a_resume_and_a_reread`, `passports_are_issued_by_rule_once_and_revocation_is_final` |
| T55 | A saved trail is edited after the fact | SHA-256 receipt chain beside every trail; `cipher audit verify` and the console report an edit or a broken chain (non-zero exit) | `trail::tests`, `trails_are_saved_with_receipts_and_an_edit_shows` |
| T56 | A resumed session overwrites its own history | the API and CLI continue the saved trail on resume; resuming an open session is refused | `a_resumed_session_continues_its_trail_instead_of_replacing_it` |
| T57 | The console page, inside the desktop app, calls the app's native commands (open folders, start processes) | Tauri grants IPC only to the app's own pages; the console origin (`127.0.0.1`) has no capability | verified in the running app: `invoke("state")` from the console page → *not allowed* |
| T58 | A link or redirect takes the app's window to another site, which would then sit inside a trusted-looking frame | navigation pinned to the app's pages and its own engine's port; anything else opens in the system browser | `on_navigation` guard in `crates/desktop/src/main.rs` |
| T59 | The engine keeps serving after the app is closed or crashes | the engine runs `--hosted` and exits when its stdin closes; the app also stops it on exit | verified: force-killing the app left no engine and closed the port |

## Residual risks — stated plainly

- **Detection is pattern-based, and measured.** Held-out recall is 64% (precision 90%) on
  23 cases; 88% on the corpus it was tuned to. Unfound means unprotected. Specific known
  misses: XML elements, `docker run -e`, CLI `--password=`, `.netrc`, tokens inside header
  strings, base64/split/shapeless values, comments. `never_read` paths and project patterns
  are the owner's lever for anything the detector will not see. See FINAL_STATUS.md.
- **Values under 6 characters** are not literally re-recognised or checked by
  `assert_clean` (they collide with ordinary text).
- **The injection scan is incomplete by nature.** Rephrased instructions will pass it.
  The structural defence holds regardless, but a model can still be *persuaded* to do
  something the owner didn't want within the permissions it already has.
- **`run_command` output** is protected, but the command itself runs with the owner's
  environment. It can read environment variables the vault never saw.
- **The shell can reach a never-read file indirectly.** A command that *names* a denied
  path is refused, but a recursive reader (`grep -r`, `find -exec cat`, a build script)
  can open one without naming it. Its output still goes through secret detection, which is
  a weaker guarantee than the deny list. Where that matters, use
  `tools.disabled: [run_command]` or `--privacy paranoid` (no shell at all). `--privacy
  strict` does **not** close this: it lowers the ceiling to SAFE, and `grep`/`find` are SAFE.
- **The pre-commit scan is only as good as detection**, plus the project's own patterns. A
  shapeless secret in a file that is not on the never-read list will be committed.
- **A project config can still choose a weak on-device model**, or disable tools. Neither
  loosens privacy, but neither is reviewed either.
- **Tools receive real values after the gate.** A malicious *built-in* tool implementation is
  inside the trust boundary; the harness trusts its own registry. MCP tools are not trusted
  this way — they never receive protected values.
- **An MCP server is still arbitrary code once started.** It runs with the owner's
  privileges and file-system access; CIPHER limits what it is *told*, not what it can reach
  on disk. It is not sandboxed. Start only servers you would run by hand.
- **The description scan is pattern-based**, like the file-content scan. A rephrased
  instruction in a description will pass; the structural defences (no secrets, no
  shadowing, untrusted output, approval by default) hold regardless.
- **The vault key is a file in the owner's profile.** Unprotected (the default), it protects
  saved sessions wherever the *project folder* goes, not from anyone who can read the owner's
  files. With `cipher key protect` the file is useless without the passphrase — but a process
  running as the owner *while the key is unlocked* can still read the decrypted key from
  CIPHER's memory, and `CIPHER_PASSPHRASE` is visible to other processes of the same user. A
  weak passphrase is only as strong as Argon2id makes guessing it slow. With
  `sessions.persist: false`, nothing is written at all.
- **API tokens are a file in the owner's profile**, like the vault key: any process running as
  the owner can read them. Other local users can reach `127.0.0.1` but not the token file.
  There is no TLS, which is why there is no non-loopback bind. Tokens are not revoked on stop;
  they are regenerated on the next start, and the old ones stop working with the process.
- **A worker takes the planner's task as its instruction**, and that task is model-written.
  A planner steered by something in a report could steer a worker. Reports reach the planner
  fenced as untrusted data, and a worker's reach stays bounded by its allowlist, its own
  grants, the gate and approval — but within those bounds it will do what the task says.
- **Zeroization is best-effort.** The vault's own copies and the sealing buffers are wiped;
  values cloned out to tools, file buffers or model-request construction are not tracked, and
  Rust does not guarantee earlier reallocations left nothing behind.
- **`sessions rm` cannot guarantee erasure** on SSDs, copy-on-write filesystems or synced
  folders — but what it leaves behind was ciphertext to begin with.
- **A local model is trusted with raw values** by policy. That is a choice, not a
  guarantee about the model runtime.
- **Semantic equivalence is not verified.** If pseudonymization removes something the
  model genuinely needed, it may do worse work; nothing measures that yet.
