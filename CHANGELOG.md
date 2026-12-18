# Changelog

What changed in each release of CIPHER, newest first. Each entry says what was verified and
what was not; FINAL_STATUS.md has the full ledger.

## 0.9.1 — 18 December 2026

- **Opening a project no longer fails with "the engine did not start in time".** Connected apps
  (Blender, GitHub…) start before a project opens, and one slow app could use up the 40 seconds
  allowed. CIPHER-H now waits up to 2½ minutes, says on screen that your apps are still starting,
  and if one really is stuck, names it as the likely cause.
- **Pasting a key now shows the stronger models it can use.** A key connects on the fast, light
  default, as before, but the connect step now lists the stronger models your key can use (Pro,
  then Flash), one click each. For Google Cloud (Vertex) keys, which cannot list models, the
  likely names are each tried on your key and only those that answer are offered.

## 0.9.0 — 18 December 2026

**Lab: files, terminal and preview**
- Create, rename, move, copy and delete files and folders from the Files panel. Delete moves
  them to the project's trash, and Undo brings them back.
- Edit any text file in the app. Secrets show as references (CREDENTIAL_01) and the real values
  are written back when you save. A file changed elsewhere since you opened it is never silently
  overwritten.
- A real terminal in the project: PowerShell, PowerShell 7 or Command Prompt. Secrets in its
  output are masked, and every command is recorded in the project's activity log.
- Preview: start your dev server, see the page inside CIPHER-H, take a screenshot, stop it.

**Workflows and agent teams**
- Chain agents into a workflow, or have a team work side by side. Steps can be an agent, several
  agents at once, your approval, or a condition. Each agent works in its own session, with its
  own permissions, and a step can only use the tools you allow it.
- Three templates to start from: Review then fix, Research team, Security gate.

**Memory**
- When you say something meant to last ("always…", "remember that…"), CIPHER-H offers to remember
  it. Nothing is kept until you say so, and nothing secret is ever suggested or saved.
- Memories are encrypted with your vault key and scoped to a project or an agent. You can edit,
  switch off or delete each one, on the new Memory page.

**Settings, in one place**
- Preferences in Settings show where each value comes from: this project, you, or the default.
  You can save for yourself or for the project, reset, and search.
- New: default agents for chats and Lab, project context for new chats, terminal shell, preview
  command, memory suggestions, and model fallback.
- Model fallback follows your policy. It is off by default. "Same privacy" never moves work from
  this computer to the cloud. A request CIPHER-H refused for privacy is never retried elsewhere.

**The local API (v1)**
- `/api/v1` with one contract (`docs/api/openapi.json`), checked against the code. The old paths
  still work.
- Request ids, one error format, request validation, rate limits, token rotation, metrics and
  live event streams.
- Security fix: searching and exporting conversations from History now needs the full-access
  token, as reading a conversation always did.
- The Python and Node clients use v1 and can follow a run live.

**Also**
- Measured: CIPHER-H starts in about 1.1 s and opens a project in about 1.7 s.

## 0.8.2 — 17 December 2026

**Fixed: updates finish and reopen CIPHER-H, for real this time**
- 0.8.1 stopped only the engine its window knew about. A second engine, or one left behind by an
  earlier run, could still hold cipher.exe, so the installer still stopped at "cannot write
  cipher.exe".
- Before installing, CIPHER-H now stops every process running its own cipher.exe, matched by
  exact path so nothing else is touched, and installs only once none is left. If one cannot be
  stopped, it says so and installs nothing.
- Updating to this version still uses the old updater. If the installer stops on that message,
  press Retry and it finishes.

## 0.8.1 — 17 December 2026

**Fixed: updates now finish and reopen CIPHER-H**
- Installing an update could stop at "Error opening file for writing: cipher.exe", so CIPHER-H
  did not reopen. A process the engine had started was still holding the file. Before
  installing, CIPHER-H now:
  - stops the engine together with everything it started;
  - lets no project open until the update is in;
  - waits until cipher.exe is free.
  If the file stays in use, it says so instead of leaving the installer waiting.
- Updating to this version still uses the old updater. If the installer stops on that message,
  close CIPHER-H, press Retry, and it finishes. From 0.8.1 on, it does not happen.

## 0.8.0 — 17 December 2026

**Chat and Lab**
- A Chat / Lab switch at the top of the sidebar. **Chat** is for conversations: questions, ideas,
  documents and pictures. It has no tools unless you let it read the project (read-only), and the
  engine enforces that: a chat cannot edit a file or run a command. **Lab** is the project
  workspace you know, with approvals, changes and undo.
- Chat has its own start screen and a Context panel: the model, instructions for the conversation
  (kept with it; a key typed there still reaches the model as a reference), the project toggle,
  and what is attached.
- Message actions in Chat: copy, edit and send again, regenerate, continue.
- Replies render Markdown properly: headings, lists, tables, quotes, links (they open in your
  browser), code blocks with a copy button. LaTeX is shown as written; it is not typeset yet.

**History**
- Every saved session in the project, grouped by Today, Yesterday, the previous 7 and 30 days,
  and older. Filter by Lab, Chat, pinned or archived.
- Search names and conversations. History holds what the model saw, so a secret's real value
  finds nothing.
- Rename, pin, archive, export to Markdown (references, never values) and delete.
- Titles and searchable text are in an index sealed with your vault key, next to the sessions.
  Nothing about a conversation is readable on disk.

**Agent Studio**
- Create your own agents: from 15 templates, from a quick description, or in the full builder.
  You set the name, objective, instructions, style, output format, preferred and fallback model,
  capabilities (read, edit files, run commands, git, connected apps), when it asks before acting,
  steps per message, and whether it works in Chat, Lab or both.
- Test an agent before saving it, on the real model, in a throwaway session. Tools that only look
  run; anything that would change something is shown and refused.
- Every save keeps the previous version, and any version can be restored. Agents can be
  duplicated, turned off, favourited, exported (anything that looks secret is replaced first) and
  imported.
- Choose who answers from the composer, in Chat or Lab. The engine enforces the agent:
  - It narrows the session's tools and never widens them.
  - "Read only" removes edit and run even if they were ticked.
  - "Asks first" overrides the composer's auto-accept.
  - In Chat an agent can at most read files.
- Agents live in your CIPHER profile, never in a project.

**Also**
- The working indicator is three glowing dots in orbit, in the app and the console.
- Fixed: CI packaging passed its unsigned-update setting in a way PowerShell 7 broke.

## 0.7.0 — 16 December 2026

**Attachments: pictures, screenshots and files in a message**
- Attach with the paperclip, paste with Ctrl+V (a screenshot, or files copied in Explorer), or
  drop files on the message box. A tray shows each one; click to preview, × to remove.
- Text files go through CIPHER's protection like any file it reads: a key inside reaches the model
  as a reference, and the text is treated as data, never as your instructions.
- Pictures cannot be read for secrets, so before the first one goes to a cloud model in a
  session, CIPHER asks. Every picture sent is recorded in the audit trail.
- Pictures are scaled to 1568 px on the long side. Gemini, OpenAI-compatible providers, Anthropic,
  Vertex and Ollama each get them in their own format.

**Updates inside the app**
- CIPHER-H now checks for a new version a few seconds after it starts (and from Help → Check for
  Updates…). With your yes it downloads the update, checks its signature against the key built
  into the app, installs it and restarts. Keys, settings and sessions are kept.
- This version must be installed once from the website; from then on updates arrive in the app.

**Fixed**
- Every "Trying…" or "checking…" status blurred the whole window.
- The CIPHER-H wordmark was invisible in the dark theme.

## 0.6.6 — 16 December 2026

**Simpler to use**
- **Settings → Model** is three things: the model in use, one-click buttons for the other models
  that are ready (each checked before switching), and one box: paste any API key and CIPHER
  recognises the provider, picks a model and connects it. Provider lists, model names and
  addresses are under *Advanced*.
- **The Model menu** lists only models you can switch to now, then *Add a model — paste any API
  key…*, instead of every provider greyed out.
- **The console sidebar** is Connected apps, Settings and one *Privacy* group (Protection, Audit
  trails, Privacy playground).
- The paste-any-key pathway lives in one place (`cipher_model::connect_any_key`), shared by the
  app and the console (`POST /models/connect`).

**Fixed**
- The CIPHER-H logo was missing in the console: the engine did not serve `/ui/brand.svg`.
- The download page offers only files this site hosts: the latest-release endpoint asks GitHub
  with the server-side token and returns no private download links.

**macOS**
- The universal macOS app (Apple silicon and Intel) now builds on GitHub's Mac runners, engine
  tests included, and is attached to the release as a `.dmg`. Not yet tried on a Mac by hand.

## 0.6.5 — 15 December 2026

**Default-browser MCP**
- The browser connection now launches Playwright with the user's Windows default browser,
  including Brave and Edge, instead of assuming Chrome/Chromium.
- Installed desktop builds resolve the bundled `cipher` engine automatically; managed machines
  can set `CIPHER_BROWSER_EXECUTABLE_PATH` without putting a path or credential in project files.

**Windows packaging**
- Fixed the desktop build for the stable Rust edition used by the release runner and verified the
  full Windows packaging path in CI.

## 0.6.4 — 15 December 2026

**Secure API profiles**
- Desktop users can add, test, activate, and remove named provider profiles without replacing
  the existing provider key.
- Profile secrets stay in the OS credential store; preferences contain only profile metadata and
  the active profile id.
- Gemini's current `gemini-3.5-flash-lite` route remains the default and was verified with a live
  fixed health request.

**Landing admin**
- Added a token-gated release dashboard at `/admin`. GitHub and signing credentials remain
  server-side; the browser can only read release status or dispatch the protected Windows build
  workflow.

## 0.6.3 — 15 December 2026

**Gemini recovery**
- If Gemini rejects a replayed tool history for a missing thought signature, the recovery request
  now marks every replayed function call with Google's documented placeholder, including later
  calls in a multi-call response.
- Verified with all cipher-model unit and wire tests.

## 0.6.2 — 15 December 2026

**Gemini tool-call replay**
- Include each tool's name when replaying its result to Google's OpenAI-compatible endpoint,
  alongside the tool-call ID. Recognize both snake-case and camel-case thought-signature
  validation errors before retrying with Google's documented placeholder.
- Verified against the local Gemini wire stand-in. A live Google request could not be run here
  because no Gemini key is available in the credential store or environment.

## 0.6.1 — 14 December 2026

**Gemini tool calls**
- Preserve Google's `thought_signature` exactly on the tool call that carries it. Parallel
  sibling calls stay unsigned, as Gemini requires; recovery placeholders are limited to the
  first call in a tool-call message. This fixes the repeated HTTP 400 during tool use.
- A saved `gemini-2.5-flash` selection now migrates to `gemini-3.5-flash-lite`; Gemini and Vertex
  both default to Flash-Lite.

**API keys**
- The browser console can add, replace and remove saved provider keys. Keys remain in the OS
  credential store; environment-provided keys are shown separately and aren't edited there.

**Verified**
- `cipher-model`: 73 unit and 15 wire tests, including sequential signature round trips and
  Google's unsigned parallel siblings.
- `cipher-api`: 35 HTTP tests; `cipher-cli`: 41 tests.
- The Gemini request path was verified against a local HTTP stand-in; a live Google request
  wasn't run because this build environment has no accessible Gemini key.

## 0.6.0 — 12 December 2026

**Power mode — real work from small models**
- Small models fail in known ways, and CIPHER now covers each one. A working method (look first,
  plan in three lines, one step at a time, check the result) goes to the model; it is on by
  default for small models (flash-lite, mini, haiku, 7B, 8B…) and is a **Power** button in the
  console and `--power` / `--no-power` in a terminal.
- **Forgiving edits.** An edit whose text was copied with different spacing or indentation is
  applied if it matches exactly one place once whitespace is set aside, in the file's own
  indentation and line endings. One that matches nothing shows the model the closest lines, so
  the next try copies them.
- **Argument repair.** Tool arguments written as almost-JSON — a code fence, single quotes,
  trailing commas, Python's True/False/None — are repaired instead of failing the call.
- Verified with Google's gemini-3.5-flash-lite on a real bug: it looked, fixed, and ran the
  test again to prove the fix.

**Gemini: initial thought_signature recovery**
- Every tool call without a signature of its own carries Google's placeholder, and if Google
  still refuses one, CIPHER resends once with placeholders throughout. A later fix in 0.6.1
  corrected placeholder handling for unsigned parallel calls. Vertex AI uses the native format.
  Covered by a socket-level test.

**macOS**
- A universal macOS app (Apple silicon and Intel), built on GitHub's Mac runners for each
  release and attached to it as a `.dmg`. Keys go to the macOS Keychain. Unsigned: the first
  time, right-click the app and choose Open. iPhone and iPad are not supported: CIPHER works on
  your files and runs commands, which iOS does not allow an app to do.

## 0.5.2 — 11 December 2026

- **A retired model fixes itself.** Google lists models it no longer serves to new keys, and its
  refusal names the successor ("use models/gemini-3.5-flash-lite"). CIPHER now takes the named
  successor, checks it, and says so ("gemini-2.5-flash-lite is retired; switched to
  gemini-3.5-flash-lite") — in the console's Settings, on the app's Home, and when a pasted key
  connects. Verified against Google with a real key.

## 0.5.1 — 11 December 2026

Found by driving CIPHER with a real model (Google Gemini) for the first time.

**The app, simpler**
- **Paste any key, and it connects itself.** Home is one box: CIPHER recognises the provider from
  the key, stores it there, asks the provider which models the key may use, picks one, and checks
  it answers. No provider list, no model names. A key of no known shape asks which provider it is
  from; a key is never sent to a provider that did not issue it, and a failed try puts back the
  key that was stored before.
- **It finds a model by itself** at start: the one used last, else one that answered before, else
  any stored key or a local server that is running, and checks it quietly.
- A sleeker layout: a top bar (Home · Keys · Apps), one centred card with the connected model and
  its model menu, recent projects as cards. The full provider list is under Keys.
- The console's model menu lists only what can be switched to now (a key stored, a local server
  that answers), instead of every provider.
- The app never starts a demo session, even for a sample folder made by an older CIPHER.

- **Gemini tool use works.** Current Gemini models require the `thought_signature` they attach to
  each tool call to be sent back; CIPHER dropped it, so the second request of any task failed with
  HTTP 400. It is now kept (opaquely) and returned only to the provider that issued it; Vertex too.
- **Editing Windows files works.** A multi-line `edit_file` failed on CRLF files, which is how git
  checks files out on Windows. It now matches and keeps the file's line endings, and `write_file`
  keeps a CRLF file CRLF.
- Gemini's default model is `gemini-3.5-flash-lite` (the old default is closed to new keys).

## 0.5.0 — 10 December 2026

**The app**
- Black and white, everywhere: the app, the console and the website, with a new mark. States are
  told apart by shape — filled, hollow, half, dashed, inverted — never by colour alone.
- The app opens on **API keys**: every provider, whether it is ready, and a field to paste its
  key. Saving a key tests it on the spot; *Connected* is only ever shown from a real answer, and a
  refusal is shown in the provider's own words. **Projects** and **Connected apps** sit beside it.
- A project opens only with a model that has just answered. The scripted demo is no longer
  offered in the app — not on the first screen, not in the File or Model menus; `cipher demo`
  still works in a terminal, and the test suites use it as their stand-in.

**Models**
- OpenRouter's free router (`openrouter/free`) is the default: it picks a free model that can
  use tools, never a paid one. A key is free at openrouter.ai/keys.
- "Connected" means the model really answered: `cipher models connect` / `cipher models test`,
  *Test connection* in the app and the console. A project opens only with a model that answers.
- Rate limits and passing provider errors are retried with backoff (honouring `Retry-After`);
  provider errors are explained in plain words (a refused key, an unknown model, a quota).
- Google Vertex AI as a provider (`vertex`), for Gemini on Google Cloud with an API key. Vertex
  and Google AI Studio are different services and refuse each other's keys.

**Working**
- Undo: every file CIPHER writes or edits can be put back — `/undo`, `cipher undo`, or *Undo*
  in the console's Changes panel — even after a restart. It never overwrites a later change.
- A failed turn says why in the conversation, with a way to fix the model.

**Protection**
- The last check before a request leaves searches every part of it (messages, tool calls, tool
  definitions) for protected values, including disguised copies: split by invisible characters,
  full-width, JSON-, percent- or hex-encoded, base64 alone or inside a larger blob.
- Disguised copies found in files are protected like any other value, and written back exactly
  as they were.
- A leak-test suite (`crates/core/tests/leaks.rs`) and a socket-level test cover these cases;
  the benchmark reports F1 per category.
- `cipher audit pack`: an evidence pack for an auditor, which checks itself for protected values.

**Not verified in this release**: a real AI model driving CIPHER end to end in our own testing
(stand-ins speaking each provider's format were used); a real Vertex AI request.

## 0.4.0 — 2 December 2026

Bring your own model (local, free tier, paid, any OpenAI-compatible endpoint; keys in Windows
Credential Manager), connected apps over MCP with tool pinning, a Claude-Code-like console with
permission modes, write-protected files, Rule of Two, Indian and payment identifiers, rights
passports that persist and can be erased, and the Windows sandbox (`--sandbox`,
`--sandbox=offline`).

## 0.3.0 — 11 October 2026

The desktop app for Windows: an installer, a welcome screen, and the console in its own window.

## 0.2.0 — 8 October 2026

The web console (`cipher ui`), the demo project and model, receipts, and the first package.
