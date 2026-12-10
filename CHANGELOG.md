# Changelog

What changed in each release of CIPHER, newest first. Each entry says what was verified and
what was not; FINAL_STATUS.md has the full ledger.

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
