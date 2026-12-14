# CIPHER

An agent harness with one defining property: **the model does not need to see a sensitive
value in order to work on it.**

A secret in a file becomes a reference (`CREDENTIAL_01`) before the model is shown the file.
When the model writes that reference back, the real value is restored on the way to disk —
only for a tool entitled to it, only under a live, scoped capability. The model plans, reads,
edits, runs commands and uses git; it never holds the key.

**Website:** https://cipher-agent-drab.vercel.app — downloads and a live in-browser demo of the
engine (`landing/`, deployed with `scripts/landing.ps1 -Deploy`).

**As an app:** install `CIPHER_<version>_x64-setup.exe` (per-user, no admin) and open **CIPHER**
from the Start menu — its own window in black and white, with **API keys** (paste one, it is
tested on the spot), **Projects** and **Connected apps**; native menus, no terminal. A free-tier
key (Gemini, Groq, OpenRouter) is enough to start. See [QUICKSTART.md](QUICKSTART.md).

```bash
cipher models connect gemini # store a key (hidden prompt) and check the model answers
cipher ui                    # the web console for this project, in your browser
cipher                       # an interactive session in the current directory
cipher "fix the failing test"
cipher --crew "..."          # a planner and scoped workers
cipher init                  # .cipher/config.yaml — this project's own policy
cipher report                # what was protected, and where each value went
cipher serve                 # the same harness as a local HTTP API
```

## What it is made of

| crate | role |
|---|---|
| `cipher-core` | the privacy engine, the agent loop, capabilities, trust, audit |
| `cipher-tools` | filesystem, search, git and terminal, confined to a workspace |
| `cipher-model` | Ollama, OpenAI-compatible and Anthropic adapters |
| `cipher-mcp` | MCP tool gateway — third-party tools behind the same gate |
| `cipher-store` | sessions sealed at rest (XChaCha20-Poly1305, optional passphrase) |
| `cipher-api` | the local HTTP API, and the web console it serves (`crates/api/ui`) |
| `cipher-cli` | the `cipher` command |
| `cipher-desktop` | the desktop app (Tauri): a native window around the console, a project picker, menus |
| `cipher-wasm` | the transform in a browser tab, for the static demo site |

## Documentation

- [QUICKSTART.md](QUICKSTART.md) — from nothing to a working console in a minute
- [BLUEPRINT.md](BLUEPRINT.md) — the CIPHER-H master architecture (AI Information Rights Runtime) the roadmap follows
- [ARCHITECTURE.md](ARCHITECTURE.md) — how it works, and why each part is where it is
- [THREAT_MODEL.md](THREAT_MODEL.md) — what it defends against, and what it does not
- [API.md](API.md) — the HTTP API
- [clients/README.md](clients/README.md) — the Python and Node clients for it
- [FINAL_STATUS.md](FINAL_STATUS.md) — what is built, what is measured, what is not done

`FINAL_STATUS.md` is the honest ledger: it states plainly that no live model has driven the
harness yet (every agent test uses a scripted provider or a stand-in server), and it reports
the secret detector's held-out score rather than the flattering one.

## Building

Rust, no nightly, the GNU toolchain (no MSVC). For Windows packaging, install the GNU Rust host
with `rustup toolchain install stable-x86_64-pc-windows-gnu` and set
`$env:RUSTUP_TOOLCHAIN = "stable-x86_64-pc-windows-gnu"` in PowerShell before running
`scripts/package.ps1`; the Tauri resource build must run under the GNU host. The script builds the release and
assembles `dist/`: the installer `CIPHER_<version>_x64-setup.exe` and a portable
`cipher-<version>-windows-x86_64.zip` (needs `tauri-cli`). `cargo test` runs the default members; `cipher bench` scores the secret
detector. The desktop app and the browser build (`wasm32-unknown-unknown`) are not default members;
build them with `-p cipher-desktop` and `-p cipher-wasm --target wasm32-unknown-unknown`.

CIPHER is a separate product from Manasa, whose repository it used to live inside.
