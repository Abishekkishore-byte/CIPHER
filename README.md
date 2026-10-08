# CIPHER

An agent harness with one defining property: **the model does not need to see a sensitive
value in order to work on it.**

A secret in a file becomes a reference (`CREDENTIAL_01`) before the model is shown the file.
When the model writes that reference back, the real value is restored on the way to disk —
only for a tool entitled to it, only under a live, scoped capability. The model plans, reads,
edits, runs commands and uses git; it never holds the key.

```bash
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
| `cipher-api` | the local HTTP API |
| `cipher-cli` | the `cipher` command |
| `cipher-wasm`, `cipher-desktop` | the transform in a browser tab and in a window |

## Documentation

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

Rust, no nightly. `cargo test` runs the default members; `cipher bench` scores the secret
detector. The desktop app needs MSVC + WebView2, and the browser build needs the
`wasm32-unknown-unknown` target; neither is a default member.

CIPHER is a separate product from Manasa, whose repository it used to live inside.
