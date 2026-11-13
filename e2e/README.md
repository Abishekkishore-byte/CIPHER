# End-to-end suites

The Rust tests (`cargo test --workspace`) check each crate from the inside. These check the
product from the outside: the shipped binaries, driven the way a person or a program would drive
them, with every result checked against what actually happened (the file on disk, the bytes on
the wire, the page).

Build first: `powershell -ExecutionPolicy Bypass -File scripts/package.ps1` (or `cargo build
--release` and `cargo tauri build` for the app). Everything runs under `target/e2e/` with its own
`CIPHER_HOME`, connections file and app profile, so nothing touches your own setup. No model is
needed: the demo model and small fake model servers stand in.

| suite | what it drives | needs |
|---|---|---|
| `python -I e2e/cli_api.py` | every CLI command, the three permission modes, sessions, trails, keys, connected apps, `cipher serve` (auth, scopes, approvals, intents, passports, revocation), and the OpenAI, Ollama and prompted-tools wire formats against fake servers — each request searched for the project's secrets | Python 3.10+ |
| `node e2e/console.mjs` | the web console in headless Edge: sign-in, composer, approvals (1/2/3, Esc), the Changes / Files / Values / Audit panels, reveal and revoke, crew, plan mode, sessions, search, connected apps, model switching, API keys, pages, theme | Node 22+, Edge, Python (the MCP fixture) |
| `node e2e/desktop.mjs` | the desktop app over its WebView's debugging port: the welcome screen, opening a project, the console in the window and its lack of IPC, one instance, no engine left behind, reopening | Node 22+, the built app |
| `powershell -File e2e/package.ps1` | the installer and zip: checksums, contents, the engine running with a bare PATH, no machine paths in the binaries | `dist/` from `scripts/package.ps1` |
| `node e2e/screenshots.mjs` | every console view and state, as PNGs in `target/e2e/screenshots/` | Node 22+, Edge |

`CIPHER_BIN`, `CIPHER_APP` and `CIPHER_E2E_DIR` override where the binaries are and where the
work goes; `EDGE` overrides the browser. The API-key check in `console.mjs` stores a test key in
Windows Credential Manager for a provider that has none, and removes it; it skips itself if that
provider already has a key.
