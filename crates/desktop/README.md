# cipher-desktop

The Context-First Privacy harness as a native window — the same `run_turn` / output-boundary
mechanics as [`cipher` the CLI](../cli), shown visually instead of in a terminal: type a
sentence, see side by side what a remote model would be handed for it and what actually
happened when a trusted local tool executed it for real.

## Why this is not a default workspace member

It needs the MSVC toolchain (`cl.exe`) and WebView2 to build on Windows — Tauri's `wry`/`tao`
dependencies link against the Windows SDK. The rest of this workspace deliberately builds
with the GNU toolchain (see the root `README.md`), so this crate is excluded from
`cargo build`/`cargo test` at the workspace root via `default-members` and only builds when
asked for explicitly.

## Build

Prerequisites: `rustup target add x86_64-pc-windows-msvc` (or a `stable-msvc` toolchain),
Visual Studio Build Tools with the "Desktop development with C++" workload, and
`cargo install tauri-cli`.

```bash
cargo tauri dev      # from this directory: live-reloading dev window
cargo tauri build     # a real installer (NSIS) in target/release/bundle
```

There is no `npm install` step — the frontend (`ui/`) is plain HTML/CSS/JS with no build
step and no dependencies, matching the rest of this workspace's zero-bloat posture.

## How it's wired

`src/main.rs` exposes two `#[tauri::command]`s — `run_turn` and `demo_output_boundary` — both
thin wrappers over `cipher_core`'s public API (`govern`, `agent::run`, `guard`, `rehydrate`).
Session state (the [`Vault`](../core/src/vault.rs), so a person mentioned twice keeps one ref
across the window's whole lifetime) lives in `tauri::State<AppState>` behind a mutex. The
frontend (`ui/main.js`) calls these through Tauri's IPC (`window.__TAURI__.core.invoke`) —
no HTTP server, no separate process; the same library the CLI links, in the same process as
the window.
