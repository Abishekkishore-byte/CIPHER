# cipher-desktop — CIPHER as an app

A native window for CIPHER: its own icon, its own entry in the taskbar and Start menu, menus,
a folder picker — and no terminal. Double-click it, pick *Try the demo* or a project folder,
and the console opens inside the window.

## How it is put together

```text
  CIPHER Desktop.exe  (this crate, Tauri 2)            cipher.exe ui --hosted  (the engine)
  ├─ welcome screen  (ui/, the app's own page) ─IPC─▶ open: spawn the engine, hidden,
  ├─ native menus: File · Model · View · Help         read its one-time sign-in link
  └─ webview ──────────── navigates to ─────────────▶ http://127.0.0.1:PORT/?host=app#code=…
```

The window does not reimplement the console: it shows the one `cipher ui` serves, run as a hidden
child process. So the app, the browser console and `cipher serve` share one engine and one set
of checks.

What the shell itself guarantees:

- **The console gets no IPC.** Tauri grants IPC only to the app's own pages (see
  `capabilities/main.json`); a call from the console page is refused. Verified in the running app:
  `invoke("state")` from the console origin returns *not allowed*.
- **The webview stays home.** Navigation is allowed only to the app's own pages and to its own
  engine's port on `127.0.0.1`. Any other link opens in the system browser instead.
- **The engine dies with the app.** It runs with `--hosted`, which ends it when its stdin closes,
  so even a killed or crashed app leaves no server behind.

Preferences (recent projects, last project, model per project) live in
`%APPDATA%\CIPHER\desktop.json`. The demo project goes to `%USERPROFILE%\cipher-demo`.

## Build

It builds with the same GNU toolchain as the rest of the workspace — no MSVC needed. It links
`WebView2Loader.dll`, which the build places beside the executable; ship the two together. The
WebView2 runtime itself is part of Windows 10 and 11.

```bash
cargo build -p cipher-desktop -p cipher-cli          # both binaries, side by side in target/
cargo build --release -p cipher-desktop -p cipher-cli
```

It is not a default workspace member only to keep `cargo test` at the root fast; `cargo test -p
cipher-desktop` runs its tests. `scripts/package.ps1` builds it into the release.
