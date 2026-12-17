# Build the release and assemble, in dist/:
#
#   CIPHER_<version>_x64-setup.exe          the installer: per-user, no admin, Start-menu shortcut
#   cipher-<version>-windows-x86_64.zip     portable: unzip anywhere and double-click
#   *.sha256                                checksums for both
#
#   powershell -ExecutionPolicy Bypass -File scripts/package.ps1
#
# Needs the Rust toolchain and tauri-cli (`cargo install tauri-cli --version "^2" --locked`).
# Run it from a path without spaces: tauri-winres hands windres an unquoted path and the desktop
# build fails in a folder like "D:\Deep Pebble\...". A junction works:
#   cmd /c mklink /J C:\cipher-build "D:\path with spaces\CIPHER"
#   powershell -ExecutionPolicy Bypass -File C:\cipher-build\scripts\package.ps1
# On an 8 GB machine, set CARGO_BUILD_JOBS=4 first.
# Nothing is installed on this machine and nothing is published: the results are files.

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$version = (Select-String -Path "Cargo.toml" -Pattern '^version = "(.+)"' | Select-Object -First 1).Matches.Groups[1].Value
$conf = Get-Content "crates\desktop\tauri.conf.json" -Raw | ConvertFrom-Json
if ($conf.version -ne $version) { throw "crates/desktop/tauri.conf.json says $($conf.version); Cargo.toml says $version" }
$triple = "x86_64-pc-windows-gnu"
$rustHostLine = & rustc -vV | Where-Object { $_ -like "host: *" } | Select-Object -First 1
if (-not $rustHostLine) { throw "could not read the active Rust toolchain" }
$rustHost = $rustHostLine -replace "^host: ", ""
if ($rustHost -ne $triple) {
  throw "Windows GNU packaging needs the GNU Rust host ($triple); install it with 'rustup toolchain install stable-$triple' and set RUSTUP_TOOLCHAIN=stable-$triple"
}

# Builds embed source paths (in panic locations). Remap the ones that would name this machine's
# user or folders, so a published binary carries `~/.cargo/...` and `cipher/...` instead.
# CARGO_ENCODED_RUSTFLAGS separates flags with 0x1f, so paths with spaces survive.
$sep = [char]0x1f
$env:CARGO_ENCODED_RUSTFLAGS = "--remap-path-prefix=$($env:USERPROFILE)=~$sep--remap-path-prefix=$root=cipher"
# Tauri's resource build can discover Microsoft's rc.exe before MinGW's windres on a Windows
# host. That creates an MSVC resource archive which the GNU linker cannot read. Pin the resource
# compiler to the GNU toolchain for this target.
$windres = Get-Command "windres.exe" -ErrorAction SilentlyContinue
if (-not $windres) { $windres = Get-Command "windres" -ErrorAction SilentlyContinue }
if (-not $windres) { throw "windres is required to package the Windows GNU build" }
$env:RC_X86_64_PC_WINDOWS_GNU = $windres.Source
$dist = Join-Path $root "dist"
New-Item -ItemType Directory -Force $dist | Out-Null

# 1. The engine (the `cipher` command), which the app runs and the installer bundles.
Write-Host "building cipher $version (release)..."
cargo fetch --locked
if ($LASTEXITCODE -ne 0) { throw "cargo fetch failed" }
cargo build --release -p cipher-cli --target $triple
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
$bins = "crates\desktop\binaries"
New-Item -ItemType Directory -Force $bins | Out-Null
Copy-Item "target\$triple\release\cipher.exe" "$bins\cipher-$triple.exe" -Force
$loader = Get-ChildItem "$env:USERPROFILE\.cargo\registry\src\*\webview2-com-sys-*\x64\WebView2Loader.dll" | Sort-Object FullName -Descending | Select-Object -First 1
Copy-Item $loader.FullName "$bins\WebView2Loader.dll" -Force

# 2. The desktop app and its installer.
# Signed for in-app updates when the owner's updater key is here (or in TAURI_SIGNING_PRIVATE_KEY).
# The private key never enters the repository. Without it the build still works, unsigned for
# updates and without latest.json: what CI does.
$updaterKey = Join-Path $env:USERPROFILE ".cipher-signing\cipher-updater.key"
if (-not $env:TAURI_SIGNING_PRIVATE_KEY -and (Test-Path $updaterKey)) { $env:TAURI_SIGNING_PRIVATE_KEY = (Get-Content $updaterKey -Raw).Trim() }
$signed = [bool]$env:TAURI_SIGNING_PRIVATE_KEY
# The key's password sits next to it (PowerShell cannot hold an empty variable, and the signer
# would otherwise wait for one to be typed).
$updaterPassword = Join-Path $env:USERPROFILE ".cipher-signing\cipher-updater.password"
if ($signed -and -not $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD) {
  if (-not (Test-Path $updaterPassword)) { throw "the updater key needs its password: set TAURI_SIGNING_PRIVATE_KEY_PASSWORD or create $updaterPassword" }
  $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = (Get-Content $updaterPassword -Raw).Trim()
}
Write-Host "building CIPHER Desktop and its installer (update signing: $(if ($signed) { 'on' } else { 'off' }))..."
Push-Location "crates\desktop"
if ($signed) { cargo tauri build --target $triple }
else {
  # A file, not inline JSON: Windows PowerShell 5 and PowerShell 7 quote native arguments differently.
  $unsigned = Join-Path $env:TEMP "cipher-unsigned-updates.json"
  [System.IO.File]::WriteAllText($unsigned, '{"bundle":{"createUpdaterArtifacts":false}}')
  cargo tauri build --target $triple --config $unsigned
}
$built = $LASTEXITCODE
Pop-Location
if ($built -ne 0) { throw "cargo tauri build failed" }
$targetDir = "target\$triple\release"
$setup = "$targetDir\bundle\nsis\CIPHER_${version}_x64-setup.exe"
Copy-Item $setup $dist -Force

# The update feed the app reads: the installer's URL on the CIPHER site and its signature.
if ($signed) {
  $sig = (Get-Content "$setup.sig" -Raw).Trim()
  $log = Get-Content "CHANGELOG.md" -Raw
  $m = [regex]::Match($log, "(?ms)^## $([regex]::Escape($version)) [^\n]*\n(.*?)(?=^## )")
  $notes = if ($m.Success) { ($m.Groups[1].Value -replace '\*\*', '' -replace '`', '').Trim() } else { "CIPHER-H $version" }
  $manifest = [ordered]@{
    version   = $version
    notes     = $notes
    pub_date  = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    platforms = [ordered]@{ "windows-x86_64" = [ordered]@{ signature = $sig; url = "https://cipher-agent-drab.vercel.app/downloads/CIPHER_${version}_x64-setup.exe" } }
  }
  [System.IO.File]::WriteAllText((Join-Path $dist "latest.json"), ($manifest | ConvertTo-Json -Depth 5))
  Write-Host "  update feed: dist\latest.json"
}

# 3. The portable zip: the same three files the installer puts down, plus docs and clients.
$name = "cipher-$version-windows-x86_64"
$out = Join-Path $dist $name
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory -Force (Join-Path $out "docs") | Out-Null
Copy-Item "$targetDir\CIPHER Desktop.exe", "$targetDir\cipher.exe", "$bins\WebView2Loader.dll" $out
Copy-Item "QUICKSTART.md", "README.md" $out
Copy-Item "BLUEPRINT.md", "ARCHITECTURE.md", "THREAT_MODEL.md", "API.md", "FINAL_STATUS.md" (Join-Path $out "docs")
Copy-Item -Recurse "clients" (Join-Path $out "clients")
Get-ChildItem -Recurse -Directory (Join-Path $out "clients") -Filter "__pycache__" | Remove-Item -Recurse -Force

$reported = & (Join-Path $out "cipher.exe") --version
if ($reported -ne "cipher $version") { throw "the packaged engine reports '$reported'" }

$zip = Join-Path $dist "$name.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path $out -DestinationPath $zip

Write-Host ""
foreach ($f in @((Join-Path $dist "CIPHER_${version}_x64-setup.exe"), $zip)) {
  $hash = (Get-FileHash -Algorithm SHA256 $f).Hash.ToLower()
  # LF, not CRLF: `sha256sum -c` on any system reads a trailing CR as part of the file name.
  [System.IO.File]::WriteAllText("$f.sha256", "$hash  $(Split-Path -Leaf $f)`n")
  Write-Host ("  {0}  ({1} MB)" -f $f, [math]::Round((Get-Item $f).Length / 1MB, 1))
  Write-Host "    sha256 $hash"
}
