# Build the landing page in landing/: the WASM engine for the live demo, and the release files
# it serves from /downloads. Run scripts/package.ps1 first. With -Deploy, also publish it to
# Vercel (production).
#
#   powershell -ExecutionPolicy Bypass -File scripts/landing.ps1 [-Deploy]
param([switch]$Deploy)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$version = (Select-String -Path "Cargo.toml" -Pattern '^version = "(.+)"' | Select-Object -First 1).Matches.Groups[1].Value

# Same path remapping as the release build: nothing published names this machine.
$sep = [char]0x1f
$env:CARGO_ENCODED_RUSTFLAGS = "--remap-path-prefix=$($env:USERPROFILE)=~$sep--remap-path-prefix=$root=cipher"

Write-Host "building the WASM engine..."
cargo build -p cipher-wasm --target wasm32-unknown-unknown --release
if ($LASTEXITCODE -ne 0) { throw "the WASM build failed" }
wasm-bindgen target\wasm32-unknown-unknown\release\cipher_wasm.wasm --target web --out-dir landing\pkg --no-typescript
if ($LASTEXITCODE -ne 0) { throw "wasm-bindgen failed" }

$dl = "landing\downloads"
New-Item -ItemType Directory -Force $dl | Out-Null
Get-ChildItem $dl | Remove-Item -Force
foreach ($f in @("CIPHER_${version}_x64-setup.exe", "cipher-$version-windows-x86_64.zip")) {
  $src = Join-Path "dist" $f
  if (-not (Test-Path $src)) { throw "$src is missing: run scripts/package.ps1 first" }
  Copy-Item $src, "$src.sha256" $dl
  $want = ((Get-Content "$src.sha256" -Raw) -split '\s+')[0]
  $have = (Get-FileHash -Algorithm SHA256 (Join-Path $dl $f)).Hash.ToLower()
  if ($want -ne $have) { throw "$f does not match its checksum" }
}

# The in-app update feed, next to the installer it names.
if (Test-Path "dist\latest.json") {
  $feed = Get-Content "dist\latest.json" -Raw | ConvertFrom-Json
  if ($feed.version -ne $version) { throw "dist\latest.json is for $($feed.version), not ${version}; run scripts/package.ps1 again" }
  New-Item -ItemType Directory -Force "landing\updates" | Out-Null
  Copy-Item "dist\latest.json" "landing\updates\latest.json" -Force
} else { Write-Warning "no dist\latest.json: installed apps will not be offered this version" }

# The binaries must not name this machine's user.
$user = Split-Path -Leaf $env:USERPROFILE
foreach ($f in @("landing\pkg\cipher_wasm_bg.wasm", "dist\cipher-$version-windows-x86_64\cipher.exe", "dist\cipher-$version-windows-x86_64\CIPHER Desktop.exe")) {
  if (Select-String -Path $f -Pattern "Users\$user" -SimpleMatch -Quiet) { throw "$f still contains the path of this machine's user" }
}
Write-Host "landing/ is ready."

if ($Deploy) {
  Push-Location landing
  vercel deploy --prod --yes
  $deployed = $LASTEXITCODE
  Pop-Location
  if ($deployed -ne 0) { throw "vercel deploy failed" }
}
