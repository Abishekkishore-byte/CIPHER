# Build the release and assemble dist/cipher-<version>-windows-x86_64.zip.
#
#   powershell -ExecutionPolicy Bypass -File scripts/package.ps1
#
# The zip holds one self-contained cipher.exe (it links only Windows system libraries), the
# docs and the API clients. Nothing is installed and nothing is published: the result is a
# file in dist/ for you to hand out.

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$version = (Select-String -Path "Cargo.toml" -Pattern '^version = "(.+)"' | Select-Object -First 1).Matches.Groups[1].Value
$name = "cipher-$version-windows-x86_64"
$out = Join-Path $root "dist\$name"

Write-Host "building cipher $version (release)..."
cargo build --release -p cipher-cli
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }

if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory -Force (Join-Path $out "docs") | Out-Null

Copy-Item "target\release\cipher.exe" $out
Copy-Item "QUICKSTART.md", "README.md" $out
Copy-Item "BLUEPRINT.md", "ARCHITECTURE.md", "THREAT_MODEL.md", "API.md", "FINAL_STATUS.md" (Join-Path $out "docs")
Copy-Item -Recurse "clients" (Join-Path $out "clients")
Get-ChildItem -Recurse -Directory (Join-Path $out "clients") -Filter "__pycache__" | Remove-Item -Recurse -Force

# A double-clickable way in for people who do not live in a terminal.
@"
@echo off
rem Starts the CIPHER demo: a sample project and the console on it, with a scripted model.
cd /d "%~dp0"
cipher.exe demo "%USERPROFILE%\cipher-demo"
pause
"@ | Set-Content -Encoding ascii (Join-Path $out "Start CIPHER demo.cmd")

# The binary must answer before it ships.
$reported = & (Join-Path $out "cipher.exe") --version
if ($reported -ne "cipher $version") { throw "the packaged binary reports '$reported'" }

$zip = Join-Path $root "dist\$name.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path $out -DestinationPath $zip
$hash = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLower()
"$hash  $name.zip" | Set-Content -Encoding ascii "$zip.sha256"

Write-Host ""
Write-Host "  $zip"
Write-Host "  sha256 $hash"
Write-Host "  $([math]::Round((Get-Item $zip).Length / 1MB, 1)) MB"
