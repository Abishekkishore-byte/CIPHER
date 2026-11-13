# End-to-end check of the built package (run scripts/package.ps1 first): what is in it, whether it runs on its own, whether its checksums hold,
# and whether any binary names this machine. Writes audit/package-results.json.
$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$S = Join-Path $repo "target\e2e"
New-Item -ItemType Directory -Force (Join-Path $S "package") | Out-Null
$dist = Join-Path $repo "dist"
$version = (Select-String -Path (Join-Path $repo "Cargo.toml") -Pattern '^version = "(.+)"' | Select-Object -First 1).Matches.Groups[1].Value
$results = @()
function Check($name, $ok, $detail = "") {
  $script:results += [pscustomobject]@{ area = "package"; name = $name; ok = [bool]$ok; detail = "$detail" }
  if ($ok) { "PASS $name" } else { "FAIL $name  -- $detail" }
}

$zip = Join-Path $dist "cipher-$version-windows-x86_64.zip"
$setup = Join-Path $dist "CIPHER_$($version)_x64-setup.exe"
foreach ($f in @($zip, $setup)) {
  $want = ((Get-Content "$f.sha256" -Raw).Trim() -split '\s+')[0].ToLower()
  $have = (Get-FileHash $f -Algorithm SHA256).Hash.ToLower()
  Check "$(Split-Path -Leaf $f): the .sha256 file matches" ($want -eq $have) "$want vs $have"
}
Check "the installer is a signed-or-not NSIS executable of sane size" ((Get-Item $setup).Length -gt 3MB -and (Get-Item $setup).Length -lt 40MB) (Get-Item $setup).Length

$out = Join-Path $S "package\unzipped"
if (Test-Path $out) { Remove-Item $out -Recurse -Force }
Expand-Archive $zip -DestinationPath $out
$files = Get-ChildItem $out -Recurse -File | ForEach-Object { $_.FullName.Substring($out.Length + 1) }
foreach ($need in @("CIPHER Desktop.exe", "cipher.exe", "WebView2Loader.dll", "QUICKSTART.md")) {
  Check "the zip holds $need" ($files | Where-Object { $_ -like "*$need" }) ($files -join ", ")
}

# Run the engine from the zip with nothing on PATH but Windows itself: no toolchain DLLs.
$engine = (Get-ChildItem $out -Recurse -Filter cipher.exe | Select-Object -First 1).FullName
$psi = New-Object System.Diagnostics.ProcessStartInfo $engine, "--version"
$psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
$psi.EnvironmentVariables["PATH"] = "C:\Windows\System32;C:\Windows"
$p = [System.Diagnostics.Process]::Start($psi); $text = $p.StandardOutput.ReadToEnd() + $p.StandardError.ReadToEnd(); $p.WaitForExit()
Check "the zip's engine runs with a bare PATH" ($p.ExitCode -eq 0 -and $text -match [regex]::Escape($version)) $text
$psi2 = New-Object System.Diagnostics.ProcessStartInfo $engine, "help"
$psi2.UseShellExecute = $false; $psi2.RedirectStandardOutput = $true; $psi2.RedirectStandardError = $true
$psi2.EnvironmentVariables["PATH"] = "C:\Windows\System32;C:\Windows"
$p2 = [System.Diagnostics.Process]::Start($psi2); $help = $p2.StandardOutput.ReadToEnd() + $p2.StandardError.ReadToEnd(); $p2.WaitForExit()
Check "the packaged engine has this audit's fixes (--mode)" ($help -match "--mode") ""

$user = Split-Path -Leaf $env:USERPROFILE
foreach ($bin in (Get-ChildItem $out -Recurse -Include *.exe, *.dll)) {
  $leak = Select-String -Path $bin.FullName -Pattern "Users\$user" -SimpleMatch -Quiet
  Check "$($bin.Name) does not contain this machine's user path" (-not $leak)
}
$results | ConvertTo-Json | Set-Content -Encoding utf8 (Join-Path $S "package\results.json")
"$(@($results | Where-Object ok).Count)/$($results.Count) passed"
