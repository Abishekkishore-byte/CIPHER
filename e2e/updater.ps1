# The in-app updater, on the real path: the installed app reads the live feed over HTTPS
# (https://cipher-agent-drab.vercel.app/updates/latest.json), downloads the installer it names
# from the CIPHER site, verifies its signature against the key built into the app, installs it
# and comes back. Run after scripts/landing.ps1 -Deploy, with that version installed.
#
# CIPHER_UPDATE_REINSTALL offers the feed's build even though it is the installed version, and
# CIPHER_UPDATE_YES answers "Install and restart" in advance: nobody needs to be at the screen.
# Keys, settings and sessions must come through untouched.
$ErrorActionPreference = "Stop"
$pass = 0; $fail = 0
function Check($name, $ok, $detail = "") {
  if ($ok) { $script:pass++; Write-Host "PASS $name" } else { $script:fail++; Write-Host "FAIL $name  -- $detail" }
}

$app = Join-Path $env:LOCALAPPDATA "CIPHER\CIPHER Desktop.exe"
$prefs = Join-Path $env:APPDATA "CIPHER\desktop.json"
Check "CIPHER-H is installed" (Test-Path $app) $app
$feed = Invoke-RestMethod "https://cipher-agent-drab.vercel.app/updates/latest.json"
$installed = (Get-Item $app).VersionInfo.ProductVersion
Check "the live feed names the installed version ($installed)" ($feed.version -eq $installed) $feed.version
Check "the feed carries a signature and an https installer URL" ($feed.platforms.'windows-x86_64'.signature.Length -gt 100 -and $feed.platforms.'windows-x86_64'.url.StartsWith("https://")) ($feed | ConvertTo-Json -Depth 4)

$before = (Get-Item $app).LastWriteTimeUtc
$prefsBefore = if (Test-Path $prefs) { (Get-FileHash $prefs).Hash } else { "" }
$credsBefore = (cmdkey /list | Select-String -SimpleMatch "cipher").Count

Get-Process "CIPHER Desktop" -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep 2
$env:CIPHER_UPDATE_REINSTALL = "1"; $env:CIPHER_UPDATE_YES = "1"
$started = Get-Date
Start-Process $app
Remove-Item Env:CIPHER_UPDATE_REINSTALL, Env:CIPHER_UPDATE_YES

# Check after ~6 s, download (~8 MB), verify, passive install, relaunch.
$replaced = $false
for ($i = 0; $i -lt 90 -and -not $replaced; $i++) { Start-Sleep 2; $replaced = (Get-Item $app).LastWriteTimeUtc -gt $before }
Check "the update was downloaded, verified and installed (the app file was replaced)" $replaced
$back = $null
for ($i = 0; $i -lt 45 -and -not $back; $i++) {
  Start-Sleep 2
  $back = Get-Process "CIPHER Desktop" -ErrorAction SilentlyContinue | Where-Object { $_.StartTime -gt $started.AddSeconds(5) } | Select-Object -First 1
}
Check "CIPHER-H came back by itself after installing" ([bool]$back)
Start-Sleep 15
$again = (Get-Item $app).LastWriteTimeUtc
Start-Sleep 20
Check "the relaunched copy does not install again (no loop)" ((Get-Item $app).LastWriteTimeUtc -eq $again)
Check "the version is still $installed" ((Get-Item $app).VersionInfo.ProductVersion -eq $installed)
$prefsAfter = if (Test-Path $prefs) { (Get-FileHash $prefs).Hash } else { "" }
Check "settings are untouched" ($prefsAfter -eq $prefsBefore)
Check "stored keys are untouched" ((cmdkey /list | Select-String -SimpleMatch "cipher").Count -eq $credsBefore)
Write-Host ""
Write-Host "$pass/$($pass + $fail) passed"
if ($fail) { exit 1 }
