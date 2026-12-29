# ShieldClean: download ClamAV (portable) + YARA (win64) into .\tools
# Official sources only. Review before running; versions pinned below,
# bump them deliberately and re-check hashes on the official pages.
#   ClamAV: https://www.clamav.net/downloads  (portable zip, no installer)
#   YARA:   https://github.com/VirusTotal/yara/releases
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
# Installed under Program Files (not writable): engines go to ProgramData,
# where ShieldClean also looks. Portable/source runs keep tools\ local.
if ($root -like "$env:ProgramFiles*") {
    $tools = Join-Path $env:ProgramData "ShieldClean\tools"
} else {
    $tools = Join-Path $root "tools"
}
New-Item -ItemType Directory -Force $tools | Out-Null

$clamVersion = "1.5.4"   # check clamav.net/downloads for current stable
$yaraVersion = "4.6.0"
$yaraBuild   = "2443"

$clamZip = Join-Path $tools "clamav-$clamVersion-win-x64-portable.zip"
$clamUrl = "https://www.clamav.net/downloads/production/clamav-$clamVersion-win-x64-portable.zip"
$yaraZip = Join-Path $tools "yara-$yaraVersion-$yaraBuild-win64.zip"
$yaraUrl = "https://github.com/VirusTotal/yara/releases/download/v$yaraVersion/yara-$yaraVersion-$yaraBuild-win64.zip"

foreach ($item in @(@($clamUrl, $clamZip), @($yaraUrl, $yaraZip))) {
    if (-not (Test-Path $item[1])) {
        Write-Host "Downloading $($item[0])"
        Invoke-WebRequest -Uri $item[0] -OutFile $item[1]
    }
    Write-Host "SHA256 $($item[1]):"
    (Get-FileHash $item[1] -Algorithm SHA256).Hash
    Write-Host "Compare with the hash published on the official download page before trusting it."
}

Expand-Archive -Force $clamZip (Join-Path $tools "clamav-extract")
Expand-Archive -Force $yaraZip (Join-Path $tools "yara")

# ClamAV portable zip nests a versioned folder; flatten to tools\clamav
$clamExe = Get-ChildItem (Join-Path $tools "clamav-extract") -Recurse -Filter clamscan.exe |
           Select-Object -First 1
if (-not $clamExe) { throw "clamscan.exe not found in ClamAV zip" }
$clamDest = Join-Path $tools "clamav"
if (Test-Path $clamDest) { Remove-Item -Recurse -Force $clamDest }
Copy-Item -Recurse $clamExe.Directory.FullName $clamDest

Write-Host ""
Write-Host "Installed:"
& (Join-Path $clamDest "clamscan.exe") --version
$yaraExe = Get-ChildItem (Join-Path $tools "yara") -Recurse -Filter "yara*.exe" |
           Where-Object { $_.Name -match "^yara(64)?\.exe$" } | Select-Object -First 1
if ($yaraExe) { & $yaraExe.FullName --version }
Write-Host ""
Write-Host "Next: download signatures (first run takes a few minutes):"
Write-Host "  ShieldCleanCLI.exe engines update   (or run.bat engines update from source)"
Write-Host "Then verify:"
Write-Host "  ShieldCleanCLI.exe engines status"
Write-Host "  ShieldCleanCLI.exe engines test"
