# ShieldClean: install ClamAV + YARA into tools\ (fallback for builds
# made with -SkipEngines; the v0.9 installer already bundles both).
# Downloads are pinned + SHA256-verified by packaging\fetch-engines.ps1.
# Official sources only. ClamAV is GPL-2.0, YARA is BSD-3-Clause:
# see THIRD-PARTY-NOTICES.md.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
if ($root -like "$env:ProgramFiles*") {
    $tools = Join-Path $env:ProgramData "ShieldClean\tools"
} else {
    $tools = Join-Path $root "tools"
}
$fetch = Join-Path $root "packaging\fetch-engines.ps1"
if (-not (Test-Path $fetch)) { $fetch = Join-Path $root "fetch-engines.ps1" }
& powershell -ExecutionPolicy Bypass -File $fetch -Dest $tools
if ($LASTEXITCODE -ne 0) { throw "engine download/verification failed" }
Write-Host ""
Write-Host "Next: download signatures (first run takes a few minutes):"
Write-Host "  ShieldCleanCLI.exe engines update   (or run.bat engines update from source)"
Write-Host "Then verify:  ShieldCleanCLI.exe engines status"
