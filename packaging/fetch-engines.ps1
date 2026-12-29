# ShieldClean: fetch pinned ClamAV + YARA Windows builds into a tools folder
# for bundling in the installer (CI + build.ps1). Official sources only,
# SHA256 verified fail-closed against the digests published on the
# official GitHub releases (verified 2026-12-29 via the GitHub API):
#   ClamAV 1.5.5  https://github.com/Cisco-Talos/clamav/releases/tag/clamav-1.5.5
#   YARA   4.6.0  https://github.com/VirusTotal/yara/releases/tag/v4.6.0
# Bump versions deliberately and update BOTH url and sha256 together.
# ClamAV is GPL-2.0, YARA is BSD-3-Clause: see THIRD-PARTY-NOTICES.md.
param(
    [string]$Dest = "",          # default: dist\ShieldClean\tools
    [switch]$SkipClamAV,
    [switch]$SkipYara
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if (-not $Dest) { $Dest = Join-Path $root "dist\ShieldClean\tools" }
New-Item -ItemType Directory -Force $Dest | Out-Null
$cache = Join-Path $root "build-cache"
New-Item -ItemType Directory -Force $cache | Out-Null

$engines = @(
    @{
        Name = "clamav"; Skip = $SkipClamAV
        File = "clamav-1.5.5.win.x64.zip"
        Url  = "https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/clamav-1.5.5.win.x64.zip"
        Sha256 = "90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4"
        Marker = "clamscan.exe"
    },
    @{
        Name = "yara"; Skip = $SkipYara
        File = "yara-4.6.0-2443-win64.zip"
        Url  = "https://github.com/VirusTotal/yara/releases/download/v4.6.0/yara-4.6.0-2443-win64.zip"
        Sha256 = "5e7124f173ed442458429ac0f79a4db2c024cc183c595737d477a7575d81e6dc"
        Marker = "yara64.exe"
    }
)

foreach ($e in $engines) {
    if ($e.Skip) { Write-Host "Skipping $($e.Name)"; continue }
    $zip = Join-Path $cache $e.File
    if (-not (Test-Path $zip)) {
        Write-Host "Downloading $($e.Url)"
        Invoke-WebRequest -Uri $e.Url -OutFile $zip
    }
    $hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
    if ($hash -ne $e.Sha256) {
        Remove-Item $zip -Force
        throw "SHA256 mismatch for $($e.File): got $hash, expected $($e.Sha256). Refusing to bundle."
    }
    Write-Host "Verified $($e.File) sha256=$hash"
    $extract = Join-Path $cache ($e.Name + "-extract")
    if (Test-Path $extract) { Remove-Item -Recurse -Force $extract }
    Expand-Archive -Force $zip $extract
    $marker = Get-ChildItem $extract -Recurse -Filter $e.Marker | Select-Object -First 1
    if (-not $marker -and $e.Name -eq "yara") {
        $marker = Get-ChildItem $extract -Recurse -Filter "yara.exe" | Select-Object -First 1
    }
    if (-not $marker) { throw "$($e.Marker) not found in $($e.File)" }
    $target = Join-Path $Dest $e.Name
    if (Test-Path $target) { Remove-Item -Recurse -Force $target }
    Copy-Item -Recurse $marker.Directory.FullName $target
    Write-Host "Bundled $($e.Name) -> $target"
}
Write-Host "Engines bundled into $Dest (licences: THIRD-PARTY-NOTICES.md + licence files inside tools\)."
