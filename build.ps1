# ShieldClean Windows build: PyInstaller exes + Inno Setup installer.
# Run on Windows (x64):  powershell -ExecutionPolicy Bypass -File build.ps1
# Output: dist\ShieldClean\ShieldClean.exe (+CLI), dist\ShieldClean-Setup-*.exe
#         (installer only if Inno Setup 6 ISCC.exe is found; otherwise a
#          portable zip is produced instead)
param([switch]$SkipEngines)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$py = (Get-Command py -ErrorAction SilentlyContinue)
if ($py) { $python = @("py", "-3") } else { $python = @("python") }

Write-Host "== venv + PyInstaller =="
& $python[0] $python[1..($python.Length-1)] -m venv .venv-build
$venvPy = Join-Path $root ".venv-build\Scripts\python.exe"
& $venvPy -m pip install --upgrade pip pyinstaller

Write-Host "== tests =="
$env:SHIELDCLEAN_DATA = Join-Path $env:TEMP "shieldclean-build-test"
& $venvPy -m unittest discover tests
if ($LASTEXITCODE -ne 0) { throw "tests failed" }

Write-Host "== PyInstaller =="
& $venvPy -m PyInstaller packaging\shieldclean.spec --noconfirm --clean
if (-not (Test-Path "dist\ShieldClean\ShieldClean.exe")) { throw "build failed" }

Write-Host "== C++ core + Rust GUI (if CMake/Cargo present) =="
$cmake = Get-Command cmake -ErrorAction SilentlyContinue
$cargo = Get-Command cargo -ErrorAction SilentlyContinue
if ($cmake -and $cargo) {
    & cmake -S native/core -B native/core/build -A x64
    if ($LASTEXITCODE -ne 0) { throw "cmake configure failed" }
    & cmake --build native/core/build --config Release
    if ($LASTEXITCODE -ne 0) { throw "core build failed" }
    & cargo build --release --manifest-path gui-rust/Cargo.toml
    if ($LASTEXITCODE -ne 0) { throw "rust gui build failed" }
    Copy-Item gui-rust\target\release\shieldclean-gui.exe dist\ShieldClean\ShieldCleanRust.exe -Force
    Copy-Item native\core\build\Release\shieldcore-cli.exe dist\ShieldClean\ -Force
    Copy-Item native\core\build\Release\shieldcore.dll dist\ShieldClean\ -Force
} else {
    Write-Warning "CMake and/or Cargo not found - installer will be Python-only (no Rust GUI / C++ core). CI builds all three."
}

if (-not $SkipEngines) {
    Write-Host "== bundle ClamAV + YARA (pinned, SHA256-verified) =="
    & powershell -ExecutionPolicy Bypass -File packaging\fetch-engines.ps1
    if ($LASTEXITCODE -ne 0) { throw "engine bundling failed" }
    Copy-Item THIRD-PARTY-NOTICES.md dist\ShieldClean\ -Force
} else { Write-Warning "Skipping engine bundling (-SkipEngines)." }

Write-Host "== smoke: CLI doctor + engines status =="
& "dist\ShieldClean\ShieldCleanCLI.exe" doctor
& "dist\ShieldClean\ShieldCleanCLI.exe" engines status

$iscc = @(
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if ($iscc) {
    Write-Host "== Inno Setup installer =="
    & $iscc packaging\shieldclean.iss
    Get-ChildItem dist\ShieldClean-Setup-*.exe | ForEach-Object {
        Write-Host "Installer: $($_.FullName)"
        Write-Host "SHA256: $((Get-FileHash $_.FullName -Algorithm SHA256).Hash)"
    }
} else {
    Write-Warning "Inno Setup 6 not found (https://jrsoftware.org/isinfo.php) - making portable zip instead."
    Compress-Archive -Force dist\ShieldClean dist\ShieldClean-portable-x64.zip
    Write-Host "Portable: dist\ShieldClean-portable-x64.zip"
}
Write-Host "Note: unsigned build -> SmartScreen warning. Code-sign before public release."
