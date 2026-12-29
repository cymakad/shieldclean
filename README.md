# ShieldClean v0.9.0 — antivirus + cleanup prototype (Windows)

**Coded by Muse** (completed with the help of Muse).

Working title. Read `spec/PLAN.md` first: it explains why `wesp.sys`
(Microsoft's Windows Endpoint Security Platform driver) can be developed
against in a test-signed VM today, but a shipping WESP client needs
Microsoft Virus Initiative membership + Artifact Signing. This v0.1 is
Track A: it works without that gate, and **Windows Defender stays on**.

## Run (Windows, Python 3.11+)

```
run-gui.bat                          :: GUI (Dashboard/Scan/Cleanup/Feeds/Monitor…)
run.bat doctor
run.bat scan "%USERPROFILE%\Downloads"
run.bat scan "%USERPROFILE%\Downloads" --quarantine
run.bat quarantine list
run.bat cleanup                      :: preview only, sizes per category
run.bat cleanup --run --categories user-temp,thumbnails --execute
run.bat docker report
run.bat docker prune --level safe            :: dry-run; add --execute
run.bat docker prune --level medium --execute
run.bat wsl report
run.bat wsl compact-script           :: prints reviewed script, runs nothing
run.bat registry audit               :: orphan entries only, report
run.bat firewall status
run.bat monitor                      :: watch Downloads/Desktop/Temp
run.bat feeds stats
run.bat feeds import hashes.csv      :: txt/csv/json, md5/sha1/sha256 -> SQLite DB
set ABUSECH_AUTH_KEY=<your free key from auth.abuse.ch>
run.bat feeds update all             :: MalwareBazaar + URLhaus recent hashes
run.bat service run                  :: monitor daemon (foreground)
install-monitor-task.bat             :: auto-start at logon, no admin
run.bat service status
powershell -ExecutionPolicy Bypass -File install-engines.ps1  :: ClamAV+YARA into tools\
run.bat engines status
run.bat engines update               :: freshclam signature download
run.bat engines test                 :: EICAR through ClamAV + YARA
run.bat yara list
run.bat yara import rules.zip        :: .yar/.yara file, folder, or zip
run.bat update status                :: last signature/app update state
run.bat update signatures            :: feeds + freshclam, rollback on bad update
run.bat update check                 :: GitHub Releases app update check
run.bat update download              :: download installer (never auto-installed)
run.bat update install-task --execute :: daily 03:00 signature update task
run.bat canary plant                 :: ransomware canaries in Documents/Desktop
run.bat canary check                 :: canary integrity check
run.bat downloads watch              :: scan-on-download watcher
```

Everything destructive is dry-run until `--execute`. Docker volumes need
`--level volumes --execute --yes-volumes` (they can hold databases).

## v0.9.0 — auto-update, bundled engines, canary, scan-on-download

Coded by Muse.

- **Signature auto-update:** hash feeds (abuse.ch, env `ABUSECH_AUTH_KEY`
  only, never stored) + freshclam + YARA rule validation, run silently
  by the monitor service when due (default every 12 h) and by a daily
  03:00 Task Scheduler task (`update install-task`). A pre-update
  snapshot is taken first; any failure or validation error **rolls
  back** to it, so a bad feed cannot leave the DB worse than before.
  State/last-check persist in `data/update-state.json`.
- **App update check:** queries GitHub Releases
  (`cymakad/shieldclean`), compares versions, and on `update download`
  fetches the installer with SHA256 verification against the
  GitHub-published digest. It **never installs silently** — you run the
  installer yourself.
- **ClamAV + YARA bundled in the installer:** CI/`build.ps1` download
  pinned official Windows builds (ClamAV 1.5.5, YARA 4.6.0) with
  fail-closed SHA256 verification into `tools\clamav` / `tools\yara`;
  engine discovery prefers the bundled copies. First run still needs
  `engines update` for ClamAV signatures. Licences:
  `THIRD-PARTY-NOTICES.md` — ClamAV is GPL-2.0 (separate program, never
  linked; source at github.com/Cisco-Talos/clamav; keep its licence
  files and this notice if you redistribute), YARA is BSD-3-Clause.
  Note the installer grows by ~225 MB (ClamAV portable zip).
- **Ransomware canary:** decoy files in Documents/Desktop
  (configurable `canary_folders`); modification/deletion/rename trips
  an alert with heuristic candidate processes. Killing is opt-in
  (`canary_kill`, default off) and only for known-bad-hash processes;
  default is alert + quarantine known-bad suspects only.
- **Scan-on-download:** the monitor service watches Downloads
  (configurable), waits for partial files (`.crdownload`/`.part`/…) to
  finish and size to settle, then scans and quarantines malicious
  files. `downloads watch|status` CLI; toggles in `data/config.json`
  (`download_watch`, `canary_enabled`, `auto_update_signatures`, …).
- GUI: Python GUI gains a Protection tab; Rust GUI Engines/Monitor
  pages gain update/canary/download buttons (via ShieldCleanCLI).

## v0.8.1 — push-ready packaging fix

- Version aligned to 0.8.1 everywhere (Python, PyInstaller spec, Inno
  Setup installer name, Rust GUI, C++ core); previously the installer
  would have been built as 0.4.0.
- README changelog de-duplicated.
- `build.ps1` now also builds the C++ core + Rust GUI when CMake/Cargo
  are present (previously only CI did), and warns if they are missing.
- CI verifies the Rust GUI + core binaries are in the installer payload.

## v0.8 additions — Rust GUI wired to core

- **Cleanup page:** live category sizes from core, safe categories
  pre-selected, confirm dialog before any deletion, Docker
  report/prune (safe/medium, confirm) and WSL report.
- **Engines page:** core engine status (ClamAV/YARA/SQLite), hash DB
  stats, hash-list import into SQLite.
- **Monitor page:** start/stop core monitor subprocess, live event
  stream (`shieldcore-cli monitor --stream`, new core callback API
  `sc_monitor_run_cb`), kill-known-bad toggle, events colour-coded
  and mirrored to Dashboard activity.
- **Scan page:** hash DB path, ClamAV toggle, YARA rules folder,
  quarantine-malicious toggle — all passed through to core.
- Dashboard shows monitor on/off and DB path.
- Verified with Xvfb screenshots: Cleanup page shows real plan data
  (test Temp 2.4 MB / 2 files pre-selected), Monitor page renders
  with defaults. Emoji glyphs missing in Linux VM font only.

## v0.7 additions — monitor/cleanup/registry/firewall in C++ core

Core now covers everything except feed downloading (abuse.ch HTTPS)
and the GUI. Python remains as reference/fallback.

- **Cleanup:** same 9 categories/levels, plan + selected run,
  dry-run default. Docker report/prune levels (safe/medium/volumes),
  WSL report + VHDX find + compact script generation.
- **Registry:** orphan audit via Win32 registry API (Run/RunOnce,
  Uninstall, App Paths, Services report-only), fix only fixable
  findings after `reg.exe export` .reg backup. Orphan logic
  (extract_exe/is_orphan) is platform-independent and unit-tested.
- **Firewall:** Windows Firewall only — status, enable profiles,
  namespaced `ShieldClean Block …` outbound rules, remove ours.
  Dry-run default, admin required to execute.
- **Monitor:** folder polling with baseline pass, size-stable wait,
  scan + quarantine malicious, known-bad running-process check
  (hash vs SQLite DB, optional kill). `shieldcore-cli monitor
  --folders … --db hashes.db --quarantine … [--seconds N]`.
- CLI: `cleanup|docker|wsl|registry|firewall|monitor` subcommands.

## v0.6 additions — quarantine + SQLite + ClamAV/YARA in C++ core

- **SQLite hash DB in core:** same `hashes.db` schema/file as Python,
  loaded dynamically (`winsqlite3.dll` on Windows — ships with the OS;
  `libsqlite3.so.0` elsewhere), so no SDK/amalgamation needed.
  `shieldcore-cli db stats|import`, scan with `--db hashes.db`.
  Per-thread connections during parallel scans.
- **Quarantine in core:** add/list/restore/delete with the same
  `index.json` format; Python and core read each other's records
  (verified both ways). `scan --quarantine <dir>` quarantines
  malicious hits.
- **ClamAV/YARA runners in core:** batch subprocess scanning
  (CreateProcess on Windows), `--clamav`, `--yara-rules <dir>`,
  same severity rules (ClamAV/MAL_*/EICAR* malicious, other YARA
  suspicious +40). `shieldcore-cli engines status`.
- Rust GUI unchanged (talks to core CLI); Python still owns feeds,
  cleanup, registry, firewall, monitor.

## v0.5 additions — C++ core + Rust GUI

Architecture: `spec/ARCHITECTURE-v0.5.md`.

- **C++ core** (`native/core/`): `shieldcore.dll` + `shieldcore-cli`.
  MD5/SHA1/SHA256 in one pass (BCrypt on Windows, OpenSSL elsewhere),
  hash-list lookup, EICAR, heuristics mirroring Python, PE section
  entropy (packed detection), thread-pool directory scan, stable C ABI
  (`shieldcore.h`) returning verdict JSON. ~108 KB binary; measured
  0.26 s vs Python 0.62 s on 100 MB / 200 files (Linux VM).
  Build: `cmake -S native/core -B native/core/build && cmake --build native/core/build`
- **Rust GUI** (`gui-rust/`, egui/eframe): dark card UI — sidebar nav,
  dashboard stat cards, scan page with folder/file pickers and coloured
  verdict cards. Talks to the core via subprocess + JSON (process
  isolation); direct FFI via the C ABI is available later.
  Build: `cargo build --release` in `gui-rust/`; put `shieldcore-cli`
  next to the GUI exe (or set `SHIELDCLEAN_CORE`).
- Python app remains the feature-complete reference (feeds, quarantine,
  cleanup, registry, firewall, monitor) and migrates piece by piece
  behind the core — see migration order in the architecture doc.
- CI now also builds core (CMake/MSVC + ctest) and Rust GUI on Windows.

## v0.4 additions — Windows .exe + installer packaging

- **Two exes, one install:** `ShieldClean.exe` (GUI; with arguments it
  acts as the CLI) and `ShieldCleanCLI.exe` (console: doctor/scan/
  engines/service…). PyInstaller onedir build (`packaging/shieldclean.spec`),
  custom shield icon, Windows version-info resource.
- **Installer:** Inno Setup script (`packaging/shieldclean.iss`) →
  `ShieldClean-Setup-0.4.0-x64.exe`: Program Files install, Start Menu +
  optional desktop shortcut, optional monitor logon task, writable
  `%ProgramData%\ShieldClean` for hash DB/quarantine/signatures/tools,
  uninstaller removes the logon task and keeps ProgramData (delete
  manually for a full wipe).
- **Build it yourself (Windows):**
  `powershell -ExecutionPolicy Bypass -File build.ps1`
  (venv + PyInstaller + tests + smoke; Inno Setup 6 if present, else
  portable zip).
- **Or GitHub Actions:** push the repo, run the *Build Windows installer*
  workflow (`.github/workflows/build-windows.yml`) or tag `v0.9.0` —
  `windows-latest` builds, smoke-tests, and uploads/attaches the setup exe.
- Installed builds keep data in `%ProgramData%\ShieldClean`
  (`SHIELDCLEAN_DATA` still overrides); `install-engines.ps1` then puts
  ClamAV/YARA under `%ProgramData%\ShieldClean\tools`.
- **Unsigned:** SmartScreen will warn until the exes/installer are
  code-signed (Artifact Signing). Do not distribute publicly unsigned.

## v0.3 additions — ClamAV + YARA engines

- **Batch engine scanning:** one `clamscan`/`clamdscan` process and one
  YARA process per rule file for a whole folder scan (not per file).
  ClamAV hit = malicious. YARA `MAL_*`/`EICAR*` rules = malicious;
  other YARA rules = suspicious (+40 score), because community packs
  vary in false positives.
- **Engine discovery:** `tools\clamav`, `tools\yara`, PATH, Program
  Files, or env overrides (`SHIELDCLEAN_CLAMSCAN`, `SHIELDCLEAN_YARA`, …).
  `engines status` shows versions + signature DB age/readiness.
- **Signature updates:** `engines update` runs freshclam with a managed
  config into `data/clamav-db` (first download is large, a few minutes).
- **YARA rules:** small built-in set (`rules/yara/shieldclean_builtin.yar`:
  EICAR, encoded PowerShell download cradle, Office macro shell,
  ransomware-note strings). Import community packs (YARA-Rules,
  ReversingLabs, signature-base — check licences) as file/folder/zip;
  each rule is compile-checked with `yarac` when available and invalid
  rules are rejected. Zip path traversal is blocked.
- **Install:** `install-engines.ps1` downloads ClamAV portable zip +
  YARA win64 zip from official sources into `tools\`, prints SHA256s
  to compare with the official pages. ClamAV/YARA run as separate
  programs, never linked (ClamAV is GPL-2.0).
- GUI gains an **Engines** tab; Scan tab gains ClamAV/YARA toggles.
  Monitor service uses the engines automatically when present.

## v0.2 additions

- **GUI** (`run-gui.bat`, Tkinter/stdlib): Dashboard, Scan, Quarantine,
  Cleanup preview with checkboxes, Docker/WSL, Registry, Firewall, Feeds,
  Monitor tabs. Destructive actions confirm first.
- **Feed importer:** SQLite hash DB (`data/hashes.db`, md5/sha1/sha256),
  file import (txt/csv/json incl. MalwareBazaar CSV), HTTPS list import,
  MalwareBazaar + URLhaus recent-hash updates. abuse.ch requires a free
  Auth-Key (mandatory since 2025-06-30): set env `ABUSECH_AUTH_KEY`;
  the app never stores it. Feed run history + per-source counts in
  `feeds stats`.
- **Monitor service:** daemon watching Downloads/Desktop/Temp +
  periodic known-bad process check, log + status files in `data/`,
  config in `data/config.json`. Install as a logon Task Scheduler task
  (`install-monitor-task.bat`, recommended, no admin) or a real Windows
  service via pywin32 (`src/wesp_av/service_win.py`, admin; only from a
  folder standard users cannot modify).

## What v0.1 does

- **Scan:** SHA-256 known-bad DB (`rules/known_bad_sha256.txt`, import more
  with `feeds import <file>`), EICAR test detection, heuristic score
  (double extension, exe/script in Temp, PE disguised extension, entropy),
  ClamAV subprocess if `clamscan`/`clamdscan` is installed.
- **Block (Track A):** quarantine malicious files (rename + metadata,
  restore supported), monitor new files in Downloads/Desktop/Temp,
  check running processes against the hash DB (`--kill-known-bad`).
- **Cleanup:** Temp/thumbnail/WER/crash-dump/dev-cache categories with
  sizes; Docker prune levels (safe/medium/volumes); WSL distro + VHDX
  sizes and a reviewed compact script; DISM component cleanup helper.
- **Registry:** audit only provably orphaned Run/Uninstall/App Paths/
  Service entries; fix = `.reg` backup first, selected item only,
  restore by importing the backup. No "registry cleaner" theatre.
- **Firewall:** Windows Firewall profile status, enable profiles,
  namespaced outbound block rules for bad programs, remove-ours.

## What it still does not do

- No kernel driver, no WESP registration, no Defender replacement, no
  pre-execution guarantee for unknown files, no AMSI provider yet.
  Track B plan + C++ skeleton: `native/README-WESP.md`.
- No bundled virus database beyond the EICAR hash — run a feed update /
  import first. Check each feed's licence for your use (abuse.ch,
  VirusShare, ClamAV CVD via freshclam).

## Tests

```
python -m pytest tests -q     :: or: python -m unittest discover tests
```
