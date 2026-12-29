# WESP Antivirus + Cleanup — Plan (working title: ShieldClean)

Date: 2026-12-27. Status: v0.1 prototype built; production WESP client NOT yet possible for an independent developer without Microsoft onboarding (see Gate).

## 1. The hard fact first: wesp.sys is not a driver we ship

`wesp.sys` is Microsoft's own kernel driver for the Windows Endpoint Security
Platform (WESP). We do not write, sign, or install it. Our product is a
user-mode client that loads `espclient.dll`, registers a client, installs
rules, and receives event notifications. Microsoft's driver evaluates rules
in-kernel and can block supported events (`ESP_RULE_ACTION_BLOCK`) — that is
the whole point of WESP: vendors stop shipping their own kernel drivers.

Verified against Microsoft Learn (2026-12-27):

- Preview, starting Oct 2026 Windows 11 25H2 build 26200.9818 / 26H2 build
  26300.9818. API surface can still change.
- Events: process create/terminate/load-image, thread, file object, file
  system, registry, object-manager handle, pipe/mailslot, volume, KTM,
  boot driver load. Not every event supports blocking; check
  `EspGetEventCapabilities` per event/client at runtime.
- Rule lifetimes: client-session, boot-session, persisted, persisted
  early-boot (ELAM phase, registry + boot-driver events only).
- **Production gate:** in the initial release you must be a member of the
  Microsoft Virus Initiative (MVI) program, and the main executable must be
  signed with Azure Artifact Signing using the "Windows endpoint security
  platform" profile, embedded signature, linked `/INTEGRITYCHECK`. The EKU
  then has to be added to a Code Integrity policy delivered by Microsoft.
  Catalog signing does not count.
- **Development path without MVI:** test-signing + IFEO `WespPermissions`
  debug tagging on an isolated VM (Secure Boot off, possibly memory
  integrity off). Microsoft explicitly says this is not for production.

Consequence: anyone promising you a shipping WESP antivirus today without
MVI membership is either in MVI or not actually using WESP. Our plan is
therefore two-track:

- **Track A (works today, no gate):** user-mode scanner + monitor +
  quarantine + cleanup + registry audit + Windows Firewall control.
  Detection is on-demand and on-arrival (watch folders), plus process
  polling. It cannot guarantee pre-execution blocking of a brand-new file;
  Windows Defender stays on as the registered AV. This is the v0.1 in this
  repo.
- **Track B (WESP client):** native C++ service using `espclient.dll`,
  developed/tested in a test-signed Insider VM, shipped only after MVI +
  Artifact Signing + CI policy delivery. Skeleton in `native/`.

Do NOT disable Defender to "replace" it with Track A. Registering as the
system AV (Security Center / WSC, PPL antimalware, ELAM) is part of the
MVI world, not something to fake with registry writes.

## 2. Capability map

| Module id | Responsibility | Depends on |
|---|---|---|
| `scanner` | Hash DB, EICAR, heuristics score, optional ClamAV subprocess, verdicts | — |
| `feeds` | Import/update public hash lists; verify + version them | scanner |
| `quarantine` | Move/rename, metadata, restore, delete; block re-run by path/hash list | scanner |
| `monitor` | Watch folders for new files; poll running processes; kill known-bad | scanner, quarantine |
| `wesp-client` | espclient.dll rules: notify + block known indicators, tag suspicious | scanner, quarantine |
| `registry-audit` | Find orphan Run/Uninstall/App Paths/Service entries; backup then fix selected | — |
| `cleanup` | Temp/caches, Docker prune levels, WSL/VHDX compact plan, DISM component cleanup | — |
| `firewall` | Windows Firewall status, enable profiles, add/remove our block rules | quarantine |
| `ui` | Dashboard, scan, quarantine list, cleanup preview, settings | all above |
| `updater` | Signed app + signature DB updates, rollback | feeds |

Build order: scanner → quarantine → cleanup/registry/firewall (independent,
high daily value) → monitor → feeds automation → ui → wesp-client (VM) →
updater/signing → MVI application.

## 3. Detection design (public databases)

Layered, cheapest first; a layer only escalates, never silently deletes:

1. **Known-bad SHA-256** from public feeds (local DB, works offline):
   - MalwareBazaar / URLhaus / ThreatFox (abuse.ch, CC0 data; API now needs
     a free Auth-Key; commercial use may need a Spamhaus agreement — check
     terms before selling).
   - VirusShare hash lists (free, non-commercial terms; ~500 MB full set —
     import subsets, store as sorted binary/SQLite, not text in RAM).
   - Our own confirmed list (files we quarantined and verified).
2. **ClamAV** as a separate subprocess (`clamscan`/`clamdscan`) using its
   signed CVD databases via `freshclam`. Do not link libclamav into a
   closed-source binary (GPL-2.0); invoke the program, parse output.
   Honest expectation: independent testing has measured ClamAV well below
   commercial AV on fresh Windows EXE/stealer/RAT samples — it is a layer,
   not the product.
3. **YARA rules** (community sets, e.g. YARA-Rules, ReversingLabs) via
   ClamAV's YARA support or `yara` subprocess; pin rule repo commits and
   test false positives before shipping a rule pack.
4. **Heuristics score (never a sole verdict):** double extension
   (`invoice.pdf.exe`), executable in Temp/AppData/Downloads with random
   name, script (ps1/vbs/js/hta) in Temp, PE with high-entropy sections,
   no version info + recent download mark (Zone.Identifier). Score ≥
   threshold → prompt/quarantine-pending, not auto-delete.
5. **Reputation lookup (optional, online, hash only — never upload files
   by default):** VirusTotal/MalwareBazaar hash query with user's own API
   key. Respect VT terms: the public API is not a substitute AV engine and
   must not be the product's detection backend for redistribution.
6. **AMSI provider (later, native):** register an `IAntimalwareProvider`
   COM DLL so PowerShell/Office/.NET script content is scanned in-memory.
   Needs careful signing/DLL-hijack hardening; in-process = crash risk in
   host apps, so keep it tiny and forward to the service over IPC.

Verdicts: `clean | suspicious(score,reasons) | malicious(source,name)`.
Only `malicious` auto-quarantines. `suspicious` asks. Every action logged
with hash, source, rule/feed version.

### Blocking, honestly by track

- Track A: quarantine on arrival (watch Downloads/Desktop/Temp), kill a
  running process whose image hash is known-bad, add Windows Firewall
  outbound block for the file, add hash to local blocklist. Race exists:
  a file executed in the first seconds before scan may run. Mitigation:
  keep Defender real-time on; optionally WDAC/AppLocker hash deny rules
  for confirmed-bad hashes (admin, policy-managed machines).
- Track B (WESP): pre-compiled in-kernel rules block *known* indicators
  before execution — e.g. process-create where image path is in a
  quarantined set / known-bad collection, registry Run-key writes by
  unsigned temp binaries, handle access to LSASS, boot-driver loads not
  in allowlist. Unknown files: NOTIFY process-create + file-write, scan
  in service, then install a persisted BLOCK rule + quarantine + kill.
  First-run of a truly unknown file can still execute unless policy is
  default-deny for unsigned executables in user-writable paths (offer as
  "strict mode", expect false positives).

## 4. Registry "fix" — scoped to what is provably broken

Registry cleaners that delete thousands of "errors" for speed are snake
oil and a top cause of broken installs. We only report entries whose
target file demonstrably does not exist:

- Run/RunOnce (HKCU+HKLM) pointing at a missing executable.
- Uninstall entries whose UninstallString/DisplayIcon target is missing
  (report; fix only if the whole app folder is gone).
- App Paths pointing at a missing exe.
- Services whose ImagePath file is missing (report only in v0.1; deleting
  a service key is a later, separately-confirmed action).
- Broken file-association progid commands (later).

Rules: dry-run report first; export each touched key to a `.reg` backup
+ create restore point before any change; fix only user-selected items;
one-click undo from backup; never touch COM/CLSID, drivers, or
"empty key" cleanup.

## 5. Disk cleanup — preview, levels, no surprises

Every category shows reclaimable bytes first; nothing deletes without a
selected category + confirm. Defaults are the safe level.

- **Safe:** user Temp older than N days (default 7), Windows Temp,
  thumbnail cache, Windows Error Reporting archives, Delivery
  Optimization cache, Recycle Bin (confirm), crash dumps older than N.
- **System (admin):** `DISM /Online /Cleanup-Image
  /StartComponentCleanup` (add `/ResetBase` only as explicit option —
  it makes updates non-uninstallable), Windows Update download cache via
  stopping `wuauserv`/`bits` only in a maintenance action, hibernation
  file toggle (report size; off only on request).
- **Docker:** read `docker system df` first. Safe: dangling images +
  build cache older than 7 days. Medium (confirm): stopped containers,
  all unused images. Danger (separate confirm, never default): volumes —
  `docker volume prune` can delete a stopped project's database.
  After pruning, space is freed *inside* `docker_data.vhdx`; returning it
  to C: needs Docker quit + `wsl --shutdown` + compact (below).
- **WSL:** list distros + `ext4.vhdx` sizes; inside-distro cleanup is
  offered as commands (apt cache, journal vacuum, /tmp) not run blindly;
  compact = shutdown WSL, then `Optimize-VHD -Mode Full` (Hyper-V module)
  or `diskpart` `select vdisk / attach readonly / compact / detach`.
  Generated as a reviewed script; never auto-shutdown a distro with
  running work without confirm.
- **Dev caches (opt-in per tool):** pip, npm, yarn, NuGet, Gradle,
  VS Code/Cursor caches, browser caches. Show size; some rebuild slowly.

## 6. Firewall — use Windows Firewall, don't build one

- Read profile state (Domain/Private/Public) via PowerShell NetSecurity
  or `netsh advfirewall`; offer one-click enable if a profile is off.
- Our rules are namespaced `ShieldClean Block <hash8>` so they are
  auditable/removable: outbound block by program path for quarantined/
  suspicious apps; optional inbound block. Domain blocking is not a
  Windows Firewall feature — use hosts/DNS layer only if explicitly added
  later, and say so.
- Export current rules before bulk changes (`netsh advfirewall export`).

## 7. Architecture (production target)

```
[UI: WPF/WinUI] --IPC(named pipe, ACL'd)--> [Service: C#/.NET or C++]
                                              |- Scanner (hash DB SQLite,
                                              |   ClamAV subprocess, YARA)
                                              |- Monitor (ReadDirectoryChangesW,
                                              |   process poll)
                                              |- WESP client (espclient.dll,
                                              |   rules + event queue) [Track B]
                                              |- Cleanup / Registry / Firewall
                                              |   (least-privilege helpers)
[AMSI provider DLL: tiny, forwards to service] [later]
[Updater: signed packages, DB diffs, rollback]
```

- Service runs as SYSTEM only if it must; split a privileged helper for
  firewall/registry/compact and keep UI unprivileged. IPC messages are
  typed + validated; the service must never execute a path string sent by
  the UI without allowlist checks (classic AV privilege-escalation bug).
- Self-protection without PPL is limited: ACLs on install/data dirs,
  signed binaries, watchdog service restart. Real tamper protection =
  PPL antimalware via MVI. Say so in the UI; do not fake it.
- No telemetry by default. Hash lookups opt-in. Logs local, exportable.
- Updates: Authenticode-signed installer + signed DB packs with version
  + hash pinning; failed DB update keeps last good DB.

## 8. Roadmap / gates

1. **v0.1 (this repo):** CLI prototype — scan (hash/EICAR/heuristic/
   ClamAV-if-present), quarantine/restore, cleanup preview + safe delete,
   Docker/WSL report + prune levels, registry orphan audit + backup,
   firewall status + block rule. Dry-run by default everywhere.
2. **v0.2:** folder monitor + process poll + kill known-bad; feed importer
   (MalwareBazaar/URLhaus hash exports, VirusShare subset); SQLite DB.
3. **v0.3:** GUI (WPF) + Windows service + installer (Inno Setup), signed
   with a normal Authenticode/Artifact Signing cert; Defender stays on.
4. **v0.4 (VM only):** WESP client in test-signed Insider VM: register,
   notify process-create/file-write/registry-Run, block known-bad path
   collection, measure event loss/perf. Verify every property ID and
   capability against the SDK headers for that exact build — do not code
   struct layouts from blog posts.
5. **Gate:** apply MVI; Artifact Signing WESP profile; CI policy EKU
   delivery; then WESP blocking ships. AMSI provider + WSC registration
   only in this world.
6. **Quality gates before any public release:** false-positive corpus
   (clean Windows + top 200 apps + dev tools), EICAR + GTUBE-style test
   files only (no live malware on dev machines; use a disposable VM and
   hash-only samples), perf budget (idle CPU ~0, scan throughput, boot
   impact), uninstall leaves no rules/services/quarantine orphans.

## 9. Open questions for Victor

- Product name + is this personal use, GitHub open-source, or sell later?
  (Changes feed licences: abuse.ch/VirusShare commercial terms, ClamAV
  GPL handling, MVI eligibility.)
- Target: your own machines only, or other people's PCs? (Installer,
  support, false-positive tolerance.)
- Strict mode appetite: block unsigned exes in Downloads/Temp by default
  (strong, annoying) vs notify-only?
- Cleanup aggressiveness: Docker volumes / unused images ever automatic?
  (Recommendation: never volumes; images medium-confirm.)
- Do you have a spare VM/PC for the test-signed WESP track? Never test
  signing changes on your main machine.
