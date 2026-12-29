# Track B: WESP native client — skeleton, not a shipping driver

`wesp.sys` is Microsoft's driver. We never ship or install it. Our native
service loads `espclient.dll` (Windows SDK headers `espclient.h` /
`esptypes.h` for the exact target build), registers one client, installs
rules, and consumes the event queue.

## Before writing real code

1. Confirm the VM build: Windows 11 25H2 ≥ 26200.9818 or 26H2 ≥ 26300.9818
   (or a current Insider build with WESP). Check `System32\drivers\wesp.sys`
   and `System32\espclient.dll` exist.
2. Use the SDK headers shipped for that build. Do not copy struct layouts,
   property IDs, or GUIDs from blog posts / reverse-engineering repos into
   production code; the preview API can change.
3. Development auth: test-signed VM + `/INTEGRITYCHECK` exe + IFEO
   `WespPermissions` debug tagging per Microsoft's test/validation guide.
   Isolated VM only — Secure Boot off / test signing is not a user setting.
4. Production auth: Microsoft Virus Initiative membership + Azure Artifact
   Signing "Windows endpoint security platform" profile (embedded signature,
   `/INTEGRITYCHECK`) + EKU delivered in Code Integrity policy. No shortcut.

## Rule plan v1 (verify each capability with EspGetEventCapabilities)

| Event | Filter (examples) | Action | Why |
|---|---|---|---|
| PROCESS_CREATE | image path in known-bad/quarantine collection | BLOCK (persisted) | pre-execution stop for confirmed-bad |
| PROCESS_CREATE | parent is Office/browser/script host AND image in Temp/AppData/Downloads, unsigned | NOTIFY (+ strict mode: BLOCK) | dropper pattern; strict = false positives |
| PROCESS_LOAD_IMAGE | image in quarantine collection | BLOCK | DLL side-load of known-bad |
| FO_CREATE / FS write | executable extension written to Temp/AppData by browser/Office | NOTIFY_ON_COMPLETION → scan → quarantine + add BLOCK rule | on-arrival scanning |
| REG_SET_VALUE_KEY | Run/RunOnce value set by unsigned temp binary | NOTIFY (strict: BLOCK) | persistence |
| OB_CREATE_HANDLE | target = LSASS, access includes VM read/write | BLOCK/NOTIFY per capability | credential theft |
| BOOT_LOAD_DRIVER | not in allowlist (persisted early-boot) | NOTIFY/BLOCK per capability | bootkit defence |

Unknown-file flow: NOTIFY → service hashes/scans (hash DB, ClamAV, YARA,
heuristics) → malicious: kill process tree, quarantine file, install
persisted BLOCK rule for path+hash collection, add Windows Firewall
outbound block, log with feed/rule versions. Suspicious: prompt user.
Clean: cache verdict by hash+size+mtime so re-runs are free.

## Performance / safety rules

- Rules must be narrow: never NOTIFY every file read. Start with
  process-create + executable-write + Run-key + LSASS handle only.
- Event queue: bounded memory, drop counters surfaced in UI; a full queue
  drops notifications, so BLOCK rules (in-kernel) are the guarantee and
  NOTIFY is telemetry.
- Fail open or closed is a product decision per rule: known-bad BLOCK
  stays even if our service dies (persisted lifetime); heuristics never
  block when the service is down.
- Uninstall: EspUnregisterClient, remove persisted rules/collections,
  remove our firewall rules, offer quarantine export/delete. Test it.
