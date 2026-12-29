# ShieldClean architecture v0.5 — C++ core, Rust GUI

Victor's direction (2026-12-28): C++ as the base algorithm, Rust for a
pretty GUI. Python prototype stays as the feature reference and keeps
owning cleanup/registry/firewall/feeds until each piece moves behind
the core service.

## Layers

```
┌────────────────────────────────────────────────────────────┐
│ Rust GUI (gui-rust/, egui/eframe)                          │
│  Dashboard · Scan · Cleanup · Engines — dark, card UI      │
│  No detection logic. Renders verdicts, sends commands.     │
└──────────────┬─────────────────────────────────────────────┘
               │ subprocess + JSON (process isolation)
               │ or direct FFI via shieldcore.h C ABI
┌──────────────▼─────────────────────────────────────────────┐
│ C++ core (native/core/, shieldcore.dll/.so + shieldcore-cli)│
│  Hashing MD5/SHA1/SHA256 one pass (BCrypt Win / OpenSSL)   │
│  Hash-list lookup · EICAR · heuristics (mirror Python)     │
│  PE parse + section entropy (packed detection)             │
│  Directory scan thread pool                                │
└──────────────┬─────────────────────────────────────────────┘
               │ subprocess (unchanged)
┌──────────────▼─────────────────────────────────────────────┐
│ External engines: ClamAV (GPL, never linked) · YARA        │
│ Python app (v0.4): feeds, quarantine, cleanup, registry,   │
│ firewall, monitor service — migrates piece by piece        │
└────────────────────────────────────────────────────────────┘
Future: WESP client (native/, MVI-gated) feeds events into the core.
```

## Why subprocess + JSON between GUI and core

- A crash parsing a malformed PE kills the scan process, not the GUI.
- The C ABI is already there (`sc_scan_file_json` etc.) if profiling
  ever justifies FFI; verdict JSON is identical either way.
- Same pattern as ClamAV/YARA: engines are replaceable processes.

## Why egui (not Tauri/Slint/WinUI)

- Pure Rust, single exe, no WebView2/runtime dependency, GPU-rendered,
  easy dark card UI. Tauri would be prettier for web-style layouts but
  ships a web stack; revisit only if egui limits the design.
- Cross-platform: the same GUI builds on Linux for development.

## Measured (Linux VM, 200 × 512 KB random files = 100 MB)

- C++ core dir scan: **0.26 s** wall (thread pool)
- Python prototype scan: **0.62 s** wall
- Core binary: ~108 KB; GUI release build: see release notes.

## Migration order

1. ✅ Core scanning (hash/EICAR/heuristics/PE) + Rust GUI scan/dashboard
2. ✅ Core: SQLite hash DB (same `hashes.db`), quarantine, ClamAV/YARA
   batch runners (v0.6, interop verified both ways with Python)
3. ✅ Monitor in core (polling; ReadDirectoryChangesW optimisation later),
   process check; Windows service host still to do
4. ✅ Cleanup/registry/firewall behind core commands (v0.7);
   Python keeps only feed downloading + reference GUI
5. WESP client events into core (MVI/signing gate unchanged)

## Build

- Core: `cmake -S native/core -B native/core/build && cmake --build native/core/build`
  (Windows: VS2022, static CRT, BCrypt — no OpenSSL needed)
- GUI: `cargo build --release` in `gui-rust/` (needs `shieldcore-cli`
  next to the GUI exe, in `core\`, or `SHIELDCLEAN_CORE` env)
- CI: `.github/workflows/build-windows.yml` builds core + GUI +
  installer on `windows-latest`.
