from __future__ import annotations
"""Scan-on-download (v0.9): watch the Downloads folder, wait for the
browser to finish (partial-file suffix gone + size stable for a settle
period), then scan; quarantine malicious, report suspicious.
"""
import time
from pathlib import Path

from .config import load_config
from .scanner import scan_file

PARTIAL_SUFFIXES = (".crdownload", ".part", ".partial", ".download",
                    ".opdownload", ".tmp", ".!ut", ".bc!")

def is_partial(name: str) -> bool:
    low = name.lower()
    return any(low.endswith(s) for s in PARTIAL_SUFFIXES)

def default_folder(cfg=None) -> Path:
    cfg = cfg or load_config()
    if cfg.get("download_folder"):
        return Path(cfg["download_folder"])
    return Path.home() / "Downloads"

class DownloadWatcher:
    """Poll-based, testable: feed it poll_once() ticks with a fake clock."""

    def __init__(self, folder, hash_db, quarantine, settle_seconds: float = 3.0,
                 on_event=print, quarantine_malicious: bool = True, scan_fn=None):
        self.folder = Path(folder)
        self.hash_db = hash_db
        self.quarantine = quarantine
        self.settle = settle_seconds
        self.on_event = on_event
        self.quarantine_malicious = quarantine_malicious
        self.scan_fn = scan_fn or (lambda p: scan_file(p, self.hash_db))
        self._pending: dict[str, tuple[int, float, float]] = {}  # path -> (size, mtime, since)
        self._done: dict[str, tuple[int, float]] = {}
        self._baselined = False
        self.events: list[dict] = []

    def _emit(self, event: dict) -> None:
        self.events.append(event)
        self.on_event(event["message"])

    def poll_once(self, now: float | None = None) -> list[dict]:
        now = time.time() if now is None else now
        fired = []
        if not self.folder.exists():
            return fired
        present = set()
        for p in sorted(self.folder.iterdir()):
            try:
                if not p.is_file() or p.is_symlink() or is_partial(p.name):
                    continue
                st = p.stat()
            except OSError:
                continue
            key, sig = str(p), (st.st_size, st.st_mtime)
            present.add(key)
            if not self._baselined:
                self._done[key] = sig  # existing downloads are not rescanned
                continue
            if self._done.get(key) == sig:
                continue
            # A sibling partial file means the browser is still writing
            # (e.g. foo.exe + foo.exe.crdownload, or foo.crdownload only).
            if any((self.folder / (p.name + s)).exists() for s in PARTIAL_SUFFIXES):
                self._pending.pop(key, None)
                continue
            prev = self._pending.get(key)
            if prev is None or prev[:2] != sig:
                self._pending[key] = (sig[0], sig[1], now)
                continue
            if now - prev[2] < self.settle:
                continue
            # Size+mtime stable for the settle period: download finished.
            self._pending.pop(key, None)
            self._done[key] = sig
            event = self._scan(p)
            fired.append(event)
        # Forget vanished files so a re-download of the same name rescans.
        for key in list(self._pending):
            if key not in present:
                self._pending.pop(key, None)
        self._baselined = True
        return fired

    def _scan(self, p: Path) -> dict:
        try:
            v = self.scan_fn(p)
        except Exception as e:  # a scanner error must not kill the watcher
            event = {"path": str(p), "status": "error",
                     "message": f"[DOWNLOAD] scan error {p}: {e}"}
            self._emit(event)
            return event
        event = {"path": str(p), "status": v.status, "name": v.name,
                 "sha256": v.sha256}
        if v.status == "malicious" and self.quarantine_malicious:
            try:
                rec = self.quarantine.add(p, v.to_dict())
                event["quarantine_id"] = rec["id"]
                event["message"] = (f"[DOWNLOAD BLOCKED] {p} -> quarantine "
                                    f"{rec['id']} ({v.name})")
            except OSError as e:
                event["message"] = f"[DOWNLOAD MALICIOUS, quarantine failed] {p}: {e}"
        elif v.status == "malicious":
            event["message"] = f"[DOWNLOAD MALICIOUS not quarantined] {p} ({v.name})"
        elif v.status == "suspicious":
            event["message"] = (f"[DOWNLOAD SUSPICIOUS score={v.score}] {p}: "
                                f"{'; '.join(v.reasons)}")
        else:
            event["message"] = f"[DOWNLOAD clean] {p}"
        self._emit(event)
        return event

    def run(self, interval: float = 2.0, stop_event=None, once: bool = False):
        while not (stop_event and stop_event.is_set()):
            self.poll_once()
            if once:
                return
            if stop_event:
                stop_event.wait(interval)
            else:
                time.sleep(interval)

def status(cfg=None) -> dict:
    cfg = cfg or load_config()
    folder = default_folder(cfg)
    return {"enabled": bool(cfg.get("download_watch", True)),
            "folder": str(folder), "exists": folder.exists(),
            "settle_seconds": cfg.get("download_settle_seconds", 3)}
