from __future__ import annotations
import json, subprocess, sys, time
from pathlib import Path
from .scanner import scan_file, sha256_file

def watch_folders(folders, hash_db, quarantine, interval=5.0, once=False,
                  on_event=print, stop_event=None, quarantine_malicious=True):
    """Poll folders for new/changed files; scan; quarantine known-bad.
    Track A limitation: a file can execute before the next poll. Defender
    real-time protection must stay on; WESP (Track B) is the pre-execution
    answer once Microsoft onboarding allows it."""
    seen: dict[str, tuple[int, float]] = {}
    first = True
    while not (stop_event and stop_event.is_set()):
        for folder in folders:
            root = Path(folder)
            if not root.exists(): continue
            for p in root.rglob("*"):
                try:
                    if not p.is_file() or p.is_symlink(): continue
                    st = p.stat(); key = str(p)
                    sig = (st.st_size, st.st_mtime)
                    if seen.get(key) == sig: continue
                    seen[key] = sig
                    if first: continue  # baseline only; don't scan the whole folder at start
                    # wait for the writer to finish (size stable)
                    time.sleep(0.5)
                    if p.stat().st_size != sig[0]: continue
                    v = scan_file(p, hash_db)
                    if v.status == "malicious":
                        if quarantine_malicious:
                            try:
                                rec = quarantine.add(p, v.to_dict())
                                on_event(f"[BLOCKED] {p} -> quarantine {rec['id']} ({v.name})")
                            except (OSError, ValueError) as e:
                                on_event(f"[MALICIOUS not quarantined] {p} ({v.name}): {e}")
                        else:
                            on_event(f"[MALICIOUS not quarantined] {p} ({v.name})")
                    elif v.status == "suspicious":
                        on_event(f"[SUSPICIOUS score={v.score}] {p}: {'; '.join(v.reasons)}")
                except OSError:
                    continue
        first = False
        if once: return
        if stop_event: stop_event.wait(interval)
        else: time.sleep(interval)

def running_processes() -> list[dict]:
    if sys.platform != "win32": return []
    script = ("Get-Process | Where-Object Path | "
              "Select-Object Id,ProcessName,Path | ConvertTo-Json -Compress")
    r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                       capture_output=True, text=True, timeout=60)
    try:
        data = json.loads(r.stdout)
        return data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        return []

def check_processes(hash_db, kill: bool = False, on_event=print) -> list[dict]:
    """Hash each running process image once per path; report/kill known-bad."""
    hits, hashed = [], {}
    for proc in running_processes():
        path = proc.get("Path") or ""
        if not path: continue
        if path not in hashed:
            try: hashed[path] = sha256_file(Path(path))
            except OSError: hashed[path] = ""
        digest = hashed[path]
        detection = None
        if digest:
            if hasattr(hash_db, "lookup"):
                hit0 = hash_db.lookup(digest); detection = hit0[0] if hit0 else None
            elif digest in hash_db:
                detection = hash_db[digest]
        if detection:
            hit = {"pid": proc.get("Id"), "name": proc.get("ProcessName"),
                   "path": path, "sha256": digest, "detection": detection,
                   "killed": False}
            on_event(f"[KNOWN-BAD PROCESS] pid={hit['pid']} {path} ({hit['detection']})")
            if kill and sys.platform == "win32":
                r = subprocess.run(["taskkill.exe", "/PID", str(hit["pid"]), "/F"],
                                   capture_output=True, text=True)
                hit["killed"] = r.returncode == 0
            hits.append(hit)
    return hits
