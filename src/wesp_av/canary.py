from __future__ import annotations
"""Ransomware canary + protected folders (v0.9).

Decoy files are planted in Documents/Desktop (configurable). Nothing
legitimate should ever touch them; modification, deletion or rename is
treated as a ransomware tripwire: alert immediately, name candidate
processes (recently started, unsigned-looking paths first — candidates,
not proof), and only kill when the user has opted in
(config canary_kill=true) AND the candidate is a known-bad hash, or the
user explicitly kills a PID via CLI. Default: alert + quarantine only
known-bad suspects. Defender stays on; this is a tripwire, not a driver.
"""
import hashlib, json, os, subprocess, sys, time
import secrets
from pathlib import Path

from .config import data_dir, load_config

CANARY_NAMES = (".shieldclean-canary-important.docx",
                ".shieldclean-canary-budget.xlsx",
                ".shieldclean-canary-notes.txt")
_CONTENT = ("ShieldClean ransomware canary. Do not edit, rename or delete "
            "this file. If you are reading this, protection is armed.\n")

def default_folders(cfg=None) -> list[Path]:
    cfg = cfg or load_config()
    if cfg.get("canary_folders"):
        return [Path(p) for p in cfg["canary_folders"]]
    home = Path.home()
    return [home / "Documents", home / "Desktop"]

def _state_path() -> Path:
    return data_dir() / "canary-state.json"

def load_state() -> dict:
    p = _state_path()
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            pass
    return {"canaries": []}

def _save_state(state: dict) -> None:
    _state_path().write_text(json.dumps(state, indent=2), encoding="utf-8")

def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def plant(folders=None) -> dict:
    """Create canaries (idempotent) and record their hashes."""
    state = load_state()
    known = {c["path"] for c in state["canaries"]}
    planted, skipped = [], []
    for folder in folders or default_folders():
        folder = Path(folder)
        try:
            folder.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            skipped.append({"folder": str(folder), "error": str(e)})
            continue
        for name in CANARY_NAMES:
            p = folder / name
            if str(p) in known and p.exists():
                continue
            # Unique content per canary so a copied-over file still trips.
            data = (_CONTENT + secrets.token_hex(16) + "\n").encode()
            try:
                p.write_bytes(data)
            except OSError as e:
                skipped.append({"folder": str(folder), "error": str(e)})
                continue
            if sys.platform == "win32":
                try:  # hidden + system-ish; best effort only
                    subprocess.run(["attrib.exe", "+H", str(p)],
                                   capture_output=True, timeout=10)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            rec = {"path": str(p), "sha256": _sha(data), "planted_at": int(time.time())}
            state["canaries"] = [c for c in state["canaries"] if c["path"] != str(p)]
            state["canaries"].append(rec)
            planted.append(str(p))
    _save_state(state)
    return {"planted": planted, "skipped": skipped, "total": len(state["canaries"])}

def check() -> dict:
    """Integrity check. Returns {ok, tampered:[{path, kind}], total}."""
    state = load_state()
    tampered = []
    for rec in state["canaries"]:
        p = Path(rec["path"])
        if not p.exists():
            tampered.append({"path": rec["path"], "kind": "deleted-or-renamed"})
            continue
        try:
            if _sha(p.read_bytes()) != rec["sha256"]:
                tampered.append({"path": rec["path"], "kind": "modified"})
        except OSError as e:
            tampered.append({"path": rec["path"], "kind": f"unreadable: {e}"})
    return {"ok": not tampered, "tampered": tampered, "total": len(state["canaries"])}

def remove() -> dict:
    state = load_state()
    removed = 0
    for rec in state["canaries"]:
        try:
            Path(rec["path"]).unlink()
            removed += 1
        except OSError:
            pass
    _save_state({"canaries": []})
    return {"removed": removed}

def candidate_processes(within_seconds: int = 600) -> list[dict]:
    """Windows: recently-started processes, likeliest suspects first.
    Heuristic only — a canary trip does not prove which process did it."""
    if sys.platform != "win32":
        return []
    script = ("Get-Process | Where-Object Path | Select-Object Id,ProcessName,Path,"
              "@{n='Start';e={$_.StartTime.ToString('o')}} | ConvertTo-Json -Compress")
    try:
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive",
                            "-Command", script], capture_output=True, text=True, timeout=60)
        data = json.loads(r.stdout)
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return []
    rows = data if isinstance(data, list) else [data]
    now = time.time()
    out = []
    for row in rows:
        try:
            started = time.mktime(time.strptime(row["Start"][:19], "%Y-%m-%dT%H:%M:%S"))
        except (KeyError, ValueError, OverflowError):
            continue
        age = now - started
        if age > within_seconds:
            continue
        path = row.get("Path") or ""
        suspicious_path = any(s in path.lower() for s in
                              ("\\temp\\", "\\appdata\\", "\\downloads\\", "\\users\\public\\"))
        out.append({"pid": row.get("Id"), "name": row.get("ProcessName"),
                    "path": path, "age_seconds": int(age),
                    "suspicious_path": suspicious_path})
    out.sort(key=lambda c: (not c["suspicious_path"], c["age_seconds"]))
    return out[:10]

def respond(tampered: list, hash_db=None, quarantine=None, cfg=None,
            on_event=lambda m: None) -> dict:
    """Alert + act per policy. Kill only if cfg canary_kill AND candidate
    image is a known-bad hash. Quarantine only known-bad candidate images
    (never a running exe blindly, never on suspicion alone)."""
    cfg = cfg or load_config()
    candidates = candidate_processes()
    actions = []
    on_event(f"[CANARY TRIPPED] {len(tampered)} canary file(s) tampered: "
             + ", ".join(f"{t['path']} ({t['kind']})" for t in tampered))
    on_event("[CANARY] Possible ransomware. Disconnect from the network, "
             "do not pay, check backups. Candidates are heuristic, not proof.")
    from .monitor import check_processes
    if hash_db is not None:
        kill = bool(cfg.get("canary_kill", False))
        hits = check_processes(hash_db, kill=kill, on_event=on_event)
        for hit in hits:
            actions.append({"known_bad_process": hit})
            if quarantine is not None and hit.get("killed"):
                try:
                    rec = quarantine.add(hit["path"], {"name": hit["detection"],
                                                       "source": "canary",
                                                       "sha256": hit["sha256"]})
                    actions.append({"quarantined": rec["id"], "path": hit["path"]})
                except OSError as e:
                    actions.append({"quarantine_failed": str(e)})
    return {"tampered": tampered, "candidates": candidates, "actions": actions,
            "kill_enabled": bool(cfg.get("canary_kill", False))}

def status() -> dict:
    cfg = load_config()
    result = check()
    return {"enabled": bool(cfg.get("canary_enabled", True)),
            "kill_enabled": bool(cfg.get("canary_kill", False)),
            "folders": [str(p) for p in default_folders(cfg)], **result}
