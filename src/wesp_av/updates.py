from __future__ import annotations
"""Signature + app auto-update (v0.9).

Signatures: hash feeds (abuse.ch, env key only) + freshclam + YARA rule
validation, with a pre-update snapshot and rollback if anything fails
validation. App: check GitHub Releases for cymakad/shieldclean, compare
versions, download the installer on request — never install silently;
the user confirms and runs the installer themselves.
"""
import hashlib, json, os, re, shutil, sqlite3, subprocess, sys, time
import urllib.request
from pathlib import Path

from . import __version__
from .config import ROOT, data_dir, is_frozen

RELEASES_API = "https://api.github.com/repos/cymakad/shieldclean/releases/latest"
UA = f"ShieldClean/{__version__} (update check)"

# ---------- versions -------------------------------------------------------

def parse_version(v: str) -> tuple[int, ...]:
    """'v0.9.0' / '0.9' / '0.9.0-beta' -> (0,9,0). Non-numeric parts stop parsing."""
    parts = []
    for chunk in re.split(r"[.\-+_]", str(v).strip().lstrip("vV")):
        if not chunk.isdigit():
            break
        parts.append(int(chunk))
    return tuple(parts) or (0,)

def is_newer(candidate: str, current: str = __version__) -> bool:
    a, b = parse_version(candidate), parse_version(current)
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) > b + (0,) * (n - len(b))

# ---------- state ----------------------------------------------------------

def _state_path() -> Path:
    return data_dir() / "update-state.json"

def load_state() -> dict:
    p = _state_path()
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            pass
    return {}

def save_state(state: dict) -> Path:
    p = _state_path()
    p.write_text(json.dumps(state, indent=2), encoding="utf-8")
    return p

def _record(key: str, result: dict) -> dict:
    state = load_state()
    state[key] = {"at": int(time.time()), **result}
    save_state(state)
    return result

def signatures_due(interval_hours: float = 12, now: float | None = None) -> bool:
    last = load_state().get("signatures", {}).get("at", 0)
    return (now or time.time()) - last >= max(1.0, interval_hours) * 3600

# ---------- app update (GitHub Releases) -----------------------------------

def _fetch_json(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": UA,
                                                "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read(2 * 1024 * 1024))

def check_app_update(fetch=_fetch_json, current: str = __version__) -> dict:
    """Returns {current, latest, update_available, installer:{name,url,sha256}|None, page}."""
    rel = fetch(RELEASES_API)
    tag = rel.get("tag_name", "")
    installer = None
    for a in rel.get("assets", []):
        name = a.get("name", "")
        if name.lower().endswith(".exe") and "setup" in name.lower():
            digest = a.get("digest") or ""
            installer = {"name": name, "url": a.get("browser_download_url", ""),
                         "sha256": digest.removeprefix("sha256:") or None,
                         "size": a.get("size")}
            break
    result = {"current": current, "latest": tag.lstrip("vV"),
              "update_available": bool(tag) and is_newer(tag, current),
              "installer": installer, "page": rel.get("html_url", "")}
    return _record("app_check", result)

def download_installer(info: dict, dest_dir=None, opener=None) -> dict:
    """Download the release installer to data/updates/. Verifies the
    GitHub-published SHA256 when present (fail-closed). Does NOT run it."""
    inst = info.get("installer") or {}
    url = inst.get("url", "")
    if not url.startswith("https://github.com/cymakad/shieldclean/"):
        raise ValueError(f"refusing non-official installer URL: {url!r}")
    dest_dir = Path(dest_dir) if dest_dir else data_dir() / "updates"
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / Path(inst["name"]).name
    tmp = dest.with_suffix(dest.suffix + ".part")
    h = hashlib.sha256()
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    open_fn = opener or (lambda r: urllib.request.urlopen(r, timeout=120))
    with open_fn(req) as r, open(tmp, "wb") as f:
        while chunk := r.read(1024 * 1024):
            h.update(chunk); f.write(chunk)
    digest = h.hexdigest()
    if inst.get("sha256") and digest != inst["sha256"].lower():
        tmp.unlink(missing_ok=True)
        raise ValueError("installer SHA256 mismatch vs GitHub digest; deleted, not trusted")
    tmp.replace(dest)
    result = {"downloaded": str(dest), "sha256": digest,
              "verified": bool(inst.get("sha256")),
              "next": "Run the installer yourself to upgrade (never auto-installed)."}
    return _record("app_download", result)

# ---------- signature update with rollback ---------------------------------

def _snapshot(paths: list[Path], snap_dir: Path) -> list[tuple[Path, Path | None]]:
    """Copy each path (file or dir) into snap_dir; remember absence too."""
    snap_dir.mkdir(parents=True, exist_ok=True)
    saved = []
    for i, p in enumerate(paths):
        backup = snap_dir / str(i)
        if p.is_dir():
            shutil.copytree(p, backup)
        elif p.exists():
            shutil.copy2(p, backup)
        else:
            backup = None
        saved.append((p, backup))
    return saved

def _restore(saved) -> None:
    for p, backup in saved:
        if p.is_dir():
            shutil.rmtree(p, ignore_errors=True)
        elif p.exists():
            p.unlink()
        if backup is None:
            continue
        p.parent.mkdir(parents=True, exist_ok=True)
        if backup.is_dir():
            shutil.copytree(backup, p)
        else:
            shutil.copy2(backup, p)

def _db_ok(db_path: Path, min_total: int) -> tuple[bool, str]:
    try:
        conn = sqlite3.connect(str(db_path))
        ok = conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        total = conn.execute("SELECT COUNT(*) FROM hashes").fetchone()[0]
        conn.close()
    except sqlite3.Error as e:
        return False, f"hash DB unreadable: {e}"
    if not ok:
        return False, "hash DB integrity_check failed"
    if total < min_total:
        return False, f"hash DB shrank {min_total} -> {total}"
    return True, f"{total} hashes"

def update_signatures(db=None, feed_names=("malwarebazaar", "urlhaus"),
                      run_freshclam: bool = True, feed_fns=None,
                      freshclam_fn=None, on_event=lambda m: None) -> dict:
    """Update feeds + ClamAV signatures + validate YARA rules.

    Snapshot first; on any failure/validation error, restore the snapshot
    (rollback) so a bad feed can never leave the DB worse than before.
    A feed that is simply unconfigured (no ABUSECH_AUTH_KEY) is skipped,
    not a failure. feed_fns/freshclam_fn are injectable for tests.
    """
    from . import engines, feeds
    from .hashdb import HashDB
    own_db = db is None
    db = db or HashDB()
    db_path = Path(db.path)
    clam_db = data_dir() / "clamav-db"
    yara_dir = engines.yara_rules_dir()
    before_total = db.stats()["total"]
    snap_dir = data_dir() / "update-snapshot"
    shutil.rmtree(snap_dir, ignore_errors=True)
    # Flush SQLite WAL/journal state into the main file before copying.
    try:
        db.conn.commit()
    except Exception:
        pass
    saved = _snapshot([db_path, clam_db, yara_dir], snap_dir)
    result = {"ok": True, "rolled_back": False, "feeds": {}, "freshclam": None,
              "yara": None, "hashes_before": before_total}
    try:
        fns = feed_fns or {"malwarebazaar": feeds.update_malwarebazaar,
                           "urlhaus": feeds.update_urlhaus}
        for name in feed_names:
            try:
                result["feeds"][name] = fns[name](db)
                on_event(f"[UPDATE] feed {name}: +{result['feeds'][name].get('added', 0)} hashes")
            except ValueError as e:
                if "ABUSECH_AUTH_KEY" in str(e):
                    result["feeds"][name] = {"skipped": "ABUSECH_AUTH_KEY not set"}
                    on_event(f"[UPDATE] feed {name} skipped (no Auth-Key)")
                else:
                    raise
        if run_freshclam:
            fn = freshclam_fn or engines.freshclam_update
            result["freshclam"] = fn()
            if not result["freshclam"].get("ok"):
                err = result["freshclam"].get("error", "freshclam failed")
                if "not found" in err:
                    result["freshclam"] = {"skipped": err}
                    on_event("[UPDATE] freshclam skipped (ClamAV not installed)")
                else:
                    raise RuntimeError(f"freshclam: {err}")
            else:
                on_event("[UPDATE] ClamAV signatures updated")
        # Validate YARA rules; a rule that no longer compiles is a bad update.
        bad = []
        for rule in engines.yara_rule_files():
            check = engines.validate_yara_rule(rule)
            if not check["ok"]:
                bad.append({"file": str(rule), "error": check["error"]})
        result["yara"] = {"rule_files": len(engines.yara_rule_files()), "bad": bad}
        if bad:
            raise RuntimeError(f"YARA validation failed: {bad[0]['file']}")
        ok, why = _db_ok(db_path, before_total)
        if not ok:
            raise RuntimeError(why)
        result["hashes_after"] = db.stats()["total"]
    except Exception as e:
        result.update(ok=False, error=str(e), rolled_back=True)
        on_event(f"[UPDATE] FAILED ({e}); rolling back to pre-update snapshot")
        db.close()
        _restore(saved)
        db = HashDB(db_path)  # reopen restored DB for the caller/status
        result["hashes_after"] = db.stats()["total"]
    finally:
        shutil.rmtree(snap_dir, ignore_errors=True)
        if own_db:
            db.close()
    return _record("signatures", result)

# ---------- scheduled task --------------------------------------------------

def update_task_commands(action: str) -> list[list[str]]:
    if is_frozen():
        tr = f'"{ROOT / "ShieldCleanCLI.exe"}" update signatures'
    else:
        tr = f'"{ROOT / "run.bat"}" update signatures'
    if action == "install":
        # Daily at 03:00, plus the monitor's due-check covers missed days.
        return [["schtasks.exe", "/Create", "/TN", "ShieldClean Update",
                 "/TR", tr, "/SC", "DAILY", "/ST", "03:00", "/RL", "LIMITED", "/F"]]
    if action == "uninstall":
        return [["schtasks.exe", "/Delete", "/TN", "ShieldClean Update", "/F"]]
    if action == "status":
        return [["schtasks.exe", "/Query", "/TN", "ShieldClean Update", "/V", "/FO", "LIST"]]
    raise ValueError(action)

def run_update_task(action: str, execute: bool = False) -> dict:
    cmds = update_task_commands(action)
    out = {"commands": [" ".join(c) for c in cmds], "executed": False,
           "note": "Daily 03:00 signature update as you, no admin needed. "
                   "ABUSECH_AUTH_KEY must be set in your user environment for abuse.ch feeds."}
    if execute and sys.platform == "win32":
        results = []
        for c in cmds:
            r = subprocess.run(c, capture_output=True, text=True, timeout=60)
            results.append({"exit": r.returncode,
                            "output": (r.stdout + r.stderr).strip()[:1000]})
        out.update(executed=True, results=results)
    return out

def status() -> dict:
    state = load_state()
    return {"version": __version__, "state": state,
            "signatures_due": signatures_due()}
