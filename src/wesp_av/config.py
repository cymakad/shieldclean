from __future__ import annotations
import json, os, sys
from pathlib import Path

def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))

def app_root() -> Path:
    """Folder the app lives in: exe folder when frozen (PyInstaller),
    project root from source."""
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2]

def resource_root() -> Path:
    """Where bundled read-only resources (rules/) live: PyInstaller's
    _MEIPASS extraction dir when frozen, project root from source."""
    meipass = getattr(sys, "_MEIPASS", None)
    if is_frozen() and meipass:
        return Path(meipass)
    return app_root()

ROOT = app_root()
RESOURCES = resource_root()

def data_dir() -> Path:
    # SHIELDCLEAN_DATA wins. Installed (frozen) builds keep data in
    # %ProgramData%\ShieldClean because Program Files is not writable;
    # source/portable runs keep data next to the app.
    env = os.environ.get("SHIELDCLEAN_DATA")
    if env:
        d = Path(env)
    elif is_frozen() and sys.platform == "win32":
        d = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "ShieldClean"
    else:
        d = ROOT / "data"
    d.mkdir(parents=True, exist_ok=True)
    return d

DEFAULTS = {
    "watch_folders": [],            # empty = Downloads, Desktop, Temp
    "kill_known_bad_processes": False,
    "quarantine_malicious": True,
    "process_check_seconds": 60,
    "poll_seconds": 5,
    "temp_days": 7,
    # v0.9: auto-update / canary / scan-on-download
    "auto_update_signatures": True,
    "update_interval_hours": 12,
    "app_update_check": True,
    "canary_enabled": True,
    "canary_folders": [],           # empty = Documents, Desktop
    "canary_kill": False,           # opt-in; kill only known-bad candidates
    "download_watch": True,
    "download_folder": "",          # empty = ~/Downloads
    "download_settle_seconds": 3,
}

def load_config() -> dict:
    cfg = dict(DEFAULTS)
    p = data_dir() / "config.json"
    if p.exists():
        try: cfg.update(json.loads(p.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError): pass
    return cfg

def save_config(cfg: dict) -> Path:
    p = data_dir() / "config.json"
    p.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return p
