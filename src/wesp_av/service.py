from __future__ import annotations
import json, os, subprocess, sys, threading, time
from pathlib import Path
from .config import RESOURCES, ROOT, data_dir, is_frozen, load_config
from .hashdb import HashDB
from .quarantine import Quarantine
from .scanner import load_hash_db
from . import canary, downloads, monitor, updates

def default_folders(cfg):
    if cfg.get("watch_folders"): return cfg["watch_folders"]
    home = Path.home()
    return [str(home / "Downloads"), str(home / "Desktop"),
            os.environ.get("TEMP", str(home / "AppData/Local/Temp"))]

def combined_db():
    """SQLite DB plus the bundled EICAR seed list."""
    db = HashDB()
    seed = RESOURCES / "rules" / "known_bad_sha256.txt"
    if seed.exists():
        db.add_many(load_hash_db([seed]).items(), "bundled")
    return db

class MonitorService:
    """Folder watch + periodic known-bad process check. Runs in-process for
    the GUI, as a console daemon, under Task Scheduler, or as a real Windows
    service via pywin32 (service_win.py)."""
    def __init__(self, cfg=None, on_event=None):
        self.cfg = cfg or load_config()
        self.stop_event = threading.Event()
        self.thread = None
        self.started_at = None
        self.events = []
        self._external = on_event
        self.log_path = data_dir() / "monitor.log"
        self.status_path = data_dir() / "service-status.json"

    def log(self, msg: str):
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}"
        self.events.append(line); self.events = self.events[-200:]
        try:
            with open(self.log_path, "a", encoding="utf-8") as f: f.write(line + "\n")
        except OSError: pass
        if self._external: self._external(line)
        else: print(line, flush=True)

    def _write_status(self, state):
        try:
            self.status_path.write_text(json.dumps({
                "state": state, "pid": os.getpid(),
                "started_at": self.started_at, "folders": default_folders(self.cfg),
                "kill_known_bad_processes": self.cfg.get("kill_known_bad_processes", False),
            }, indent=2), encoding="utf-8")
        except OSError: pass

    def run_forever(self):
        self.started_at = int(time.time())
        db = combined_db(); q = Quarantine()
        folders = default_folders(self.cfg)
        self.log(f"monitor started pid={os.getpid()} folders={folders} "
                 f"hashes={db.stats()['total']}")
        self._write_status("running")

        def process_loop():
            interval = max(15, int(self.cfg.get("process_check_seconds", 60)))
            while not self.stop_event.is_set():
                try:
                    monitor.check_processes(
                        db, kill=bool(self.cfg.get("kill_known_bad_processes")),
                        on_event=self.log)
                except Exception as e:  # keep service alive
                    self.log(f"process check error: {e}")
                self.stop_event.wait(interval)

        t = threading.Thread(target=process_loop, daemon=True); t.start()

        def update_loop():
            # Silent signature update when due; app update only notifies.
            while not self.stop_event.is_set():
                try:
                    if self.cfg.get("auto_update_signatures", True) and \
                            updates.signatures_due(self.cfg.get("update_interval_hours", 12)):
                        updates.update_signatures(on_event=self.log)
                    if self.cfg.get("app_update_check", True):
                        info = updates.check_app_update()
                        if info["update_available"]:
                            self.log(f"[UPDATE] ShieldClean {info['latest']} available "
                                     f"(you have {info['current']}): {info['page']} "
                                     "- run: update download, then install manually")
                except Exception as e:
                    self.log(f"update check error: {e}")
                self.stop_event.wait(3600)

        def canary_loop():
            if not self.cfg.get("canary_enabled", True):
                return
            try:
                canary.plant()
            except Exception as e:
                self.log(f"canary plant error: {e}")
                return
            tripped = set()
            while not self.stop_event.is_set():
                try:
                    result = canary.check()
                    fresh = [x for x in result["tampered"] if x["path"] not in tripped]
                    if fresh:
                        tripped.update(x["path"] for x in fresh)
                        canary.respond(fresh, hash_db=db, quarantine=q,
                                       cfg=self.cfg, on_event=self.log)
                except Exception as e:
                    self.log(f"canary check error: {e}")
                self.stop_event.wait(30)

        def download_loop():
            if not self.cfg.get("download_watch", True):
                return
            watcher = downloads.DownloadWatcher(
                downloads.default_folder(self.cfg), db, q,
                settle_seconds=float(self.cfg.get("download_settle_seconds", 3)),
                on_event=self.log,
                quarantine_malicious=bool(self.cfg.get("quarantine_malicious", True)))
            self.log(f"scan-on-download watching {watcher.folder}")
            watcher.run(stop_event=self.stop_event)

        for fn in (update_loop, canary_loop, download_loop):
            threading.Thread(target=fn, daemon=True).start()
        try:
            monitor.watch_folders(
                folders, db, q,
                interval=float(self.cfg.get("poll_seconds", 5)),
                on_event=self.log, stop_event=self.stop_event,
                quarantine_malicious=bool(self.cfg.get("quarantine_malicious", True)))
        finally:
            self._write_status("stopped")
            self.log("monitor stopped")
            db.close()

    def start_thread(self):
        if self.thread and self.thread.is_alive(): return False
        self.stop_event.clear()
        self.thread = threading.Thread(target=self.run_forever, daemon=True)
        self.thread.start(); return True

    def stop(self):
        self.stop_event.set()
        if self.thread: self.thread.join(timeout=10)

def service_status() -> dict:
    p = data_dir() / "service-status.json"
    if not p.exists(): return {"state": "never-run"}
    try: return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError): return {"state": "unknown"}

# ---- installers ---------------------------------------------------------
# A plain `sc.exe create` pointing at python.exe does NOT work: the process
# must speak the Service Control Manager protocol. Two supported routes:
#  1. Task Scheduler at logon (no admin, runs as you) — recommended for v0.2.
#  2. Real Windows service via pywin32 (admin, runs as LocalSystem):
#     pip install pywin32, then service_win.py install/start. See README.

def task_scheduler_commands(action: str) -> list[list[str]]:
    if is_frozen():
        # Installed build: run the console exe directly, no .bat/Python.
        cli_exe = ROOT / "ShieldCleanCLI.exe"
        tr = f'"{cli_exe}" service run'
    else:
        tr = f'"{ROOT / "monitor-service.bat"}"' 
    if action == "install":
        return [["schtasks.exe", "/Create", "/TN", "ShieldClean Monitor",
                 "/TR", tr, "/SC", "ONLOGON", "/RL", "LIMITED", "/F"]]
    if action == "uninstall":
        return [["schtasks.exe", "/Delete", "/TN", "ShieldClean Monitor", "/F"]]
    if action == "status":
        return [["schtasks.exe", "/Query", "/TN", "ShieldClean Monitor", "/V", "/FO", "LIST"]]
    raise ValueError(action)

def run_task_scheduler(action: str, execute: bool = False) -> dict:
    cmds = task_scheduler_commands(action)
    out = {"commands": [" ".join(c) for c in cmds], "executed": False,
           "note": "Task runs the monitor at logon as you, no admin needed."}
    if execute and sys.platform == "win32":
        results = []
        for c in cmds:
            r = subprocess.run(c, capture_output=True, text=True, timeout=60)
            results.append({"exit": r.returncode, "output": (r.stdout + r.stderr).strip()[:1000]})
        out.update(executed=True, results=results)
    return out
