from __future__ import annotations
import os, shutil, subprocess, sys, time
from dataclasses import dataclass, field
from pathlib import Path

@dataclass
class Category:
    id: str; label: str; level: str  # safe | confirm | admin
    paths: list = field(default_factory=list)
    min_age_days: float = 0
    bytes: int = 0; files: int = 0
    note: str = ""

def _env(name, fallback=""):
    return Path(os.environ.get(name, fallback)) if os.environ.get(name, fallback) else None

def categories(temp_days: float = 7) -> list[Category]:
    home = Path.home(); local = _env("LOCALAPPDATA", str(home / "AppData/Local"))
    roaming = _env("APPDATA", str(home / "AppData/Roaming"))
    windir = _env("SystemRoot", r"C:\Windows")
    cats = [
        Category("user-temp", "User Temp", "safe", [_env("TEMP"), local / "Temp"], temp_days),
        Category("windows-temp", "Windows Temp", "safe", [windir / "Temp"], temp_days),
        Category("thumbnails", "Thumbnail/icon cache", "safe",
                 [local / "Microsoft/Windows/Explorer"], 0,
                 note="thumbcache_*.db / iconcache_*.db only; Explorer may need restart"),
        Category("wer", "Windows Error Reporting archives", "safe",
                 [_env("PROGRAMDATA", r"C:\ProgramData") / "Microsoft/Windows/WER/ReportArchive",
                  local / "Microsoft/Windows/WER/ReportArchive"], 0),
        Category("crash-dumps", "Crash dumps", "safe", [local / "CrashDumps"], temp_days),
        Category("delivery-opt", "Delivery Optimization cache", "admin",
                 [windir / "SoftwareDistribution/DeliveryOptimization/Cache"], 0,
                 note="prefer Windows Settings > Storage; direct delete needs admin"),
        Category("pip-cache", "pip cache", "confirm", [local / "pip/Cache"], 0),
        Category("npm-cache", "npm cache", "confirm", [local / "npm-cache"], 0,
                 note="next npm install re-downloads"),
        Category("nuget-cache", "NuGet packages cache", "confirm",
                 [home / ".nuget/packages"], 0, note="next build re-downloads; can be large"),
    ]
    # de-duplicate / drop missing parents later at scan time
    for c in cats:
        seen, uniq = set(), []
        for p in c.paths:
            if p and str(p).lower() not in seen:
                seen.add(str(p).lower()); uniq.append(p)
        c.paths = uniq
    return cats

def _iter_category_files(cat: Category):
    cutoff = time.time() - cat.min_age_days * 86400
    for base in cat.paths:
        if not base or not base.exists(): continue
        if cat.id == "thumbnails":
            cand = list(base.glob("thumbcache_*.db")) + list(base.glob("iconcache_*.db"))
        else:
            cand = [p for p in base.rglob("*") if p.is_file() and not p.is_symlink()]
        for p in cand:
            try:
                st = p.stat()
                if cat.min_age_days <= 0 or st.st_mtime <= cutoff: yield p, st.st_size
            except OSError: continue

def plan(temp_days: float = 7) -> list[Category]:
    cats = categories(temp_days)
    for c in cats:
        for _p, size in _iter_category_files(c):
            c.bytes += size; c.files += 1
    return cats

def run(selected_ids, temp_days: float = 7, execute: bool = False) -> dict:
    """Delete only selected categories. execute=False is a pure preview."""
    result = {}
    for cat in plan(temp_days):
        if cat.id not in selected_ids: continue
        deleted_bytes = deleted_files = skipped = 0
        for p, size in _iter_category_files(cat):
            if not execute:
                deleted_bytes += size; deleted_files += 1; continue
            try:
                p.unlink(); deleted_bytes += size; deleted_files += 1
            except OSError:
                skipped += 1  # in use / no permission: normal for temp files
        result[cat.id] = {"bytes": deleted_bytes, "files": deleted_files,
                          "skipped": skipped, "executed": execute}
    return result

def human(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB": return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024

# ---- Docker / WSL -------------------------------------------------------

DOCKER_LEVELS = {
    # safe: dangling images + old build cache only
    "safe": [["docker", "image", "prune", "-f"],
             ["docker", "builder", "prune", "-f", "--filter", "until=168h"]],
    # medium: + stopped containers + all unused images (re-pull/rebuild cost)
    "medium": [["docker", "container", "prune", "-f"],
               ["docker", "image", "prune", "-a", "-f", "--filter", "until=168h"],
               ["docker", "builder", "prune", "-a", "-f", "--filter", "until=168h"]],
    # danger: volumes can hold databases. Never a default; separate confirm in UI/CLI.
    "volumes": [["docker", "volume", "prune", "-f"]],
}

def docker_report() -> str:
    if not shutil.which("docker"): return "docker CLI not found"
    try:
        r = subprocess.run(["docker", "system", "df"], capture_output=True, text=True, timeout=60)
        return (r.stdout + r.stderr).strip() or f"exit {r.returncode}"
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"docker system df failed: {e}"

def docker_prune(level: str, execute: bool = False) -> list[dict]:
    if level not in DOCKER_LEVELS: raise ValueError(f"unknown level {level}")
    out = []
    for cmd in DOCKER_LEVELS[level]:
        if not execute:
            out.append({"cmd": " ".join(cmd), "executed": False}); continue
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
        out.append({"cmd": " ".join(cmd), "executed": True, "exit": r.returncode,
                    "output": (r.stdout + r.stderr).strip()[-2000:]})
    return out

def find_vhdx() -> list[dict]:
    found = []
    roots = []
    local = _env("LOCALAPPDATA")
    if local: roots += [local / "Docker/wsl", local / "Packages"]
    for root in roots:
        if root and root.exists():
            for p in root.rglob("*.vhdx"):
                try: found.append({"path": str(p), "bytes": p.stat().st_size})
                except OSError: pass
    return sorted(found, key=lambda x: -x["bytes"])

def wsl_report() -> dict:
    report = {"vhdx": find_vhdx(), "distros": ""}
    if shutil.which("wsl"):
        try:
            r = subprocess.run(["wsl", "-l", "-v"], capture_output=True, timeout=30)
            # wsl.exe emits UTF-16LE on Windows
            raw = r.stdout
            report["distros"] = raw.decode("utf-16-le", "ignore") if b"\x00" in raw else raw.decode("utf-8", "ignore")
        except (OSError, subprocess.TimeoutExpired) as e:
            report["distros"] = f"wsl -l -v failed: {e}"
    else:
        report["distros"] = "wsl.exe not found"
    return report

def vhdx_compact_script(vhdx_path: str) -> str:
    """Reviewed-by-user script. Compaction requires WSL/Docker fully stopped."""
    return f"""# ShieldClean VHDX compact — review before running (admin PowerShell)
# 1. Quit Docker Desktop. Save work in WSL distros. This stops ALL distros.
wsl --shutdown
# 2. Compact (Hyper-V module; Windows Pro/Enterprise):
Optimize-VHD -Path "{vhdx_path}" -Mode Full
# Windows Home fallback instead of Optimize-VHD, in admin diskpart:
#   select vdisk file="{vhdx_path}"
#   attach vdisk readonly
#   compact vdisk
#   detach vdisk
"""

def dism_component_cleanup(execute: bool = False, reset_base: bool = False) -> dict:
    cmd = ["DISM.exe", "/Online", "/Cleanup-Image", "/StartComponentCleanup"]
    if reset_base: cmd.append("/ResetBase")  # updates become non-uninstallable
    if not execute or sys.platform != "win32":
        return {"cmd": " ".join(cmd), "executed": False,
                "note": "admin required; /ResetBase only on explicit request"}
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
    return {"cmd": " ".join(cmd), "executed": True, "exit": r.returncode,
            "output": (r.stdout + r.stderr).strip()[-2000:]}
