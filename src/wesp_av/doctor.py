from __future__ import annotations
import os, platform, shutil, subprocess, sys
from pathlib import Path

def doctor() -> dict:
    info = {"platform": platform.platform(), "python": sys.version.split()[0],
            "clamav": shutil.which("clamdscan") or shutil.which("clamscan") or "not found",
            "docker": shutil.which("docker") or "not found",
            "wsl": shutil.which("wsl") or "not found"}
    if sys.platform != "win32":
        info["wesp"] = "not Windows: WESP check skipped (prototype logic still testable)"
        return info
    windir = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    info["windows_build"] = platform.version()
    info["wesp_sys"] = str(windir / "System32/drivers/wesp.sys") + (
        " [present]" if (windir / "System32/drivers/wesp.sys").exists() else " [absent]")
    info["espclient_dll"] = str(windir / "System32/espclient.dll") + (
        " [present]" if (windir / "System32/espclient.dll").exists() else " [absent]")
    info["wesp_note"] = ("Presence of the files does NOT mean this app may register: "
                         "production needs MVI membership + Artifact Signing WESP profile "
                         "+ Code Integrity policy EKU (see spec/PLAN.md). Test-signed VM "
                         "debug tagging is the development path.")
    try:
        r = subprocess.run(["powershell.exe", "-NoProfile", "-Command",
                            "(Get-MpComputerStatus).RealTimeProtectionEnabled"],
                           capture_output=True, text=True, timeout=30)
        info["defender_realtime"] = r.stdout.strip() or "unknown"
    except (OSError, subprocess.TimeoutExpired):
        info["defender_realtime"] = "unknown"
    return info
