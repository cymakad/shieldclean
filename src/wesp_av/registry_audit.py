from __future__ import annotations
import os, re, subprocess, sys
from pathlib import Path

# Only entries whose target file demonstrably does not exist are reported.
# No COM/CLSID, driver, or "empty key" cleaning. See spec/PLAN.md section 4.

def extract_exe(command: str) -> str | None:
    """Extract the executable path from a Run/Uninstall/App Paths command string."""
    if not command: return None
    s = os.path.expandvars(command.strip())
    if s.startswith('"'):
        end = s.find('"', 1)
        return s[1:end] if end > 0 else None
    m = re.match(r"(.+?\.(?:exe|dll|bat|cmd|com|scr|msi))(\s|$)", s, re.IGNORECASE)
    if m: return m.group(1)
    # uninstall strings like C:\Path\unins000.exe /SILENT handled above;
    # MsiExec.exe /X{GUID} is a system binary, never an orphan:
    if "msiexec" in s.lower(): return None
    first = s.split()[0] if s.split() else ""
    return first if "\\" in first or "/" in first else None

def is_orphan(command: str) -> bool:
    exe = extract_exe(command)
    if not exe: return False
    # bare names resolved via PATH/System32 are not orphans
    if "\\" not in exe and "/" not in exe: return False
    return not Path(exe).exists()

def audit() -> list[dict]:
    if sys.platform != "win32":
        return [{"error": "registry audit requires Windows"}]
    import winreg
    findings = []
    run_keys = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ]
    for hive, sub in run_keys:
        findings += _scan_values(winreg, hive, sub, "run")
    for hive, base in [
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]:
        findings += _scan_uninstall(winreg, hive, base)
    findings += _scan_app_paths(winreg)
    findings += _scan_services(winreg)
    return findings

def _hive_name(winreg, hive):
    return "HKCU" if hive == winreg.HKEY_CURRENT_USER else "HKLM"

def _scan_values(winreg, hive, sub, kind):
    out = []
    try: key = winreg.OpenKey(hive, sub)
    except OSError: return out
    i = 0
    while True:
        try: name, value, _t = winreg.EnumValue(key, i); i += 1
        except OSError: break
        if isinstance(value, str) and is_orphan(value):
            out.append({"kind": kind, "key": f"{_hive_name(winreg,hive)}\\{sub}",
                        "value_name": name, "command": value,
                        "missing": extract_exe(value), "fixable": True})
    return out

def _scan_uninstall(winreg, hive, base):
    out = []
    try: key = winreg.OpenKey(hive, base)
    except OSError: return out
    i = 0
    while True:
        try: sub_name = winreg.EnumKey(key, i); i += 1
        except OSError: break
        try:
            with winreg.OpenKey(key, sub_name) as sub:
                def get(n):
                    try: return winreg.QueryValueEx(sub, n)[0]
                    except OSError: return ""
                uninstall, icon, display = get("UninstallString"), get("DisplayIcon"), get("DisplayName")
        except OSError: continue
        if uninstall and is_orphan(uninstall):
            out.append({"kind": "uninstall",
                        "key": f"{_hive_name(winreg,hive)}\\{base}\\{sub_name}",
                        "value_name": display or sub_name, "command": uninstall,
                        "missing": extract_exe(uninstall),
                        # fixable only when the icon target is also gone (app folder removed)
                        "fixable": bool(icon and is_orphan(icon.split(",")[0]))})
    return out

def _scan_app_paths(winreg):
    out = []; base = r"Software\Microsoft\Windows\CurrentVersion\App Paths"
    try: key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base)
    except OSError: return out
    i = 0
    while True:
        try: sub_name = winreg.EnumKey(key, i); i += 1
        except OSError: break
        try:
            with winreg.OpenKey(key, sub_name) as sub:
                value = winreg.QueryValueEx(sub, "")[0]
        except OSError: continue
        if isinstance(value, str) and is_orphan(value):
            out.append({"kind": "app-paths", "key": f"HKLM\\{base}\\{sub_name}",
                        "value_name": sub_name, "command": value,
                        "missing": extract_exe(value), "fixable": True})
    return out

def _scan_services(winreg):
    out = []; base = r"SYSTEM\CurrentControlSet\Services"
    try: key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base)
    except OSError: return out
    i = 0
    while True:
        try: sub_name = winreg.EnumKey(key, i); i += 1
        except OSError: break
        try:
            with winreg.OpenKey(key, sub_name) as sub:
                value = winreg.QueryValueEx(sub, "ImagePath")[0]
        except OSError: continue
        if isinstance(value, str):
            cmd = value.replace(r"\SystemRoot", os.environ.get("SystemRoot", r"C:\Windows"))
            cmd = re.sub(r"^\\?\?\\", "", cmd)
            if is_orphan(cmd):
                out.append({"kind": "service", "key": f"HKLM\\{base}\\{sub_name}",
                            "value_name": sub_name, "command": value,
                            "missing": extract_exe(cmd),
                            "fixable": False})  # report only in v0.1
    return out

def backup_command(key_path: str, out_file: str) -> list[str]:
    return ["reg.exe", "export", key_path, out_file, "/y"]

def fix(finding: dict, backup_dir: str, execute: bool = False) -> dict:
    """Back up the key to .reg, then remove the orphan value/subkey.
    execute=False returns the plan only. Restore = reg import <backup>."""
    if not finding.get("fixable"):
        return {"executed": False, "note": "report-only finding, not fixable in v0.1"}
    safe = re.sub(r"[^A-Za-z0-9]+", "_", finding["key"])[:80]
    backup = str(Path(backup_dir) / f"{safe}.reg")
    plan = {"backup": backup, "backup_cmd": " ".join(backup_command(finding["key"], backup)),
            "action": f"remove {finding['kind']} entry {finding['value_name']!r} from {finding['key']}",
            "restore": f'reg.exe import "{backup}"', "executed": False}
    if not execute or sys.platform != "win32":
        return plan
    import winreg
    Path(backup_dir).mkdir(parents=True, exist_ok=True)
    r = subprocess.run(backup_command(finding["key"], backup), capture_output=True, text=True)
    if r.returncode != 0:
        plan["note"] = f"backup failed, nothing changed: {r.stderr.strip()}"; return plan
    hive = winreg.HKEY_CURRENT_USER if finding["key"].startswith("HKCU") else winreg.HKEY_LOCAL_MACHINE
    sub = finding["key"].split("\\", 1)[1]
    if finding["kind"] in ("uninstall", "app-paths"):
        parent, _, leaf = sub.rpartition("\\")
        with winreg.OpenKey(hive, parent, 0, winreg.KEY_ALL_ACCESS) as k:
            winreg.DeleteKey(k, leaf)
    else:
        with winreg.OpenKey(hive, sub, 0, winreg.KEY_ALL_ACCESS) as k:
            winreg.DeleteValue(k, finding["value_name"])
    plan["executed"] = True
    return plan
