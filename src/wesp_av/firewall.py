from __future__ import annotations
import json, subprocess, sys

# Windows Firewall only. We never build our own packet filter.
RULE_PREFIX = "ShieldClean Block"

def _ps(script: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, timeout=60)

def status() -> dict:
    if sys.platform != "win32":
        return {"error": "firewall control requires Windows"}
    r = _ps("Get-NetFirewallProfile | Select-Object Name,Enabled,"
            "DefaultInboundAction,DefaultOutboundAction | ConvertTo-Json")
    try:
        profiles = json.loads(r.stdout)
        if isinstance(profiles, dict): profiles = [profiles]
    except json.JSONDecodeError:
        return {"error": (r.stderr or r.stdout).strip()[:500]}
    r2 = _ps(f"(Get-NetFirewallRule -DisplayName '{RULE_PREFIX}*' "
             f"-ErrorAction SilentlyContinue | Measure-Object).Count")
    return {"profiles": profiles, "shieldclean_rules": r2.stdout.strip()}

def enable_profiles(execute: bool = False) -> dict:
    cmd = "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True"
    if not execute or sys.platform != "win32":
        return {"cmd": cmd, "executed": False, "note": "admin required"}
    r = _ps(cmd)
    return {"cmd": cmd, "executed": r.returncode == 0, "output": (r.stderr or "").strip()[:500]}

def block_program(program_path: str, sha256: str = "", execute: bool = False) -> dict:
    tag = (sha256[:8] if sha256 else "manual")
    name = f"{RULE_PREFIX} {tag}"
    # single-quote escape for PowerShell
    prog = program_path.replace("'", "''")
    cmd = (f"New-NetFirewallRule -DisplayName '{name}' -Direction Outbound "
           f"-Program '{prog}' -Action Block -Profile Any")
    if not execute or sys.platform != "win32":
        return {"rule": name, "cmd": cmd, "executed": False, "note": "admin required"}
    r = _ps(cmd)
    return {"rule": name, "cmd": cmd, "executed": r.returncode == 0,
            "output": (r.stderr or r.stdout).strip()[:500]}

def remove_our_rules(execute: bool = False) -> dict:
    cmd = f"Remove-NetFirewallRule -DisplayName '{RULE_PREFIX}*'"
    if not execute or sys.platform != "win32":
        return {"cmd": cmd, "executed": False, "note": "admin required"}
    r = _ps(cmd)
    return {"cmd": cmd, "executed": r.returncode == 0, "output": (r.stderr or "").strip()[:500]}

def export_rules(out_file: str) -> dict:
    cmd = ["netsh.exe", "advfirewall", "export", out_file]
    return {"cmd": " ".join(cmd), "executed": False,
            "note": "run before bulk firewall changes; restore with netsh advfirewall import"}
