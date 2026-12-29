from __future__ import annotations
import os, re, shutil, subprocess, sys, tempfile, time, zipfile
from pathlib import Path
from .config import RESOURCES, ROOT, data_dir

# ClamAV and YARA run as separate subprocesses (never linked: ClamAV is
# GPL-2.0; YARA is BSD-3). We locate them in: env override, app tools/,
# PATH, then common Windows install folders.

def _candidates(name_variants, env_var, subdirs):
    env = os.environ.get(env_var)
    if env: yield Path(env)
    for sub in subdirs:
        for base in (ROOT / "tools", data_dir() / "tools"):
            for name in name_variants:
                yield base / sub / name
                yield base / name
    for name in name_variants:
        found = shutil.which(name)
        if found: yield Path(found)
    if sys.platform == "win32":
        for pf in (os.environ.get("ProgramFiles", r"C:\Program Files"),
                   os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")):
            for sub in subdirs:
                for name in name_variants:
                    yield Path(pf) / sub / name

def find_tool(name_variants, env_var, subdirs) -> str | None:
    for cand in _candidates(name_variants, env_var, subdirs):
        try:
            if cand and Path(cand).is_file(): return str(cand)
        except OSError: continue
    return None

def clamav_tools() -> dict:
    exe = ".exe" if sys.platform == "win32" else ""
    return {
        "clamscan": find_tool([f"clamscan{exe}"], "SHIELDCLEAN_CLAMSCAN", ["clamav", "ClamAV"]),
        "clamdscan": find_tool([f"clamdscan{exe}"], "SHIELDCLEAN_CLAMDSCAN", ["clamav", "ClamAV"]),
        "freshclam": find_tool([f"freshclam{exe}"], "SHIELDCLEAN_FRESHCLAM", ["clamav", "ClamAV"]),
    }

def yara_tools() -> dict:
    exe = ".exe" if sys.platform == "win32" else ""
    return {
        "yara": find_tool([f"yara64{exe}", f"yara{exe}"], "SHIELDCLEAN_YARA", ["yara", "YARA"]),
        "yarac": find_tool([f"yarac64{exe}", f"yarac{exe}"], "SHIELDCLEAN_YARAC", ["yara", "YARA"]),
    }

def _cmd(exe, *args):
    """Command list for an engine; .bat/.cmd wrappers need cmd.exe on Windows."""
    exe = str(exe)
    if sys.platform == "win32" and exe.lower().endswith((".bat", ".cmd")):
        return ["cmd.exe", "/c", exe, *args]
    return [exe, *args]

def _version(exe, *args):
    if not exe: return None
    try:
        r = subprocess.run(_cmd(exe, *args), capture_output=True, text=True, timeout=30)
        out = (r.stdout + r.stderr).strip().splitlines()
        return out[0][:200] if out else f"exit {r.returncode}"
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"error: {e}"

def clamav_db_dirs() -> list[Path]:
    dirs = [data_dir() / "clamav-db", ROOT / "tools" / "clamav" / "database",
            ROOT / "tools" / "clamav" / "db"]
    tools = clamav_tools()
    if tools["clamscan"]:
        base = Path(tools["clamscan"]).parent
        dirs += [base / "database", base / "db", base]
    if sys.platform == "win32":
        dirs.append(Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "ClamAV")
    else:
        dirs += [Path("/var/lib/clamav"), Path("/usr/local/share/clamav")]
    seen, out = set(), []
    for d in dirs:
        if str(d) not in seen: seen.add(str(d)); out.append(d)
    return out

def clamav_db_status() -> dict:
    for d in clamav_db_dirs():
        files = {}
        for name in ("main", "daily", "bytecode"):
            for ext in (".cvd", ".cld"):
                p = d / f"{name}{ext}"
                if p.exists():
                    files[name] = {"file": str(p), "bytes": p.stat().st_size,
                                   "age_hours": round((time.time() - p.stat().st_mtime) / 3600, 1)}
        if files:
            return {"dir": str(d), "files": files,
                    "ready": "main" in files and "daily" in files}
    return {"dir": None, "files": {}, "ready": False,
            "note": "no ClamAV signature DB found; run freshclam update"}

def yara_rules_dir() -> Path:
    d = data_dir() / "yara-rules"
    d.mkdir(parents=True, exist_ok=True)
    return d

def yara_rule_files() -> list[Path]:
    files = []
    bundled = RESOURCES / "rules" / "yara"
    for base in (bundled, yara_rules_dir()):
        if base.exists():
            files += sorted(base.rglob("*.yar")) + sorted(base.rglob("*.yara"))
    return files

def _bundled(path) -> bool:
    """True if the tool came from the installer-bundled tools/ folder."""
    return bool(path) and str(ROOT / "tools") in str(path)

def status() -> dict:
    clam, yara = clamav_tools(), yara_tools()
    rules = yara_rule_files()
    return {
        "bundled": {"clamav": _bundled(clam["clamscan"] or clam["clamdscan"]),
                    "yara": _bundled(yara["yara"])},
        "clamav": {**clam,
                   "version": _version(clam["clamscan"] or clam["clamdscan"], "--version"),
                   "db": clamav_db_status(),
                   "ready": bool(clam["clamscan"] or clam["clamdscan"])},
        "yara": {**yara, "version": _version(yara["yara"], "--version"),
                 "rule_files": [str(p) for p in rules],
                 "ready": bool(yara["yara"] and rules)},
        "install_hint": ("Run install-engines.ps1 (downloads ClamAV portable + YARA "
                         "win64 from official sources into tools\\), or install "
                         "ClamAV/YARA yourself and put them on PATH."),
    }

# ---- scanning -----------------------------------------------------------
# Parsers are separate so tests can verify them with fake engine output.

def parse_clamscan_output(text: str) -> dict[str, str]:
    """'path: SignatureName FOUND' -> {path: signature}. Paths may contain
    colons (C:\\...), so anchor on the trailing ' FOUND'."""
    hits = {}
    for line in text.splitlines():
        m = re.match(r"^(.*):\s+(.+?)\s+FOUND\s*$", line.strip())
        if m: hits[m.group(1)] = m.group(2)
    return hits

def parse_yara_output(text: str) -> dict[str, list[str]]:
    """'RuleName path' per line -> {path: [rules]}."""
    hits: dict[str, list[str]] = {}
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", parts[0]):
            hits.setdefault(parts[1], []).append(parts[0])
    return hits

def clamav_scan_paths(paths, timeout=3600) -> dict[str, str]:
    tools = clamav_tools()
    exe = tools["clamdscan"] or tools["clamscan"]
    paths = [str(p) for p in paths]
    if not exe or not paths: return {}
    db = clamav_db_status()
    hits: dict[str, str] = {}
    # clamdscan needs a running clamd; if it fails, fall back to clamscan.
    attempts = [exe]
    if tools["clamdscan"] and tools["clamscan"] and exe == tools["clamdscan"]:
        attempts.append(tools["clamscan"])
    for attempt in attempts:
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False,
                                         encoding="utf-8") as tf:
            tf.write("\n".join(paths) + "\n"); list_file = tf.name
        try:
            cmd = _cmd(attempt, "--infected", "--no-summary", f"--file-list={list_file}")
            if attempt == tools["clamscan"] and db["dir"]:
                cmd.insert(2 if cmd[0] == "cmd.exe" else 1, f"--database={db['dir']}")
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            hits = parse_clamscan_output(r.stdout)
            # exit 0 = clean, 1 = infected, 2 = error
            if r.returncode in (0, 1):
                return hits
        except (OSError, subprocess.TimeoutExpired):
            continue
        finally:
            Path(list_file).unlink(missing_ok=True)
    return hits

def yara_scan_paths(paths, timeout=1800) -> dict[str, list[str]]:
    tools = yara_tools(); rules = yara_rule_files()
    paths = [str(p) for p in paths]
    if not tools["yara"] or not rules or not paths: return {}
    hits: dict[str, list[str]] = {}
    # One invocation per rule file keeps a broken imported rule from
    # disabling all the others; errors are skipped, not fatal.
    for rule_file in rules:
        try:
            r = subprocess.run(_cmd(tools["yara"], "-w", str(rule_file), *paths),
                               capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired):
            continue
        for path, names in parse_yara_output(r.stdout).items():
            hits.setdefault(path, []).extend(names)
    return hits

# Rules whose name starts with these prefixes are treated as malicious;
# anything else is suspicious (score bump, user decides). Community packs
# vary wildly in false positives, so default is suspicious.
MALICIOUS_RULE_PREFIXES = ("MAL_", "EICAR", "ShieldClean_Malicious")

def yara_severity(rule_names) -> str:
    for name in rule_names:
        if name.startswith(MALICIOUS_RULE_PREFIXES): return "malicious"
    return "suspicious"

# ---- updates / rule import ----------------------------------------------

def freshclam_update(timeout=1800) -> dict:
    tools = clamav_tools()
    if not tools["freshclam"]:
        return {"ok": False, "error": "freshclam not found; run install-engines.ps1 first"}
    db_dir = data_dir() / "clamav-db"; db_dir.mkdir(parents=True, exist_ok=True)
    conf = data_dir() / "freshclam.conf"
    if not conf.exists():
        conf.write_text(
            "# ShieldClean-managed freshclam config\n"
            f"DatabaseDirectory {db_dir}\n"
            "DatabaseMirror database.clamav.net\n"
            "Checks 12\n", encoding="utf-8")
    try:
        r = subprocess.run(_cmd(tools["freshclam"], f"--config-file={conf}", "--stdout"),
                           capture_output=True, text=True, timeout=timeout)
        out = (r.stdout + r.stderr).strip()
        return {"ok": r.returncode == 0, "exit": r.returncode,
                "output": out[-3000:], "db": clamav_db_status()}
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"ok": False, "error": str(e)}

def validate_yara_rule(path) -> dict:
    """Compile-check with yarac if present; otherwise basic sanity checks."""
    p = Path(path); text = p.read_text(encoding="utf-8", errors="ignore")
    if not re.search(r"^\s*(?:private\s+|global\s+)?rule\s+[A-Za-z_][A-Za-z0-9_]*\s*(?:\{|\:)",
                     text, re.MULTILINE):
        return {"ok": False, "error": "no 'rule' definition found"}
    tools = yara_tools()
    if tools["yarac"]:
        with tempfile.NamedTemporaryFile(suffix=".yarc", delete=False) as tf:
            out = tf.name
        try:
            r = subprocess.run(_cmd(tools["yarac"], str(p), out),
                               capture_output=True, text=True, timeout=120)
            if r.returncode != 0:
                return {"ok": False, "error": (r.stdout + r.stderr).strip()[:1000]}
            return {"ok": True, "checked_with": "yarac"}
        except (OSError, subprocess.TimeoutExpired) as e:
            return {"ok": False, "error": str(e)}
        finally:
            Path(out).unlink(missing_ok=True)
    return {"ok": True, "checked_with": "basic (yarac not installed)"}

def import_yara_rules(source) -> dict:
    """Import a .yar/.yara file or a .zip of rules into data/yara-rules.
    Zip entries are path-checked (no traversal) and each rule validated;
    invalid rules are rejected, not silently installed."""
    src = Path(source); dest_dir = yara_rules_dir()
    imported, rejected = [], []
    def consider(name: str, data: bytes):
        if not name.lower().endswith((".yar", ".yara")): return
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", Path(name).name)
        tmp = dest_dir / f".tmp-{safe}"
        tmp.write_bytes(data)
        check = validate_yara_rule(tmp)
        if check["ok"]:
            tmp.replace(dest_dir / safe); imported.append(safe)
        else:
            tmp.unlink(missing_ok=True)
            rejected.append({"file": safe, "error": check["error"]})
    if src.suffix.lower() == ".zip":
        with zipfile.ZipFile(src) as z:
            for info in z.infolist():
                if info.is_dir() or info.file_size > 10 * 1024 * 1024: continue
                if ".." in Path(info.filename).parts: continue
                consider(info.filename, z.read(info))
    elif src.is_dir():
        for p in sorted(src.rglob("*.yar")) + sorted(src.rglob("*.yara")):
            consider(p.name, p.read_bytes())
    else:
        consider(src.name, src.read_bytes())
    return {"imported": imported, "rejected": rejected,
            "rules_dir": str(dest_dir), "total_rule_files": len(yara_rule_files())}
