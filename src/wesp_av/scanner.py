from __future__ import annotations
import hashlib, json, math, os, re, shutil, subprocess
from dataclasses import dataclass, field, asdict
from pathlib import Path

EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
EXEC_EXT = {".exe", ".dll", ".scr", ".com", ".msi", ".bat", ".cmd", ".ps1",
            ".vbs", ".js", ".jse", ".hta", ".jar", ".lnk"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt", ".zip"}

@dataclass
class Verdict:
    path: str
    sha256: str = ""
    md5: str = ""
    sha1: str = ""
    size: int = 0
    # clean | suspicious | malicious | allowed | error
    # "allowed" = user allowlist match: reported, never quarantined.
    status: str = "clean"
    name: str = ""
    source: str = ""
    score: int = 0
    reasons: list = field(default_factory=list)
    # False-positive guardrails (v1.0): protected system paths are
    # reported but never auto-quarantined; signals lists the
    # independent signal groups behind a heuristic score.
    protected: bool = False
    signals: list = field(default_factory=list)
    def to_dict(self): return asdict(self)

# ---- false-positive guardrails: allowlist + protected paths --------------
_HASH_RE = re.compile(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}")

def default_allowlist_path() -> Path:
    env = os.environ.get("SHIELDCLEAN_ALLOWLIST")
    if env:
        return Path(env)
    from .config import data_dir
    return data_dir() / "allowlist.json"

def _norm_path(path) -> str:
    """Absolute, normalised path key. Case-folded on Windows only;
    backslashes accepted so Windows paths compare correctly anywhere."""
    raw = str(path).replace("\\", "/")
    p = Path(raw)
    if not p.is_absolute():
        p = Path.cwd() / p
    key = os.path.normpath(str(p)).replace("\\", "/")
    return key.lower() if os.name == "nt" else key

class Allowlist:
    """User allowlist: data/allowlist.json {"hashes": [...], "paths": [...]}.

    A match (any of md5/sha1/sha256, or the exact file path) makes the
    verdict "allowed" and overrides hash-DB/EICAR/engine hits: the user
    has explicitly vouched for this file. Path entries are exact files,
    not folders, so allowlisting one file never exempts its neighbours.
    """

    def __init__(self, path=None, hashes=None, paths=None):
        self.path = Path(path) if path else default_allowlist_path()
        self.hashes = {str(h).lower() for h in (hashes or [])}
        self.paths = {_norm_path(p) for p in (paths or [])}

    @classmethod
    def load(cls, path=None) -> "Allowlist":
        p = Path(path) if path else default_allowlist_path()
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return cls(p)
        if not isinstance(data, dict):
            return cls(p)
        return cls(p, data.get("hashes") or [], data.get("paths") or [])

    def save(self) -> Path:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(
            {"hashes": sorted(self.hashes), "paths": sorted(self.paths)},
            indent=2) + "\n", encoding="utf-8")
        return self.path

    @staticmethod
    def classify(value: str) -> str:
        return "hash" if _HASH_RE.fullmatch(str(value).strip()) else "path"

    def add(self, value: str) -> str:
        kind = self.classify(value)
        if kind == "hash":
            self.hashes.add(str(value).strip().lower())
        else:
            self.paths.add(_norm_path(value))
        self.save()
        return kind

    def remove(self, value: str) -> bool:
        kind = self.classify(value)
        before = (len(self.hashes), len(self.paths))
        if kind == "hash":
            self.hashes.discard(str(value).strip().lower())
        else:
            self.paths.discard(_norm_path(value))
        changed = before != (len(self.hashes), len(self.paths))
        if changed:
            self.save()
        return changed

    def matches(self, path, md5: str = "", sha1: str = "",
                sha256: str = "") -> bool:
        if {h.lower() for h in (md5, sha1, sha256) if h} & self.hashes:
            return True
        return _norm_path(path) in self.paths

    def to_dict(self) -> dict:
        return {"path": str(self.path), "hashes": sorted(self.hashes),
                "paths": sorted(self.paths)}

def _resolve_allowlist(allowlist) -> Allowlist:
    """None = load default file; False = disabled; Allowlist/path = use it."""
    if allowlist is False:
        return Allowlist(hashes=[], paths=[])
    if isinstance(allowlist, Allowlist):
        return allowlist
    return Allowlist.load(allowlist)  # path or None -> default

_PROTECTED_WIN = {("windows", "system32"), ("windows", "syswow64"),
                  ("windows", "winsxs")}
_PROTECTED_POSIX = {("usr", "bin"), ("bin",)}

def is_protected_path(path) -> bool:
    """System locations that must never be auto-quarantined: removing a
    file from System32/SysWOW64/WinSxS (or /usr/bin, /bin) can break
    the OS, and a hit there is far more likely a false positive or a
    signed system binary than something to silently move. Such files
    are still reported; quarantine requires an explicit force."""
    parts = [x.lower() for x in re.split(r"[/\\]+", str(path)) if x]
    for a, b in zip(parts, parts[1:]):
        if (a, b) in _PROTECTED_WIN:
            return True
    # POSIX system dirs only count at the filesystem root, so a user
    # folder like ~/project/usr/bin is not protected.
    raw = str(path).replace("\\", "/")
    if raw.startswith("/"):
        if tuple(parts[:2]) in _PROTECTED_POSIX or tuple(parts[:1]) in _PROTECTED_POSIX:
            return True
    return False

def sha256_file(p: Path, limit: int | None = None) -> str:
    h = hashlib.sha256(); read = 0
    with open(p, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk: break
            h.update(chunk); read += len(chunk)
            if limit and read >= limit: break
    return h.hexdigest()

def hashes_file(p: Path) -> tuple[str, str, str]:
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with open(p, "rb") as f:
        while chunk := f.read(1024 * 1024):
            md5.update(chunk); sha1.update(chunk); sha256.update(chunk)
    return md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()

def load_hash_db(paths) -> dict[str, str]:
    """Load sha256 lists: txt ('hash  name'), csv (hash,name), or json {hash:name} / [hash]."""
    db: dict[str, str] = {}
    for raw in paths or []:
        p = Path(raw)
        if not p.exists(): continue
        text = p.read_text(encoding="utf-8", errors="ignore")
        if p.suffix.lower() == ".json":
            data = json.loads(text)
            items = data.items() if isinstance(data, dict) else [(h, "") for h in data]
            for h, name in items:
                if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", str(h)): db[str(h).lower()] = str(name)
            continue
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"): continue
            m = re.search(r"\b([0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b", line)
            if not m: continue
            rest = (line[:m.start()] + " " + line[m.end():]).strip(" ,;\t")
            db[m.group(1).lower()] = rest or "KnownBad"
    return db

def _entropy(data: bytes) -> float:
    if not data: return 0.0
    counts = [0] * 256
    for b in data: counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)

def heuristic_signals(p: Path, head: bytes) -> tuple[int, list[str], list[tuple[str, int]]]:
    """Heuristic score + reasons + independent signal groups.

    Guardrail: a single weak signal (Mark-of-the-Web +10, executable
    in Temp +25, disguised PE +30, suspicious YARA +40, ...) is
    reported as a reason on an otherwise clean verdict. "suspicious"
    requires score >= 50 from at least two independent signal groups
    (disguise / location / content / origin / yara) — with one
    exception: a single unambiguous disguise signal scoring >= 50 on
    its own (double extension, e.g. invoice.pdf.exe). Heuristics
    alone NEVER produce "malicious", however high the score.
    """
    score, reasons, signals = 0, [], []
    def add(group: str, points: int, reason: str):
        nonlocal score
        score += points; reasons.append(reason); signals.append((group, points))
    name = p.name.lower(); suffixes = [s.lower() for s in p.suffixes]
    if len(suffixes) >= 2 and suffixes[-2] in DOC_EXT and suffixes[-1] in EXEC_EXT:
        add("disguise", 50, f"double extension {''.join(suffixes[-2:])}")
    parts = {x.lower() for x in p.parts}
    in_temp = bool(parts & {"temp", "tmp", "appdata"})
    if p.suffix.lower() in EXEC_EXT and in_temp:
        add("location", 25, "executable/script in Temp/AppData")
    if p.suffix.lower() in {".ps1", ".vbs", ".js", ".hta"} and in_temp:
        # Same location signal as above (not independent), extra weight
        # because scripts in Temp are a common dropper pattern.
        add("location", 25, "script in Temp/AppData")
    if re.fullmatch(r"[a-z0-9]{8,}\.(exe|dll|scr)", name) and in_temp:
        add("name", 15, "random-looking executable name in Temp/AppData")
    if head[:2] == b"MZ":
        ent = _entropy(head)
        if ent > 7.2:
            add("content", 20, f"high-entropy PE head ({ent:.2f})")
        if p.suffix.lower() not in {".exe", ".dll", ".scr", ".com", ".sys", ".ocx", ".cpl"}:
            add("disguise", 30, "PE executable with non-executable extension")
    # Mark-of-the-Web
    try:
        if Path(str(p) + ":Zone.Identifier").exists():
            if p.suffix.lower() in EXEC_EXT:
                add("origin", 10, "downloaded file (Zone.Identifier)")
            else:
                reasons.append("downloaded file (Zone.Identifier)")
    except OSError:
        pass
    return score, reasons, signals

def heuristics(p: Path, head: bytes) -> tuple[int, list[str]]:
    score, reasons, _signals = heuristic_signals(p, head)
    return score, reasons

def _is_suspicious(score: int, signals: list[tuple[str, int]]) -> bool:
    if score < 50:
        return False
    groups = {g for g, _pts in signals}
    strongest = max((pts for _g, pts in signals), default=0)
    return len(groups) >= 2 or strongest >= 50

def clamav_scan(p: Path) -> str | None:
    from . import engines
    hits = engines.clamav_scan_paths([p])
    return hits.get(str(p))

def yara_scan(p: Path) -> list[str]:
    from . import engines
    return engines.yara_scan_paths([p]).get(str(p), [])

def _cap_protected(v: Verdict, authoritative: bool) -> Verdict:
    """Protected system path: hash-DB/ClamAV hits stay "malicious"
    (reported, but Quarantine.add refuses without force); every other
    malicious verdict (EICAR string, YARA MAL_*) is capped at
    "suspicious" so it can never trigger auto-quarantine."""
    if v.protected and v.status == "malicious" and not authoritative:
        v.status = "suspicious"
        v.reasons.append(
            "protected system path: capped at suspicious, not auto-quarantined")
    elif v.protected and v.status == "malicious":
        v.reasons.append(
            "protected system path: reported only, quarantine requires force")
    return v

def scan_file(path, hash_db, use_clamav: bool = True, use_yara: bool = True,
              engine_hits: dict | None = None, allowlist=None) -> Verdict:
    p = Path(path); v = Verdict(path=str(p), protected=is_protected_path(p))
    try:
        v.size = p.stat().st_size
        v.md5, v.sha1, v.sha256 = hashes_file(p)
        with open(p, "rb") as f: head = f.read(256 * 1024)
    except OSError as e:
        v.status, v.reasons = "error", [str(e)]; return v
    # Allowlist wins over every detection source: the user vouched for
    # this exact file. Status "allowed" is never quarantined anywhere
    # (monitor/downloads/scan --quarantine only act on "malicious",
    # and Quarantine.add refuses allowed verdicts as a second lock).
    if _resolve_allowlist(allowlist).matches(p, v.md5, v.sha1, v.sha256):
        v.status, v.name, v.source, v.score = (
            "allowed", "allowlisted", "allowlist", 0)
        v.reasons = ["allowlisted by user"]
        return v
    hit = None
    if hasattr(hash_db, "lookup"):
        hit = hash_db.lookup(v.sha256, v.sha1, v.md5)
        if hit: v.name, v.source = hit
    else:
        for h in (v.sha256, v.sha1, v.md5):
            if h in hash_db:
                v.name, v.source, hit = hash_db[h], "hash-db", True; break
    if hit:
        v.status, v.score = "malicious", 100
        return _cap_protected(v, authoritative=True)
    if EICAR in head:
        v.status, v.name, v.source, v.score = "malicious", "EICAR-Test-File", "eicar", 100
        return _cap_protected(v, authoritative=False)
    # Engine hits: precomputed batch results when scanning a folder
    # (one clamscan/yara process for all files), else single-file calls.
    clam_hit = yara_hits = None
    if engine_hits is not None:
        clam_hit = engine_hits.get("clamav", {}).get(str(p))
        yara_hits = engine_hits.get("yara", {}).get(str(p), [])
    else:
        if use_clamav: clam_hit = clamav_scan(p)
        if use_yara: yara_hits = yara_scan(p)
    if clam_hit:
        v.status, v.name, v.source, v.score = "malicious", clam_hit, "clamav", 100
        return _cap_protected(v, authoritative=True)
    v.score, v.reasons, signals = heuristic_signals(p, head)
    if yara_hits:
        from . import engines
        v.reasons.append("YARA: " + ", ".join(yara_hits))
        if engines.yara_severity(yara_hits) == "malicious":
            v.status, v.name, v.source, v.score = (
                "malicious", ", ".join(yara_hits), "yara", 100)
            v.signals = sorted({g for g, _ in signals} | {"yara"})
            return _cap_protected(v, authoritative=False)
        v.score += 40
        signals.append(("yara", 40))
        if not v.name:
            v.name, v.source = ", ".join(yara_hits), "yara"
    v.signals = sorted({g for g, _ in signals})
    # Heuristics (+ suspicious YARA) can only ever reach "suspicious".
    if _is_suspicious(v.score, signals): v.status = "suspicious"
    return v

def iter_files(root: Path, recursive: bool = True):
    if root.is_file(): yield root; return
    it = root.rglob("*") if recursive else root.glob("*")
    for p in it:
        try:
            if p.is_file() and not p.is_symlink(): yield p
        except OSError: continue

def scan_path(path, hash_db, recursive=True, use_clamav=True, use_yara=True,
              allowlist=None) -> list[Verdict]:
    files = list(iter_files(Path(path), recursive))
    engine_hits = {"clamav": {}, "yara": {}}
    if files and (use_clamav or use_yara):
        from . import engines
        if use_clamav: engine_hits["clamav"] = engines.clamav_scan_paths(files)
        if use_yara: engine_hits["yara"] = engines.yara_scan_paths(files)
    allow = _resolve_allowlist(allowlist)  # load once for the whole scan
    return [scan_file(p, hash_db, use_clamav, use_yara, engine_hits,
                      allowlist=allow) for p in files]
