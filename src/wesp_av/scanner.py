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
    status: str = "clean"          # clean | suspicious | malicious | error
    name: str = ""
    source: str = ""
    score: int = 0
    reasons: list = field(default_factory=list)
    def to_dict(self): return asdict(self)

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

def heuristics(p: Path, head: bytes) -> tuple[int, list[str]]:
    score, reasons = 0, []
    name = p.name.lower(); suffixes = [s.lower() for s in p.suffixes]
    if len(suffixes) >= 2 and suffixes[-2] in DOC_EXT and suffixes[-1] in EXEC_EXT:
        score += 50; reasons.append(f"double extension {''.join(suffixes[-2:])}")
    parts = {x.lower() for x in p.parts}
    in_temp = bool(parts & {"temp", "tmp", "appdata"})
    if p.suffix.lower() in EXEC_EXT and in_temp:
        score += 25; reasons.append("executable/script in Temp/AppData")
    if p.suffix.lower() in {".ps1", ".vbs", ".js", ".hta"} and in_temp:
        score += 25; reasons.append("script in Temp/AppData")
    if re.fullmatch(r"[a-z0-9]{8,}\.(exe|dll|scr)", name) and in_temp:
        score += 15; reasons.append("random-looking executable name in Temp/AppData")
    if head[:2] == b"MZ":
        ent = _entropy(head)
        if ent > 7.2:
            score += 20; reasons.append(f"high-entropy PE head ({ent:.2f})")
        if p.suffix.lower() not in {".exe", ".dll", ".scr", ".com", ".sys", ".ocx", ".cpl"}:
            score += 30; reasons.append("PE executable with non-executable extension")
    # Mark-of-the-Web
    try:
        if Path(str(p) + ":Zone.Identifier").exists():
            reasons.append("downloaded file (Zone.Identifier)")
            if p.suffix.lower() in EXEC_EXT: score += 10
    except OSError:
        pass
    return score, reasons

def clamav_scan(p: Path) -> str | None:
    from . import engines
    hits = engines.clamav_scan_paths([p])
    return hits.get(str(p))

def yara_scan(p: Path) -> list[str]:
    from . import engines
    return engines.yara_scan_paths([p]).get(str(p), [])

def scan_file(path, hash_db, use_clamav: bool = True, use_yara: bool = True,
              engine_hits: dict | None = None) -> Verdict:
    p = Path(path); v = Verdict(path=str(p))
    try:
        v.size = p.stat().st_size
        v.md5, v.sha1, v.sha256 = hashes_file(p)
        with open(p, "rb") as f: head = f.read(256 * 1024)
    except OSError as e:
        v.status, v.reasons = "error", [str(e)]; return v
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
        return v
    if EICAR in head:
        v.status, v.name, v.source, v.score = "malicious", "EICAR-Test-File", "eicar", 100
        return v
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
        return v
    v.score, v.reasons = heuristics(p, head)
    if yara_hits:
        from . import engines
        v.reasons.append("YARA: " + ", ".join(yara_hits))
        if engines.yara_severity(yara_hits) == "malicious":
            v.status, v.name, v.source, v.score = (
                "malicious", ", ".join(yara_hits), "yara", 100)
            return v
        v.score += 40
        if not v.name:
            v.name, v.source = ", ".join(yara_hits), "yara"
    if v.score >= 50: v.status = "suspicious"
    return v

def iter_files(root: Path, recursive: bool = True):
    if root.is_file(): yield root; return
    it = root.rglob("*") if recursive else root.glob("*")
    for p in it:
        try:
            if p.is_file() and not p.is_symlink(): yield p
        except OSError: continue

def scan_path(path, hash_db, recursive=True, use_clamav=True, use_yara=True) -> list[Verdict]:
    files = list(iter_files(Path(path), recursive))
    engine_hits = {"clamav": {}, "yara": {}}
    if files and (use_clamav or use_yara):
        from . import engines
        if use_clamav: engine_hits["clamav"] = engines.clamav_scan_paths(files)
        if use_yara: engine_hits["yara"] = engines.yara_scan_paths(files)
    return [scan_file(p, hash_db, use_clamav, use_yara, engine_hits) for p in files]
