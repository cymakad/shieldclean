from __future__ import annotations
import csv, io, json, os, re, urllib.parse, urllib.request
from pathlib import Path

# Public hash feeds. abuse.ch made Auth-Key mandatory (2025-06-30): get a free
# key at auth.abuse.ch and set env ABUSECH_AUTH_KEY. We never store the key in
# config files or logs. Check each feed's licence for your use (personal vs
# commercial) before redistributing or selling.
MAX_DOWNLOAD = 64 * 1024 * 1024
UA = "ShieldClean/0.2 (personal AV prototype; hash lists only)"

def auth_key(explicit: str = "") -> str:
    return explicit or os.environ.get("ABUSECH_AUTH_KEY", "")

def parse_hash_text(text: str):
    """Yield (hash, name) from txt/csv-ish lines. Handles MalwareBazaar CSV
    (quoted fields, # comments) and plain hash lists (md5/sha1/sha256)."""
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"): continue
        # CSV row: take fields, first hash-like field is the hash,
        # a later non-empty field (signature/name) is the label if present.
        try: fields = next(csv.reader(io.StringIO(line)))
        except csv.Error: fields = [line]
        fields = [f.strip().strip('"') for f in fields]
        hash_val, name = None, ""
        for f in fields:
            if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", f):
                if hash_val is None or len(f) > len(hash_val): hash_val = f.lower()
            elif f and not name and not re.fullmatch(r"[\d\- :.]+", f) and "://" not in f:
                # "hash  Name" in one field: strip the hash, keep the label
                stripped = re.sub(r"\b(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b", "", f).strip(" ,;\t")
                name = stripped or f
        if hash_val:
            yield hash_val, name or "KnownBad"
            continue
        m = re.search(r"\b([0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b", line)
        if m: yield m.group(1).lower(), name or "KnownBad"

def parse_json_hashes(data):
    """Yield (hash,name) from MalwareBazaar / URLhaus API JSON shapes and
    generic {hash:name} / [hash] / [{sha256_hash, signature}]."""
    if isinstance(data, dict):
        rows = data.get("data") or data.get("payloads") or data.get("urls") or None
        if rows is None:
            for k, v in data.items():
                if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", str(k)):
                    yield str(k).lower(), str(v)
            return
    elif isinstance(data, list):
        rows = data
    else:
        return
    for row in rows or []:
        if isinstance(row, str):
            if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", row):
                yield row.lower(), "KnownBad"
            continue
        if not isinstance(row, dict): continue
        name = (row.get("signature") or row.get("malware") or row.get("threat")
                or row.get("file_name") or "KnownBad")
        for key in ("sha256_hash", "sha256", "sha1_hash", "md5_hash", "md5"):
            val = row.get(key)
            if val and re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", str(val)):
                yield str(val).lower(), str(name)
                break  # one hash per sample is enough (prefer sha256)

def import_file(db, path, source: str = "") -> dict:
    p = Path(path); source = source or p.stem
    text = p.read_text(encoding="utf-8", errors="ignore")
    if p.suffix.lower() == ".json":
        rows = list(parse_json_hashes(json.loads(text)))
    else:
        rows = list(parse_hash_text(text))
    added, total = db.add_many(rows, source)
    db.log_run(source, added, total, f"file {p.name}")
    return {"source": source, "added": added, "seen": total, "db_total": db.stats()["total"]}

def _request(url, data=None, key=""):
    headers = {"User-Agent": UA}
    if key: headers["Auth-Key"] = key
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as r:
        body = r.read(MAX_DOWNLOAD + 1)
    if len(body) > MAX_DOWNLOAD: raise ValueError("feed response too large, refusing")
    return body

def update_malwarebazaar(db, key: str = "", selector: int = 100) -> dict:
    key = auth_key(key)
    if not key:
        raise ValueError("ABUSECH_AUTH_KEY not set. Get a free Auth-Key at "
                         "https://auth.abuse.ch/ then set the env var (never paste it in chat).")
    data = urllib.parse.urlencode({"query": "get_recent", "selector": str(selector)}).encode()
    body = _request("https://mb-api.abuse.ch/api/v1/", data=data, key=key)
    payload = json.loads(body)
    if payload.get("query_status") not in (None, "ok"):
        raise ValueError(f"MalwareBazaar query_status={payload.get('query_status')}")
    rows = list(parse_json_hashes(payload))
    added, total = db.add_many(rows, "malwarebazaar")
    db.log_run("malwarebazaar", added, total, f"get_recent selector={selector}")
    return {"source": "malwarebazaar", "added": added, "seen": total,
            "db_total": db.stats()["total"]}

def update_urlhaus(db, key: str = "", limit: int = 1000) -> dict:
    key = auth_key(key)
    if not key:
        raise ValueError("ABUSECH_AUTH_KEY not set. Get a free Auth-Key at "
                         "https://auth.abuse.ch/ then set the env var (never paste it in chat).")
    url = f"https://urlhaus-api.abuse.ch/v1/payloads/recent/limit/{int(limit)}/"
    payload = json.loads(_request(url, key=key))
    if payload.get("query_status") not in (None, "ok"):
        raise ValueError(f"URLhaus query_status={payload.get('query_status')}")
    rows = list(parse_json_hashes(payload))
    added, total = db.add_many(rows, "urlhaus")
    db.log_run("urlhaus", added, total, f"payloads/recent limit={limit}")
    return {"source": "urlhaus", "added": added, "seen": total,
            "db_total": db.stats()["total"]}

def update_url(db, url: str, source: str = "url") -> dict:
    """Generic public hash-list URL (txt/csv/json). HTTPS only."""
    if not url.lower().startswith("https://"):
        raise ValueError("feed URL must be https://")
    body = _request(url).decode("utf-8", "ignore")
    rows = list(parse_json_hashes(json.loads(body))) if body.lstrip().startswith(("{", "[")) \
        else list(parse_hash_text(body))
    added, total = db.add_many(rows, source)
    db.log_run(source, added, total, url[:200])
    return {"source": source, "added": added, "seen": total, "db_total": db.stats()["total"]}
