from __future__ import annotations
import re, sqlite3, time
from pathlib import Path
from .config import data_dir

HASH_RE = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$")  # md5/sha1/sha256

class HashDB:
    """SQLite known-bad hash store. Lookup by any of md5/sha1/sha256."""
    def __init__(self, path=None):
        self.path = Path(path) if path else data_dir() / "hashes.db"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self.conn.execute("""CREATE TABLE IF NOT EXISTS hashes(
            hash TEXT PRIMARY KEY, name TEXT, source TEXT,
            first_seen INTEGER, last_seen INTEGER)""")
        self.conn.execute("""CREATE TABLE IF NOT EXISTS feed_runs(
            id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT, fetched INTEGER,
            added INTEGER, total INTEGER, note TEXT)""")
        self.conn.commit()

    def add_many(self, rows, source: str) -> tuple[int, int]:
        """rows: iterable of (hash, name). Returns (added, total_seen)."""
        now = int(time.time()); added = total = 0
        cur = self.conn.cursor()
        for h, name in rows:
            h = str(h).strip().lower()
            if not HASH_RE.match(h): continue
            total += 1
            cur.execute("INSERT OR IGNORE INTO hashes VALUES (?,?,?,?,?)",
                        (h, str(name or "KnownBad")[:200], source, now, now))
            if cur.rowcount: added += 1
            else:
                cur.execute("UPDATE hashes SET last_seen=? WHERE hash=?", (now, h))
        self.conn.commit()
        return added, total

    def log_run(self, source, added, total, note=""):
        self.conn.execute("INSERT INTO feed_runs(source,fetched,added,total,note) VALUES (?,?,?,?,?)",
                          (source, int(time.time()), added, total, note[:500]))
        self.conn.commit()

    def lookup(self, *hashes) -> tuple[str, str] | None:
        for h in hashes:
            if not h: continue
            row = self.conn.execute("SELECT name,source FROM hashes WHERE hash=?",
                                    (h.lower(),)).fetchone()
            if row: return row[0], row[1]
        return None

    def __contains__(self, h): return self.lookup(h) is not None
    def __getitem__(self, h):
        hit = self.lookup(h)
        if not hit: raise KeyError(h)
        return hit[0]

    def stats(self) -> dict:
        total = self.conn.execute("SELECT COUNT(*) FROM hashes").fetchone()[0]
        by_source = dict(self.conn.execute(
            "SELECT source,COUNT(*) FROM hashes GROUP BY source").fetchall())
        last = self.conn.execute(
            "SELECT source,fetched,added,total,note FROM feed_runs ORDER BY id DESC LIMIT 5").fetchall()
        return {"path": str(self.path), "total": total, "by_source": by_source,
                "recent_runs": [{"source": s, "fetched": f, "added": a, "total": t, "note": n}
                                for s, f, a, t, n in last]}
    def close(self): self.conn.close()

    def reopen(self):
        """Close and reconnect in place (e.g. after the DB file was restored)."""
        try: self.conn.close()
        except Exception: pass
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False)
