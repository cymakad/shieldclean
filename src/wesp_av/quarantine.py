from __future__ import annotations
import json, os, shutil, time, uuid
from pathlib import Path

def default_quarantine_dir() -> Path:
    if os.environ.get("SHIELDCLEAN_DATA"):
        return Path(os.environ["SHIELDCLEAN_DATA"]) / "Quarantine"
    base = os.environ.get("PROGRAMDATA") or str(Path.home())
    return Path(base) / "ShieldClean" / "Quarantine"

class Quarantine:
    def __init__(self, root=None):
        self.root = Path(root) if root else default_quarantine_dir()
        self.root.mkdir(parents=True, exist_ok=True)
        self.index_path = self.root / "index.json"
        self.index = []
        if self.index_path.exists():
            try: self.index = json.loads(self.index_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError): self.index = []

    def _save(self):
        self.index_path.write_text(json.dumps(self.index, indent=2), encoding="utf-8")

    def add(self, path, verdict: dict, force: bool = False) -> dict:
        """Move a file into quarantine.

        False-positive guardrails: allowlisted files are never
        quarantined (no override — remove the allowlist entry first),
        and protected system paths (System32/SysWOW64/WinSxS, /usr/bin,
        /bin) are refused unless force=True, so monitor/scan
        auto-quarantine can never move a system binary."""
        src = Path(path)
        verdict = verdict or {}
        if verdict.get("status") == "allowed":
            raise PermissionError(
                f"allowlisted file is never quarantined: {src}")
        from .scanner import Allowlist, is_protected_path
        if Allowlist.load().matches(
                src, verdict.get("md5", ""), verdict.get("sha1", ""),
                verdict.get("sha256", "")):
            raise PermissionError(
                f"allowlisted file is never quarantined: {src}")
        if not force and (verdict.get("protected")
                          or is_protected_path(src)):
            raise PermissionError(
                f"protected system path, refusing to quarantine "
                f"(use force to override): {src}")
        qid = uuid.uuid4().hex[:12]
        dest = self.root / f"{qid}.quarantine"
        shutil.move(str(src), str(dest))
        # strip execute bits where the OS supports it (defence in depth; .quarantine rename is primary)
        try: dest.chmod(0o600)
        except OSError: pass
        rec = {"id": qid, "original_path": str(src), "stored": str(dest),
               "sha256": verdict.get("sha256", ""), "name": verdict.get("name", ""),
               "source": verdict.get("source", ""), "time": int(time.time())}
        self.index.append(rec); self._save(); return rec

    def list(self): return list(self.index)

    def restore(self, qid: str) -> str:
        for rec in self.index:
            if rec["id"] == qid:
                dest = Path(rec["original_path"]); dest.parent.mkdir(parents=True, exist_ok=True)
                if dest.exists(): raise FileExistsError(f"refusing to overwrite {dest}")
                shutil.move(rec["stored"], str(dest))
                self.index.remove(rec); self._save(); return str(dest)
        raise KeyError(f"no quarantine id {qid}")

    def delete(self, qid: str) -> None:
        for rec in self.index:
            if rec["id"] == qid:
                Path(rec["stored"]).unlink(missing_ok=True)
                self.index.remove(rec); self._save(); return
        raise KeyError(f"no quarantine id {qid}")
