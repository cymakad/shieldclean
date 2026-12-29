import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from wesp_av.scanner import EICAR, load_hash_db, scan_file, sha256_file
from wesp_av.quarantine import Quarantine
from wesp_av import cleanup
from wesp_av.registry_audit import extract_exe, is_orphan

class TestScanner(unittest.TestCase):
    def test_eicar_detected_and_quarantine_restore(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "eicar.com"; p.write_bytes(EICAR)
            v = scan_file(p, {}, use_clamav=False)
            self.assertEqual(v.status, "malicious")
            q = Quarantine(Path(d) / "q")
            rec = q.add(p, v.to_dict())
            self.assertFalse(p.exists())
            q.restore(rec["id"])
            self.assertTrue(p.exists())

    def test_hash_db_and_clean_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "hello.txt"; p.write_text("hello")
            dbfile = Path(d) / "db.txt"
            dbfile.write_text(f"{sha256_file(p)}  Test.Bad\n# comment\n")
            db = load_hash_db([dbfile])
            self.assertEqual(scan_file(p, db, use_clamav=False).status, "malicious")
            self.assertEqual(scan_file(p, {}, use_clamav=False).status, "clean")

    def test_double_extension_suspicious(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "invoice.pdf.exe"; p.write_bytes(b"MZ" + b"\x00" * 100)
            v = scan_file(p, {}, use_clamav=False)
            self.assertEqual(v.status, "suspicious")
            self.assertTrue(any("double extension" in r for r in v.reasons))

class TestCleanup(unittest.TestCase):
    def test_dry_run_deletes_nothing_and_docker_levels(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "x.tmp"; f.write_text("data")
            # monkeypatch category paths to the temp dir
            orig = cleanup.categories
            cleanup.categories = lambda temp_days=7: [
                cleanup.Category("user-temp", "t", "safe", [Path(d)], 0)]
            try:
                out = cleanup.run({"user-temp"}, execute=False)
                self.assertTrue(f.exists())
                self.assertEqual(out["user-temp"]["files"], 1)
                out = cleanup.run({"user-temp"}, execute=True)
                self.assertFalse(f.exists())
            finally:
                cleanup.categories = orig
        self.assertIn("volumes", cleanup.DOCKER_LEVELS)
        safe_cmds = " ".join(" ".join(c) for c in cleanup.DOCKER_LEVELS["safe"])
        self.assertNotIn("volume", safe_cmds)

class TestRegistryParsing(unittest.TestCase):
    def test_extract_and_orphan(self):
        self.assertEqual(extract_exe(r'"C:\Gone\app.exe" /silent'), r"C:\Gone\app.exe")
        self.assertTrue(is_orphan(r'"C:\Definitely\Not\Here\app.exe"'))
        self.assertFalse(is_orphan(r"MsiExec.exe /X{00000000-0000-0000-0000-000000000000}"))
        self.assertFalse(is_orphan("notepad.exe"))

if __name__ == "__main__":
    unittest.main()
