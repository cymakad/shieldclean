"""v1.0 false-positive guardrails: allowlist, protected system paths,
heuristic signal tuning, restore-and-allow."""
import gc, hashlib, io, json, os, sys, tempfile, unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from wesp_av import cli
from wesp_av.quarantine import Quarantine
from wesp_av.scanner import (EICAR, Allowlist, heuristic_signals,
                             is_protected_path, scan_file, scan_path)


class GuardrailCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)
        self.env = mock.patch.dict(
            os.environ, {"SHIELDCLEAN_DATA": str(self.d / "data")})
        self.env.start()
        # Never let a developer/CI allowlist leak into these tests.
        os.environ.pop("SHIELDCLEAN_ALLOWLIST", None)

    def tearDown(self):
        self.env.stop()
        gc.collect()  # Windows: release any sqlite handle before rmtree
        self.tmp.cleanup()

    def write(self, rel, data=b"hello"):
        p = self.d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p


class TestAllowlist(GuardrailCase):
    def test_hash_allowlist_overrides_eicar_and_hash_db(self):
        p = self.write("eicar.com", EICAR)
        allow = Allowlist.load()
        allow.add(hashlib.sha256(EICAR).hexdigest())
        db = {hashlib.sha256(EICAR).hexdigest(): "Test.Bad"}
        v = scan_file(p, db, use_clamav=False, use_yara=False)
        self.assertEqual(v.status, "allowed")
        self.assertEqual(v.source, "allowlist")
        # persisted in data/allowlist.json with hashes + paths keys
        saved = json.loads((self.d / "data" / "allowlist.json").read_text())
        self.assertIn(hashlib.sha256(EICAR).hexdigest(), saved["hashes"])
        self.assertEqual(saved["paths"], [])

    def test_path_allowlist_is_exact_file_only(self):
        good = self.write("good.exe", EICAR)
        bad = self.write("bad.exe", EICAR)
        Allowlist.load().add(str(good))
        self.assertEqual(scan_file(good, {}, use_clamav=False,
                                   use_yara=False).status, "allowed")
        self.assertEqual(scan_file(bad, {}, use_clamav=False,
                                   use_yara=False).status, "malicious")

    def test_allowlist_remove_restores_detection(self):
        p = self.write("eicar.com", EICAR)
        allow = Allowlist.load()
        allow.add(str(p))
        self.assertTrue(allow.remove(str(p)))
        self.assertFalse(allow.remove(str(p)))
        self.assertEqual(scan_file(p, {}, use_clamav=False,
                                   use_yara=False).status, "malicious")

    def test_allowed_never_quarantined(self):
        p = self.write("eicar.com", EICAR)
        Allowlist.load().add(str(p))
        v = scan_file(p, {}, use_clamav=False, use_yara=False)
        q = Quarantine(self.d / "q")
        with self.assertRaises(PermissionError):
            q.add(p, v.to_dict())
        # second lock: even a forged malicious verdict is refused
        with self.assertRaises(PermissionError):
            q.add(p, {"status": "malicious", "sha256": v.sha256})
        self.assertTrue(p.exists())

    def test_scan_path_allowed_not_malicious(self):
        self.write("eicar.com", EICAR)
        Allowlist.load().add(hashlib.sha256(EICAR).hexdigest())
        verdicts = scan_path(self.d, {}, use_clamav=False, use_yara=False)
        statuses = {Path(v.path).name: v.status for v in verdicts}
        self.assertEqual(statuses["eicar.com"], "allowed")


class TestProtectedPaths(GuardrailCase):
    def test_protected_path_detection(self):
        for path in (r"C:\Windows\System32\evil.exe",
                     r"C:\Windows\SysWOW64\x.dll",
                     r"C:\Windows\WinSxS\amd64_x\y.dll",
                     "/usr/bin/ls", "/bin/sh"):
            self.assertTrue(is_protected_path(path), path)
        for path in (r"C:\Users\v\Downloads\a.exe",
                     "/home/v/project/usr/bin/tool",
                     "/tmp/system32/tool.exe"):
            self.assertFalse(is_protected_path(path), path)

    def test_eicar_in_system32_capped_suspicious(self):
        p = self.write("Windows/System32/eicar.com", EICAR)
        v = scan_file(p, {}, use_clamav=False, use_yara=False,
                      allowlist=False)
        self.assertTrue(v.protected)
        self.assertEqual(v.status, "suspicious")
        self.assertTrue(any("protected system path" in r for r in v.reasons))

    def test_hash_db_hit_in_system32_stays_malicious_but_not_quarantined(self):
        p = self.write("Windows/System32/tool.exe", b"MZ payload")
        db = {hashlib.sha256(b"MZ payload").hexdigest(): "Test.Bad"}
        v = scan_file(p, db, use_clamav=False, use_yara=False,
                      allowlist=False)
        self.assertEqual(v.status, "malicious")
        self.assertTrue(v.protected)
        q = Quarantine(self.d / "q")
        with self.assertRaises(PermissionError):
            q.add(p, v.to_dict())
        self.assertTrue(p.exists())
        rec = q.add(p, v.to_dict(), force=True)  # explicit override works
        self.assertFalse(p.exists())
        q.restore(rec["id"])
        self.assertTrue(p.exists())

    def test_clamav_hit_protected_reported_not_quarantined(self):
        p = self.write("Windows/System32/tool.exe", b"MZ payload")
        hits = {"clamav": {str(p): "Win.Trojan.Test"}, "yara": {}}
        v = scan_file(p, {}, engine_hits=hits, allowlist=False)
        self.assertEqual((v.status, v.source), ("malicious", "clamav"))
        with self.assertRaises(PermissionError):
            Quarantine(self.d / "q").add(p, v.to_dict())

    def test_yara_malicious_protected_capped(self):
        p = self.write("Windows/System32/tool.exe", b"MZ payload")
        hits = {"clamav": {}, "yara": {str(p): ["MAL_Test"]}}
        v = scan_file(p, {}, engine_hits=hits, allowlist=False)
        self.assertEqual(v.status, "suspicious")


class TestHeuristicGuardrails(GuardrailCase):
    def test_single_weak_signals_stay_clean_with_reasons(self):
        # executable in Temp only: +25
        p = self.write("Temp/tool.exe", b"MZ")
        v = scan_file(p, {}, use_clamav=False, use_yara=False,
                      allowlist=False)
        self.assertEqual(v.status, "clean")
        self.assertEqual(v.score, 25)
        self.assertTrue(v.reasons)
        # disguised PE only: +30
        p2 = self.write("photo.jpg", b"MZ" + b"\x00" * 100)
        v2 = scan_file(p2, {}, use_clamav=False, use_yara=False,
                       allowlist=False)
        self.assertEqual(v2.status, "clean")
        self.assertEqual(v2.signals, ["disguise"])

    def test_script_in_temp_is_one_signal_group(self):
        # exec-in-Temp + script-in-Temp = 50 points but one location
        # signal group, so not suspicious on its own.
        p = self.write("Temp/run.ps1", b"Write-Host hi")
        v = scan_file(p, {}, use_clamav=False, use_yara=False,
                      allowlist=False)
        self.assertEqual(v.score, 50)
        self.assertEqual(v.signals, ["location"])
        self.assertEqual(v.status, "clean")

    def test_two_independent_signals_suspicious(self):
        # double extension (disguise) + Temp location
        p = self.write("Temp/invoice.pdf.exe", b"MZ" + b"\x00" * 100)
        v = scan_file(p, {}, use_clamav=False, use_yara=False,
                      allowlist=False)
        self.assertEqual(v.status, "suspicious")
        self.assertEqual(set(v.signals), {"disguise", "location"})

    def test_double_extension_alone_still_suspicious(self):
        # single unambiguous disguise signal scoring 50 (existing behaviour)
        p = self.write("invoice.pdf.exe", b"MZ" + b"\x00" * 100)
        v = scan_file(p, {}, use_clamav=False, use_yara=False,
                      allowlist=False)
        self.assertEqual(v.status, "suspicious")

    def test_suspicious_yara_alone_stays_clean(self):
        p = self.write("notes.txt", b"hello")
        hits = {"clamav": {}, "yara": {str(p): ["Suspicious_Fake"]}}
        v = scan_file(p, {}, engine_hits=hits, allowlist=False)
        self.assertEqual(v.score, 40)
        self.assertEqual(v.status, "clean")
        self.assertTrue(any("YARA" in r for r in v.reasons))

    def test_heuristics_never_malicious(self):
        # stack every heuristic signal: still only suspicious
        p = self.write("Temp/invoice.pdf.ps1", b"MZ" + bytes(range(256)) * 64)
        score, _reasons, signals = heuristic_signals(p, p.read_bytes())
        self.assertGreaterEqual(score, 50)
        v = scan_file(p, {}, use_clamav=False, use_yara=False,
                      allowlist=False)
        self.assertEqual(v.status, "suspicious")
        self.assertNotEqual(v.status, "malicious")


class TestCli(GuardrailCase):
    def run_cli(self, argv):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.main(argv)
        return rc, out.getvalue()

    def test_allowlist_cli_add_list_remove(self):
        p = self.write("tool.exe", b"MZ")
        rc, out = self.run_cli(["allowlist", "add", str(p)])
        self.assertEqual(rc, 0)
        self.assertIn("allowlisted path", out)
        rc, out = self.run_cli(["allowlist", "list"])
        self.assertEqual(rc, 0)
        self.assertIn("tool.exe", out)
        rc, _ = self.run_cli(["allowlist", "remove", str(p)])
        self.assertEqual(rc, 0)
        rc, _ = self.run_cli(["allowlist", "remove", str(p)])
        self.assertEqual(rc, 1)

    def test_scan_quarantine_skips_allowed_and_protected(self):
        scan_dir = self.d / "scan"
        (scan_dir / "Windows" / "System32").mkdir(parents=True)
        (scan_dir / "eicar.com").write_bytes(EICAR)
        # hash-db hit inside a protected path: reported, not moved
        payload = b"MZ payload"
        (scan_dir / "Windows" / "System32" / "tool.exe").write_bytes(payload)
        dbfile = self.d / "db.txt"
        dbfile.write_text(
            f"{hashlib.sha256(payload).hexdigest()}  Test.Bad\n")
        Allowlist.load().add(str(scan_dir / "eicar.com"))
        rc, out = self.run_cli(
            ["--db", str(dbfile), "scan", str(scan_dir),
             "--quarantine", "--no-clamav", "--no-yara"])
        self.assertEqual(rc, 1)  # protected malicious still reported
        self.assertIn("[ALLOWED]", out)
        self.assertIn("NOT quarantined", out)
        self.assertTrue((scan_dir / "eicar.com").exists())
        self.assertTrue(
            (scan_dir / "Windows" / "System32" / "tool.exe").exists())

    def test_quarantine_restore_and_allow(self):
        p = self.write("eicar.com", EICAR)
        v = scan_file(p, {}, use_clamav=False, use_yara=False,
                      allowlist=False)
        q = Quarantine()  # default dir under SHIELDCLEAN_DATA
        rec = q.add(p, v.to_dict())
        self.assertFalse(p.exists())
        rc, out = self.run_cli(["quarantine", "restore", rec["id"], "--allow"])
        self.assertEqual(rc, 0)
        self.assertTrue(p.exists())
        self.assertIn("allowlisted", out)
        # and now it scans as allowed, never re-quarantined
        v2 = scan_file(p, {}, use_clamav=False, use_yara=False)
        self.assertEqual(v2.status, "allowed")


if __name__ == "__main__":
    unittest.main()
