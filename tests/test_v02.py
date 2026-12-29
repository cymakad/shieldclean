import hashlib, json, sys, tempfile, threading, time, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from wesp_av import feeds
from wesp_av.hashdb import HashDB
from wesp_av.scanner import scan_file
from wesp_av.service import MonitorService, run_task_scheduler

class TestFeeds(unittest.TestCase):
    def test_parse_text_csv_and_json(self):
        sha = "a" * 64; md5 = "b" * 32
        rows = dict(feeds.parse_hash_text(
            f'# comment\n"{sha}","2026-01-01","Emotet"\n{md5}  Some.Trojan\nnot a hash\n'))
        self.assertIn(sha, rows); self.assertIn(md5, rows)
        rows2 = dict(feeds.parse_json_hashes(
            {"query_status": "ok", "data": [{"sha256_hash": sha, "signature": "Emotet"},
                                            {"md5_hash": md5, "threat": "malware_download"}]}))
        self.assertEqual(rows2[sha], "Emotet"); self.assertIn(md5, rows2)
        rows3 = dict(feeds.parse_json_hashes(
            {"payloads": [{"sha256_hash": sha, "md5_hash": md5}]}))
        self.assertEqual(list(rows3), [sha])  # sha256 preferred, one per sample

    def test_import_into_sqlite_and_scan_md5(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "evil.bin"; target.write_bytes(b"payload")
            md5 = hashlib.md5(b"payload").hexdigest()
            lst = Path(d) / "list.txt"; lst.write_text(f"{md5}  Test.MD5\n")
            db = HashDB(Path(d) / "h.db")
            out = feeds.import_file(db, lst, source="test")
            self.assertEqual(out["added"], 1)
            v = scan_file(target, db, use_clamav=False)
            self.assertEqual(v.status, "malicious"); self.assertEqual(v.name, "Test.MD5")
            # re-import adds nothing
            self.assertEqual(feeds.import_file(db, lst, source="test")["added"], 0)
            db.close()

    def test_update_requires_auth_key(self):
        with tempfile.TemporaryDirectory() as d:
            db = HashDB(Path(d) / "h.db")
            with self.assertRaises(ValueError):
                feeds.update_malwarebazaar(db, key="")
            db.close()

class TestService(unittest.TestCase):
    def test_monitor_quarantines_new_eicar(self):
        with tempfile.TemporaryDirectory() as d:
            watch = Path(d) / "watch"; watch.mkdir()
            cfg = {"watch_folders": [str(watch)], "poll_seconds": 0.2,
                   "process_check_seconds": 3600, "quarantine_malicious": True,
                   "kill_known_bad_processes": False}
            events = []
            svc = MonitorService(cfg, on_event=events.append)
            self.assertTrue(svc.start_thread())
            time.sleep(0.8)  # baseline pass
            (watch / "eicar.com").write_bytes(
                rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
            deadline = time.time() + 8
            while time.time() < deadline and (watch / "eicar.com").exists():
                time.sleep(0.2)
            svc.stop()
            self.assertFalse((watch / "eicar.com").exists(), events)
            self.assertTrue(any("BLOCKED" in e for e in events), events)

    def test_task_scheduler_dry_run(self):
        out = run_task_scheduler("install", execute=False)
        self.assertFalse(out["executed"])
        self.assertIn("ShieldClean Monitor", out["commands"][0])

class TestGuiModule(unittest.TestCase):
    def test_gui_imports_without_display(self):
        import wesp_av.gui as gui
        self.assertTrue(callable(gui.main))

if __name__ == "__main__":
    unittest.main()
