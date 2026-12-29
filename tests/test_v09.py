import hashlib, io, os, subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from wesp_av import canary, downloads, updates
from wesp_av.hashdb import HashDB
from wesp_av.quarantine import Quarantine
from wesp_av.scanner import EICAR


class TempData(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"SHIELDCLEAN_DATA": self.tmp.name})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()


class TestVersions(unittest.TestCase):
    def test_parse_and_compare(self):
        self.assertEqual(updates.parse_version("v0.9.0"), (0, 9, 0))
        self.assertTrue(updates.is_newer("v0.9.0", "0.8.1"))
        self.assertTrue(updates.is_newer("1.0", "0.9.9"))
        self.assertFalse(updates.is_newer("0.9.0", "0.9.0"))
        self.assertFalse(updates.is_newer("v0.8.1", "0.9.0"))


class TestAppUpdate(TempData):
    def fake_release(self, tag="v9.9.9"):
        return {"tag_name": tag, "html_url": "https://example.invalid/rel",
                "assets": [{"name": "ShieldClean-Setup-9.9.9-x64.exe",
                            "browser_download_url":
                                "https://github.com/cymakad/shieldclean/releases/download/"
                                "v9.9.9/ShieldClean-Setup-9.9.9-x64.exe",
                            "digest": "sha256:" + hashlib.sha256(b"installer").hexdigest(),
                            "size": 9}]}

    def test_check_and_download_verified(self):
        info = updates.check_app_update(fetch=lambda url: self.fake_release())
        self.assertTrue(info["update_available"])
        out = updates.download_installer(
            info, opener=lambda req: io.BytesIO(b"installer"))
        self.assertTrue(out["verified"])
        self.assertTrue(Path(out["downloaded"]).exists())

    def test_download_checksum_mismatch_refused(self):
        info = updates.check_app_update(fetch=lambda url: self.fake_release())
        with self.assertRaises(ValueError):
            updates.download_installer(info, opener=lambda req: io.BytesIO(b"tampered"))

    def test_download_foreign_url_refused(self):
        info = {"installer": {"name": "x.exe", "url": "https://evil.example/x.exe"}}
        with self.assertRaises(ValueError):
            updates.download_installer(info)


class TestSignatureRollback(TempData):
    def make_db(self):
        db = HashDB(Path(self.tmp.name) / "hashes.db")
        db.add_many([("a" * 64, "Seed.Bad")], "seed")
        return db

    def test_good_update_keeps_new_hashes(self):
        db = self.make_db()
        def good_feed(db):
            return {"added": db.add_many([("b" * 64, "New.Bad")], "fake")[0]}
        out = updates.update_signatures(
            db=db, feed_names=("fake",), feed_fns={"fake": good_feed},
            run_freshclam=False)
        self.assertTrue(out["ok"] and not out["rolled_back"])
        self.assertEqual(out["hashes_after"], 2)
        db.close()

    def test_bad_feed_rolls_back(self):
        db = self.make_db()
        def bad_feed(db):
            db.add_many([("c" * 64, "Poison")], "fake")
            raise RuntimeError("feed corrupt")
        out = updates.update_signatures(
            db=db, feed_names=("fake",), feed_fns={"fake": bad_feed},
            run_freshclam=False)
        self.assertFalse(out["ok"])
        self.assertTrue(out["rolled_back"])
        # Reopen: poisoned hash must be gone, seed must survive.
        db2 = HashDB(Path(self.tmp.name) / "hashes.db")
        self.assertIsNone(db2.lookup("c" * 64))
        self.assertIsNotNone(db2.lookup("a" * 64))
        db2.close()
        db.close()

    def test_missing_auth_key_skips_not_fails(self):
        db = self.make_db()
        def no_key(db):
            raise ValueError("ABUSECH_AUTH_KEY not set")
        out = updates.update_signatures(
            db=db, feed_names=("fake",), feed_fns={"fake": no_key},
            run_freshclam=True,
            freshclam_fn=lambda: {"ok": False, "error": "freshclam not found"})
        self.assertTrue(out["ok"])
        self.assertIn("skipped", out["feeds"]["fake"])
        db.close()


class TestCanary(TempData):
    def test_plant_check_tamper_remove(self):
        folder = Path(self.tmp.name) / "Docs"
        out = canary.plant([folder])
        self.assertEqual(out["total"], len(canary.CANARY_NAMES))
        self.assertTrue(canary.check()["ok"])
        victim = folder / canary.CANARY_NAMES[0]
        if sys.platform == "win32":  # hidden files deny truncate-open on Windows
            subprocess.run(["attrib.exe", "-H", str(victim)], capture_output=True)
        victim.write_bytes(b"encrypted by ransomware")
        result = canary.check()
        self.assertFalse(result["ok"])
        self.assertEqual(result["tampered"][0]["kind"], "modified")
        (folder / canary.CANARY_NAMES[1]).unlink()
        kinds = {t["kind"] for t in canary.check()["tampered"]}
        self.assertIn("deleted-or-renamed", kinds)
        canary.remove()
        self.assertEqual(canary.check()["total"], 0)

    def test_plant_idempotent(self):
        folder = Path(self.tmp.name) / "Docs"
        canary.plant([folder])
        again = canary.plant([folder])
        self.assertEqual(again["planted"], [])
        self.assertTrue(canary.check()["ok"])


class TestDownloads(TempData):
    def watcher(self, folder):
        return downloads.DownloadWatcher(
            folder, {}, Quarantine(Path(self.tmp.name) / "q"),
            settle_seconds=3, on_event=lambda m: None)

    def test_partial_suffixes(self):
        self.assertTrue(downloads.is_partial("setup.exe.crdownload"))
        self.assertTrue(downloads.is_partial("movie.mkv.part"))
        self.assertFalse(downloads.is_partial("setup.exe"))

    def test_debounce_then_quarantine_eicar(self):
        folder = Path(self.tmp.name) / "Downloads"; folder.mkdir()
        w = self.watcher(folder)
        w.poll_once(now=100)  # baseline (empty)
        evil = folder / "evil.com"; evil.write_bytes(EICAR)
        self.assertEqual(w.poll_once(now=101), [])   # first sighting, settling
        self.assertEqual(w.poll_once(now=102), [])   # not settled yet
        fired = w.poll_once(now=105)                 # stable >= 3s
        self.assertEqual(len(fired), 1)
        self.assertEqual(fired[0]["status"], "malicious")
        self.assertFalse(evil.exists())              # quarantined
        self.assertEqual(w.poll_once(now=110), [])   # no rescan

    def test_partial_file_blocks_scan_until_finished(self):
        folder = Path(self.tmp.name) / "Downloads"; folder.mkdir()
        w = self.watcher(folder)
        w.poll_once(now=100)
        target = folder / "setup.exe"; target.write_bytes(b"MZ" + b"\0" * 10)
        partial = folder / "setup.exe.crdownload"; partial.write_bytes(b"x")
        w.poll_once(now=101)
        self.assertEqual(w.poll_once(now=110), [])   # partial sibling: wait
        partial.unlink()
        w.poll_once(now=111)                          # first clean sighting
        fired = w.poll_once(now=115)
        self.assertEqual(len(fired), 1)

    def test_existing_files_baselined_not_scanned(self):
        folder = Path(self.tmp.name) / "Downloads"; folder.mkdir()
        (folder / "old.com").write_bytes(EICAR)
        w = self.watcher(folder)
        self.assertEqual(w.poll_once(now=100), [])
        self.assertEqual(w.poll_once(now=200), [])
        self.assertTrue((folder / "old.com").exists())


if __name__ == "__main__":
    unittest.main()
