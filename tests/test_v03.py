import os, stat, sys, tempfile, unittest, zipfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from wesp_av import engines
from wesp_av.scanner import scan_path

def fake_exe(dirpath: Path, name: str, script: str) -> Path:
    p = dirpath / name
    p.write_text("#!/bin/sh\n" + script)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return p

class TestParsers(unittest.TestCase):
    def test_clamscan_parse_windows_path(self):
        out = r"C:\Users\v\Downloads\evil.exe: Win.Trojan.Agent-123 FOUND" + "\n" \
              r"C:\clean.txt: OK"
        hits = engines.parse_clamscan_output(out)
        self.assertEqual(hits[r"C:\Users\v\Downloads\evil.exe"], "Win.Trojan.Agent-123")

    def test_yara_parse_and_severity(self):
        hits = engines.parse_yara_output("MAL_Rule /tmp/a.exe\nSuspicious_X /tmp/b.ps1\nnoise line here")
        self.assertEqual(hits["/tmp/a.exe"], ["MAL_Rule"])
        self.assertEqual(engines.yara_severity(["MAL_Rule"]), "malicious")
        self.assertEqual(engines.yara_severity(["EICAR_Test_File"]), "malicious")
        self.assertEqual(engines.yara_severity(["Suspicious_X"]), "suspicious")

class TestFakeEngines(unittest.TestCase):
    def test_batch_scan_with_fake_clamav_and_yara(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            if sys.platform == "win32":
                # fake engines: Python scripts behind .bat wrappers
                # (batch argument parsing splits on '=', so no pure-batch fake)
                (d / "fake_clam.py").write_text(
                    "import sys\n"
                    "lst = [a.split('=', 1)[1] for a in sys.argv if a.startswith('--file-list=')][0]\n"
                    "for f in open(lst, encoding='utf-8').read().splitlines():\n"
                    "    if 'evil' in f: print(f + ': Fake.Trojan FOUND')\n"
                    "sys.exit(1)\n")
                (d / "fake_yara.py").write_text(
                    "import sys\n"
                    "for f in sys.argv[1:]:\n"
                    "    if 'yara-hit' in f: print('Suspicious_Fake ' + f)\n")
                (d / "clamscan.bat").write_text(
                    '@echo off\r\npython "%~dp0fake_clam.py" %*\r\n')
                (d / "yara.bat").write_text(
                    '@echo off\r\npython "%~dp0fake_yara.py" %*\r\n')
                clam, yara = d / "clamscan.bat", d / "yara.bat"
            else:
                # fake clamscan: flags any file-list entry containing 'evil'
                fake_exe(d, "clamscan", """
for a in "$@"; do case "$a" in --file-list=*) list="${a#--file-list=}";; esac; done
while IFS= read -r f; do case "$f" in *evil*) echo "$f: Fake.Trojan FOUND";; esac; done < "$list"
exit 1
""")
                # fake yara: flags files containing 'yara-hit'
                fake_exe(d, "yara", """
shift
for f in "$@"; do case "$f" in *yara-hit*) echo "Suspicious_Fake $f";; esac; done
exit 0
""")
                clam, yara = d / "clamscan", d / "yara"
            env = {"SHIELDCLEAN_CLAMSCAN": str(clam),
                   "SHIELDCLEAN_YARA": str(yara),
                   "SHIELDCLEAN_DATA": str(d / "data")}
            old = {k: os.environ.get(k) for k in env}
            os.environ.update(env)
            try:
                scan_dir = d / "scan"; scan_dir.mkdir()
                (scan_dir / "evil.exe").write_bytes(b"MZ fake")
                (scan_dir / "yara-hit.ps1").write_text("powershell -enc x")
                (scan_dir / "clean.txt").write_text("hello")
                verdicts = {Path(v.path).name: v for v in scan_path(scan_dir, {})}
                self.assertEqual(verdicts["evil.exe"].status, "malicious")
                self.assertEqual(verdicts["evil.exe"].source, "clamav")
                self.assertEqual(verdicts["yara-hit.ps1"].status, "suspicious")
                self.assertEqual(verdicts["yara-hit.ps1"].source, "yara")
                self.assertEqual(verdicts["clean.txt"].status, "clean")
            finally:
                for k, v in old.items():
                    if v is None: os.environ.pop(k, None)
                    else: os.environ[k] = v

    def test_yara_import_rejects_invalid_and_traversal(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            os.environ["SHIELDCLEAN_DATA"] = str(d / "data")
            try:
                good = d / "good.yar"
                good.write_text('rule Test_Rule { strings: $a = "x" condition: $a }')
                bad = d / "bad.yar"; bad.write_text("not a rule at all")
                zpath = d / "pack.zip"
                with zipfile.ZipFile(zpath, "w") as z:
                    z.write(good, "good.yar"); z.write(bad, "bad.yar")
                    z.writestr("../escape.yar", 'rule Escape { condition: true }')
                out = engines.import_yara_rules(zpath)
                self.assertIn("good.yar", out["imported"])
                self.assertTrue(any(r["file"] == "bad.yar" for r in out["rejected"]))
                self.assertFalse((d / "escape.yar").exists())
                self.assertFalse((d / "data" / "escape.yar").exists())
            finally:
                os.environ.pop("SHIELDCLEAN_DATA", None)

    def test_status_without_engines_is_honest(self):
        st = engines.status()
        self.assertIn("clamav", st); self.assertIn("yara", st)
        self.assertTrue(any("shieldclean_builtin" in p
                            for p in st["yara"]["rule_files"]))

if __name__ == "__main__":
    unittest.main()
