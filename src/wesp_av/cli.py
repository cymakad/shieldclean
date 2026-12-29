from __future__ import annotations
import argparse, json, os, sys
from pathlib import Path
from . import __version__
from .scanner import Allowlist, load_hash_db, scan_path
from .quarantine import Quarantine
from . import canary, cleanup, downloads, engines, feeds, registry_audit, firewall, monitor, updates
from .hashdb import HashDB
from .service import MonitorService, combined_db, run_task_scheduler, service_status
from .doctor import doctor

from .config import RESOURCES
DEFAULT_DB = RESOURCES / "rules" / "known_bad_sha256.txt"

def _db(args):
    db = combined_db()
    for extra in (args.db or []):
        db.add_many(load_hash_db([extra]).items(), "cli-extra")
    return db

def _print(obj):
    print(json.dumps(obj, indent=2, ensure_ascii=False, default=str))

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="shieldclean",
        description="ShieldClean (coded by Muse). Dry-run by default; --execute to act.")
    ap.add_argument("--version", action="version",
                    version=f"ShieldClean {__version__} (coded by Muse)")
    ap.add_argument("--db", action="append", help="extra sha256 list (txt/csv/json)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("doctor", help="environment + WESP presence check")
    p = sub.add_parser("scan", help="scan file/folder")
    p.add_argument("path"); p.add_argument("--quarantine", action="store_true",
                   help="quarantine malicious hits (suspicious are only reported)")
    p.add_argument("--no-clamav", action="store_true"); p.add_argument("--no-yara", action="store_true"); p.add_argument("--all", action="store_true",
                   help="show clean files too")
    p.add_argument("--allowlist", default="",
                   help="allowlist.json path (default: data/allowlist.json)")
    p.add_argument("--force-quarantine", action="store_true",
                   help="also quarantine protected system paths (dangerous)")
    p = sub.add_parser("allowlist",
                       help="user allowlist: add/remove/list hashes or file paths")
    p.add_argument("action", choices=["add", "remove", "list"])
    p.add_argument("value", nargs="?", help="md5/sha1/sha256 hash or file path")
    p.add_argument("--file", default="", help="allowlist.json path")
    p = sub.add_parser("quarantine", help="list / restore / delete")
    p.add_argument("action", choices=["list", "restore", "restore-allow", "delete"])
    p.add_argument("id", nargs="?")
    p.add_argument("--allow", action="store_true",
                   help="with restore: also allowlist the file (hash + path) "
                        "so it is never quarantined again")
    p = sub.add_parser("cleanup", help="disk cleanup preview / run selected categories")
    p.add_argument("--run", action="store_true"); p.add_argument("--execute", action="store_true")
    p.add_argument("--categories", default="user-temp,windows-temp,thumbnails,wer,crash-dumps")
    p.add_argument("--temp-days", type=float, default=7)
    p = sub.add_parser("docker", help="docker report / prune level")
    p.add_argument("action", choices=["report", "prune"])
    p.add_argument("--level", choices=["safe", "medium", "volumes"], default="safe")
    p.add_argument("--execute", action="store_true")
    p.add_argument("--yes-volumes", action="store_true",
                   help="required extra confirm for --level volumes (can delete databases)")
    p = sub.add_parser("wsl", help="WSL/VHDX report + compact script")
    p.add_argument("action", choices=["report", "compact-script"]); p.add_argument("vhdx", nargs="?")
    p = sub.add_parser("registry", help="orphan registry audit (report; fix selected index)")
    p.add_argument("action", choices=["audit", "fix"]); p.add_argument("--index", type=int)
    p.add_argument("--execute", action="store_true")
    p.add_argument("--backup-dir", default=str(Path.home() / "ShieldClean-backups"))
    p = sub.add_parser("firewall", help="Windows Firewall status / block program / enable")
    p.add_argument("action", choices=["status", "block", "enable", "remove-ours"])
    p.add_argument("program", nargs="?"); p.add_argument("--execute", action="store_true")
    p = sub.add_parser("monitor", help="watch folders + check running processes")
    p.add_argument("--folders", default="",
                   help="comma-separated; default Downloads,Desktop,Temp")
    p.add_argument("--kill-known-bad", action="store_true")
    p.add_argument("--once", action="store_true")
    p = sub.add_parser("feeds", help="hash DB: import file / update abuse.ch / stats")
    p.add_argument("action", choices=["import", "update", "stats", "import-url"])
    p.add_argument("file", nargs="?", help="file path, feed name (malwarebazaar|urlhaus), or URL")
    p.add_argument("--name", default="")
    p = sub.add_parser("engines", help="ClamAV/YARA status, signature update, EICAR test")
    p.add_argument("action", choices=["status", "update", "test"])
    p = sub.add_parser("yara", help="YARA rules: list / import file, folder or zip")
    p.add_argument("action", choices=["list", "import"]); p.add_argument("file", nargs="?")
    p = sub.add_parser("update", help="signature auto-update / app update check (never auto-installs)")
    p.add_argument("action", choices=["status", "signatures", "check", "download",
                                       "install-task", "uninstall-task", "task-status"])
    p.add_argument("--execute", action="store_true")
    p.add_argument("--no-freshclam", action="store_true")
    p = sub.add_parser("canary", help="ransomware canary: plant / check / status / remove")
    p.add_argument("action", choices=["plant", "check", "status", "remove"])
    p.add_argument("--folders", default="", help="comma-separated; default Documents,Desktop")
    p = sub.add_parser("downloads", help="scan-on-download watcher")
    p.add_argument("action", choices=["watch", "status"])
    p.add_argument("--folder", default="")
    p.add_argument("--once", action="store_true")
    p = sub.add_parser("gui", help="open the GUI")
    p = sub.add_parser("service", help="monitor service daemon / logon task")
    p.add_argument("action", choices=["run", "status", "install-task", "uninstall-task", "task-status"])
    p.add_argument("--execute", action="store_true")

    args = ap.parse_args(argv)

    if args.cmd == "doctor":
        _print(doctor()); return 0
    if args.cmd == "allowlist":
        allow = Allowlist.load(args.file or None)
        if args.action == "list":
            _print(allow.to_dict()); return 0
        if not args.value:
            print("give a hash or file path"); return 2
        if args.action == "add":
            kind = allow.add(args.value)
            print(f"allowlisted {kind}: {args.value}  ({allow.path})")
            return 0
        removed = allow.remove(args.value)
        print("removed:" if removed else "not in allowlist:", args.value)
        return 0 if removed else 1
    if args.cmd == "scan":
        db = _db(args); q = Quarantine() if args.quarantine else None
        allow = Allowlist.load(args.allowlist or None)
        hits = 0
        for v in scan_path(args.path, db, use_clamav=not args.no_clamav,
                           use_yara=not args.no_yara, allowlist=allow):
            if v.status != "clean" or args.all:
                print(f"[{v.status.upper()}] {v.path} {v.name} {v.source} "
                      f"score={v.score} {'; '.join(v.reasons)} sha256={v.sha256}")
            if v.status == "malicious":
                hits += 1
                if q:
                    try:
                        rec = q.add(v.path, v.to_dict(),
                                    force=args.force_quarantine)
                        print(f"  -> quarantined as {rec['id']}")
                    except PermissionError as e:
                        # protected system path: report, never auto-move
                        print(f"  -> NOT quarantined: {e}")
        print(f"done: {hits} malicious")
        db.close()  # Windows: open sqlite handle locks hashes.db
        return 1 if hits else 0
    if args.cmd == "quarantine":
        q = Quarantine()
        if args.action == "list": _print(q.list())
        elif args.action in ("restore", "restore-allow"):
            rec = next((r for r in q.list() if r["id"] == args.id), None)
            restored = q.restore(args.id)
            print("restored:", restored)
            if args.allow or args.action == "restore-allow":
                # Restore-and-allow: vouch for this exact file so the
                # same false positive never quarantines it again.
                allow = Allowlist.load()
                if rec and rec.get("sha256"):
                    allow.add(rec["sha256"])
                allow.add(restored)
                print(f"allowlisted hash + path in {allow.path}")
        else: q.delete(args.id); print("deleted:", args.id)
        return 0
    if args.cmd == "cleanup":
        if not args.run:
            total = 0
            for c in cleanup.plan(args.temp_days):
                total += c.bytes
                print(f"{c.id:16s} [{c.level:7s}] {cleanup.human(c.bytes):>10s} "
                      f"{c.files} files  {c.label} {c.note}")
            print(f"{'TOTAL':16s} {'':9s} {cleanup.human(total):>10s}")
            print("preview only. Run selected: cleanup --run --categories a,b --execute")
            return 0
        selected = {s.strip() for s in args.categories.split(",") if s.strip()}
        _print(cleanup.run(selected, args.temp_days, execute=args.execute))
        if not args.execute: print("dry-run: nothing deleted (add --execute)")
        return 0
    if args.cmd == "docker":
        if args.action == "report":
            print(cleanup.docker_report()); return 0
        if args.level == "volumes" and args.execute and not args.yes_volumes:
            print("refusing: volume prune can delete databases. "
                  "Re-run with --yes-volumes if you really mean it."); return 2
        _print(cleanup.docker_prune(args.level, execute=args.execute))
        if not args.execute: print("dry-run: nothing pruned (add --execute)")
        return 0
    if args.cmd == "wsl":
        if args.action == "report":
            rep = cleanup.wsl_report(); print(rep["distros"])
            for v in rep["vhdx"]: print(f"{cleanup.human(v['bytes']):>10s}  {v['path']}")
            return 0
        target = args.vhdx or (cleanup.find_vhdx() or [{}])[0].get("path")
        if not target: print("no .vhdx found"); return 2
        print(cleanup.vhdx_compact_script(target)); return 0
    if args.cmd == "registry":
        findings = registry_audit.audit()
        if findings and "error" in findings[0]:
            print(findings[0]["error"]); return 2
        if args.action == "audit":
            for i, f in enumerate(findings):
                print(f"[{i}] {f.get('kind')} fixable={f.get('fixable')} {f.get('key')} "
                      f":: {f.get('value_name')} -> missing {f.get('missing')}")
            if not findings: print("no orphan entries found")
            return 0
        if args.index is None or not (0 <= args.index < len(findings)):
            print("give --index from the audit list"); return 2
        _print(registry_audit.fix(findings[args.index], args.backup_dir, execute=args.execute))
        if not args.execute: print("dry-run: nothing changed (add --execute)")
        return 0
    if args.cmd == "firewall":
        if args.action == "status": _print(firewall.status())
        elif args.action == "enable": _print(firewall.enable_profiles(args.execute))
        elif args.action == "remove-ours": _print(firewall.remove_our_rules(args.execute))
        else:
            if not args.program: print("give program path"); return 2
            _print(firewall.block_program(args.program, execute=args.execute))
        return 0
    if args.cmd == "monitor":
        db = _db(args); q = Quarantine()
        monitor.check_processes(db, kill=args.kill_known_bad)
        if args.folders:
            folders = [s.strip() for s in args.folders.split(",") if s.strip()]
        else:
            home = Path.home()
            folders = [str(home / "Downloads"), str(home / "Desktop"),
                       os.environ.get("TEMP", str(home / "AppData/Local/Temp"))]
        print("watching:", folders, "(Ctrl+C to stop)")
        try:
            monitor.watch_folders(folders, db, q, once=args.once)
        except KeyboardInterrupt:
            print("stopped")
        return 0
    if args.cmd == "engines":
        if args.action == "status":
            _print(engines.status()); return 0
        if args.action == "update":
            result = engines.freshclam_update(); _print(result)
            return 0 if result.get("ok") else 2
        # test: EICAR through every available engine
        import tempfile
        from .scanner import EICAR, scan_file
        with tempfile.TemporaryDirectory() as d:
            probe = Path(d) / "eicar.com"; probe.write_bytes(EICAR)
            _print({"clamav": engines.clamav_scan_paths([probe]),
                    "yara": engines.yara_scan_paths([probe]),
                    "verdict": scan_file(probe, {}).to_dict()})
        return 0
    if args.cmd == "yara":
        if args.action == "list":
            _print({"rules": [str(p) for p in engines.yara_rule_files()],
                    "tools": engines.yara_tools()}); return 0
        if not args.file: print("give a .yar file, folder, or .zip"); return 2
        _print(engines.import_yara_rules(args.file)); return 0
    if args.cmd == "update":
        if args.action == "status":
            _print(updates.status()); return 0
        if args.action == "signatures":
            result = updates.update_signatures(run_freshclam=not args.no_freshclam,
                                               on_event=print)
            _print(result); return 0 if result["ok"] else 2
        if args.action == "check":
            info = updates.check_app_update(); _print(info)
            if info["update_available"]:
                print(f"Update available: {info['latest']} (you have {info['current']}). "
                      "Run 'update download', then run the installer yourself.")
            return 0
        if args.action == "download":
            info = updates.check_app_update()
            if not info["update_available"]:
                print(f"already up to date ({info['current']})"); return 0
            _print(updates.download_installer(info)); return 0
        mapping = {"install-task": "install", "uninstall-task": "uninstall",
                   "task-status": "status"}
        _print(updates.run_update_task(mapping[args.action], execute=args.execute))
        if not args.execute and args.action != "task-status":
            print("dry-run: add --execute to apply")
        return 0
    if args.cmd == "canary":
        folders = [s.strip() for s in args.folders.split(",") if s.strip()] or None
        if args.action == "plant":
            _print(canary.plant(folders)); return 0
        if args.action == "remove":
            _print(canary.remove()); return 0
        if args.action == "status":
            _print(canary.status()); return 0
        result = canary.check(); _print(result)
        if not result["ok"]:
            canary.respond(result["tampered"], hash_db=_db(args),
                           quarantine=Quarantine(), on_event=print)
            return 1
        return 0
    if args.cmd == "downloads":
        if args.action == "status":
            _print(downloads.status()); return 0
        from .config import load_config
        cfg = load_config()
        folder = args.folder or downloads.default_folder(cfg)
        watcher = downloads.DownloadWatcher(
            folder, _db(args), Quarantine(),
            settle_seconds=float(cfg.get("download_settle_seconds", 3)),
            quarantine_malicious=bool(cfg.get("quarantine_malicious", True)))
        print("watching downloads:", folder, "(Ctrl+C to stop)")
        try:
            watcher.run(once=args.once)
        except KeyboardInterrupt:
            print("stopped")
        return 0
    if args.cmd == "gui":
        from .gui import main as gui_main
        gui_main(); return 0
    if args.cmd == "service":
        if args.action == "run":
            svc = MonitorService()
            try: svc.run_forever()
            except KeyboardInterrupt: svc.stop()
            return 0
        if args.action == "status":
            _print(service_status()); return 0
        mapping = {"install-task": "install", "uninstall-task": "uninstall",
                   "task-status": "status"}
        _print(run_task_scheduler(mapping[args.action], execute=args.execute))
        if not args.execute and args.action != "task-status":
            print("dry-run: add --execute to apply")
        return 0
    if args.cmd == "feeds":
        db = HashDB()
        try:
            if args.action == "stats":
                _print(db.stats())
            elif args.action == "import":
                if not args.file: print("give a hash-list file"); return 2
                _print(feeds.import_file(db, args.file, source=args.name))
            elif args.action == "import-url":
                if not args.file: print("give an https feed URL"); return 2
                _print(feeds.update_url(db, args.file, source=args.name or "url"))
            elif args.action == "update":
                name = (args.file or "malwarebazaar").lower()
                if name == "malwarebazaar": _print(feeds.update_malwarebazaar(db))
                elif name == "urlhaus": _print(feeds.update_urlhaus(db))
                elif name == "all":
                    _print(feeds.update_malwarebazaar(db)); _print(feeds.update_urlhaus(db))
                else:
                    print("feed must be malwarebazaar, urlhaus, or all"); return 2
        except ValueError as e:
            print(str(e)); return 2
        finally:
            db.close()
        return 0
    return 0

if __name__ == "__main__":
    sys.exit(main())
