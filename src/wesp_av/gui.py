from __future__ import annotations
import json, os, queue, threading
from pathlib import Path

# Tkinter GUI (stdlib, no extra install on Windows). All long work runs in
# worker threads; results come back through a queue polled with after().
# Destructive actions always confirm, and default to preview/dry-run.

def main():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    from . import __version__
    from . import canary, cleanup, downloads, engines, feeds, firewall, registry_audit, updates
    from .config import load_config, save_config
    from .doctor import doctor
    from .hashdb import HashDB
    from .quarantine import Quarantine
    from .scanner import scan_path
    from .service import MonitorService, combined_db, run_task_scheduler, service_status

    cfg = load_config()
    root = tk.Tk()
    root.title(f"ShieldClean v{__version__} — antivirus + cleanup (Defender stays on)")
    root.geometry("980x680")
    q: queue.Queue = queue.Queue()
    monitor_svc = MonitorService(cfg, on_event=lambda m: q.put(("log", m)))

    def log(msg):
        log_box.insert("end", str(msg) + "\n"); log_box.see("end")
    def run_async(label, fn):
        log(f"--- {label} ---")
        def work():
            try: q.put(("log", fn()))
            except Exception as e: q.put(("log", f"ERROR: {e}"))
        threading.Thread(target=work, daemon=True).start()

    nb = ttk.Notebook(root); nb.pack(fill="both", expand=True)
    tabs = {}
    for name in ("Dashboard", "Scan", "Quarantine", "Cleanup", "Docker/WSL",
                 "Registry", "Firewall", "Feeds", "Engines", "Monitor", "Protection"):
        frame = ttk.Frame(nb); nb.add(frame, text=name); tabs[name] = frame
    log_box = tk.Text(root, height=10, wrap="word")
    log_box.pack(fill="x")

    # Dashboard
    dash = tabs["Dashboard"]
    dash_text = tk.Text(dash, wrap="word"); dash_text.pack(fill="both", expand=True)
    def refresh_dash():
        def fn():
            db = combined_db(); stats = db.stats(); db.close()
            info = doctor()
            return ("DASHBOARD", info, stats, service_status())
        def work():
            try:
                _t, info, stats, svc = fn()
                text = (f"ShieldClean v{__version__} (Track A), coded by Muse. "
                        "Windows Defender real-time "
                        "protection must stay ON — this app is a second layer, "
                        "not a Defender replacement.\n\n"
                        f"Known-bad hashes in DB: {stats['total']}  {stats['by_source']}\n"
                        f"Monitor service: {svc}\n\n"
                        + json.dumps(info, indent=2))
                q.put(("dash", text))
            except Exception as e: q.put(("log", f"ERROR: {e}"))
        threading.Thread(target=work, daemon=True).start()
    ttk.Button(dash, text="Refresh", command=refresh_dash).pack(anchor="w")

    # Scan
    scan_tab = tabs["Scan"]
    scan_path_var = tk.StringVar(value=str(Path.home() / "Downloads"))
    quarantine_var = tk.BooleanVar(value=True)
    ttk.Entry(scan_tab, textvariable=scan_path_var, width=80).pack(anchor="w", pady=4)
    ttk.Button(scan_tab, text="Browse folder…",
               command=lambda: scan_path_var.set(filedialog.askdirectory() or scan_path_var.get())).pack(anchor="w")
    ttk.Checkbutton(scan_tab, text="Quarantine malicious hits",
                    variable=quarantine_var).pack(anchor="w")
    clamav_var = tk.BooleanVar(value=True); yara_var = tk.BooleanVar(value=True)
    ttk.Checkbutton(scan_tab, text="ClamAV engine (if installed)",
                    variable=clamav_var).pack(anchor="w")
    ttk.Checkbutton(scan_tab, text="YARA rules",
                    variable=yara_var).pack(anchor="w")
    def do_scan():
        target = scan_path_var.get()
        def fn():
            db = combined_db(); quar = Quarantine(); lines = []
            for v in scan_path(target, db, use_clamav=clamav_var.get(), use_yara=yara_var.get()):
                if v.status != "clean":
                    lines.append(f"[{v.status.upper()}] {v.path} {v.name} "
                                 f"score={v.score} {'; '.join(v.reasons)}")
                    if v.status == "malicious" and quarantine_var.get():
                        rec = quar.add(v.path, v.to_dict())
                        lines.append(f"  -> quarantined as {rec['id']}")
            db.close()
            return "\n".join(lines) or "scan done: no malicious/suspicious files"
        run_async(f"scan {target}", fn)
    ttk.Button(scan_tab, text="Scan now", command=do_scan).pack(anchor="w", pady=6)

    # Quarantine
    quar_tab = tabs["Quarantine"]
    quar_list = tk.Listbox(quar_tab, width=120); quar_list.pack(fill="both", expand=True)
    quar_records = []
    def refresh_quar():
        quar_records.clear(); quar_list.delete(0, "end")
        for rec in Quarantine().list():
            quar_records.append(rec)
            quar_list.insert("end", f"{rec['id']}  {rec['name']}  {rec['original_path']}")
    def quar_action(action):
        sel = quar_list.curselection()
        if not sel: messagebox.showinfo("Quarantine", "Select an item first"); return
        rec = quar_records[sel[0]]
        if action == "delete" and not messagebox.askyesno(
                "Delete quarantined file", f"Permanently delete {rec['original_path']}?"):
            return
        try:
            quar = Quarantine()
            if action == "restore": log(f"restored: {quar.restore(rec['id'])}")
            else: quar.delete(rec["id"]); log(f"deleted quarantine {rec['id']}")
        except Exception as e: messagebox.showerror("Quarantine", str(e))
        refresh_quar()
    for label, act in (("Refresh", None), ("Restore selected", "restore"),
                       ("Delete selected", "delete")):
        ttk.Button(quar_tab, text=label,
                   command=(refresh_quar if act is None else lambda a=act: quar_action(a))).pack(anchor="w")

    # Cleanup
    clean_tab = tabs["Cleanup"]
    clean_vars = {}
    clean_frame = ttk.Frame(clean_tab); clean_frame.pack(anchor="w")
    def refresh_cleanup():
        for w in clean_frame.winfo_children(): w.destroy()
        clean_vars.clear()
        def fn():
            cats = cleanup.plan(float(cfg.get("temp_days", 7)))
            q.put(("cleanup", cats)); return "cleanup preview ready"
        run_async("cleanup preview", fn)
    def apply_cleanup(cats):
        for c in cats:
            var = tk.BooleanVar(value=(c.level == "safe"))
            clean_vars[c.id] = var
            ttk.Checkbutton(clean_frame, variable=var,
                            text=f"{c.label} [{c.level}] — {cleanup.human(c.bytes)}, {c.files} files {c.note}"
                            ).pack(anchor="w")
    def do_cleanup():
        selected = {k for k, v in clean_vars.items() if v.get()}
        if not selected: messagebox.showinfo("Cleanup", "Nothing selected"); return
        if not messagebox.askyesno("Cleanup",
                f"Delete selected categories?\n{sorted(selected)}\n"
                "In-use files are skipped. This cannot be undone."):
            return
        run_async("cleanup run", lambda: json.dumps(
            cleanup.run(selected, float(cfg.get("temp_days", 7)), execute=True), indent=2))
    ttk.Button(clean_tab, text="Preview sizes", command=refresh_cleanup).pack(anchor="w")
    ttk.Button(clean_tab, text="Delete selected…", command=do_cleanup).pack(anchor="w")

    # Docker / WSL
    dock = tabs["Docker/WSL"]
    ttk.Button(dock, text="Docker report (docker system df)",
               command=lambda: run_async("docker report", cleanup.docker_report)).pack(anchor="w")
    for level in ("safe", "medium", "volumes"):
        def prune(level=level):
            warn = ("VOLUME prune can delete databases of stopped projects. Continue?"
                    if level == "volumes" else f"Docker prune level={level}. Continue?")
            if not messagebox.askyesno("Docker prune", warn): return
            run_async(f"docker prune {level}",
                      lambda: json.dumps(cleanup.docker_prune(level, execute=True), indent=2))
        ttk.Button(dock, text=f"Docker prune: {level}…", command=prune).pack(anchor="w")
    ttk.Button(dock, text="WSL / VHDX report",
               command=lambda: run_async("wsl report", lambda: json.dumps(
                   cleanup.wsl_report(), indent=2, default=str))).pack(anchor="w")
    def compact_script():
        vhdx = cleanup.find_vhdx()
        if not vhdx: messagebox.showinfo("WSL", "No .vhdx found"); return
        log(cleanup.vhdx_compact_script(vhdx[0]["path"]))
    ttk.Button(dock, text="Show VHDX compact script (review, run manually)",
               command=compact_script).pack(anchor="w")

    # Registry
    reg = tabs["Registry"]
    reg_list = tk.Listbox(reg, width=120); reg_list.pack(fill="both", expand=True)
    reg_findings = []
    def refresh_reg():
        def fn():
            findings = registry_audit.audit()
            q.put(("registry", findings))
            return f"registry audit: {len(findings)} finding(s)"
        run_async("registry audit", fn)
    def apply_registry(findings):
        reg_findings.clear(); reg_list.delete(0, "end")
        for f in findings:
            reg_findings.append(f)
            reg_list.insert("end", f"{f.get('kind')} fixable={f.get('fixable')} "
                                   f"{f.get('key')} :: {f.get('value_name')} -> missing {f.get('missing')}")
    def fix_reg():
        sel = reg_list.curselection()
        if not sel: messagebox.showinfo("Registry", "Select a finding first"); return
        f = reg_findings[sel[0]]
        if not f.get("fixable"):
            messagebox.showinfo("Registry", "Report-only finding (not auto-fixable)"); return
        if not messagebox.askyesno("Registry fix",
                f"Back up key to .reg, then remove this orphan entry?\n{f['key']}\n{f['value_name']}"):
            return
        backup_dir = str(Path.home() / "ShieldClean-backups")
        run_async("registry fix", lambda: json.dumps(
            registry_audit.fix(f, backup_dir, execute=True), indent=2))
    ttk.Button(reg, text="Audit orphan entries", command=refresh_reg).pack(anchor="w")
    ttk.Button(reg, text="Fix selected (backup first)…", command=fix_reg).pack(anchor="w")

    # Firewall
    fw = tabs["Firewall"]
    ttk.Button(fw, text="Windows Firewall status",
               command=lambda: run_async("firewall status",
                   lambda: json.dumps(firewall.status(), indent=2))).pack(anchor="w")
    ttk.Button(fw, text="Enable all profiles (admin)…",
               command=lambda: messagebox.askyesno("Firewall", "Enable Domain/Private/Public profiles?")
                   and run_async("firewall enable",
                       lambda: json.dumps(firewall.enable_profiles(True), indent=2))).pack(anchor="w")
    ttk.Button(fw, text="Remove ShieldClean rules (admin)…",
               command=lambda: messagebox.askyesno("Firewall", "Remove all ShieldClean block rules?")
                   and run_async("firewall remove-ours",
                       lambda: json.dumps(firewall.remove_our_rules(True), indent=2))).pack(anchor="w")

    # Feeds
    feed_tab = tabs["Feeds"]
    ttk.Label(feed_tab, text="abuse.ch Auth-Key: set env ABUSECH_AUTH_KEY "
                             "(free at auth.abuse.ch). It is never stored by this app.").pack(anchor="w")
    key_var = tk.StringVar(value=os.environ.get("ABUSECH_AUTH_KEY", ""))
    ttk.Entry(feed_tab, textvariable=key_var, width=60, show="*").pack(anchor="w")
    ttk.Button(feed_tab, text="Update MalwareBazaar recent hashes",
               command=lambda: run_async("feed malwarebazaar",
                   lambda: json.dumps(feeds.update_malwarebazaar(HashDB(), key_var.get()), indent=2))).pack(anchor="w")
    ttk.Button(feed_tab, text="Update URLhaus recent payload hashes",
               command=lambda: run_async("feed urlhaus",
                   lambda: json.dumps(feeds.update_urlhaus(HashDB(), key_var.get()), indent=2))).pack(anchor="w")
    def import_feed_file():
        path = filedialog.askopenfilename(filetypes=[("Hash lists", "*.txt *.csv *.json"), ("All", "*.*")])
        if path:
            run_async("feed import", lambda: json.dumps(
                feeds.import_file(HashDB(), path), indent=2))
    ttk.Button(feed_tab, text="Import hash list file…", command=import_feed_file).pack(anchor="w")
    ttk.Button(feed_tab, text="Feed / DB stats",
               command=lambda: run_async("feed stats",
                   lambda: json.dumps(HashDB().stats(), indent=2))).pack(anchor="w")

    # Engines (ClamAV + YARA)
    eng = tabs["Engines"]
    ttk.Label(eng, text="ClamAV/YARA run as separate programs. Install with "
                        "install-engines.ps1, then update signatures.").pack(anchor="w")
    ttk.Button(eng, text="Engine status",
               command=lambda: run_async("engines status",
                   lambda: json.dumps(engines.status(), indent=2, default=str))).pack(anchor="w")
    ttk.Button(eng, text="Update ClamAV signatures (freshclam)…",
               command=lambda: messagebox.askyesno("ClamAV",
                   "Download/update signatures? First run can take a few minutes.")
                   and run_async("freshclam update",
                       lambda: json.dumps(engines.freshclam_update(), indent=2, default=str))).pack(anchor="w")
    def engine_test():
        def fn():
            import tempfile
            from .scanner import EICAR
            with tempfile.TemporaryDirectory() as d:
                probe = Path(d) / "eicar.com"; probe.write_bytes(EICAR)
                return json.dumps({"clamav": engines.clamav_scan_paths([probe]),
                                   "yara": engines.yara_scan_paths([probe])},
                                  indent=2, default=str)
        run_async("engines EICAR test", fn)
    ttk.Button(eng, text="EICAR engine test", command=engine_test).pack(anchor="w")
    ttk.Button(eng, text="List YARA rules",
               command=lambda: run_async("yara list",
                   lambda: "\n".join(str(p) for p in engines.yara_rule_files()) or "no rules")).pack(anchor="w")
    def import_yara():
        path = filedialog.askopenfilename(
            filetypes=[("YARA rules / zip", "*.yar *.yara *.zip"), ("All", "*.*")])
        if path:
            run_async("yara import", lambda: json.dumps(
                engines.import_yara_rules(path), indent=2, default=str))
    ttk.Button(eng, text="Import YARA rules (.yar / .zip)…",
               command=import_yara).pack(anchor="w")
    ttk.Label(eng, text="Imported rules are compile-checked (yarac) and rejected if "
                        "invalid. MAL_*/EICAR* rules auto-quarantine; other rules "
                        "only raise suspicious score.").pack(anchor="w")

    # Monitor
    mon = tabs["Monitor"]
    kill_var = tk.BooleanVar(value=bool(cfg.get("kill_known_bad_processes")))
    ttk.Checkbutton(mon, text="Kill known-bad running processes",
                    variable=kill_var).pack(anchor="w")
    def start_monitor():
        cfg["kill_known_bad_processes"] = kill_var.get(); save_config(cfg)
        monitor_svc.cfg = cfg
        log("monitor starting" if monitor_svc.start_thread() else "monitor already running")
    ttk.Button(mon, text="Start monitor (this window)", command=start_monitor).pack(anchor="w")
    ttk.Button(mon, text="Stop monitor",
               command=lambda: (monitor_svc.stop(), log("monitor stopped"))).pack(anchor="w")
    ttk.Button(mon, text="Install logon task (Task Scheduler)…",
               command=lambda: messagebox.askyesno("Monitor", "Create 'ShieldClean Monitor' logon task?")
                   and run_async("install task", lambda: json.dumps(
                       run_task_scheduler("install", execute=True), indent=2))).pack(anchor="w")
    ttk.Button(mon, text="Remove logon task…",
               command=lambda: messagebox.askyesno("Monitor", "Remove 'ShieldClean Monitor' task?")
                   and run_async("uninstall task", lambda: json.dumps(
                       run_task_scheduler("uninstall", execute=True), indent=2))).pack(anchor="w")
    ttk.Label(mon, text="Real Windows service (admin, pywin32): see README. "
                        "Task Scheduler route is recommended for personal use.").pack(anchor="w")

    # Protection: updates + canary + scan-on-download (v0.9)
    prot = tabs["Protection"]
    ttk.Label(prot, text=f"ShieldClean v{__version__} — coded by Muse. "
                         "App updates are never installed silently.").pack(anchor="w")
    ttk.Button(prot, text="Update status",
               command=lambda: run_async("update status",
                   lambda: json.dumps(updates.status(), indent=2, default=str))).pack(anchor="w")
    ttk.Button(prot, text="Update signatures now (feeds + freshclam, rollback on failure)…",
               command=lambda: messagebox.askyesno("Update signatures",
                   "Download signature updates now? A bad update rolls back automatically.")
                   and run_async("signature update",
                       lambda: json.dumps(updates.update_signatures(), indent=2, default=str))).pack(anchor="w")
    ttk.Button(prot, text="Check for app update (GitHub Releases)",
               command=lambda: run_async("app update check",
                   lambda: json.dumps(updates.check_app_update(), indent=2, default=str))).pack(anchor="w")
    ttk.Button(prot, text="Download app update installer (you run it yourself)…",
               command=lambda: messagebox.askyesno("App update",
                   "Download the new installer? It will NOT be run automatically.")
                   and run_async("app update download",
                       lambda: json.dumps(updates.download_installer(
                           updates.check_app_update()), indent=2, default=str))).pack(anchor="w")
    ttk.Button(prot, text="Canary status / integrity check",
               command=lambda: run_async("canary status",
                   lambda: json.dumps(canary.status(), indent=2, default=str))).pack(anchor="w")
    ttk.Button(prot, text="Plant canaries (Documents + Desktop)",
               command=lambda: run_async("canary plant",
                   lambda: json.dumps(canary.plant(), indent=2, default=str))).pack(anchor="w")
    ttk.Button(prot, text="Scan-on-download status",
               command=lambda: run_async("downloads status",
                   lambda: json.dumps(downloads.status(), indent=2, default=str))).pack(anchor="w")
    ttk.Label(prot, text="Canary kill is opt-in (config canary_kill) and only for "
                         "known-bad processes. Download watcher + canary + silent "
                         "signature updates run inside the monitor service.").pack(anchor="w")

    # queue consumer for tab updates
    def poll2():
        try:
            while True:
                kind, msg = q.get_nowait()
                if kind == "dash":
                    dash_text.delete("1.0", "end"); dash_text.insert("end", msg)
                elif kind == "cleanup": apply_cleanup(msg)
                elif kind == "registry": apply_registry(msg)
                else: log(msg)
        except queue.Empty: pass
        root.after(200, poll2)

    refresh_dash(); refresh_quar()
    root.after(200, poll2)
    root.mainloop()

if __name__ == "__main__":
    main()
