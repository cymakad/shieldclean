/* ShieldClean core (C++) — stable C ABI for the Rust GUI / any frontend.
 *
 * All scan functions return a heap-allocated UTF-8 JSON string that the
 * caller must release with sc_free(). JSON verdict shape matches the
 * Python prototype: {path, sha256, md5, sha1, size, status, name,
 * source, score, reasons[], protected, signals[]}.
 * False-positive guardrails: status may be "allowed" (user allowlist
 * match, never quarantined); protected=true marks system paths
 * (System32/SysWOW64/WinSxS, /usr/bin, /bin) that are reported but
 * never auto-quarantined; heuristics alone never reach "malicious"
 * and "suspicious" needs score>=50 from >=2 signal groups (or one
 * >=50 disguise signal).
 */
#ifndef SHIELDCLEAN_SHIELDCORE_H
#define SHIELDCLEAN_SHIELDCORE_H

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32) && defined(SC_BUILD_SHARED)
#define SC_API __declspec(dllexport)
#elif defined(_WIN32) && defined(SC_USE_SHARED)
#define SC_API __declspec(dllimport)
#else
#define SC_API
#endif

SC_API const char* sc_version(void);

/* Scan one file. hash_list_path: optional text hash list
 * ("<md5|sha1|sha256>  Name" per line, # comments), may be NULL. */
SC_API char* sc_scan_file_json(const char* path, const char* hash_list_path);

/* Scan a directory (recursive != 0 for subfolders) with a thread pool.
 * Returns a JSON array of verdicts for non-clean files plus a summary
 * object is NOT included; use sc_scan_dir_summary_json for counts. */
SC_API char* sc_scan_dir_json(const char* path, const char* hash_list_path,
                              int recursive, int include_clean);

/* Hashes only: {"path":..,"md5":..,"sha1":..,"sha256":..,"size":..} */
SC_API char* sc_hash_file_json(const char* path);

/* Extended scan: SQLite hash DB + ClamAV/YARA subprocess engines.
 * Any pointer argument may be NULL. yara_rules_dir: folder of .yar files. */
SC_API char* sc_scan_dir_ex_json(const char* path, const char* hash_list_path,
                                 const char* db_path, int recursive,
                                 int include_clean, int use_clamav, int use_yara,
                                 const char* yara_rules_dir);
/* Same, with an explicit allowlist.json ({"hashes":[...],"paths":[...]}).
 * NULL allowlist_path = $SHIELDCLEAN_ALLOWLIST, else
 * $SHIELDCLEAN_DATA/allowlist.json when present. */
SC_API char* sc_scan_dir_ex2_json(const char* path, const char* hash_list_path,
                                  const char* db_path, int recursive,
                                  int include_clean, int use_clamav, int use_yara,
                                  const char* yara_rules_dir,
                                  const char* allowlist_path);

/* User allowlist (same file format as the Python app). value is an
 * md5/sha1/sha256 hash or a file path. */
SC_API char* sc_allowlist_list_json(const char* allowlist_path);
SC_API char* sc_allowlist_add_json(const char* allowlist_path, const char* value);
SC_API char* sc_allowlist_remove_json(const char* allowlist_path, const char* value);

/* SQLite hash DB (same schema/file as the Python app's hashes.db). */
SC_API char* sc_db_stats_json(const char* db_path);
SC_API char* sc_db_import_list_json(const char* db_path, const char* list_path,
                                    const char* source);

/* Quarantine (same index.json format as the Python app). */
SC_API char* sc_quarantine_add_json(const char* quarantine_dir, const char* path,
                                    const char* name, const char* source,
                                    const char* sha256);
/* force != 0 also quarantines protected system paths. Allowlisted
 * files are refused either way. */
SC_API char* sc_quarantine_add_ex_json(const char* quarantine_dir, const char* path,
                                       const char* name, const char* source,
                                       const char* sha256, int force);
SC_API char* sc_quarantine_list_json(const char* quarantine_dir);
SC_API char* sc_quarantine_restore_json(const char* quarantine_dir, const char* id);
SC_API char* sc_quarantine_delete_json(const char* quarantine_dir, const char* id);

/* ClamAV/YARA discovery + versions. */
SC_API char* sc_engines_status_json(void);

/* Cleanup (dry-run unless execute != 0). categories_csv e.g.
 * "user-temp,windows-temp,thumbnails,wer,crash-dumps". */
SC_API char* sc_cleanup_plan_json(double temp_days);
SC_API char* sc_cleanup_run_json(const char* categories_csv, double temp_days,
                                 int execute);
SC_API char* sc_docker_report_json(void);
SC_API char* sc_docker_prune_json(const char* level, int execute);
SC_API char* sc_wsl_report_json(void);
SC_API char* sc_vhdx_compact_script(const char* vhdx_path);

/* Registry orphan audit (Windows; error JSON elsewhere) + fix with
 * .reg backup first. finding_json is one object from the audit array. */
SC_API char* sc_registry_audit_json(void);
SC_API char* sc_registry_check_json(const char* command);
SC_API char* sc_registry_fix_json(const char* finding_json,
                                  const char* backup_dir, int execute);

/* Windows Firewall only. Dry-run unless execute != 0 (admin required). */
SC_API char* sc_firewall_status_json(void);
SC_API char* sc_firewall_enable_json(int execute);
SC_API char* sc_firewall_block_json(const char* program, const char* sha256,
                                    int execute);
SC_API char* sc_firewall_remove_ours_json(int execute);

/* Monitor: poll folders (comma-separated), baseline first pass, scan
 * new/changed files, quarantine malicious (if quarantine_dir given).
 * Runs for duration_ms (<=0 = until killed), returns events JSON.
 * Also checks running processes against db_path when given. */
SC_API char* sc_monitor_run_json(const char* folders_csv, const char* db_path,
                                 const char* quarantine_dir, int interval_ms,
                                 int duration_ms, int kill_known_bad);
/* Streaming variant: cb fires per event as it happens (GUI live log).
 * Returns event count. */
typedef void (*sc_event_cb)(const char* event, void* user);
SC_API int sc_monitor_run_cb(const char* folders_csv, const char* db_path,
                             const char* quarantine_dir, int interval_ms,
                             int duration_ms, int kill_known_bad,
                             sc_event_cb cb, void* user);

SC_API void sc_free(char* p);

#ifdef __cplusplus
}
#endif
#endif
