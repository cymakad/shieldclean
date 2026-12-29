// shieldcore-cli: thin CLI over the C ABI (also the Rust GUI's transport).
//   shieldcore-cli version
//   shieldcore-cli scan <file|dir> [--hash-list f] [--db hashes.db]
//                    [--clamav] [--yara-rules dir] [--all] [--quarantine dir]
//                    [--allowlist allowlist.json] [--force-quarantine]
//   shieldcore-cli allowlist list|add|remove <allowlist.json> [hash|path]
//   shieldcore-cli hash <file>
//   shieldcore-cli db stats <hashes.db>
//   shieldcore-cli db import <hashes.db> <list.txt> [source]
//   shieldcore-cli quarantine list|restore|delete <dir> [id]
//   shieldcore-cli engines status
#include "shieldclean/shieldcore.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>

static int print_json(char* j, bool malicious_is_error = false) {
    std::printf("%s\n", j);
    bool malicious = std::string(j).find("\"malicious\"") != std::string::npos;
    sc_free(j);
    return (malicious_is_error && malicious) ? 1 : 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::printf("usage: shieldcore-cli version|scan|hash|db|quarantine|engines ...\n");
        return 2;
    }
    std::string cmd = argv[1];
    if (cmd == "version") { std::printf("%s\n", sc_version()); return 0; }
    if (cmd == "hash" && argc >= 3) return print_json(sc_hash_file_json(argv[2]));
    if (cmd == "engines") return print_json(sc_engines_status_json());
    if (cmd == "allowlist" && argc >= 4) {
        std::string action = argv[2];
        if (action == "list") return print_json(sc_allowlist_list_json(argv[3]));
        if (action == "add" && argc >= 5)
            return print_json(sc_allowlist_add_json(argv[3], argv[4]));
        if (action == "remove" && argc >= 5)
            return print_json(sc_allowlist_remove_json(argv[3], argv[4]));
    }
    if (cmd == "db" && argc >= 4) {
        std::string action = argv[2];
        if (action == "stats") return print_json(sc_db_stats_json(argv[3]));
        if (action == "import" && argc >= 5)
            return print_json(sc_db_import_list_json(
                argv[3], argv[4], argc >= 6 ? argv[5] : "core-import"));
    }
    if (cmd == "quarantine" && argc >= 4) {
        std::string action = argv[2];
        if (action == "list") return print_json(sc_quarantine_list_json(argv[3]));
        if (action == "restore" && argc >= 5)
            return print_json(sc_quarantine_restore_json(argv[3], argv[4]));
        if (action == "delete" && argc >= 5)
            return print_json(sc_quarantine_delete_json(argv[3], argv[4]));
    }
    if (cmd == "cleanup") {
        // cleanup plan | cleanup run <categories> [--execute] [--temp-days N]
        std::string action = argc >= 3 ? argv[2] : "plan";
        double temp_days = 7; bool execute = false;
        for (int i = 3; i < argc; ++i) {
            if (!std::strcmp(argv[i], "--execute")) execute = true;
            else if (!std::strcmp(argv[i], "--temp-days") && i + 1 < argc)
                temp_days = std::atof(argv[++i]);
        }
        if (action == "plan") return print_json(sc_cleanup_plan_json(temp_days));
        if (action == "run" && argc >= 4)
            return print_json(sc_cleanup_run_json(argv[3], temp_days, execute ? 1 : 0));
    }
    if (cmd == "docker" && argc >= 3) {
        std::string action = argv[2];
        bool execute = false;
        for (int i = 3; i < argc; ++i)
            if (!std::strcmp(argv[i], "--execute")) execute = true;
        if (action == "report") return print_json(sc_docker_report_json());
        if (action == "prune" && argc >= 4)
            return print_json(sc_docker_prune_json(argv[3], execute ? 1 : 0));
    }
    if (cmd == "wsl" && argc >= 3) {
        if (!std::strcmp(argv[2], "report")) return print_json(sc_wsl_report_json());
        if (!std::strcmp(argv[2], "compact-script") && argc >= 4) {
            char* j = sc_vhdx_compact_script(argv[3]);
            std::printf("%s", j); sc_free(j); return 0;
        }
    }
    if (cmd == "registry" && argc >= 3) {
        std::string action = argv[2];
        if (action == "audit") return print_json(sc_registry_audit_json());
        if (action == "check" && argc >= 4)
            return print_json(sc_registry_check_json(argv[3]));
        if (action == "fix" && argc >= 5) {
            bool execute = false;
            for (int i = 5; i < argc; ++i)
                if (!std::strcmp(argv[i], "--execute")) execute = true;
            return print_json(sc_registry_fix_json(argv[3], argv[4], execute ? 1 : 0));
        }
    }
    if (cmd == "firewall" && argc >= 3) {
        std::string action = argv[2];
        bool execute = false;
        for (int i = 3; i < argc; ++i)
            if (!std::strcmp(argv[i], "--execute")) execute = true;
        if (action == "status") return print_json(sc_firewall_status_json());
        if (action == "enable") return print_json(sc_firewall_enable_json(execute ? 1 : 0));
        if (action == "block" && argc >= 4)
            return print_json(sc_firewall_block_json(argv[3], "", execute ? 1 : 0));
        if (action == "remove-ours")
            return print_json(sc_firewall_remove_ours_json(execute ? 1 : 0));
    }
    if (cmd == "monitor") {
        const char* folders = nullptr; const char* db = nullptr;
        const char* quarantine = nullptr;
        int interval_ms = 5000, duration_ms = 0; bool kill = false, stream = false;
        for (int i = 2; i < argc; ++i) {
            auto next = [&](const char*& out) { if (i + 1 < argc) out = argv[++i]; };
            if (!std::strcmp(argv[i], "--folders")) next(folders);
            else if (!std::strcmp(argv[i], "--db")) next(db);
            else if (!std::strcmp(argv[i], "--quarantine")) next(quarantine);
            else if (!std::strcmp(argv[i], "--interval-ms") && i + 1 < argc)
                interval_ms = std::atoi(argv[++i]);
            else if (!std::strcmp(argv[i], "--seconds") && i + 1 < argc)
                duration_ms = std::atoi(argv[++i]) * 1000;
            else if (!std::strcmp(argv[i], "--kill-known-bad")) kill = true;
            else if (!std::strcmp(argv[i], "--stream")) stream = true;
        }
        if (stream) {
            sc_monitor_run_cb(folders, db, quarantine, interval_ms,
                              duration_ms, kill ? 1 : 0,
                              [](const char* event, void*) {
                                  std::printf("%s\n", event);
                                  std::fflush(stdout);
                              }, nullptr);
            return 0;
        }
        return print_json(sc_monitor_run_json(folders, db, quarantine,
                                              interval_ms, duration_ms,
                                              kill ? 1 : 0));
    }
    if (cmd == "scan" && argc >= 3) {
        const char* hash_list = nullptr;
        const char* db = nullptr;
        const char* yara_rules = nullptr;
        const char* quarantine_dir = nullptr;
        const char* allowlist = nullptr;
        bool all = false, clamav = false, force_quarantine = false;
        for (int i = 3; i < argc; ++i) {
            auto next = [&](const char*& out) { if (i + 1 < argc) out = argv[++i]; };
            if (!std::strcmp(argv[i], "--hash-list")) next(hash_list);
            else if (!std::strcmp(argv[i], "--db")) next(db);
            else if (!std::strcmp(argv[i], "--yara-rules")) next(yara_rules);
            else if (!std::strcmp(argv[i], "--quarantine")) next(quarantine_dir);
            else if (!std::strcmp(argv[i], "--allowlist")) next(allowlist);
            else if (!std::strcmp(argv[i], "--force-quarantine"))
                force_quarantine = true;
            else if (!std::strcmp(argv[i], "--all")) all = true;
            else if (!std::strcmp(argv[i], "--clamav")) clamav = true;
        }
        char* j = sc_scan_dir_ex2_json(argv[2], hash_list, db, 1, all ? 1 : 0,
                                       clamav ? 1 : 0, yara_rules ? 1 : 0,
                                       yara_rules, allowlist);
        std::string text = j;
        int rc = print_json(j, true);
        if (quarantine_dir) {
            // Quarantine every malicious path in the verdict array.
            // (Simple field extraction; verdict JSON shape is ours.)
            size_t pos = 0;
            while ((pos = text.find("\"path\":\"", pos)) != std::string::npos) {
                size_t begin = pos + 8, end = text.find('"', begin);
                std::string path = text.substr(begin, end - begin);
                size_t obj_end = text.find('}', end);
                std::string obj = text.substr(pos, obj_end - pos);
                if (obj.find("\"malicious\"") != std::string::npos) {
                    auto field = [&](const char* key) {
                        std::string needle = std::string("\"") + key + "\":\"";
                        size_t p = obj.find(needle);
                        if (p == std::string::npos) return std::string();
                        p += needle.size();
                        return obj.substr(p, obj.find('"', p) - p);
                    };
                    // Protected system paths: core refuses unless
                    // --force-quarantine; allowed never reaches here
                    // (status "allowed", not "malicious").
                    char* q = sc_quarantine_add_ex_json(
                        quarantine_dir, path.c_str(), field("name").c_str(),
                        field("source").c_str(), field("sha256").c_str(),
                        force_quarantine ? 1 : 0);
                    std::printf("quarantine: %s\n", q);
                    sc_free(q);
                }
                pos = end;
            }
        }
        return rc;
    }
    std::printf("unknown command\n");
    return 2;
}
