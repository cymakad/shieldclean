#include "shieldclean/shieldcore.h"
#include <cassert>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <cstdlib>
#include <string>
#include <thread>
#include <chrono>
namespace fs = std::filesystem;

static std::string scan(const fs::path& p, const char* db = nullptr) {
    char* j = sc_scan_file_json(p.string().c_str(), db);
    std::string s = j; sc_free(j); return s;
}
int main() {
    auto dir = fs::temp_directory_path() / "shieldcore-test";
    fs::create_directories(dir);

    // EICAR -> malicious
    auto eicar = dir / "eicar.com";
    { std::ofstream(eicar) << "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"; }
    assert(scan(eicar).find("\"malicious\"") != std::string::npos);

    // clean file + known SHA256 of "hello\n"
    auto clean = dir / "clean.txt";
    { std::ofstream(clean) << "hello\n"; }
    std::string v = scan(clean);
    assert(v.find("\"clean\"") != std::string::npos);
    assert(v.find("5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03")
           != std::string::npos);

    // hash list hit by md5 of "hello\n" = b1946ac92492d2347c6235b4d2611184
    auto list = dir / "hashes.txt";
    { std::ofstream(list) << "b1946ac92492d2347c6235b4d2611184  Test.Hello\n"; }
    v = scan(clean, list.string().c_str());
    assert(v.find("\"malicious\"") != std::string::npos);
    assert(v.find("Test.Hello") != std::string::npos);

    // double extension in Temp -> suspicious (50 + 25 + 25 script = 100 score,
    // status stays suspicious: heuristics alone never auto-quarantine)
    auto temp = dir / "Temp"; fs::create_directories(temp);
    auto dbl = temp / "invoice.pdf.ps1";
    { std::ofstream(dbl) << "Write-Host hi"; }
    v = scan(dbl);
    assert(v.find("\"suspicious\"") != std::string::npos);
    assert(v.find("double extension") != std::string::npos);

    // disguised PE
    auto fake = dir / "photo.jpg";
    { std::ofstream o(fake, std::ios::binary); o << "MZ"; o << std::string(200, '\0'); }
    v = scan(fake);
    assert(v.find("non-executable extension") != std::string::npos);

    // dir scan JSON array contains the malicious + suspicious, not clean
    char* j = sc_scan_dir_json(dir.string().c_str(), nullptr, 1, 0);
    std::string arr = j; sc_free(j);
    assert(arr.find("eicar.com") != std::string::npos);
    assert(arr.find("clean.txt") == std::string::npos);

    // SQLite DB: import list, stats, scan via db
    auto db = (dir / "hashes.db").string();
    {
        char* j = sc_db_import_list_json(db.c_str(), list.string().c_str(), "test");
        std::string out = j; sc_free(j);
        assert(out.find("\"added\":1") != std::string::npos);
        j = sc_db_import_list_json(db.c_str(), list.string().c_str(), "test");
        out = j; sc_free(j);
        assert(out.find("\"added\":0") != std::string::npos);  // idempotent
        j = sc_db_stats_json(db.c_str()); out = j; sc_free(j);
        assert(out.find("\"total\":1") != std::string::npos);
        j = sc_scan_dir_ex_json(clean.string().c_str(), nullptr, db.c_str(),
                                1, 1, 0, 0, nullptr);
        out = j; sc_free(j);
        assert(out.find("\"malicious\"") != std::string::npos);
        assert(out.find("Test.Hello") != std::string::npos);
    }

    // Quarantine: add -> gone from origin, list, restore, delete path
    {
        auto qdir = (dir / "Quarantine").string();
        auto victim = dir / "victim.exe";
        { std::ofstream(victim) << "MZ evil"; }
        char* j = sc_quarantine_add_json(qdir.c_str(), victim.string().c_str(),
                                         "Test.Evil", "test", "abc123");
        std::string out = j; sc_free(j);
        assert(out.find("\"ok\":true") != std::string::npos);
        assert(!fs::exists(victim));
        j = sc_quarantine_list_json(qdir.c_str()); out = j; sc_free(j);
        assert(out.find("victim.exe") != std::string::npos);
        // extract id
        size_t p = out.find("\"id\":\"") + 6;
        std::string qid = out.substr(p, out.find('"', p) - p);
        j = sc_quarantine_restore_json(qdir.c_str(), qid.c_str());
        out = j; sc_free(j);
        assert(out.find("\"ok\":true") != std::string::npos);
        assert(fs::exists(victim));
        // add again, then delete
        j = sc_quarantine_add_json(qdir.c_str(), victim.string().c_str(),
                                   "Test.Evil", "test", "abc123");
        out = j; sc_free(j);
        p = out.find("\"id\":\"") + 6;
        qid = out.substr(p, out.find('"', p) - p);
        j = sc_quarantine_delete_json(qdir.c_str(), qid.c_str());
        out = j; sc_free(j);
        assert(out.find("\"ok\":true") != std::string::npos);
        assert(!fs::exists(victim));
    }

    // Engines status JSON is well-formed even with no engines installed
    {
        char* j = sc_engines_status_json();
        std::string out = j; sc_free(j);
        assert(out.find("\"clamav\"") != std::string::npos);
        assert(out.find("\"sqlite\":true") != std::string::npos);
    }

    // Cleanup: TEMP override, plan counts, dry-run deletes nothing,
    // execute deletes selected category only
    {
        auto tempdir = dir / "usertemp"; fs::create_directories(tempdir);
        { std::ofstream(tempdir / "junk.tmp") << std::string(1000, 'x'); }
        #if defined(_WIN32)
        _putenv_s("TEMP", tempdir.string().c_str());
#else
        setenv("TEMP", tempdir.string().c_str(), 1);
#endif
        char* j = sc_cleanup_plan_json(0);
        std::string out = j; sc_free(j);
        assert(out.find("\"user-temp\"") != std::string::npos);
        j = sc_cleanup_run_json("user-temp", 0, 0); out = j; sc_free(j);
        assert(fs::exists(tempdir / "junk.tmp"));  // dry-run
        j = sc_cleanup_run_json("user-temp", 0, 1); out = j; sc_free(j);
        assert(!fs::exists(tempdir / "junk.tmp"));
        assert(out.find("\"executed\":true") != std::string::npos);
    }
    // Docker prune dry-run lists commands, executes nothing
    {
        char* j = sc_docker_prune_json("safe", 0);
        std::string out = j; sc_free(j);
        assert(out.find("docker image prune") != std::string::npos);
        assert(out.find("\"executed\":false") != std::string::npos);
        j = sc_docker_prune_json("bogus", 0); out = j; sc_free(j);
        assert(out.find("unknown level") != std::string::npos);
    }
    // Registry check: orphan detection logic (platform-independent)
    {
        char* j = sc_registry_check_json("\"C:\\nope\\gone.exe\" /silent");
        std::string out = j; sc_free(j);
        assert(out.find("\"orphan\":true") != std::string::npos);
        j = sc_registry_check_json("MsiExec.exe /X{GUID}"); out = j; sc_free(j);
        assert(out.find("\"orphan\":false") != std::string::npos);
        j = sc_registry_check_json("notepad.exe"); out = j; sc_free(j);
        assert(out.find("\"orphan\":false") != std::string::npos);
    }
    // Firewall dry-run: plan only, namespaced rule
    {
        char* j = sc_firewall_block_json("C:\\evil\\a.exe", "abcdef123456", 0);
        std::string out = j; sc_free(j);
        assert(out.find("ShieldClean Block abcdef12") != std::string::npos);
        assert(out.find("\"executed\":false") != std::string::npos);
        j = sc_firewall_enable_json(0); out = j; sc_free(j);
        assert(out.find("Set-NetFirewallProfile") != std::string::npos);
    }
    // Monitor: baseline, then new EICAR gets quarantined
    {
        auto watch = dir / "watch"; fs::create_directories(watch);
        auto qdir = (dir / "MonitorQuarantine").string();
        std::string result;
        std::thread mon([&] {
            char* j = sc_monitor_run_json(watch.string().c_str(), nullptr,
                                          qdir.c_str(), 200, 6000, 0);
            result = j; sc_free(j);
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(1200));
        { std::ofstream(watch / "eicar.com")
              << "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"; }
        mon.join();
        assert(result.find("[BLOCKED]") != std::string::npos);
        assert(!fs::exists(watch / "eicar.com"));
    }

    // False-positive guardrails: allowlist, protected path, weak signal
    {
        auto allow_file = (dir / "allowlist.json").string();
        char* j = sc_allowlist_add_json(allow_file.c_str(), eicar.string().c_str());
        std::string out = j; sc_free(j);
        assert(out.find("\"ok\":true") != std::string::npos);
        j = sc_scan_dir_ex2_json(eicar.string().c_str(), nullptr, nullptr,
                                 1, 1, 0, 0, nullptr, allow_file.c_str());
        out = j; sc_free(j);
        assert(out.find("\"allowed\"") != std::string::npos);
        // single weak signal: exe in Temp alone stays clean-with-reasons
        auto weak = temp / "tool.exe";
        { std::ofstream(weak) << "MZ"; }
        out = scan(weak);
        assert(out.find("\"clean\"") != std::string::npos);
        assert(out.find("Temp/AppData") != std::string::npos);
        // protected path: EICAR capped at suspicious, quarantine refused
        auto sysdir = dir / "Windows" / "System32";
        fs::create_directories(sysdir);
        auto sys_eicar = sysdir / "eicar.com";
        { std::ofstream(sys_eicar)
              << "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"; }
        out = scan(sys_eicar);
        assert(out.find("\"protected\":true") != std::string::npos);
        assert(out.find("\"suspicious\"") != std::string::npos);
        auto qdir2 = (dir / "Quarantine2").string();
        j = sc_quarantine_add_json(qdir2.c_str(), sys_eicar.string().c_str(),
                                   "EICAR", "eicar", "");
        out = j; sc_free(j);
        assert(out.find("\"ok\":false") != std::string::npos);
        assert(fs::exists(sys_eicar));
    }

    std::printf("shieldcore tests OK (%s)\n", sc_version());
    return 0;
}
