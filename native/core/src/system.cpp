// ShieldClean core: cleanup / Docker / WSL / registry / firewall / monitor.
// Mirrors the Python prototype's safety rules: dry-run by default,
// destructive actions only on explicit execute, registry fix only for
// provably orphaned entries after a .reg backup, Windows Firewall only.
#include "shieldclean/shieldcore.h"
#include "common.h"
#include "subprocess.h"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <thread>
#include <unordered_map>
#include <vector>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX  // keep windows.h min/max macros out of std::
#endif
#include <windows.h>
#else
#include <csignal>
#include <unistd.h>
#endif

namespace fs = std::filesystem;
using sc_common::dup_cstr;
using sc_common::json_escape;
using sc_common::json_field;
using sc_common::lower;

namespace {

std::string env_or(const char* name, const std::string& fallback) {
    const char* v = std::getenv(name);
    return (v && *v) ? v : fallback;
}
fs::path home_dir() {
#if defined(_WIN32)
    return env_or("USERPROFILE", "C:\\Users\\Default");
#else
    return env_or("HOME", "/tmp");
#endif
}

// ---- cleanup --------------------------------------------------------------
struct Category {
    std::string id, label, level, note;
    std::vector<fs::path> paths;
    double min_age_days = 0;
    uint64_t bytes = 0;
    uint64_t files = 0;
};

std::vector<Category> categories(double temp_days) {
    fs::path home = home_dir();
    fs::path local = env_or("LOCALAPPDATA", (home / "AppData/Local").string());
    fs::path windir = env_or("SystemRoot", "C:\\Windows");
    fs::path program_data = env_or("ProgramData", "C:\\ProgramData");
    std::vector<Category> cats = {
        {"user-temp", "User Temp", "safe",
         "", {fs::path(env_or("TEMP", (local / "Temp").string())), local / "Temp"},
         temp_days},
        {"windows-temp", "Windows Temp", "safe", "", {windir / "Temp"}, temp_days},
        {"thumbnails", "Thumbnail/icon cache", "safe",
         "thumbcache_*.db / iconcache_*.db only; Explorer may need restart",
         {local / "Microsoft/Windows/Explorer"}, 0},
        {"wer", "Windows Error Reporting archives", "safe", "",
         {program_data / "Microsoft/Windows/WER/ReportArchive",
          local / "Microsoft/Windows/WER/ReportArchive"}, 0},
        {"crash-dumps", "Crash dumps", "safe", "", {local / "CrashDumps"}, temp_days},
        {"delivery-opt", "Delivery Optimization cache", "admin",
         "prefer Windows Settings > Storage; direct delete needs admin",
         {windir / "SoftwareDistribution/DeliveryOptimization/Cache"}, 0},
        {"pip-cache", "pip cache", "confirm", "", {local / "pip/Cache"}, 0},
        {"npm-cache", "npm cache", "confirm", "next npm install re-downloads",
         {local / "npm-cache"}, 0},
        {"nuget-cache", "NuGet packages cache", "confirm",
         "next build re-downloads; can be large", {home / ".nuget/packages"}, 0},
    };
    for (auto& c : cats) {
        std::set<std::string> seen;
        std::vector<fs::path> uniq;
        for (auto& p : c.paths)
            if (seen.insert(lower(p.string())).second) uniq.push_back(p);
        c.paths = uniq;
    }
    return cats;
}

std::vector<std::pair<fs::path, uint64_t>> category_files(const Category& cat) {
    std::vector<std::pair<fs::path, uint64_t>> out;
    auto cutoff = fs::file_time_type::clock::now() -
                  std::chrono::duration_cast<fs::file_time_type::duration>(
                      std::chrono::duration<double>(cat.min_age_days * 86400));
    std::error_code ec;
    for (auto& base : cat.paths) {
        if (!fs::is_directory(base, ec)) continue;
        if (cat.id == "thumbnails") {
            for (auto& e : fs::directory_iterator(base, ec)) {
                std::string name = lower(e.path().filename().string());
                if ((name.rfind("thumbcache_", 0) == 0 ||
                     name.rfind("iconcache_", 0) == 0) &&
                    name.size() > 3 && name.substr(name.size() - 3) == ".db" &&
                    e.is_regular_file(ec) && e.last_write_time(ec) <= cutoff)
                    out.push_back({e.path(), e.file_size(ec)});
            }
        } else {
            for (auto& e : fs::recursive_directory_iterator(base, ec))
                if (e.is_regular_file(ec) && !e.is_symlink(ec) &&
                    e.last_write_time(ec) <= cutoff)
                    out.push_back({e.path(), e.file_size(ec)});
        }
    }
    return out;
}

std::vector<Category> cleanup_plan(double temp_days) {
    auto cats = categories(temp_days);
    for (auto& c : cats)
        for (auto& [p, size] : category_files(c)) { c.bytes += size; ++c.files; }
    return cats;
}

std::string join_cmd(const std::vector<std::string>& cmd) {
    std::string out;
    for (size_t i = 0; i < cmd.size(); ++i) out += (i ? " " : "") + cmd[i];
    return out;
}

// ---- registry helpers (testable everywhere) -------------------------------
std::string expand_env(const std::string& s) {
    std::string out;
    for (size_t i = 0; i < s.size();) {
        if (s[i] == '%') {
            size_t end = s.find('%', i + 1);
            if (end != std::string::npos) {
                std::string name = s.substr(i + 1, end - i - 1);
                out += env_or(name.c_str(), s.substr(i, end - i + 1));
                i = end + 1;
                continue;
            }
        }
        out += s[i++];
    }
    return out;
}

std::string extract_exe(const std::string& command) {
    std::string s = expand_env(command);
    size_t b = s.find_first_not_of(" \t");
    if (b == std::string::npos) return "";
    s = s.substr(b);
    if (s[0] == '"') {
        size_t end = s.find('"', 1);
        return end == std::string::npos ? "" : s.substr(1, end - 1);
    }
    static const std::vector<std::string> exts = {
        ".exe", ".dll", ".bat", ".cmd", ".com", ".scr", ".msi"};
    std::string low = lower(s);
    for (auto& ext : exts) {
        size_t pos = low.find(ext);
        while (pos != std::string::npos) {
            size_t after = pos + ext.size();
            if (after == s.size() || s[after] == ' ' || s[after] == '\t')
                return s.substr(0, after);
            pos = low.find(ext, pos + 1);
        }
    }
    if (low.find("msiexec") != std::string::npos) return "";
    std::string first = s.substr(0, s.find_first_of(" \t"));
    return (first.find('\\') != std::string::npos ||
            first.find('/') != std::string::npos) ? first : "";
}

bool is_orphan(const std::string& command) {
    std::string exe = extract_exe(command);
    if (exe.empty()) return false;
    if (exe.find('\\') == std::string::npos && exe.find('/') == std::string::npos)
        return false;  // bare names resolve via PATH/System32
    std::error_code ec;
    return !fs::exists(exe, ec);
}

struct Finding {
    std::string kind, key, value_name, command, missing;
    bool fixable = false;
    std::string to_json() const {
        std::ostringstream o;
        o << "{\"kind\":\"" << kind << "\",\"key\":\"" << json_escape(key)
          << "\",\"value_name\":\"" << json_escape(value_name)
          << "\",\"command\":\"" << json_escape(command)
          << "\",\"missing\":\"" << json_escape(missing)
          << "\",\"fixable\":" << (fixable ? "true" : "false") << "}";
        return o.str();
    }
};

#if defined(_WIN32)
std::string reg_string(HKEY key, const char* name) {
    DWORD type = 0, size = 0;
    if (RegQueryValueExA(key, name, nullptr, &type, nullptr, &size) != ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ))
        return "";
    std::string buf(size, '\0');
    if (RegQueryValueExA(key, name, nullptr, nullptr,
                         reinterpret_cast<LPBYTE>(buf.data()), &size) != ERROR_SUCCESS)
        return "";
    if (!buf.empty() && buf.back() == '\0') buf.pop_back();
    return buf;
}
std::vector<std::string> reg_subkeys(HKEY key) {
    std::vector<std::string> out;
    char name[512]; DWORD len;
    for (DWORD i = 0;; ++i) {
        len = sizeof name;
        if (RegEnumKeyExA(key, i, name, &len, nullptr, nullptr, nullptr, nullptr) !=
            ERROR_SUCCESS)
            break;
        out.push_back(name);
    }
    return out;
}
HKEY open_key(HKEY hive, const std::string& sub, REGSAM access = KEY_READ) {
    HKEY key = nullptr;
    RegOpenKeyExA(hive, sub.c_str(), 0, access, &key);
    return key;
}
#endif

std::vector<Finding> registry_audit() {
    std::vector<Finding> findings;
#if defined(_WIN32)
    struct RunKey { HKEY hive; const char* hive_name; const char* sub; };
    const std::vector<RunKey> run_keys = {
        {HKEY_CURRENT_USER, "HKCU", "Software\\Microsoft\\Windows\\CurrentVersion\\Run"},
        {HKEY_CURRENT_USER, "HKCU", "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"},
        {HKEY_LOCAL_MACHINE, "HKLM", "Software\\Microsoft\\Windows\\CurrentVersion\\Run"},
        {HKEY_LOCAL_MACHINE, "HKLM", "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"},
        {HKEY_LOCAL_MACHINE, "HKLM", "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"},
    };
    for (auto& rk : run_keys) {
        HKEY key = open_key(rk.hive, rk.sub);
        if (!key) continue;
        char name[512]; DWORD name_len, type, data_len;
        for (DWORD i = 0;; ++i) {
            name_len = sizeof name; data_len = 0;
            if (RegEnumValueA(key, i, name, &name_len, nullptr, &type, nullptr,
                              &data_len) != ERROR_SUCCESS)
                break;
            if (type != REG_SZ && type != REG_EXPAND_SZ) continue;
            std::string value = reg_string(key, name);
            if (is_orphan(value))
                findings.push_back({"run",
                    std::string(rk.hive_name) + "\\" + rk.sub, name, value,
                    extract_exe(value), true});
        }
        RegCloseKey(key);
    }
    struct BaseKey { HKEY hive; const char* hive_name; const char* base; };
    const std::vector<BaseKey> uninstall_bases = {
        {HKEY_LOCAL_MACHINE, "HKLM", "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall"},
        {HKEY_LOCAL_MACHINE, "HKLM", "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall"},
        {HKEY_CURRENT_USER, "HKCU", "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall"},
    };
    for (auto& bk : uninstall_bases) {
        HKEY base = open_key(bk.hive, bk.base);
        if (!base) continue;
        for (auto& sub_name : reg_subkeys(base)) {
            HKEY sub = open_key(base, sub_name);
            if (!sub) continue;
            std::string uninstall = reg_string(sub, "UninstallString");
            std::string icon = reg_string(sub, "DisplayIcon");
            std::string display = reg_string(sub, "DisplayName");
            RegCloseKey(sub);
            if (!uninstall.empty() && is_orphan(uninstall)) {
                std::string icon_path = icon.substr(0, icon.find(','));
                findings.push_back({"uninstall",
                    std::string(bk.hive_name) + "\\" + bk.base + "\\" + sub_name,
                    display.empty() ? sub_name : display, uninstall,
                    extract_exe(uninstall),
                    !icon.empty() && is_orphan(icon_path)});
            }
        }
        RegCloseKey(base);
    }
    {
        const char* base = "Software\\Microsoft\\Windows\\CurrentVersion\\App Paths";
        if (HKEY key = open_key(HKEY_LOCAL_MACHINE, base)) {
            for (auto& sub_name : reg_subkeys(key)) {
                HKEY sub = open_key(key, sub_name);
                if (!sub) continue;
                std::string value = reg_string(sub, "");
                RegCloseKey(sub);
                if (is_orphan(value))
                    findings.push_back({"app-paths",
                        std::string("HKLM\\") + base + "\\" + sub_name, sub_name,
                        value, extract_exe(value), true});
            }
            RegCloseKey(key);
        }
    }
    {
        const char* base = "SYSTEM\\CurrentControlSet\\Services";
        if (HKEY key = open_key(HKEY_LOCAL_MACHINE, base)) {
            for (auto& sub_name : reg_subkeys(key)) {
                HKEY sub = open_key(key, sub_name);
                if (!sub) continue;
                std::string value = reg_string(sub, "ImagePath");
                RegCloseKey(sub);
                if (value.empty()) continue;
                std::string cmd = value;
                const std::string sysroot = "\\SystemRoot";
                if (size_t p = cmd.find(sysroot); p != std::string::npos)
                    cmd.replace(p, sysroot.size(),
                                env_or("SystemRoot", "C:\\Windows"));
                if (cmd.rfind("\\??\\", 0) == 0) cmd = cmd.substr(4);
                if (is_orphan(cmd))
                    findings.push_back({"service",
                        std::string("HKLM\\") + base + "\\" + sub_name, sub_name,
                        value, extract_exe(cmd), false});  // report only
            }
            RegCloseKey(key);
        }
    }
#endif
    return findings;
}

// ---- firewall -------------------------------------------------------------
const char* kRulePrefix = "ShieldClean Block";
std::string ps_quote(const std::string& s) {
    std::string out = "'";
    for (char c : s) { if (c == '\'') out += "''"; else out += c; }
    return out + "'";
}
sc_proc::Result run_ps(const std::string& script) {
    return sc_proc::run({"powershell.exe", "-NoProfile", "-NonInteractive",
                         "-Command", script});
}
bool on_windows() {
#if defined(_WIN32)
    return true;
#else
    return false;
#endif
}

// ---- monitor --------------------------------------------------------------
struct ProcInfo { long long pid; std::string name, path; };
std::vector<ProcInfo> running_processes() {
    std::vector<ProcInfo> out;
#if defined(_WIN32)
    auto r = run_ps("Get-Process | Where-Object Path | Select-Object Id,"
                    "ProcessName,Path | ConvertTo-Json -Compress");
    // Minimal extraction from the JSON array (shape is ours to consume).
    size_t pos = 0;
    while ((pos = r.out.find('{', pos)) != std::string::npos) {
        size_t end = r.out.find('}', pos);
        if (end == std::string::npos) break;
        std::string obj = r.out.substr(pos, end - pos + 1);
        ProcInfo p{0, json_field(obj, "ProcessName"), json_field(obj, "Path")};
        size_t id_pos = obj.find("\"Id\":");
        if (id_pos != std::string::npos) p.pid = std::atoll(obj.c_str() + id_pos + 5);
        if (!p.path.empty()) out.push_back(p);
        pos = end + 1;
    }
#else
    std::error_code ec;
    for (auto& e : fs::directory_iterator("/proc", ec)) {
        std::string name = e.path().filename().string();
        if (name.empty() || !std::isdigit((unsigned char)name[0])) continue;
        fs::path exe = fs::read_symlink(e.path() / "exe", ec);
        if (!ec && !exe.empty())
            out.push_back({std::atoll(name.c_str()), exe.filename().string(),
                           exe.string()});
        ec.clear();
    }
#endif
    return out;
}

}  // namespace

extern "C" {

// ---- cleanup ABI ----------------------------------------------------------
SC_API char* sc_cleanup_plan_json(double temp_days) {
    auto cats = cleanup_plan(temp_days);
    std::ostringstream o; o << "[";
    for (size_t i = 0; i < cats.size(); ++i) {
        auto& c = cats[i];
        o << (i ? "," : "") << "{\"id\":\"" << c.id << "\",\"label\":\""
          << json_escape(c.label) << "\",\"level\":\"" << c.level
          << "\",\"bytes\":" << c.bytes << ",\"files\":" << c.files
          << ",\"note\":\"" << json_escape(c.note) << "\"}";
    }
    o << "]";
    return dup_cstr(o.str());
}

SC_API char* sc_cleanup_run_json(const char* categories_csv, double temp_days,
                                 int execute) {
    std::set<std::string> selected;
    if (categories_csv) {
        std::stringstream ss(categories_csv); std::string item;
        while (std::getline(ss, item, ',')) if (!item.empty()) selected.insert(item);
    }
    std::ostringstream o; o << "{";
    bool first = true;
    for (auto& cat : cleanup_plan(temp_days)) {
        if (!selected.count(cat.id)) continue;
        uint64_t bytes = 0, files = 0, skipped = 0;
        for (auto& [p, size] : category_files(cat)) {
            if (!execute) { bytes += size; ++files; continue; }
            std::error_code ec;
            if (fs::remove(p, ec)) { bytes += size; ++files; }
            else ++skipped;  // in use / no permission: normal for temp files
        }
        o << (first ? "" : ",") << "\"" << cat.id << "\":{\"bytes\":" << bytes
          << ",\"files\":" << files << ",\"skipped\":" << skipped
          << ",\"executed\":" << (execute ? "true" : "false") << "}";
        first = false;
    }
    o << "}";
    return dup_cstr(o.str());
}

SC_API char* sc_docker_report_json(void) {
    auto r = sc_proc::run({"docker", "system", "df"});
    std::string out = r.launched ? r.out : "docker CLI not found";
    return dup_cstr("{\"report\":\"" + json_escape(out) + "\"}");
}

SC_API char* sc_docker_prune_json(const char* level, int execute) {
    std::string lvl = level ? level : "safe";
    std::map<std::string, std::vector<std::vector<std::string>>> levels = {
        {"safe", {{"docker", "image", "prune", "-f"},
                  {"docker", "builder", "prune", "-f", "--filter", "until=168h"}}},
        {"medium", {{"docker", "container", "prune", "-f"},
                    {"docker", "image", "prune", "-a", "-f", "--filter", "until=168h"},
                    {"docker", "builder", "prune", "-a", "-f", "--filter", "until=168h"}}},
        {"volumes", {{"docker", "volume", "prune", "-f"}}},  // danger: databases
    };
    auto it = levels.find(lvl);
    if (it == levels.end())
        return dup_cstr("{\"ok\":false,\"error\":\"unknown level\"}");
    std::ostringstream o; o << "[";
    bool first = true;
    for (auto& cmd : it->second) {
        o << (first ? "" : ",") << "{\"cmd\":\"" << json_escape(join_cmd(cmd))
          << "\",\"executed\":" << (execute ? "true" : "false");
        if (execute) {
            auto r = sc_proc::run(cmd);
            std::string tail = r.out.size() > 2000 ? r.out.substr(r.out.size() - 2000)
                                                   : r.out;
            o << ",\"exit\":" << r.exit_code << ",\"output\":\""
              << json_escape(tail) << "\"";
        }
        o << "}";
        first = false;
    }
    o << "]";
    return dup_cstr(o.str());
}

SC_API char* sc_wsl_report_json(void) {
    std::vector<std::pair<std::string, uint64_t>> vhdx;
    fs::path local = env_or("LOCALAPPDATA", "");
    std::error_code ec;
    for (auto root : {local / "Docker/wsl", local / "Packages"}) {
        if (local.empty() || !fs::is_directory(root, ec)) continue;
        for (auto& e : fs::recursive_directory_iterator(root, ec))
            if (e.is_regular_file(ec) &&
                lower(e.path().extension().string()) == ".vhdx")
                vhdx.push_back({e.path().string(), e.file_size(ec)});
    }
    std::sort(vhdx.begin(), vhdx.end(),
              [](auto& a, auto& b) { return a.second > b.second; });
    std::string distros = "wsl.exe not found";
    auto r = sc_proc::run({"wsl", "-l", "-v"});
    if (r.launched) {
        // wsl.exe emits UTF-16LE on Windows: strip NULs as a cheap decode.
        distros.clear();
        for (char c : r.out) if (c != '\0') distros += c;
    }
    std::ostringstream o;
    o << "{\"distros\":\"" << json_escape(distros) << "\",\"vhdx\":[";
    for (size_t i = 0; i < vhdx.size(); ++i)
        o << (i ? "," : "") << "{\"path\":\"" << json_escape(vhdx[i].first)
          << "\",\"bytes\":" << vhdx[i].second << "}";
    o << "]}";
    return dup_cstr(o.str());
}

SC_API char* sc_vhdx_compact_script(const char* vhdx_path) {
    std::string p = vhdx_path ? vhdx_path : "";
    return dup_cstr(
        "# ShieldClean VHDX compact - review before running (admin PowerShell)\n"
        "# 1. Quit Docker Desktop. Save work in WSL distros. This stops ALL distros.\n"
        "wsl --shutdown\n"
        "# 2. Compact (Hyper-V module; Windows Pro/Enterprise):\n"
        "Optimize-VHD -Path \"" + p + "\" -Mode Full\n"
        "# Windows Home fallback instead of Optimize-VHD, in admin diskpart:\n"
        "#   select vdisk file=\"" + p + "\"\n"
        "#   attach vdisk readonly\n#   compact vdisk\n#   detach vdisk\n");
}

// ---- registry ABI ---------------------------------------------------------
SC_API char* sc_registry_audit_json(void) {
    if (!on_windows())
        return dup_cstr("[{\"error\":\"registry audit requires Windows\"}]");
    auto findings = registry_audit();
    std::ostringstream o; o << "[";
    for (size_t i = 0; i < findings.size(); ++i)
        o << (i ? "," : "") << findings[i].to_json();
    o << "]";
    return dup_cstr(o.str());
}

SC_API char* sc_registry_check_json(const char* command) {
    std::string cmd = command ? command : "";
    std::ostringstream o;
    o << "{\"command\":\"" << json_escape(cmd) << "\",\"exe\":\""
      << json_escape(extract_exe(cmd)) << "\",\"orphan\":"
      << (is_orphan(cmd) ? "true" : "false") << "}";
    return dup_cstr(o.str());
}

SC_API char* sc_registry_fix_json(const char* finding_json,
                                  const char* backup_dir, int execute) {
    std::string fj = finding_json ? finding_json : "";
    Finding f;
    f.kind = json_field(fj, "kind");
    f.key = json_field(fj, "key");
    f.value_name = json_field(fj, "value_name");
    f.fixable = fj.find("\"fixable\":true") != std::string::npos ||
                fj.find("\"fixable\": true") != std::string::npos;
    if (!f.fixable)
        return dup_cstr("{\"executed\":false,\"note\":\"report-only finding\"}");
    std::string safe;
    for (char c : f.key) safe += std::isalnum((unsigned char)c) ? c : '_';
    if (safe.size() > 80) safe = safe.substr(0, 80);
    fs::path backup = fs::path(backup_dir ? backup_dir : ".") / (safe + ".reg");
    std::string backup_cmd = "reg.exe export \"" + f.key + "\" \"" +
                             backup.string() + "\" /y";
    std::ostringstream o;
    o << "{\"backup\":\"" << json_escape(backup.string())
      << "\",\"backup_cmd\":\"" << json_escape(backup_cmd)
      << "\",\"action\":\"remove " << f.kind << " entry "
      << json_escape(f.value_name) << " from " << json_escape(f.key)
      << "\",\"restore\":\"reg.exe import \\\"" << json_escape(backup.string())
      << "\\\"\",\"executed\":";
    if (!execute || !on_windows()) {
        o << "false}";
        return dup_cstr(o.str());
    }
#if defined(_WIN32)
    std::error_code ec;
    fs::create_directories(backup.parent_path(), ec);
    auto r = sc_proc::run({"reg.exe", "export", f.key, backup.string(), "/y"});
    if (r.exit_code != 0) {
        o << "false,\"note\":\"backup failed, nothing changed\"}";
        return dup_cstr(o.str());
    }
    HKEY hive = f.key.rfind("HKCU", 0) == 0 ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE;
    std::string sub = f.key.substr(f.key.find('\\') + 1);
    bool ok = false;
    if (f.kind == "uninstall" || f.kind == "app-paths") {
        size_t slash = sub.rfind('\\');
        HKEY parent = open_key(hive, sub.substr(0, slash), KEY_ALL_ACCESS);
        if (parent) {
            ok = RegDeleteKeyA(parent, sub.substr(slash + 1).c_str()) == ERROR_SUCCESS;
            RegCloseKey(parent);
        }
    } else {
        HKEY key = open_key(hive, sub, KEY_ALL_ACCESS);
        if (key) {
            ok = RegDeleteValueA(key, f.value_name.c_str()) == ERROR_SUCCESS;
            RegCloseKey(key);
        }
    }
    o << (ok ? "true" : "false") << "}";
#else
    o << "false}";
#endif
    return dup_cstr(o.str());
}

// ---- firewall ABI ---------------------------------------------------------
SC_API char* sc_firewall_status_json(void) {
    if (!on_windows())
        return dup_cstr("{\"error\":\"firewall control requires Windows\"}");
    auto r = run_ps("Get-NetFirewallProfile | Select-Object Name,Enabled,"
                    "DefaultInboundAction,DefaultOutboundAction | ConvertTo-Json");
    auto r2 = run_ps(std::string("(Get-NetFirewallRule -DisplayName '") +
                     kRulePrefix + "*' -ErrorAction SilentlyContinue | "
                     "Measure-Object).Count");
    std::string count = r2.out;
    count.erase(std::remove_if(count.begin(), count.end(),
                               [](char c) { return c == '\r' || c == '\n' || c == ' '; }),
                count.end());
    return dup_cstr("{\"profiles\":" + (r.out.empty() ? "[]" : r.out) +
                    ",\"shieldclean_rules\":\"" + json_escape(count) + "\"}");
}

SC_API char* sc_firewall_enable_json(int execute) {
    std::string cmd = "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True";
    if (!execute || !on_windows())
        return dup_cstr("{\"cmd\":\"" + cmd +
                        "\",\"executed\":false,\"note\":\"admin required\"}");
    auto r = run_ps(cmd);
    return dup_cstr("{\"cmd\":\"" + cmd + "\",\"executed\":" +
                    (r.exit_code == 0 ? "true" : "false") + "}");
}

SC_API char* sc_firewall_block_json(const char* program, const char* sha256,
                                    int execute) {
    std::string prog = program ? program : "";
    std::string tag = (sha256 && std::strlen(sha256) >= 8)
                          ? std::string(sha256).substr(0, 8) : "manual";
    std::string name = std::string(kRulePrefix) + " " + tag;
    std::string cmd = "New-NetFirewallRule -DisplayName " + ps_quote(name) +
                      " -Direction Outbound -Program " + ps_quote(prog) +
                      " -Action Block -Profile Any";
    std::ostringstream o;
    o << "{\"rule\":\"" << json_escape(name) << "\",\"cmd\":\""
      << json_escape(cmd) << "\",\"executed\":";
    if (!execute || !on_windows()) {
        o << "false,\"note\":\"admin required\"}";
        return dup_cstr(o.str());
    }
    auto r = run_ps(cmd);
    o << (r.exit_code == 0 ? "true" : "false") << "}";
    return dup_cstr(o.str());
}

SC_API char* sc_firewall_remove_ours_json(int execute) {
    std::string cmd = std::string("Remove-NetFirewallRule -DisplayName '") +
                      kRulePrefix + "*'";
    if (!execute || !on_windows())
        return dup_cstr("{\"cmd\":\"" + json_escape(cmd) +
                        "\",\"executed\":false,\"note\":\"admin required\"}");
    auto r = run_ps(cmd);
    return dup_cstr("{\"cmd\":\"" + json_escape(cmd) + "\",\"executed\":" +
                    (r.exit_code == 0 ? "true" : "false") + "}");
}

// ---- monitor ABI ----------------------------------------------------------
namespace {
int monitor_impl(const char* folders_csv, const char* db_path,
                 const char* quarantine_dir, int interval_ms,
                 int duration_ms, int kill_known_bad,
                 sc_event_cb cb, void* user,
                 std::vector<std::string>* collect) {
    std::vector<fs::path> folders;
    if (folders_csv) {
        std::stringstream ss(folders_csv); std::string item;
        while (std::getline(ss, item, ',')) if (!item.empty()) folders.push_back(item);
    }
    if (folders.empty()) {
        fs::path home = home_dir();
        folders = {home / "Downloads", home / "Desktop",
                   fs::path(env_or("TEMP", (home / "AppData/Local/Temp").string()))};
    }
    std::vector<std::string> events;
    auto emit = [&](const std::string& e) {
        events.push_back(e);
        if (cb) cb(e.c_str(), user);
    };
    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::milliseconds(duration_ms);
    std::unordered_map<std::string, std::pair<uint64_t, int64_t>> seen;
    bool first = true;
    // Known-bad process check once at start (hash each image once per path).
    if (db_path) {
        std::unordered_map<std::string, std::string> hashed;
        for (auto& proc : running_processes()) {
            if (!hashed.count(proc.path)) {
                char* hj = sc_hash_file_json(proc.path.c_str());
                hashed[proc.path] = json_field(hj, "sha256");
                sc_free(hj);
            }
            if (hashed[proc.path].empty()) continue;
            // Reuse scan verdict: hash-db hit => malicious with source.
            char* vj = sc_scan_dir_ex_json(proc.path.c_str(), nullptr, db_path,
                                           0, 1, 0, 0, nullptr);
            std::string verdict = vj; sc_free(vj);
            if (verdict.find("\"malicious\"") != std::string::npos) {
                bool killed = false;
                if (kill_known_bad) {
#if defined(_WIN32)
                    auto r = sc_proc::run({"taskkill.exe", "/PID",
                                           std::to_string(proc.pid), "/F"});
                    killed = r.exit_code == 0;
#else
                    killed = ::kill(static_cast<pid_t>(proc.pid), SIGKILL) == 0;
#endif
                }
                emit("[KNOWN-BAD PROCESS] pid=" +
                                 std::to_string(proc.pid) + " " + proc.path +
                                 (killed ? " (killed)" : ""));
            }
        }
    }
    while (duration_ms <= 0 || std::chrono::steady_clock::now() < deadline) {
        for (auto& folder : folders) {
            std::error_code ec;
            if (!fs::is_directory(folder, ec)) continue;
            for (auto& e : fs::recursive_directory_iterator(folder, ec)) {
                if (!e.is_regular_file(ec) || e.is_symlink(ec)) continue;
                std::string key = e.path().string();
                auto sig = std::make_pair(
                    static_cast<uint64_t>(e.file_size(ec)),
                    static_cast<int64_t>(e.last_write_time(ec).time_since_epoch().count()));
                if (seen[key] == sig) continue;
                seen[key] = sig;
                if (first) continue;  // baseline only
                std::this_thread::sleep_for(std::chrono::milliseconds(500));
                std::error_code ec2;
                if (fs::file_size(e.path(), ec2) != sig.first) continue;
                char* vj = sc_scan_dir_ex_json(key.c_str(), nullptr, db_path,
                                               0, 1, 0, 0, nullptr);
                std::string verdict = vj; sc_free(vj);
                std::string name = json_field(verdict, "name");
                std::string source = json_field(verdict, "source");
                std::string sha = json_field(verdict, "sha256");
                if (verdict.find("\"malicious\"") != std::string::npos) {
                    if (quarantine_dir) {
                        char* qj = sc_quarantine_add_json(
                            quarantine_dir, key.c_str(), name.c_str(),
                            source.c_str(), sha.c_str());
                        std::string q = qj; sc_free(qj);
                        emit("[BLOCKED] " + key + " -> quarantine " +
                                         json_field(q, "id") + " (" + name + ")");
                    } else {
                        emit("[MALICIOUS not quarantined] " + key +
                                         " (" + name + ")");
                    }
                } else if (verdict.find("\"suspicious\"") != std::string::npos) {
                    emit("[SUSPICIOUS] " + key + " (" + name + ")");
                }
            }
        }
        first = false;
        if (duration_ms > 0 &&
            std::chrono::steady_clock::now() + std::chrono::milliseconds(interval_ms) >
                deadline)
            break;
        std::this_thread::sleep_for(std::chrono::milliseconds(interval_ms));
    }
    if (collect) *collect = events;
    return static_cast<int>(events.size());
}
}  // namespace

SC_API int sc_monitor_run_cb(const char* folders_csv, const char* db_path,
                             const char* quarantine_dir, int interval_ms,
                             int duration_ms, int kill_known_bad,
                             sc_event_cb cb, void* user) {
    return monitor_impl(folders_csv, db_path, quarantine_dir, interval_ms,
                        duration_ms, kill_known_bad, cb, user, nullptr);
}

SC_API char* sc_monitor_run_json(const char* folders_csv, const char* db_path,
                                 const char* quarantine_dir, int interval_ms,
                                 int duration_ms, int kill_known_bad) {
    std::vector<std::string> events;
    monitor_impl(folders_csv, db_path, quarantine_dir, interval_ms,
                 duration_ms, kill_known_bad, nullptr, nullptr, &events);
    std::ostringstream o; o << "{\"events\":[";
    for (size_t i = 0; i < events.size(); ++i)
        o << (i ? "," : "") << "\"" << json_escape(events[i]) << "\"";
    o << "]}";
    return dup_cstr(o.str());
}

}  // extern "C"
