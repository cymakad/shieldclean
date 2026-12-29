// ShieldClean core algorithm library (C++17).
// Hashing backend: BCrypt on Windows (no extra dependency),
// OpenSSL EVP elsewhere. Heuristics mirror the Python prototype so
// verdicts agree; PE section entropy is new in the core.
#include "shieldclean/shieldcore.h"
#include "sqlite_wrap.h"
#include "subprocess.h"
#include <ctime>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <random>
#include <utility>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX  // keep windows.h min/max macros out of std::
#endif
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
#else
#include <openssl/evp.h>
#endif

namespace fs = std::filesystem;

namespace {

constexpr const char* kVersion = "0.9.0-core";
const std::string kEicar =
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return s;
}
std::string hex_of(const unsigned char* data, size_t len) {
    static const char* digits = "0123456789abcdef";
    std::string out; out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out += digits[data[i] >> 4]; out += digits[data[i] & 0xF];
    }
    return out;
}
std::string json_escape(const std::string& s) {
    std::string out;
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) { char buf[8]; std::snprintf(buf, sizeof buf, "\\u%04x", c); out += buf; }
                else out += static_cast<char>(c);
        }
    }
    return out;
}
char* dup_cstr(const std::string& s) {
    char* p = static_cast<char*>(std::malloc(s.size() + 1));
    if (p) std::memcpy(p, s.c_str(), s.size() + 1);
    return p;
}

// ---- hashing (md5+sha1+sha256 in one pass) -------------------------------
struct Hashes { std::string md5, sha1, sha256; uint64_t size = 0; bool ok = false; };

#if defined(_WIN32)
struct BcryptHash {
    BCRYPT_ALG_HANDLE alg = nullptr; BCRYPT_HASH_HANDLE hash = nullptr;
    std::vector<unsigned char> obj;
    bool init(const wchar_t* name) {
        if (BCryptOpenAlgorithmProvider(&alg, name, nullptr, 0) != 0) return false;
        DWORD obj_len = 0, got = 0;
        BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH,
                          reinterpret_cast<PUCHAR>(&obj_len), sizeof obj_len, &got, 0);
        obj.resize(obj_len);
        return BCryptCreateHash(alg, &hash, obj.data(), obj_len, nullptr, 0, 0) == 0;
    }
    void update(const unsigned char* d, size_t n) {
        BCryptHashData(hash, const_cast<PUCHAR>(d), static_cast<ULONG>(n), 0);
    }
    std::string finish(size_t digest_len) {
        std::vector<unsigned char> digest(digest_len);
        BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest_len), 0);
        return hex_of(digest.data(), digest_len);
    }
    ~BcryptHash() {
        if (hash) BCryptDestroyHash(hash);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    }
};
#else
struct EvpHash {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    bool init(const EVP_MD* md) { return ctx && EVP_DigestInit_ex(ctx, md, nullptr) == 1; }
    void update(const unsigned char* d, size_t n) { EVP_DigestUpdate(ctx, d, n); }
    std::string finish(size_t) {
        unsigned char digest[EVP_MAX_MD_SIZE]; unsigned int len = 0;
        EVP_DigestFinal_ex(ctx, digest, &len);
        return hex_of(digest, len);
    }
    ~EvpHash() { EVP_MD_CTX_free(ctx); }
};
#endif

Hashes hash_file(const fs::path& path, std::vector<unsigned char>* head_out) {
    Hashes h;
    std::ifstream in(path, std::ios::binary);
    if (!in) return h;
#if defined(_WIN32)
    BcryptHash md5, sha1, sha256;
    if (!md5.init(BCRYPT_MD5_ALGORITHM) || !sha1.init(BCRYPT_SHA1_ALGORITHM) ||
        !sha256.init(BCRYPT_SHA256_ALGORITHM)) return h;
#else
    EvpHash md5, sha1, sha256;
    if (!md5.init(EVP_md5()) || !sha1.init(EVP_sha1()) || !sha256.init(EVP_sha256()))
        return h;
#endif
    std::array<char, 1 << 20> buf;
    while (in) {
        in.read(buf.data(), buf.size());
        std::streamsize n = in.gcount();
        if (n <= 0) break;
        auto* d = reinterpret_cast<unsigned char*>(buf.data());
        md5.update(d, n); sha1.update(d, n); sha256.update(d, n);
        h.size += static_cast<uint64_t>(n);
        if (head_out && head_out->size() < 256 * 1024) {
            size_t take = std::min<size_t>(256 * 1024 - head_out->size(), n);
            head_out->insert(head_out->end(), d, d + take);
        }
    }
    h.md5 = md5.finish(16); h.sha1 = sha1.finish(20); h.sha256 = sha256.finish(32);
    h.ok = true;
    return h;
}

// ---- heuristics -----------------------------------------------------------
double entropy(const unsigned char* data, size_t len) {
    if (!len) return 0.0;
    std::array<uint64_t, 256> counts{};
    for (size_t i = 0; i < len; ++i) counts[data[i]]++;
    double e = 0.0;
    for (auto c : counts) if (c) {
        double p = static_cast<double>(c) / len;
        e -= p * std::log2(p);
    }
    return e;
}

const std::set<std::string>& exec_ext() {
    static const std::set<std::string> s = {".exe", ".dll", ".scr", ".com", ".msi",
        ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".hta", ".jar", ".lnk"};
    return s;
}
const std::set<std::string>& doc_ext() {
    static const std::set<std::string> s = {".pdf", ".doc", ".docx", ".xls",
        ".xlsx", ".jpg", ".png", ".txt", ".zip"};
    return s;
}

std::vector<std::string> suffixes_of(const fs::path& p) {
    std::vector<std::string> out;
    std::string name = p.filename().string();
    size_t pos = 0;
    while ((pos = name.find('.', pos)) != std::string::npos) {
        out.push_back(lower(name.substr(pos, name.find('.', pos + 1) == std::string::npos
            ? std::string::npos : name.find('.', pos + 1) - pos)));
        ++pos;
    }
    return out;
}

// PE: verify signature, return max section entropy (0 if not a PE).
double pe_max_section_entropy(const fs::path& path,
                              const std::vector<unsigned char>& head) {
    if (head.size() < 0x40 || head[0] != 'M' || head[1] != 'Z') return 0.0;
    uint32_t pe_off = head[0x3C] | (head[0x3D] << 8) | (head[0x3E] << 16) |
                      (static_cast<uint32_t>(head[0x3F]) << 24);
    std::ifstream in(path, std::ios::binary);
    if (!in) return 0.0;
    in.seekg(pe_off);
    std::array<unsigned char, 24> coff{};
    in.read(reinterpret_cast<char*>(coff.data()), coff.size());
    if (in.gcount() < 24 || std::memcmp(coff.data(), "PE\0\0", 4) != 0) return 0.0;
    uint16_t sections = coff[6] | (coff[7] << 8);
    uint16_t opt_size = coff[20] | (coff[21] << 8);
    in.seekg(pe_off + 24 + opt_size);
    double best = 0.0;
    for (int i = 0; i < sections && i < 96; ++i) {
        std::array<unsigned char, 40> sec{};
        in.read(reinterpret_cast<char*>(sec.data()), sec.size());
        if (in.gcount() < 40) break;
        uint32_t raw_size = sec[16] | (sec[17] << 8) | (sec[18] << 16) |
                            (static_cast<uint32_t>(sec[19]) << 24);
        uint32_t raw_ptr = sec[20] | (sec[21] << 8) | (sec[22] << 16) |
                           (static_cast<uint32_t>(sec[23]) << 24);
        if (!raw_size || raw_size > 64u * 1024 * 1024) continue;
        std::streampos here = in.tellg();
        in.seekg(raw_ptr);
        std::vector<unsigned char> data(std::min<uint32_t>(raw_size, 1 << 20));
        in.read(reinterpret_cast<char*>(data.data()), data.size());
        best = std::max(best, entropy(data.data(), in.gcount()));
        in.seekg(here);
    }
    return best;
}

struct Verdict {
    std::string path, sha256, md5, sha1, status = "clean", name, source;
    uint64_t size = 0; int score = 0;
    std::vector<std::string> reasons;
    std::string to_json() const {
        std::ostringstream o;
        o << "{\"path\":\"" << json_escape(path) << "\",\"sha256\":\"" << sha256
          << "\",\"md5\":\"" << md5 << "\",\"sha1\":\"" << sha1
          << "\",\"size\":" << size << ",\"status\":\"" << status
          << "\",\"name\":\"" << json_escape(name) << "\",\"source\":\"" << source
          << "\",\"score\":" << score << ",\"reasons\":[";
        for (size_t i = 0; i < reasons.size(); ++i)
            o << (i ? "," : "") << "\"" << json_escape(reasons[i]) << "\"";
        o << "]}";
        return o.str();
    }
};

using HashDb = std::unordered_map<std::string, std::string>;

HashDb load_hash_list(const char* path) {
    HashDb db;
    if (!path) return db;
    std::ifstream in(path);
    std::string line;
    while (std::getline(in, line)) {
        std::istringstream ss(line);
        std::string hash, name;
        if (!(ss >> hash)) continue;
        if (hash[0] == '#') continue;
        std::getline(ss, name);
        size_t b = name.find_first_not_of(" \t,;");
        name = (b == std::string::npos) ? "KnownBad" : name.substr(b);
        hash = lower(hash);
        if (hash.size() == 32 || hash.size() == 40 || hash.size() == 64)
            db[hash] = name;
    }
    return db;
}

Verdict scan_one(const fs::path& path, const HashDb& db) {
    Verdict v; v.path = path.string();
    std::vector<unsigned char> head;
    Hashes h = hash_file(path, &head);
    if (!h.ok) { v.status = "error"; v.reasons = {"cannot read file"}; return v; }
    v.md5 = h.md5; v.sha1 = h.sha1; v.sha256 = h.sha256; v.size = h.size;

    for (const std::string& key : {h.sha256, h.sha1, h.md5}) {
        auto it = db.find(key);
        if (it != db.end()) {
            v.status = "malicious"; v.name = it->second; v.source = "hash-db";
            v.score = 100; return v;
        }
    }
    std::string head_str(head.begin(), head.end());
    if (head_str.find(kEicar) != std::string::npos) {
        v.status = "malicious"; v.name = "EICAR-Test-File"; v.source = "eicar";
        v.score = 100; return v;
    }

    auto suffixes = suffixes_of(path);
    std::string ext = suffixes.empty() ? "" : suffixes.back();
    std::set<std::string> parts;
    for (auto& part : path) parts.insert(lower(part.string()));
    bool in_temp = parts.count("temp") || parts.count("tmp") || parts.count("appdata");

    if (suffixes.size() >= 2 && doc_ext().count(suffixes[suffixes.size() - 2]) &&
        exec_ext().count(ext)) {
        v.score += 50;
        v.reasons.push_back("double extension " + suffixes[suffixes.size() - 2] + ext);
    }
    if (exec_ext().count(ext) && in_temp) {
        v.score += 25; v.reasons.push_back("executable/script in Temp/AppData");
    }
    if ((ext == ".ps1" || ext == ".vbs" || ext == ".js" || ext == ".hta") && in_temp) {
        v.score += 25; v.reasons.push_back("script in Temp/AppData");
    }
    if (head.size() >= 2 && head[0] == 'M' && head[1] == 'Z') {
        double ent = entropy(head.data(), head.size());
        if (ent > 7.2) {
            v.score += 20;
            char buf[64]; std::snprintf(buf, sizeof buf, "high-entropy PE head (%.2f)", ent);
            v.reasons.push_back(buf);
        }
        double sec_ent = pe_max_section_entropy(path, head);
        if (sec_ent > 7.4) {
            v.score += 15;
            char buf[80];
            std::snprintf(buf, sizeof buf, "packed-looking PE section (entropy %.2f)", sec_ent);
            v.reasons.push_back(buf);
        }
        static const std::set<std::string> pe_ext = {".exe", ".dll", ".scr", ".com",
                                                     ".sys", ".ocx", ".cpl"};
        if (!pe_ext.count(ext)) {
            v.score += 30;
            v.reasons.push_back("PE executable with non-executable extension");
        }
    }
    std::error_code ec;
    if (fs::exists(fs::path(path.string() + ":Zone.Identifier"), ec)) {
        v.reasons.push_back("downloaded file (Zone.Identifier)");
        if (exec_ext().count(ext)) v.score += 10;
    }
    if (v.score >= 50) v.status = "suspicious";
    return v;
}


// ---- SQLite hash DB -------------------------------------------------------
std::pair<std::string, std::string> db_lookup(sc_sqlite::Connection& conn,
                                              const Hashes& h) {
    for (const std::string& key : {h.sha256, h.sha1, h.md5}) {
        sc_sqlite::Statement st(conn, "SELECT name,source FROM hashes WHERE hash=?");
        if (!st.ok()) break;
        st.bind(1, key);
        if (st.step_row()) return {st.text(0), st.text(1)};
    }
    return {"", ""};
}

// ---- subprocess engines (ClamAV / YARA) -----------------------------------
std::string which_tool(const std::vector<std::string>& names, const char* env_var) {
    if (const char* env = std::getenv(env_var); env && *env) return env;
    const char* path_env = std::getenv("PATH");
    std::vector<fs::path> dirs;
    if (path_env) {
        std::string p = path_env;
#if defined(_WIN32)
        char sep = ';';
#else
        char sep = ':';
#endif
        size_t start = 0;
        while (start <= p.size()) {
            size_t pos = p.find(sep, start);
            dirs.push_back(p.substr(start, pos == std::string::npos ? pos : pos - start));
            if (pos == std::string::npos) break;
            start = pos + 1;
        }
    }
    dirs.push_back(fs::current_path() / "tools" / "clamav");
    dirs.push_back(fs::current_path() / "tools" / "yara");
    dirs.push_back(fs::current_path() / "tools");
    for (auto& d : dirs)
        for (auto& n : names) {
            std::error_code ec;
            if (fs::is_regular_file(d / n, ec)) return (d / n).string();
        }
    return "";
}

std::string clamav_exe() {
#if defined(_WIN32)
    std::string d = which_tool({"clamdscan.exe"}, "SHIELDCLEAN_CLAMDSCAN");
    return d.empty() ? which_tool({"clamscan.exe"}, "SHIELDCLEAN_CLAMSCAN") : d;
#else
    std::string d = which_tool({"clamdscan"}, "SHIELDCLEAN_CLAMDSCAN");
    return d.empty() ? which_tool({"clamscan"}, "SHIELDCLEAN_CLAMSCAN") : d;
#endif
}
std::string yara_exe() {
#if defined(_WIN32)
    return which_tool({"yara64.exe", "yara.exe"}, "SHIELDCLEAN_YARA");
#else
    return which_tool({"yara"}, "SHIELDCLEAN_YARA");
#endif
}

// path -> signature
std::unordered_map<std::string, std::string>
clamav_scan_paths(const std::vector<fs::path>& files) {
    std::unordered_map<std::string, std::string> hits;
    std::string exe = clamav_exe();
    if (exe.empty() || files.empty()) return hits;
    fs::path list = fs::temp_directory_path() /
        ("shieldclean-clam-" + std::to_string(
#if defined(_WIN32)
            GetCurrentProcessId()
#else
            getpid()
#endif
            ) + ".txt");
    {
        std::ofstream out(list);
        for (auto& f : files) out << f.string() << "\n";
    }
    auto r = sc_proc::run({exe, "--infected", "--no-summary",
                           "--file-list=" + list.string()});
    std::error_code ec; fs::remove(list, ec);
    std::istringstream lines(r.out); std::string line;
    while (std::getline(lines, line)) {
        // "<path>: <signature> FOUND" — path may contain colons (C:\...)
        if (line.size() < 7 || line.substr(line.size() - 6) != " FOUND") continue;
        std::string body = line.substr(0, line.size() - 6);
        size_t colon = body.rfind(": ");
        if (colon == std::string::npos) continue;
        hits[body.substr(0, colon)] = body.substr(colon + 2);
    }
    return hits;
}

// path -> rule names
std::unordered_map<std::string, std::vector<std::string>>
yara_scan_paths(const std::vector<fs::path>& files, const char* rules_dir) {
    std::unordered_map<std::string, std::vector<std::string>> hits;
    std::string exe = yara_exe();
    if (exe.empty() || files.empty() || !rules_dir) return hits;
    std::vector<fs::path> rule_files;
    std::error_code ec;
    if (fs::is_regular_file(rules_dir, ec)) rule_files.push_back(rules_dir);
    else if (fs::is_directory(rules_dir, ec))
        for (auto& e : fs::recursive_directory_iterator(rules_dir, ec)) {
            std::string ext = lower(e.path().extension().string());
            if (e.is_regular_file(ec) && (ext == ".yar" || ext == ".yara"))
                rule_files.push_back(e.path());
        }
    std::sort(rule_files.begin(), rule_files.end());
    for (auto& rule : rule_files) {
        std::vector<std::string> argv = {exe, "-w", rule.string()};
        for (auto& f : files) argv.push_back(f.string());
        auto r = sc_proc::run(argv);
        std::istringstream lines(r.out); std::string line;
        while (std::getline(lines, line)) {
            size_t sp = line.find(' ');
            if (sp == std::string::npos) continue;
            std::string rule_name = line.substr(0, sp);
            bool valid = !rule_name.empty() &&
                (std::isalpha((unsigned char)rule_name[0]) || rule_name[0] == '_');
            for (char c : rule_name)
                valid = valid && (std::isalnum((unsigned char)c) || c == '_');
            if (valid) hits[line.substr(sp + 1)].push_back(rule_name);
        }
    }
    return hits;
}

bool yara_malicious(const std::vector<std::string>& rules) {
    for (auto& r : rules)
        if (r.rfind("MAL_", 0) == 0 || r.rfind("EICAR", 0) == 0 ||
            r.rfind("ShieldClean_Malicious", 0) == 0)
            return true;
    return false;
}

// ---- quarantine (Python-compatible index.json) ----------------------------
struct QRecord {
    std::string id, original_path, stored, sha256, name, source;
    long long time = 0;
};

std::string json_field(const std::string& obj, const std::string& key) {
    std::string needle = "\"" + key + "\"";
    size_t pos = obj.find(needle);
    if (pos == std::string::npos) return "";
    pos = obj.find(':', pos + needle.size());
    if (pos == std::string::npos) return "";
    pos = obj.find('"', pos);
    if (pos == std::string::npos) return "";
    std::string out;
    for (size_t i = pos + 1; i < obj.size(); ++i) {
        if (obj[i] == '\\' && i + 1 < obj.size()) {
            char n = obj[++i];
            out += (n == 'n' ? '\n' : n == 't' ? '\t' : n == 'r' ? '\r' : n);
        } else if (obj[i] == '"') break;
        else out += obj[i];
    }
    return out;
}

std::vector<QRecord> q_load(const fs::path& dir) {
    std::vector<QRecord> records;
    std::ifstream in(dir / "index.json");
    if (!in) return records;
    std::string text((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
    size_t pos = 0;
    while ((pos = text.find('{', pos)) != std::string::npos) {
        size_t end = text.find('}', pos);
        if (end == std::string::npos) break;
        std::string obj = text.substr(pos, end - pos + 1);
        QRecord r;
        r.id = json_field(obj, "id");
        r.original_path = json_field(obj, "original_path");
        r.stored = json_field(obj, "stored");
        r.sha256 = json_field(obj, "sha256");
        r.name = json_field(obj, "name");
        r.source = json_field(obj, "source");
        if (!r.id.empty()) records.push_back(r);
        pos = end + 1;
    }
    return records;
}

void q_save(const fs::path& dir, const std::vector<QRecord>& records) {
    std::ofstream out(dir / "index.json");
    out << "[\n";
    for (size_t i = 0; i < records.size(); ++i) {
        auto& r = records[i];
        out << "  {\"id\": \"" << json_escape(r.id)
            << "\", \"original_path\": \"" << json_escape(r.original_path)
            << "\", \"stored\": \"" << json_escape(r.stored)
            << "\", \"sha256\": \"" << json_escape(r.sha256)
            << "\", \"name\": \"" << json_escape(r.name)
            << "\", \"source\": \"" << json_escape(r.source)
            << "\", \"time\": " << r.time << "}" << (i + 1 < records.size() ? "," : "")
            << "\n";
    }
    out << "]\n";
}

std::string q_record_json(const QRecord& r) {
    std::ostringstream o;
    o << "{\"id\":\"" << json_escape(r.id) << "\",\"original_path\":\""
      << json_escape(r.original_path) << "\",\"stored\":\"" << json_escape(r.stored)
      << "\",\"sha256\":\"" << json_escape(r.sha256) << "\",\"name\":\""
      << json_escape(r.name) << "\",\"source\":\"" << json_escape(r.source)
      << "\",\"time\":" << r.time << "}";
    return o.str();
}

std::string make_qid() {
    // 12 hex chars, same shape as Python uuid4().hex[:12]
    static std::atomic<unsigned long long> counter{0};
    static std::random_device rd;
    unsigned long long x = (static_cast<unsigned long long>(rd()) << 32) ^ rd() ^
                           static_cast<unsigned long long>(std::time(nullptr)) *
                               2654435761ull +
                           counter.fetch_add(1) * 40503ull +
#if defined(_WIN32)
                           GetCurrentProcessId();
#else
                           getpid();
#endif
    char buf[16];
    std::snprintf(buf, sizeof buf, "%012llx", x & 0xFFFFFFFFFFFFull);
    return buf;
}

bool move_file(const fs::path& src, const fs::path& dest) {
    std::error_code ec;
    fs::rename(src, dest, ec);
    if (!ec) return true;
    // cross-volume: copy + remove
    if (fs::copy_file(src, dest, fs::copy_options::overwrite_existing, ec)) {
        fs::remove(src, ec);
        return true;
    }
    return false;
}

}  // namespace

extern "C" {

SC_API const char* sc_version(void) { return kVersion; }

SC_API char* sc_scan_file_json(const char* path, const char* hash_list_path) {
    if (!path) return dup_cstr("{\"status\":\"error\",\"reasons\":[\"no path\"]}");
    return dup_cstr(scan_one(fs::path(path), load_hash_list(hash_list_path)).to_json());
}

SC_API char* sc_hash_file_json(const char* path) {
    if (!path) return dup_cstr("{}");
    Hashes h = hash_file(fs::path(path), nullptr);
    std::ostringstream o;
    o << "{\"path\":\"" << json_escape(path) << "\",\"md5\":\"" << h.md5
      << "\",\"sha1\":\"" << h.sha1 << "\",\"sha256\":\"" << h.sha256
      << "\",\"size\":" << h.size << ",\"ok\":" << (h.ok ? "true" : "false") << "}";
    return dup_cstr(o.str());
}

SC_API char* sc_scan_dir_json(const char* path, const char* hash_list_path,
                              int recursive, int include_clean) {
    if (!path) return dup_cstr("[]");
    HashDb db = load_hash_list(hash_list_path);
    std::vector<fs::path> files;
    std::error_code ec;
    if (fs::is_regular_file(path, ec)) {
        files.push_back(path);
    } else if (recursive) {
        for (auto& e : fs::recursive_directory_iterator(path, ec))
            if (e.is_regular_file(ec) && !e.is_symlink(ec)) files.push_back(e.path());
    } else {
        for (auto& e : fs::directory_iterator(path, ec))
            if (e.is_regular_file(ec) && !e.is_symlink(ec)) files.push_back(e.path());
    }
    std::vector<Verdict> results(files.size());
    std::atomic<size_t> next{0};
    unsigned threads = std::max(1u, std::thread::hardware_concurrency());
    std::vector<std::thread> pool;
    for (unsigned t = 0; t < threads; ++t)
        pool.emplace_back([&] {
            for (size_t i = next.fetch_add(1); i < files.size(); i = next.fetch_add(1))
                results[i] = scan_one(files[i], db);
        });
    for (auto& th : pool) th.join();

    std::ostringstream o; o << "[";
    bool first = true;
    for (auto& v : results) {
        if (!include_clean && v.status == "clean") continue;
        o << (first ? "" : ",") << v.to_json(); first = false;
    }
    o << "]";
    return dup_cstr(o.str());
}


SC_API char* sc_scan_dir_ex_json(const char* path, const char* hash_list_path,
                                 const char* db_path, int recursive,
                                 int include_clean, int use_clamav, int use_yara,
                                 const char* yara_rules_dir) {
    if (!path) return dup_cstr("[]");
    HashDb list_db = load_hash_list(hash_list_path);
    std::vector<fs::path> files;
    std::error_code ec;
    if (fs::is_regular_file(path, ec)) files.push_back(path);
    else if (recursive) {
        for (auto& e : fs::recursive_directory_iterator(path, ec))
            if (e.is_regular_file(ec) && !e.is_symlink(ec)) files.push_back(e.path());
    } else {
        for (auto& e : fs::directory_iterator(path, ec))
            if (e.is_regular_file(ec) && !e.is_symlink(ec)) files.push_back(e.path());
    }
    // Engine batch scans first (one process each), then per-file verdicts.
    auto clam_hits = use_clamav ? clamav_scan_paths(files)
                                : std::unordered_map<std::string, std::string>{};
    auto yara_hits = use_yara ? yara_scan_paths(files, yara_rules_dir)
                              : std::unordered_map<std::string, std::vector<std::string>>{};
    std::vector<Verdict> results(files.size());
    std::atomic<size_t> next{0};
    unsigned threads = std::max(1u, std::thread::hardware_concurrency());
    std::vector<std::thread> pool;
    for (unsigned t = 0; t < threads; ++t)
        pool.emplace_back([&] {
            // Each thread gets its own SQLite connection (no shared stmt state).
            std::unique_ptr<sc_sqlite::Connection> conn;
            if (db_path) conn = std::make_unique<sc_sqlite::Connection>(db_path);
            for (size_t i = next.fetch_add(1); i < files.size(); i = next.fetch_add(1)) {
                Verdict v = scan_one(files[i], list_db);
                if (v.status != "malicious" && conn && conn->ok()) {
                    Hashes h; h.md5 = v.md5; h.sha1 = v.sha1; h.sha256 = v.sha256;
                    auto hit = db_lookup(*conn, h);
                    if (!hit.first.empty()) {
                        v.status = "malicious"; v.name = hit.first;
                        v.source = hit.second.empty() ? "hash-db" : hit.second;
                        v.score = 100;
                    }
                }
                auto cit = clam_hits.find(files[i].string());
                if (v.status != "malicious" && cit != clam_hits.end()) {
                    v.status = "malicious"; v.name = cit->second;
                    v.source = "clamav"; v.score = 100;
                }
                auto yit = yara_hits.find(files[i].string());
                if (v.status != "malicious" && yit != yara_hits.end()) {
                    std::string joined;
                    for (size_t k = 0; k < yit->second.size(); ++k)
                        joined += (k ? ", " : "") + yit->second[k];
                    v.reasons.push_back("YARA: " + joined);
                    if (yara_malicious(yit->second)) {
                        v.status = "malicious"; v.name = joined;
                        v.source = "yara"; v.score = 100;
                    } else {
                        v.score += 40;
                        if (v.name.empty()) { v.name = joined; v.source = "yara"; }
                        if (v.score >= 50) v.status = "suspicious";
                    }
                }
                results[i] = v;
            }
        });
    for (auto& th : pool) th.join();
    std::ostringstream o; o << "[";
    bool first = true;
    for (auto& v : results) {
        if (!include_clean && v.status == "clean") continue;
        o << (first ? "" : ",") << v.to_json(); first = false;
    }
    o << "]";
    return dup_cstr(o.str());
}

SC_API char* sc_db_stats_json(const char* db_path) {
    if (!db_path) return dup_cstr("{\"ok\":false,\"error\":\"no db path\"}");
    sc_sqlite::Connection conn(db_path);
    if (!conn.ok()) return dup_cstr("{\"ok\":false,\"error\":\"sqlite unavailable\"}");
    long long total = 0;
    { sc_sqlite::Statement st(conn, "SELECT COUNT(*) FROM hashes");
      if (st.ok() && st.step_row()) total = st.integer(0); }
    std::ostringstream o;
    o << "{\"ok\":true,\"path\":\"" << json_escape(db_path) << "\",\"total\":" << total
      << ",\"by_source\":{";
    sc_sqlite::Statement st(conn, "SELECT source,COUNT(*) FROM hashes GROUP BY source");
    bool first = true;
    while (st.ok() && st.step_row()) {
        o << (first ? "" : ",") << "\"" << json_escape(st.text(0)) << "\":"
          << st.integer(1);
        first = false;
    }
    o << "}}";
    return dup_cstr(o.str());
}

SC_API char* sc_db_import_list_json(const char* db_path, const char* list_path,
                                    const char* source) {
    if (!db_path || !list_path)
        return dup_cstr("{\"ok\":false,\"error\":\"need db and list paths\"}");
    HashDb rows = load_hash_list(list_path);
    sc_sqlite::Connection conn(db_path);
    if (!conn.ok()) return dup_cstr("{\"ok\":false,\"error\":\"sqlite unavailable\"}");
    long long now = static_cast<long long>(std::time(nullptr));
    long long added = 0;
    sc_sqlite::api().exec(conn.db, "BEGIN", nullptr, nullptr, nullptr);
    for (auto& [hash, name] : rows) {
        sc_sqlite::Statement st(conn,
            "INSERT OR IGNORE INTO hashes VALUES (?,?,?,?,?)");
        if (!st.ok()) break;
        st.bind(1, hash); st.bind(2, name.substr(0, 200));
        st.bind(3, std::string(source ? source : "core-import"));
        st.bind(4, now); st.bind(5, now);
        st.step();
        sc_sqlite::Statement ch(conn, "SELECT changes()");
        if (ch.ok() && ch.step_row() && ch.integer(0) > 0) ++added;
    }
    sc_sqlite::api().exec(conn.db, "COMMIT", nullptr, nullptr, nullptr);
    std::ostringstream o;
    o << "{\"ok\":true,\"added\":" << added << ",\"total_seen\":" << rows.size() << "}";
    return dup_cstr(o.str());
}

SC_API char* sc_quarantine_add_json(const char* quarantine_dir, const char* path,
                                    const char* name, const char* source,
                                    const char* sha256) {
    if (!quarantine_dir || !path)
        return dup_cstr("{\"ok\":false,\"error\":\"need dir and path\"}");
    fs::path dir(quarantine_dir), src(path);
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (!fs::is_regular_file(src, ec))
        return dup_cstr("{\"ok\":false,\"error\":\"file not found\"}");
    QRecord r;
    r.id = make_qid();
    r.original_path = src.string();
    r.stored = (dir / (r.id + ".quarantine")).string();
    r.sha256 = sha256 ? sha256 : "";
    r.name = name ? name : "";
    r.source = source ? source : "";
    r.time = static_cast<long long>(std::time(nullptr));
    if (!move_file(src, r.stored))
        return dup_cstr("{\"ok\":false,\"error\":\"move failed\"}");
    fs::permissions(r.stored, fs::perms::owner_read | fs::perms::owner_write,
                    fs::perm_options::replace, ec);
    auto records = q_load(dir);
    records.push_back(r);
    q_save(dir, records);
    return dup_cstr("{\"ok\":true,\"record\":" + q_record_json(r) + "}");
}

SC_API char* sc_quarantine_list_json(const char* quarantine_dir) {
    if (!quarantine_dir) return dup_cstr("[]");
    auto records = q_load(fs::path(quarantine_dir));
    std::ostringstream o; o << "[";
    for (size_t i = 0; i < records.size(); ++i)
        o << (i ? "," : "") << q_record_json(records[i]);
    o << "]";
    return dup_cstr(o.str());
}

SC_API char* sc_quarantine_restore_json(const char* quarantine_dir, const char* id) {
    if (!quarantine_dir || !id) return dup_cstr("{\"ok\":false}");
    fs::path dir(quarantine_dir);
    auto records = q_load(dir);
    for (size_t i = 0; i < records.size(); ++i) {
        if (records[i].id != id) continue;
        fs::path dest(records[i].original_path);
        std::error_code ec;
        if (fs::exists(dest, ec))
            return dup_cstr("{\"ok\":false,\"error\":\"refusing to overwrite\"}");
        fs::create_directories(dest.parent_path(), ec);
        if (!move_file(records[i].stored, dest))
            return dup_cstr("{\"ok\":false,\"error\":\"move failed\"}");
        std::string restored = dest.string();
        records.erase(records.begin() + i);
        q_save(dir, records);
        return dup_cstr("{\"ok\":true,\"restored\":\"" + json_escape(restored) + "\"}");
    }
    return dup_cstr("{\"ok\":false,\"error\":\"no such quarantine id\"}");
}

SC_API char* sc_quarantine_delete_json(const char* quarantine_dir, const char* id) {
    if (!quarantine_dir || !id) return dup_cstr("{\"ok\":false}");
    fs::path dir(quarantine_dir);
    auto records = q_load(dir);
    for (size_t i = 0; i < records.size(); ++i) {
        if (records[i].id != id) continue;
        std::error_code ec;
        fs::remove(records[i].stored, ec);
        records.erase(records.begin() + i);
        q_save(dir, records);
        return dup_cstr("{\"ok\":true}");
    }
    return dup_cstr("{\"ok\":false,\"error\":\"no such quarantine id\"}");
}

SC_API char* sc_engines_status_json(void) {
    std::string clam = clamav_exe(), yara = yara_exe();
    auto version = [](const std::string& exe) {
        if (exe.empty()) return std::string();
        auto r = sc_proc::run({exe, "--version"});
        std::istringstream ss(r.out); std::string first;
        std::getline(ss, first);
        return first;
    };
    std::ostringstream o;
    o << "{\"clamav\":{\"exe\":\"" << json_escape(clam) << "\",\"version\":\""
      << json_escape(version(clam)) << "\",\"ready\":" << (!clam.empty())
      << "},\"yara\":{\"exe\":\"" << json_escape(yara) << "\",\"version\":\""
      << json_escape(version(yara)) << "\",\"ready\":" << (!yara.empty())
      << "},\"sqlite\":" << (sc_sqlite::api().ok ? "true" : "false") << "}";
    return dup_cstr(o.str());
}

SC_API void sc_free(char* p) { std::free(p); }

}  // extern "C"
