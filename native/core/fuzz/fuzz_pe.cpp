// ShieldClean PE-parser fuzz harness.
//
// Two modes from one source file:
//  1. libFuzzer (clang, -DSHIELDCLEAN_LIBFUZZER -fsanitize=fuzzer,address):
//     LLVMFuzzerTestOneInput writes the input to a temp file and runs
//     the full scan path (hashing + heuristics + PE section entropy).
//  2. Standalone mutational harness (g++/MSVC, no libFuzzer): seeds
//     from a corpus directory, mutates deterministically from --seed,
//     same scan path. Build with ASAN+UBSAN via CMake option
//     SHIELDCLEAN_FUZZ=ON (see CMakeLists.txt).
//
// Standalone usage:
//   fuzz_pe [--corpus DIR] [--iterations N] [--seconds S] [--seed N]
//           [--keep-crashes DIR]
// Exit 0 = clean run. A crash under ASAN/UBSAN aborts with a report;
// the offending input is left in the temp file path printed at start
// (and copied to --keep-crashes if given, on SIGABRT best-effort is
// not attempted: rerun with same --seed to reproduce deterministically).
#include "shieldclean/shieldcore.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <random>
#include <string>
#include <vector>
#include <chrono>

namespace fs = std::filesystem;

namespace {

// One temp file reused for every input (rewritten each iteration).
// .exe extension so the PE heuristics path is exercised.
fs::path temp_path() {
    static fs::path p = fs::temp_directory_path() / "shieldclean-fuzz-input.exe";
    return p;
}

void run_one(const uint8_t* data, size_t size) {
    {
        std::ofstream out(temp_path(), std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(data),
                  static_cast<std::streamsize>(size));
    }
    char* json = sc_scan_file_json(temp_path().string().c_str(), nullptr);
    if (json) sc_free(json);
    char* hash = sc_hash_file_json(temp_path().string().c_str());
    if (hash) sc_free(hash);
}

}  // namespace

#if defined(SHIELDCLEAN_LIBFUZZER)
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    run_one(data, size);
    return 0;
}
#else

namespace {

std::vector<std::vector<uint8_t>> load_corpus(const fs::path& dir) {
    std::vector<std::vector<uint8_t>> seeds;
    std::error_code ec;
    if (fs::is_directory(dir, ec)) {
        for (auto& e : fs::directory_iterator(dir, ec)) {
            if (!e.is_regular_file(ec)) continue;
            std::ifstream in(e.path(), std::ios::binary);
            std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)),
                                       std::istreambuf_iterator<char>());
            if (!bytes.empty()) seeds.push_back(std::move(bytes));
        }
    }
    if (seeds.empty()) {
        // Built-in fallback seed: MZ + PE signature skeleton.
        std::vector<uint8_t> pe(512, 0);
        pe[0] = 'M'; pe[1] = 'Z';
        pe[0x3C] = 0x80;
        std::memcpy(&pe[0x80], "PE\0\0", 4);
        pe[0x86] = 1;  // 1 section
        seeds.push_back(pe);
    }
    return seeds;
}

// PE-aware mutations: most malformed-PE bugs hide in header fields,
// so bias mutations at e_lfanew, COFF header and section table.
void mutate(std::vector<uint8_t>& buf, std::mt19937_64& rng) {
    auto rnd = [&](size_t n) { return static_cast<size_t>(rng() % n); };
    int rounds = 1 + static_cast<int>(rnd(16));
    for (int r = 0; r < rounds; ++r) {
        if (buf.empty()) buf.push_back(0);
        switch (rnd(10)) {
            case 0:  // random byte flip
                buf[rnd(buf.size())] = static_cast<uint8_t>(rng());
                break;
            case 1:  // set a header-ish field to an extreme value
                if (buf.size() >= 0x40) {
                    size_t off = std::vector<size_t>{0x3C, 0x80, 0x84, 0x86,
                                                     0x94, 0x98, 0xA8}[rnd(7)];
                    if (off + 4 <= buf.size()) {
                        uint32_t v = std::vector<uint32_t>{
                            0, 1, 0xFFFF, 0x7FFFFFFF, 0xFFFFFFFF,
                            static_cast<uint32_t>(buf.size()),
                            static_cast<uint32_t>(rng())}[rnd(7)];
                        std::memcpy(&buf[off], &v, 4);
                    }
                }
                break;
            case 2:  // truncate
                buf.resize(rnd(buf.size() + 1));
                break;
            case 3:  // extend with random / zero bytes
                buf.insert(buf.end(), rnd(4096),
                           static_cast<uint8_t>(rng() & 1 ? rng() : 0));
                break;
            case 4:  // splice a chunk from elsewhere in the buffer
                if (buf.size() > 16) {
                    size_t src = rnd(buf.size()), dst = rnd(buf.size());
                    size_t n = std::min<size_t>(rnd(256), buf.size() - src);
                    for (size_t i = 0; i < n && dst + i < buf.size(); ++i)
                        buf[dst + i] = buf[src + i];
                }
                break;
            case 5:  // force MZ / PE magic at random offsets
                if (buf.size() >= 4) {
                    size_t off = rnd(buf.size() - 3);
                    std::memcpy(&buf[off], rnd(2) ? "MZ\0\0" : "PE\0\0", 4);
                }
                break;
            case 6:  // section count / optional-header size extremes
                if (buf.size() >= 0x98) {
                    uint16_t v = static_cast<uint16_t>(
                        std::vector<int>{0, 1, 96, 97, 255, 0xFFFF}[rnd(6)]);
                    std::memcpy(&buf[rnd(2) ? 0x86 : 0x94], &v, 2);
                }
                break;
            case 7:  // zero a run
                if (!buf.empty()) {
                    size_t off = rnd(buf.size());
                    size_t n = std::min<size_t>(rnd(512), buf.size() - off);
                    std::memset(&buf[off], 0, n);
                }
                break;
            case 8:  // 0xFF a run (max entropy / max fields)
                if (!buf.empty()) {
                    size_t off = rnd(buf.size());
                    size_t n = std::min<size_t>(rnd(512), buf.size() - off);
                    std::memset(&buf[off], 0xFF, n);
                }
                break;
            default:  // arithmetic on a dword
                if (buf.size() >= 4) {
                    size_t off = rnd(buf.size() - 3);
                    uint32_t v;
                    std::memcpy(&v, &buf[off], 4);
                    v += static_cast<uint32_t>(rng() % 0x10000) - 0x8000;
                    std::memcpy(&buf[off], &v, 4);
                }
                break;
        }
        if (buf.size() > 4 * 1024 * 1024) buf.resize(4 * 1024 * 1024);
    }
}

}  // namespace

int main(int argc, char** argv) {
    fs::path corpus = "fuzz/corpus";
    long long iterations = 200000;
    double seconds = 0;  // 0 = iteration-bound
    uint64_t seed = 1;
    for (int i = 1; i < argc; ++i) {
        auto next = [&](const char* what) -> const char* {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "missing value for %s\n", what);
                std::exit(2);
            }
            return argv[++i];
        };
        if (!std::strcmp(argv[i], "--corpus")) corpus = next("--corpus");
        else if (!std::strcmp(argv[i], "--iterations"))
            iterations = std::atoll(next("--iterations"));
        else if (!std::strcmp(argv[i], "--seconds"))
            seconds = std::atof(next("--seconds"));
        else if (!std::strcmp(argv[i], "--seed"))
            seed = std::strtoull(next("--seed"), nullptr, 10);
        else {
            std::fprintf(stderr,
                         "usage: fuzz_pe [--corpus DIR] [--iterations N] "
                         "[--seconds S] [--seed N]\n");
            return 2;
        }
    }
    auto seeds = load_corpus(corpus);
    std::mt19937_64 rng(seed);
    std::printf("fuzz_pe: %zu seeds from %s, seed=%llu, temp=%s\n",
                seeds.size(), corpus.string().c_str(),
                static_cast<unsigned long long>(seed),
                temp_path().string().c_str());
    auto start = std::chrono::steady_clock::now();
    long long done = 0;
    for (; done < iterations; ++done) {
        if (seconds > 0 && (done & 0x3FF) == 0) {
            double elapsed = std::chrono::duration<double>(
                                 std::chrono::steady_clock::now() - start)
                                 .count();
            if (elapsed >= seconds) break;
        }
        std::vector<uint8_t> buf = seeds[rng() % seeds.size()];
        mutate(buf, rng);
        run_one(buf.data(), buf.size());
        if (done > 0 && done % 50000 == 0)
            std::printf("  %lld iterations clean\n", done);
    }
    double elapsed = std::chrono::duration<double>(
                         std::chrono::steady_clock::now() - start)
                         .count();
    std::printf("fuzz_pe: %lld iterations in %.1fs (%.0f/s), no crash\n",
                done, elapsed, done / (elapsed > 0 ? elapsed : 1));
    return 0;
}
#endif
