# PE-parser fuzzing

The PE parser (`pe_max_section_entropy` in `../src/shieldcore.cpp`)
parses fully untrusted files, so it is fuzzed.

## Standalone harness (g++/MSVC, no libFuzzer needed)

```sh
python3 fuzz/make_corpus.py fuzz/corpus
cmake -S . -B build-fuzz -DSHIELDCLEAN_FUZZ=ON
cmake --build build-fuzz --target fuzz_pe
./build-fuzz/fuzz_pe --corpus fuzz/corpus --iterations 200000 --seed 1
# or time-bound: --seconds 60 --iterations 100000000
```

Built with ASAN+UBSAN on non-Windows. Mutations are deterministic
for a given `--seed`, so a crash reproduces with the same command.
The corpus directory is generated (see `.gitignore`); regenerate it
with `make_corpus.py` instead of committing binaries.

## libFuzzer (clang)

```sh
cmake -S . -B build-fuzz -DSHIELDCLEAN_FUZZ=ON -DSHIELDCLEAN_LIBFUZZER=ON \
      -DCMAKE_CXX_COMPILER=clang++
cmake --build build-fuzz --target fuzz_pe
python3 fuzz/make_corpus.py fuzz/corpus
./build-fuzz/fuzz_pe fuzz/corpus -max_total_time=300
```

## Baseline run

2026-12-29, g++ 13.3 ASAN+UBSAN, seed 1: **200,000 iterations in
119 s, no crash / no sanitizer report.** Parser hardening done in
the same change: all header offsets/sizes validated against the
real file size in 64-bit arithmetic, section-table and raw-data
reads clamped to bytes actually present.
