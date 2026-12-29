#!/usr/bin/env python3
"""Generate seed corpus for the PE-parser fuzzer (fuzz_pe.cpp).

Usage: python3 make_corpus.py [output_dir]   (default: ./corpus)

Seeds are harmless synthetic PE-like files: a valid minimal PE,
truncated headers, extreme e_lfanew / section counts / optional-header
sizes, overlapping sections, section raw pointers past EOF, the EICAR
test string, and deterministic random blobs. No real malware.
"""
import random
import struct
import sys
from pathlib import Path

EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def pe(sections, pe_off=0x80, opt_size=0xE0, section_count=None,
       raw_fill=b"\x90", total=None):
    """Build a PE-like file. sections: list of (raw_size, raw_ptr)."""
    if section_count is None:
        section_count = len(sections)
    size = total or max([pe_off + 24 + opt_size + 40 * max(len(sections), 1)]
                        + [p + s for s, p in sections] + [512])
    buf = bytearray(size)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_off)
    if pe_off + 24 <= size:
        buf[pe_off:pe_off + 4] = b"PE\0\0"
        struct.pack_into("<H", buf, pe_off + 4, 0x8664)   # machine x64
        struct.pack_into("<H", buf, pe_off + 6, section_count)
        struct.pack_into("<H", buf, pe_off + 20, opt_size)
        table = pe_off + 24 + opt_size
        for i, (raw_size, raw_ptr) in enumerate(sections):
            off = table + 40 * i
            if off + 40 > size:
                break
            buf[off:off + 8] = b".text\0\0\0" if i == 0 else b".data\0\0\0"
            struct.pack_into("<I", buf, off + 16, raw_size)
            struct.pack_into("<I", buf, off + 20, raw_ptr)
            for j in range(raw_ptr, min(raw_ptr + raw_size, size)):
                buf[j] = raw_fill[j % len(raw_fill)]
    return bytes(buf)


def main():
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "corpus")
    out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(20261229)
    seeds = {
        # Valid minimal PE, one low-entropy section.
        "valid-minimal.exe": pe([(0x200, 0x200)]),
        # Valid PE, high-entropy (random) section -> packed heuristic.
        "valid-packed.exe": pe([(0x400, 0x200)],
                               raw_fill=bytes(rng.randrange(256)
                                              for _ in range(1024))),
        # Two overlapping sections pointing at the same raw data.
        "overlapping-sections.exe": pe([(0x200, 0x200), (0x200, 0x200)]),
        # Section raw pointer/size past EOF.
        "section-past-eof.exe": pe([(0x100000, 0x7FFFFFF0)], total=1024),
        # Huge claimed section size (over the 64 MB guard).
        "section-huge.exe": pe([(0xFFFFFFFF, 0x200)], total=1024),
        # Extreme section counts.
        "sections-96.exe": pe([(0x10, 0x400)] * 4, section_count=96,
                              total=8192),
        "sections-65535.exe": pe([(0x10, 0x400)], section_count=0xFFFF,
                                 total=2048),
        "sections-0.exe": pe([], section_count=0),
        # Extreme optional-header size (section table past EOF).
        "optsize-huge.exe": pe([(0x200, 0x200)], opt_size=0xFFFF),
        "optsize-0.exe": pe([(0x200, 0x200)], opt_size=0),
        # e_lfanew extremes.
        "elfanew-0.exe": pe([(0x200, 0x200)], pe_off=0),
        "elfanew-max.exe": pe([(0x200, 0x200)], pe_off=0xFFFFFFF0,
                              total=512),
        "elfanew-into-header.exe": pe([(0x200, 0x200)], pe_off=0x3C),
        # Truncations at every interesting boundary.
        "truncated-mz.exe": b"MZ",
        "truncated-dos.exe": pe([(0x200, 0x200)])[:0x40],
        "truncated-coff.exe": pe([(0x200, 0x200)])[:0x80 + 10],
        "truncated-section.exe": pe([(0x200, 0x200)])[:0x80 + 24 + 0xE0 + 20],
        # MZ but no PE signature; PE signature but no MZ.
        "mz-only.exe": b"MZ" + bytes(510),
        "pe-only.exe": bytes(0x80) + b"PE\0\0" + bytes(256),
        # EICAR, plain and embedded in a PE.
        "eicar.com": EICAR,
        "eicar-in-pe.exe": pe([(len(EICAR), 0x200)], raw_fill=EICAR),
        # Empty and tiny files.
        "empty.exe": b"",
        "one-byte.exe": b"M",
        # Deterministic random blobs, with and without MZ.
        "random.bin": bytes(rng.randrange(256) for _ in range(4096)),
        "random-mz.exe": b"MZ" + bytes(rng.randrange(256) for _ in range(4094)),
    }
    for name, data in seeds.items():
        (out / name).write_bytes(data)
    print(f"wrote {len(seeds)} seeds to {out}")


if __name__ == "__main__":
    main()
