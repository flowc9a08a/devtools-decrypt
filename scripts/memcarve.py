#!/usr/bin/env python3
"""Carve dex files out of an Android app's memory via adb.

Usage: python3 memcarve.py <maps.txt> <pid> <out_dir>

Reads /proc/<pid>/maps (already pulled to maps.txt), picks readable
anonymous regions of a plausible size for a decrypted dex, pulls each
region with `adb exec-out dd if=/proc/<pid>/mem`, and scans the bytes
for dex magic. Any dex found is carved using the file_size in its
header and saved to out_dir.

Best-effort: every failure is swallowed, this never fails the job.
Needs `adb root` on the emulator first (the script assumes adb is
already running as root).
"""
import os
import re
import struct
import subprocess
import sys

MAGICS = [b"dex\n035\x00", b"dex\n036\x00", b"dex\n037\x00",
          b"dex\n038\x00", b"dex\n039\x00"]
MIN_REGION = 1 * 1024 * 1024      # 1 MB
MAX_REGION = 64 * 1024 * 1024     # 64 MB
MAX_REGIONS = 12
MAX_TOTAL = 400 * 1024 * 1024    # 400 MB pulled at most


def parse_maps(path):
    regions = []
    try:
        with open(path, errors="replace") as f:
            for line in f:
                m = re.match(
                    r"([0-9a-f]+)-([0-9a-f]+)\s+(\S+)\s+\S+\s+\S+\s+\S+\s*(.*)$",
                    line.strip())
                if not m:
                    continue
                start, end, perms, name = int(m.group(1), 16), int(m.group(2), 16), m.group(3), m.group(4).strip()
                if "r" not in perms:
                    continue
                # anonymous only: no file backing, or [anon:*] / [heap]
                if name and not (name.startswith("[anon") or name in ("[heap]", "[stack]")):
                    continue
                size = end - start
                if MIN_REGION <= size <= MAX_REGION:
                    regions.append((start, end, name))
    except Exception as e:
        print(f"parse_maps failed: {e}")
    return regions


def pull_region(pid, start, size):
    """Pull one memory region via dd over adb exec-out (binary-safe)."""
    bs = 4096
    skip = start // bs
    count = (size + bs - 1) // bs
    cmd = ["adb", "exec-out",
           f"dd if=/proc/{pid}/mem bs={bs} skip={skip} count={count} 2>/dev/null"]
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=180)
        data = p.stdout[:size]
        return data
    except Exception as e:
        print(f"pull 0x{start:x} failed: {e}")
        return b""


def carve_dex(data, out_dir, tag):
    """Find dex magics in data, carve by header file_size, save, return count."""
    found = 0
    for magic in MAGICS:
        off = 0
        while True:
            i = data.find(magic, off)
            if i < 0:
                break
            off = i + 1
            if i + 112 > len(data):
                continue
            file_size, header_size, endian = struct.unpack_from("<III", data, i + 32)
            if header_size != 112 or endian != 0x12345678:
                continue
            if file_size < 112 or i + file_size > len(data):
                continue
            blob = data[i:i + file_size]
            # Adler-32 check (offset 8) as a sanity filter
            import zlib
            stored = struct.unpack_from("<I", blob, 8)[0]
            if zlib.adler32(blob[12:]) & 0xFFFFFFFF != stored:
                continue
            out = os.path.join(out_dir, f"memcarve_{tag}_{i:#x}.dex")
            with open(out, "wb") as f:
                f.write(blob)
            print(f"carved dex: {out} ({file_size} bytes, magic {magic!r})")
            found += 1
    return found


def main():
    maps_path, pid, out_dir = sys.argv[1], sys.argv[2], sys.argv[3]
    os.makedirs(out_dir, exist_ok=True)
    regions = parse_maps(maps_path)
    print(f"{len(regions)} candidate anonymous regions")
    total = 0
    carved = 0
    for start, end, name in regions[:MAX_REGIONS]:
        size = end - start
        if total + size > MAX_TOTAL:
            print("total cap reached, stopping")
            break
        print(f"pulling 0x{start:x}-0x{end:x} ({size} bytes, {name or 'anon'})")
        data = pull_region(pid, start, size)
        total += len(data)
        if len(data) < 112:
            continue
        carved += carve_dex(data, out_dir, f"{start:x}")
    print(f"done: pulled {total} bytes, carved {carved} dex file(s)")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"memcarve error (non-fatal): {e}")
