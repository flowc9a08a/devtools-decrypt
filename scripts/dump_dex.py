#!/usr/bin/env python3
"""
dump_dex.py - static dex dumper, same idea as Injection_Apk's DexDumper.

What it does (the static half of that tool):
  1. Extracts the plain classes*.dex files from the APK zip.
  2. Scans the whole APK file for dex magic (carveAllDexes) - this finds
     dex files hidden inside .so / other entries, not just classes*.dex.
  3. Repairs a carved dex header if needed (repairDex): recomputes the
     Adler-32 checksum and SHA-1 signature, and fixes file_size.
  4. Validates each dex (validateDex) and reports its header counts.

What it does NOT do (the hard half, in DexDumper.java):
  - Decrypt a Jiagu / 360-protected .so envelope (RC4 / LZMA / zlib,
    key derived per-app in libjiagu.so), or patch VMP methods.
  - Run the app and dump dex from memory at runtime.
  So on a Jiagu APK like Black_Theme.apk it will only find the small
  stub classes.dex - the real dex is encrypted inside libjiagu.so
  and is only decrypted when the app runs. That part needs the
  Injection APK's runtime-injection method, not a static script.

Usage:
  python3 dump_dex.py app.apk out_dir
  python3 dump_dex.py app.apk out_dir --scan-so
"""
import sys, os, re, zipfile, hashlib, zlib, struct

MAGICS = [b"dex\n035\x00", b"dex\n037\x00", b"dex\n038\x00", b"dex\n039\x00"]

def u32(b, off):
    return struct.unpack_from("<I", b, off)[0]

def repair_dex(data):
    """Recompute Adler-32 (offset 8) and SHA-1 (offset 12) like repairDex."""
    data = bytearray(data)
    # file_size at 32
    struct.pack_into("<I", data, 32, len(data))
    # SHA-1 over everything after offset 32
    sha = hashlib.sha1(bytes(data[32:])).digest()
    data[12:32] = sha
    # Adler-32 over everything after offset 12
    adler = zlib.adler32(bytes(data[12:])) & 0xffffffff
    struct.pack_into("<I", data, 8, adler)
    return bytes(data)

def validate_dex(data):
    if len(data) < 112 or data[:4] != b"dex\n":
        return False, "bad magic / too short"
    file_size = u32(data, 32)
    if file_size != len(data):
        return False, f"file_size {file_size} != carved {len(data)}"
    adler_stored = u32(data, 8)
    adler_calc = zlib.adler32(data[12:]) & 0xffffffff
    if adler_stored != adler_calc:
        return False, "Adler-32 mismatch"
    sha_stored = data[12:32]
    sha_calc = hashlib.sha1(data[32:]).digest()
    if sha_stored != sha_calc:
        return False, "SHA-1 mismatch"
    return True, "OK"

def header_info(data):
    return {
        "file_size": u32(data, 32),
        "string_ids": u32(data, 56),
        "type_ids": u32(data, 64),
        "method_ids": u32(data, 88),
        "class_defs": u32(data, 96),
    }

def main():
    if len(sys.argv) < 3:
        print("usage: python3 dump_dex.py <app.apk> <out_dir> [--scan-so]")
        return 1
    apk_path, out_dir = sys.argv[1], sys.argv[2]
    scan_so = "--scan-so" in sys.argv
    os.makedirs(out_dir, exist_ok=True)
    raw = open(apk_path, "rb").read()
    found = {}  # sha256 -> (name, data, source)

    # 1. Plain dex from the zip
    try:
        z = zipfile.ZipFile(apk_path)
        for name in z.namelist():
            if re.match(r"classes\d*\.dex$", name):
                data = z.read(name)
                found[hashlib.sha256(data).hexdigest()] = (name, data, "zip entry")
    except zipfile.BadZipFile:
        print("not a zip/apk, scanning raw bytes only")

    # 2. Carve dex magic from the whole file
    for magic in MAGICS:
        start = 0
        while True:
            off = raw.find(magic, start)
            if off < 0:
                break
            start = off + 1
            if len(raw) - off < 112:
                continue
            size = u32(raw, off + 32)
            if size < 112 or off + size > len(raw):
                continue
            data = raw[off:off + size]
            if data[:4] != b"dex\n":
                continue
            h = hashlib.sha256(data).hexdigest()
            if h not in found:
                found[h] = (f"carved_{off}.dex", data, f"carved at offset {off}")

    # 3. Scan .so / other zip entries for embedded dex (optional, slower)
    if scan_so:
        try:
            z = zipfile.ZipFile(apk_path)
            for name in z.namelist():
                if name.endswith(".so") or name.endswith(".bin"):
                    blob = z.read(name)
                    for magic in MAGICS:
                        s = 0
                        while True:
                            off = blob.find(magic, s)
                            if off < 0:
                                break
                            s = off + 1
                            if len(blob) - off < 112:
                                continue
                            size = u32(blob, off + 32)
                            if size < 112 or off + size > len(blob):
                                continue
                            data = blob[off:off + size]
                            h = hashlib.sha256(data).hexdigest()
                            if h not in found:
                                found[h] = (f"carved_{name}_{off}.dex", data, f"embedded in {name} at {off}")
        except Exception as e:
            print(f"scan-so failed: {e}")

    if not found:
        print("No dex files found.")
        return 1

    print(f"Found {len(found)} distinct dex file(s):")
    for i, (h, (name, data, source)) in enumerate(sorted(found.items())):
        ok, msg = validate_dex(data)
        status = msg
        out_data = data
        if not ok:
            out_data = repair_dex(data)
            ok2, msg2 = validate_dex(out_data)
            status = f"{msg} -> repaired: {msg2}" if ok2 else f"{msg} -> repair failed: {msg2}"
        info = header_info(out_data)
        out_name = f"dump_{i}_{os.path.basename(name)}"
        if not out_name.endswith(".dex"):
            out_name += ".dex"
        open(os.path.join(out_dir, out_name), "wb").write(out_data)
        print(f"  [{i}] {out_name}  {len(out_data)} bytes  {source}")
        print(f"      {status} | strings={info['string_ids']} types={info['type_ids']} methods={info['method_ids']} classes={info['class_defs']}")
    print(f"Wrote to {out_dir}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
