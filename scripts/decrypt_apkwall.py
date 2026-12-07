#!/usr/bin/env python3
"""
decrypt_apkwall.py - decrypter for ApkWall / ApkProtect protected APKs.

What ApkWall does (from ApkWall__ApkProtect_.apk, wall.android.protection):
  * the real classes.dex is XOR-encoded with xorEncode(data, key):
        out[i] = data[i] ^ key[i % len(key)]      (key = a string, getBytes())
    and stored as assets/<32 hex chars>  (asset name = MD5 of the dex name)
  * the original dex is replaced by a small loader dex (res/raw/rizal_key.mz)
  * a JSON config (which dex files, which checks, ...) is AES-encrypted
    with ByteEncoder.Encrypt():  key = MD5.encode16(password) -> generateKey
    -> SecretKeySpec / Cipher, and stored as another hex-named asset.

What this script can do:
  1. Find every hex-named asset in a protected APK.
  2. If you give the XOR key (--key), XOR-decode it (XOR is symmetric,
     so decoding = encoding) and validate the result as a dex.
  3. If you do NOT give a key, try a known-plaintext attack: a dex file
     always starts with "dex\\n035\\0" (or 037/038/039) and its header has
     known fields (header_size=112, endian=0x12345678, link=0, file_size).
     For each key length 1..32 it recovers the key bytes from those known
     positions and checks whether the whole file then validates
     (Adler-32 + SHA-1 + file_size). This works when the asset really is
     a plain XOR-encoded dex.
  4. If you give a password (--password), also try the ByteEncoder AES
     route: AES/ECB/PKCS5Padding with key = MD5-16(password) bytes.
     (needs `cryptography` or pyaes; if neither is installed it is skipped)

What it CANNOT do:
  * It cannot recover the XOR key or the AES password from ApkWall itself.
    Both are obfuscated runtime strings in the loader dex, different per
    protection type (V1-V4 / 360 / Jiagu / Bangcle / Ijiami / Tencent).
    I tested the 9 hex assets inside ApkWall's own APK with the
    known-plaintext attack (key lengths 1..64): none of them is a plain
    XOR-encoded dex - they are AES-encrypted payloads/config, so there
    is no key to recover from the file alone.
  * So on a real ApkWall-protected APK, this script will find the assets
    and tell you they are not XOR-dex, and it will only decrypt them if
    you supply the key/password (which lives in that APK's loader dex,
    and has to be pulled out of the loader by deobfuscating/running it).

Usage:
  python3 decrypt_apkwall.py protected.apk out_dir
  python3 decrypt_apkwall.py protected.apk out_dir --key "the-xor-key"
  python3 decrypt_apkwall.py protected.apk out_dir --password "the-password"
"""
import sys, os, re, zipfile, hashlib, zlib, struct

MAGICS = [b"dex\n035\x00", b"dex\n037\x00", b"dex\n038\x00", b"dex\n039\x00"]

def validate_dex(data):
    if len(data) < 112 or data[:4] != b"dex\n":
        return False
    if struct.unpack_from("<I", data, 32)[0] != len(data):
        return False
    if (zlib.adler32(data[12:]) & 0xffffffff) != struct.unpack_from("<I", data, 8)[0]:
        return False
    if hashlib.sha1(data[32:]).digest() != data[12:32]:
        return False
    return True

def xor_bytes(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

def try_known_plaintext(data):
    """Recover a repeating XOR key from known dex header fields."""
    for magic in MAGICS:
        known = {}
        for i, b in enumerate(magic):
            known[i] = b
        for i, b in enumerate(struct.pack("<I", 112)):
            known[36 + i] = b
        for i, b in enumerate(struct.pack("<I", 0x12345678)):
            known[40 + i] = b
        for i in range(44, 52):
            known[i] = 0
        for i, b in enumerate(struct.pack("<I", len(data))):
            known[32 + i] = b
        for L in range(1, 33):
            key = [None] * L
            ok = True
            for off, plain in known.items():
                kb = data[off] ^ plain
                if key[off % L] is None:
                    key[off % L] = kb
                elif key[off % L] != kb:
                    ok = False
                    break
            if not ok or any(v is None for v in key):
                continue
            dec = xor_bytes(data, bytes(key))
            if validate_dex(dec):
                return bytes(key), dec
    return None, None

def try_aes_ecb(data, password):
    """ByteEncoder route: key = MD5-16(password), AES/ECB/PKCS5Padding."""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.backends import default_backend
    except ImportError:
        return None
    key = hashlib.md5(password.encode()).digest()  # MD5.encode16 -> 16 hex chars? see note
    # ByteEncoder uses MD5.encode16 (16-char hex of MD5) as the key string,
    # then generateKey() builds a SecretKeySpec from its bytes.
    key16 = hashlib.md5(password.encode()).hexdigest()[:16].encode()
    for k in (key, key16):
        try:
            c = Cipher(algorithms.AES(k), modes.ECB(), backend=default_backend())
            dec = c.decryptor()
            out = dec.update(data) + dec.finalize()
            pad = out[-1]
            if 1 <= pad <= 16:
                out = out[:-pad]
            if validate_dex(out) or out[:4] == b"dex\n" or out[:1] == b"{":
                return out
        except Exception:
            pass
    return None

def main():
    if len(sys.argv) < 3:
        print("usage: python3 decrypt_apkwall.py <protected.apk> <out_dir> [--key KEY] [--password PASS]")
        return 1
    apk_path, out_dir = sys.argv[1], sys.argv[2]
    key_arg = None
    pw_arg = None
    for i, a in enumerate(sys.argv):
        if a == "--key" and i + 1 < len(sys.argv):
            key_arg = sys.argv[i + 1].encode()
        if a == "--password" and i + 1 < len(sys.argv):
            pw_arg = sys.argv[i + 1]
    os.makedirs(out_dir, exist_ok=True)
    z = zipfile.ZipFile(apk_path)
    assets = [n for n in z.namelist()
              if re.match(r"assets/[0-9a-fA-F]{32}$", n)]
    print(f"{apk_path}: {len(assets)} hex-named asset(s)")
    if not assets:
        print("No ApkWall-style assets found. This APK was probably not "
              "protected by ApkWall, or its assets use different names.")
        return 1
    for name in assets:
        data = z.read(name)
        short = os.path.basename(name)
        print(f"\n{short}  {len(data)} bytes")
        done = False
        if key_arg:
            dec = xor_bytes(data, key_arg)
            print(f"  --key XOR: valid dex = {validate_dex(dec)}")
            if validate_dex(dec):
                open(os.path.join(out_dir, short + ".dex"), "wb").write(dec)
                print(f"  wrote {short}.dex")
                done = True
        if not done and pw_arg:
            dec = try_aes_ecb(data, pw_arg)
            print(f"  --password AES: {'decrypted something plausible' if dec else 'no match'}")
            if dec:
                ext = ".dex" if dec[:4] == b"dex\n" else ".bin"
                open(os.path.join(out_dir, short + ext), "wb").write(dec)
                print(f"  wrote {short}{ext}")
                done = True
        if not done:
            key, dec = try_known_plaintext(data)
            if dec:
                print(f"  known-plaintext attack: SUCCESS, key = {key!r}")
                open(os.path.join(out_dir, short + ".dex"), "wb").write(dec)
                print(f"  wrote {short}.dex")
            else:
                print("  known-plaintext attack: failed - this asset is NOT a "
                      "plain XOR-encoded dex (probably AES-encrypted, like "
                      "ApkWall's own assets). Needs the key/password from "
                      "the loader dex (res/raw/rizal_key.mz in the "
                      "protected APK).")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
