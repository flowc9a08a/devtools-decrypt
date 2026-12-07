#!/usr/bin/env python3
"""
apk_decrypt.py - ONE tool for all the encrypt methods seen above.

Encrypt methods covered:
  1. NRB video (.RTWOFTW) - AES-CTR + HMAC-SHA256.
     File: IV(16) || AES-CTR ciphertext || HMAC-SHA256(32) over IV||ciphertext.
     Key: password -> customDecrypt() -> "hex AES key:hex HMAC key".
     Needs the password. No password = cannot decrypt (proved earlier:
     the password IS the key, no hard-coded key, brute force infeasible).
     -> decrypt_video.py / decrypt_all.py, now built in here.

  2. ApkWall / ApkProtect - XOR dex + AES config.
     Real dex: out[i] = dex[i] ^ key[i % len(key)], stored as
     assets/<32 hex chars> (MD5 of dex name). Loader dex replaces it.
     Config JSON: AES-ECB, key = MD5(password).
     -> decrypt_apkwall.py, now built in here. Without a key it tries
     a known-plaintext attack on the dex header (magic + header_size +
     endian + file_size), key lengths 1..32, validated by Adler-32/SHA-1.

  3. Jiagu / 360 / Dex2C (Black_Theme.apk, NRB app code) - stub dex.
     Real dex is encrypted inside libjiagu.so / a native .so envelope
     and only decrypted at runtime. Static script CANNOT get it.
     Injection_Apk's DexDumper does: carve dex, repair header, decrypt
     .so envelope (RC4/LZMA/zlib, per-app key), patch VMP methods,
     and if that fails, inject a dex and dump at runtime.
     -> dump_dex.py (static carving + repair), now built in here.
     The .so-envelope / VMP / runtime-injection half is NOT in this
     script - that needs the target app running on a phone.

Usage:
  pip install cryptography
  python3 apk_decrypt.py app.apk out_dir
  python3 apk_decrypt.py app.apk out_dir --password "YOUR_PASSWORD"
  python3 apk_decrypt.py app.apk out_dir --key "xor-key"
  # --password is used for .RTWOFTW videos AND for ApkWall AES config.
  # --key is the ApkWall XOR key, if you know it.
  # Password/key are taken from the command line here for simplicity;
  # for the video scripts, stdin was used so they do not stay in history.
"""
import sys, os, re, zipfile, hashlib, hmac, zlib, struct, base64

MAGICS = [b"dex\n035\x00", b"dex\n037\x00", b"dex\n038\x00", b"dex\n039\x00"]

# ---------- dex helpers ----------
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

def repair_dex(data):
    data = bytearray(data)
    struct.pack_into("<I", data, 32, len(data))
    data[12:32] = hashlib.sha1(bytes(data[32:])).digest()
    struct.pack_into("<I", data, 8, zlib.adler32(bytes(data[12:])) & 0xffffffff)
    return bytes(data)

def xor_bytes(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

def try_known_plaintext(data):
    for magic in MAGICS:
        known = {i: b for i, b in enumerate(magic)}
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

# ---------- 1. NRB .RTWOFTW ----------
def custom_decrypt(password):
    raw = base64.b64decode(password.encode("ascii"), validate=True)
    s = raw.decode("utf-8", errors="replace")
    k = len(s) % 256
    return "".join(chr(((ord(ch) - (i % 7)) ^ k) & 0xFFFF) for i, ch in enumerate(s))

def decrypt_rtwoftw(data, password):
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        return None, "cryptography not installed (pip install cryptography)"
    if len(data) < 48:
        return None, "file too short"
    iv, rest = data[:16], data[16:]
    stored_tag, ct = rest[-32:], rest[:-32]
    try:
        parts = custom_decrypt(password).split(":")
        aes_key = bytes.fromhex(parts[0])
        hmac_key = bytes.fromhex(parts[1])
    except Exception as e:
        return None, f"bad password/key format: {e}"
    tag = hmac.new(hmac_key, iv + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, stored_tag):
        return None, "HMAC mismatch - wrong password"
    pt = Cipher(algorithms.AES(aes_key), modes.CTR(iv)).decryptor().update(ct)
    return pt, "OK"

# ---------- 2. ApkWall AES config ----------
def try_aes_ecb(data, password):
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.backends import default_backend
    except ImportError:
        return None
    for k in (hashlib.md5(password.encode()).digest(),
              hashlib.md5(password.encode()).hexdigest()[:16].encode()):
        try:
            c = Cipher(algorithms.AES(k), modes.ECB(), backend=default_backend())
            out = c.decryptor()
            res = out.update(data) + out.finalize()
            pad = res[-1]
            if 1 <= pad <= 16:
                res = res[:-pad]
            if validate_dex(res) or res[:4] == b"dex\n" or res[:1] == b"{":
                return res
        except Exception:
            pass
    return None

# ---------- main ----------
def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 1
    apk_path, out_dir = sys.argv[1], sys.argv[2]
    password = None
    xor_key = None
    for i, a in enumerate(sys.argv):
        if a == "--password" and i + 1 < len(sys.argv):
            password = sys.argv[i + 1]
        if a == "--key" and i + 1 < len(sys.argv):
            xor_key = sys.argv[i + 1].encode()
    os.makedirs(out_dir, exist_ok=True)
    z = zipfile.ZipFile(apk_path)
    names = z.namelist()
    print(f"APK: {apk_path}  ({len(names)} files)")

    # Detect protection type
    has_rtwoftw = [n for n in names if n.lower().endswith(".rtwoftw")]
    has_hex_assets = [n for n in names if re.match(r"assets/[0-9a-fA-F]{32}$", n)]
    has_jiagu = any("jiagu" in n.lower() for n in names)
    print(f"Detect: .RTWOFTW={len(has_rtwoftw)}  ApkWall hex assets={len(has_hex_assets)}  Jiagu libs={has_jiagu}")

    # 1. RTWOFTW videos
    for n in has_rtwoftw:
        data = z.read(n)
        out = os.path.join(out_dir, os.path.basename(n).rsplit(".", 1)[0] + ".mp4")
        if not password:
            print(f"[video] {n}: encrypted AES-CTR+HMAC, needs --password, skipped")
            continue
        pt, msg = decrypt_rtwoftw(data, password)
        print(f"[video] {n}: {msg}")
        if pt:
            open(out, "wb").write(pt)
            print(f"        wrote {out} ({len(pt)} bytes)")

    # 2. ApkWall hex assets
    for n in has_hex_assets:
        data = z.read(n)
        short = os.path.basename(n)
        done = False
        if xor_key:
            dec = xor_bytes(data, xor_key)
            if validate_dex(dec):
                open(os.path.join(out_dir, short + ".dex"), "wb").write(dec)
                print(f"[apkwall] {short}: XOR with --key -> valid dex, wrote {short}.dex")
                done = True
            else:
                print(f"[apkwall] {short}: XOR with --key -> not a valid dex")
        if not done and password:
            dec = try_aes_ecb(data, password)
            if dec:
                ext = ".dex" if dec[:4] == b"dex\n" else ".bin"
                open(os.path.join(out_dir, short + ext), "wb").write(dec)
                print(f"[apkwall] {short}: AES with --password -> wrote {short}{ext}")
                done = True
        if not done:
            key, dec = try_known_plaintext(data)
            if dec:
                open(os.path.join(out_dir, short + ".dex"), "wb").write(dec)
                print(f"[apkwall] {short}: known-plaintext SUCCESS, key={key!r}, wrote {short}.dex")
            else:
                print(f"[apkwall] {short}: NOT a plain XOR dex (probably AES) - needs key/password from the loader dex")

    # 3. Dex carving (Jiagu / Injection method, static half)
    raw = open(apk_path, "rb").read()
    found = {}
    for n in names:
        if re.match(r"classes\d*\.dex$", n):
            found[hashlib.sha256(z.read(n)).hexdigest()] = (n, z.read(n), "zip entry")
    for magic in MAGICS:
        start = 0
        while True:
            off = raw.find(magic, start)
            if off < 0:
                break
            start = off + 1
            if len(raw) - off < 112:
                continue
            size = struct.unpack_from("<I", raw, off + 32)[0]
            if size < 112 or off + size > len(raw):
                continue
            data = raw[off:off + size]
            found.setdefault(hashlib.sha256(data).hexdigest(),
                             (f"carved_{off}.dex", data, f"carved at {off}"))
    for i, (h, (n, data, src)) in enumerate(sorted(found.items())):
        if len(data) < 112:
            print(f"[dex] {os.path.basename(n)}: {len(data)} bytes, {src}, too short, skipped")
            continue
        ok = validate_dex(data)
        out_data = data if ok else repair_dex(data)
        status = "OK" if ok else ("repaired OK" if validate_dex(out_data) else "invalid")
        out_name = f"dump_{i}_{os.path.basename(n)}"
        open(os.path.join(out_dir, out_name), "wb").write(out_data)
        print(f"[dex] {out_name}: {len(out_data)} bytes, {src}, {status}")
    if has_jiagu and len(found) <= 1:
        print("[jiagu] Only the stub dex was found. Real dex is encrypted in "
              "libjiagu.so and only decrypted at runtime - a static script "
              "cannot get it. That needs runtime injection (Injection_Apk "
              "method), not this script.")
    print(f"Done. Output in {out_dir}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
