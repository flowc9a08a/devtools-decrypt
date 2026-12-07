# Decrypt Dev Tools APK — GitHub Actions test

App: **Dev Tools** (`cn.trinea.android.developertools`), version **9.1.2-gp** (version code 9120), from APKMirror, 10,076,478 bytes.

SHA256: `75cb2f60f38ed8635d417a7cbcd7fceee37291b55b6730ecc5b7ae6e485a3005`

## Why this needs a test like this

The app is **Jiagu-protected** (360 Jiagu), like Black_Theme.apk:
- single `classes.dex`, 7,937,824 bytes, only **4 classes**: `com.stub.StubApp`, `com.tianyu.util.Configuration`, `com.tianyu.util.DtcLoader`, `com.tianyu.util.a`
- `assets/libjiagu.so` + `libjiagu_a64.so`
- `assets/.jgapp` = `d9abe39972f198db`

A static script only finds the stub dex. The real dex is encrypted in `libjiagu.so` and only decrypted at runtime, in memory. So this workflow tries **every way**:

## What the workflow does

### Job 1 — `static-decrypt` (runs on every push, no phone needed)
1. `scripts/apk_decrypt.py` — unified tool: NRB `.RTWOFTW` AES-CTR+HMAC, ApkWall XOR known-plaintext / `--key` / AES-ECB, dex carving + repair
2. `scripts/dump_dex.py --scan-so` — carve dex from the whole APK, including inside `.so` files, repair Adler-32 / SHA-1
3. `libjiagu.so` strings + `.jgapp` inspection
4. `jadx` decompile of whatever dex was found

### Job 2 — `runtime-dump` (needs an emulator)
1. Starts an Android emulator (API 29, x86_64) with `reactivecircus/android-emulator-runner`
2. Installs the APK and launches it, so `libjiagu.so` decrypts the real dex in memory
3. Installs `frida-server` on the emulator and runs [FRIDA-DEXDump](https://github.com/hluwa/FRIDA-DEXDump) to dump the dex from memory
4. Uploads whatever dex files it finds

## Results

Both jobs upload their output as artifacts, even if a step fails:
- `static-decrypt-results` — `out/` (dumped dex, jadx output, libjiagu strings)
- `runtime-dump-results` — `out/runtime/` (dex dumped from memory)

## How to run it

1. Create a new repo on GitHub, push this folder to it:
   ```bash
   git init
   git add .
   git commit -m "Decrypt Dev Tools test"
   git branch -M main
   git remote add origin https://github.com/<you>/<repo>.git
   git push -u origin main
   ```
2. Go to **Actions** in the repo, click **Decrypt Dev Tools APK**, then **Run workflow**.
3. Wait for both jobs, then download the artifacts from the run page.

## Files

- `DevTools_9.1.2-gp.apk` — the app, downloaded from APKMirror
- `scripts/apk_decrypt.py` — unified decrypt tool
- `scripts/dump_dex.py` — static dex carver
- `scripts/decrypt_apkwall.py` — ApkWall XOR / AES decrypter
- `.github/workflows/decrypt.yml` — the workflow
