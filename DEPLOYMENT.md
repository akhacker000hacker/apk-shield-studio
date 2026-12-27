# APK Shield Studio — Deployment & Operations Guide

> **Security Disclaimer**: Repeating-key XOR obfuscation with an APK-bundled key deters casual static inspection only; it is **not** strong cryptographic security and does not prevent determined reverse engineering or runtime memory dumping.

---

## 1. Prerequisites

| Dependency | Minimum Version | Notes |
| :--- | :--- | :--- |
| Python | 3.11+ | Tested on Python 3.12 |
| OpenJDK (`java`, `javac`, `keytool`) | 17+ | Tested on OpenJDK 21 |
| Android SDK `build-tools` | 33+ | Requires `aapt2`, `d8`, `zipalign`, `apksigner`, `dexdump` |
| Android SDK `platforms` | API 34+ | Used to compile the `android-runtime` stub DEX |

Environment variables:

```bash
export ANDROID_HOME=/opt/android-sdk
export APK_SHIELD_DATA_DIR=/var/lib/apk-shield/data
export APK_SHIELD_MAX_UPLOAD_MB=250
export APK_SHIELD_MAX_UNZIP_MB=1024
export APK_SHIELD_MAX_ZIP_ENTRIES=50000
export APK_SHIELD_RETENTION_MINUTES=60
export APK_SHIELD_WORKERS=2
```

---

## 2. Build the Android Runtime Component

Compile the Java runtime decryption stub (`com.apkshield.runtime.*`) into `android-runtime/dist/classes.dex`:

```bash
chmod +x android-runtime/build_runtime.sh
./android-runtime/build_runtime.sh
```

Verify the generated stub contains `ShieldApplication`:

```bash
$ANDROID_HOME/build-tools/35.0.0/dexdump -f android-runtime/dist/classes.dex | head -n 30
```

---

## 3. Install Python Dependencies & Run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Development / single-node run
python3 -m uvicorn backend.main:app --host 127.0.0.1 --port 8765
```

For production behind a reverse proxy (Nginx / Caddy / Cloud Run):

- Terminate **TLS (HTTPS)** at the proxy and configure `Secure` cookie flag on `shield_session`.
- Enforce request body size matching `APK_SHIELD_MAX_UPLOAD_MB` (e.g., `client_max_body_size 260m;` in Nginx).
- Disable proxy response buffering on `/api/jobs/*/events` so Server-Sent Events (SSE) stream immediately (`proxy_buffering off;`).
- Run as a dedicated unprivileged OS user with write access only to `APK_SHIELD_DATA_DIR`.
- Note: The included `JobManager` stores job state in memory (isolated per worker process). For multi-replica horizontal scaling, replace in-memory job state with Redis/PostgreSQL + Celery/RQ workers and shared encrypted object storage with lifecycle expiration rules.

---

## 4. Security Hardening Checklist

1. **Never execute uploaded APKs** on the host server.
2. **ZIP safety**: Path traversal (`..`, absolute paths, drive prefixes), symlinks, oversized uncompressed payloads, and extreme compression ratios are rejected during inspection.
3. **Keystore handling**: Uploaded user keystores are stored with `0600` permissions inside the isolated job directory and shredded (zero-overwritten + unlinked) immediately after `apksigner` exits. Passwords are never persisted to logs, settings JSON, or audit logs.
4. **Session isolation**: Every job is bound to the SHA-256 hash of an opaque 256-bit `HttpOnly; SameSite=Lax` session token. Cross-session requests return `404 Not Found`.
5. **Retention cleanup**: A background task runs every `APK_SHIELD_CLEANUP_INTERVAL` seconds (default 300s) and removes expired job directories and artifacts.
6. **Verification gate**: `/api/jobs/{job_id}/download` returns `409 Conflict` unless the job status is `completed`, the output file exists, and output verification passed.

---

## 5. Verification Suite

Run all automated test suites:

```bash
# 1. Independent XOR engine tests (streaming, odd chunks, 5 MiB payload, corruption/truncation)
python3 tests/test_xor_engine.py

# 2. Binary AndroidManifest.xml (AXML) patcher tests cross-checked by aapt2 dump xmltree
python3 tests/test_axml_patcher.py

# 3. Cross-language JVM test: Python encrypt -> Java XorStreamDecoder decrypt on real DEX
python3 tests/test_runtime_java.py

# 4. End-to-end HTTP API & pipeline tests (single-DEX, multidex, native libs, custom App, large DEX, custom keystore, ZIP traversal, session isolation)
python3 tests/test_pipeline_e2e.py
```

---

## 6. Device Testing Procedure (Required Before Distribution)

Because automated server builds do not have access to a physical Android device or emulator, run manual device validation on target Android versions (Android 5.0+, Android 8.1+, Android 14/15):

```bash
adb install -r <protected-app>.apk
adb logcat -s APKShieldRuntime:V AndroidRuntime:E
```

Verify:
1. Cold launch completes without `ClassNotFoundException`, `SecurityException`, or `VerifyError`.
2. Custom `Application.onCreate()` executes and `getApplicationContext()` returns the original `Application` class.
3. Classes from secondary DEX payloads (`classes2.dex`, `classes3.dex`, ...) resolve properly during navigation.
4. Native `.so` libraries load cleanly across supported ABIs.
5. For updates to existing Play Store / distributed apps, confirm the APK was signed with the **original release keystore**.
