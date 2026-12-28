from __future__ import annotations

import hashlib
import json
import os
import secrets
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.config import discover_toolchain
from backend.crypto.asset_cipher import ALGO_AES_GCM, AssetEncryptionEngine
from backend.pipeline.assets_scanner import scan_apk_assets
from tests.test_pipeline_e2e import HttpSession

RUNTIME_JAVA_DIR = (
    Path(__file__).resolve().parent.parent
    / "android-runtime"
    / "src"
    / "main"
    / "java"
    / "com"
    / "apkshield"
    / "runtime"
)


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed ({cmd[0]}): {proc.stderr.strip() or proc.stdout.strip()}")
    return proc


def _make_png() -> bytes:
    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    raw = b"".join(b"\x00" + b"\x22\xff\x7a" * 2 for _ in range(2))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


def build_rich_assets_apk(out_apk: Path) -> dict[str, bytes]:
    """Builds a real signed APK exercising every asset type, WebView refs, SQLite header, dynamic path, and native AAssetManager ref."""
    tc = discover_toolchain()
    pkg = "com.example.assetstest"
    assets_data: dict[str, bytes] = {
        "notes.txt": b"Small text asset for APK Shield Studio.\n",
        "config.json": json.dumps({"env": "prod", "api": "https://example.com"}).encode("utf-8"),
        "settings.xml": b'<?xml version="1.0" encoding="utf-8"?><settings debug="false"/>',
        "images/logo.png": _make_png(),
        "fonts/ui.ttf": b"\x00\x01\x00\x00" + os.urandom(256),
        "web/index.html": b'<!DOCTYPE html><html><head><link rel="stylesheet" href="style.css"></head><body><img src="../images/logo.png"><script src="app.js"></script></body></html>',
        "web/style.css": b"body { background: #050607; background-image: url('../images/logo.png'); }",
        "web/app.js": b'fetch("../config.json").then(r => r.json());',
        "db/sample.db": b"SQLite format 3\x00" + os.urandom(512),
        "data/large_blob.bin": os.urandom(180 * 1024),  # Spans multiple 64 KiB GCM chunks
        "nested/a/b/item.txt": b"deeply nested payload",
        "dex_ref.json": b'{"loadedBy":"dex"}',
        "dyn_dir/part1.txt": b"dynamic path target",
        "native_data.bin": b"native_jni_payload_bytes_1234",
        "empty_file.bin": b"",
    }

    with tempfile.TemporaryDirectory(prefix="assets_rich_") as tmp:
        root = Path(tmp)
        res = root / "res" / "values"
        res.mkdir(parents=True)
        res.joinpath("strings.xml").write_text('<resources><string name="app_name">AssetsTest</string></resources>\n', encoding="utf-8")
        mf = root / "AndroidManifest.xml"
        mf.write_text(
            f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="{pkg}" android:versionCode="2" android:versionName="1.0.2">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35" />
    <application android:label="@string/app_name" android:allowBackup="false">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
""",
            encoding="utf-8",
        )
        compiled = root / "compiled.zip"
        base_apk = root / "base.apk"
        _run([tc.aapt2, "compile", "--dir", str(root / "res"), "-o", str(compiled)])
        _run([tc.aapt2, "link", "-I", tc.android_jar, "--manifest", str(mf), "-o", str(base_apk), str(compiled)])

        src = root / "src" / Path(*pkg.split("."))
        src.mkdir(parents=True)
        (src / "MainActivity.java").write_text(
            f"""package {pkg};

import android.app.Activity;
import android.os.Bundle;
import android.webkit.WebView;
import java.io.InputStream;

public class MainActivity extends Activity {{
    @Override
    protected void onCreate(Bundle savedInstanceState) {{
        super.onCreate(savedInstanceState);
        try {{
            InputStream in = getAssets().open("dex_ref.json");
            in.close();
            String dyn = "dyn_dir/" + "part1.txt";
            getAssets().open(dyn).close();
            WebView wv = new WebView(this);
            wv.loadUrl("file:///android_asset/web/index.html");
        }} catch (Exception ignored) {{}}
    }}
}}
""",
            encoding="utf-8",
        )
        cls_dir = root / "cls"
        cls_dir.mkdir()
        _run([tc.javac, "--release", "11", "-cp", tc.android_jar, "-d", str(cls_dir), str(src / "MainActivity.java")])
        dex_dir = root / "dex"
        dex_dir.mkdir()
        _run([tc.d8, "--min-api", "24", "--lib", tc.android_jar, "--output", str(dex_dir), *[str(p) for p in cls_dir.rglob("*.class")]])

        unsigned = root / "unsigned.apk"
        with zipfile.ZipFile(base_apk, "r") as zin, zipfile.ZipFile(unsigned, "w") as zout:
            for item in zin.infolist():
                zi = zipfile.ZipInfo(item.filename, date_time=(2024, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_STORED if item.filename == "resources.arsc" else item.compress_type
                zout.writestr(zi, zin.read(item.filename))
            zout.writestr("classes.dex", (dex_dir / "classes.dex").read_bytes())
            for rel, content in assets_data.items():
                zout.writestr(f"assets/{rel}", content)
            # Explicit empty directory inside assets/
            zout.writestr(zipfile.ZipInfo("assets/empty_dir/"), b"")
            # Synthetic native .so referencing AAssetManager_open & native_data.bin
            so_stub = b"\x7fELF\x02\x01\x01" + b"\x00" * 32 + b"AAssetManager_open\x00native_data.bin\x00"
            zi_so = zipfile.ZipInfo("lib/arm64-v8a/libnativeassets.so", date_time=(2024, 1, 1, 0, 0, 0))
            zi_so.compress_type = zipfile.ZIP_STORED
            zout.writestr(zi_so, so_stub)

        aligned = root / "aligned.apk"
        _run([tc.zipalign, "-p", "-f", "4", str(unsigned), str(aligned)])
        ks = root / "k.p12"
        pw = secrets.token_urlsafe(12)
        _run([
            tc.keytool, "-genkeypair", "-keystore", str(ks), "-storetype", "PKCS12",
            "-storepass", pw, "-keypass", pw, "-alias", "t",
            "-keyalg", "RSA", "-keysize", "2048", "-validity", "365",
            "-dname", "CN=AssetsTest,O=Shield,C=US", "-noprompt",
        ])
        out_apk.parent.mkdir(parents=True, exist_ok=True)
        _run([
            tc.apksigner, "sign", "--ks", str(ks), "--ks-key-alias", "t",
            "--ks-pass", f"pass:{pw}", "--key-pass", f"pass:{pw}",
            "--min-sdk-version", "24", "--out", str(out_apk), str(aligned),
        ])
    return assets_data


class TestAssetsProtection(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="assets_suite_")
        cls.apk_path = Path(cls._tmp.name) / "rich_assets.apk"
        cls.expected_assets = build_rich_assets_apk(cls.apk_path)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def setUp(self) -> None:
        self.client = HttpSession()

    def _wait_job(self, job_id: str, timeout_s: float = 45.0) -> dict:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            code, data = self.client.get_json(f"/api/jobs/{job_id}")
            self.assertEqual(code, 200)
            assert isinstance(data, dict)
            if data["status"] in ("completed", "failed"):
                return data
            time.sleep(0.15)
        self.fail(f"Job {job_id} timed out")

    def test_cross_language_python_encrypt_java_decrypt_aes_gcm(self) -> None:
        tc = discover_toolchain()
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            cls_dir = t / "cls"
            cls_dir.mkdir()
            harness = t / "AssetHarness.java"
            harness.write_text(
                """
import com.apkshield.runtime.AssetCipherDecoder;
import java.io.FileInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

public class AssetHarness {
    public static void main(String[] args) throws Exception {
        String algo = args[0];
        Path dir = Path.of(args[1]);
        String keyId = args[2];
        String plainSha = args[3];
        long expectedLen = Long.parseLong(args[4]);

        byte[] key = Files.readAllBytes(dir.resolve("key.bin"));
        byte[] expected = Files.readAllBytes(dir.resolve("plain.bin"));
        byte[] decoded;
        try (FileInputStream in = new FileInputStream(dir.resolve("enc.bin").toFile())) {
            decoded = AssetCipherDecoder.decryptToBytes(
                algo, in, key, keyId, 65536, expectedLen, plainSha, true);
        }
        if (!Arrays.equals(expected, decoded)) {
            throw new AssertionError("Mismatch for " + algo);
        }

        // Corrupted payload must fail loudly
        if (Files.size(dir.resolve("corrupt.bin")) > 0) {
            boolean failed = false;
            try (FileInputStream in = new FileInputStream(dir.resolve("corrupt.bin").toFile())) {
                AssetCipherDecoder.decryptToBytes(
                    algo, in, key, keyId, 65536, expectedLen, plainSha, true);
            } catch (SecurityException ex) {
                failed = true;
            }
            if (!failed) throw new AssertionError("Corrupted payload did not fail for " + algo);
        }

        // Wrong key must fail loudly on non-empty files
        if (expectedLen > 0) {
            byte[] wrongKey = Arrays.copyOf(key, key.length);
            wrongKey[0] ^= 0x55;
            boolean wrongFailed = false;
            try (FileInputStream in = new FileInputStream(dir.resolve("enc.bin").toFile())) {
                AssetCipherDecoder.decryptToBytes(
                    algo, in, wrongKey, keyId, 65536, expectedLen, plainSha, true);
            } catch (SecurityException ex) {
                wrongFailed = true;
            }
            if (!wrongFailed) throw new AssertionError("Wrong key did not fail for " + algo);
        }
        System.out.println("JAVA_ASSET_DECODE_OK:" + algo);
    }
}
""",
                encoding="utf-8",
            )
            _run([
                tc.javac, "--release", "11", "-d", str(cls_dir),
                str(RUNTIME_JAVA_DIR / "AesGcmStreamDecoder.java"),
                str(RUNTIME_JAVA_DIR / "AssetCipherDecoder.java"),
                str(harness),
            ])

            for algo in (ALGO_AES_GCM,):
                engine = AssetEncryptionEngine(algorithm=algo, default_chunk_size=16384)
                kb = engine.generate_build_key("com.example.assetstest")
                for name in ("empty_file.bin", "config.json", "db/sample.db", "data/large_blob.bin"):
                    sub = t / f"{algo}_{Path(name).name}"
                    sub.mkdir(exist_ok=True)
                    plain_p = sub / "plain.bin"
                    enc_p = sub / "enc.bin"
                    key_p = sub / "key.bin"
                    corrupt_p = sub / "corrupt.bin"
                    plain_bytes = self.expected_assets[name]
                    plain_p.write_bytes(plain_bytes)
                    key_p.write_bytes(kb.key_bytes)
                    res = engine.encrypt_file(plain_p, enc_p, kb.key_bytes, kb.key_id, chunk_size=16384)
                    cbytes = bytearray(enc_p.read_bytes())
                    if cbytes:
                        cbytes[len(cbytes) // 2] ^= 0x01
                    corrupt_p.write_bytes(bytes(cbytes))
                    proc = _run([
                        "java", "-cp", str(cls_dir), "AssetHarness",
                        algo, str(sub), kb.key_id, res.plain_sha256, str(res.original_size),
                    ])
                    self.assertIn(f"JAVA_ASSET_DECODE_OK:{algo}", proc.stdout)

    def test_scanner_detects_all_types_refs_and_empty_dir(self) -> None:
        scan = scan_apk_assets(self.apk_path)
        self.assertEqual(scan.total_files, len(self.expected_assets))
        self.assertIn("native_data.bin", scan.native_referenced_paths)
        self.assertIn("AAssetManager_open", scan.native_asset_apis_found)
        self.assertIn("dex_ref.json", scan.dex_referenced_paths)
        self.assertIn("web/index.html", scan.dex_referenced_paths)
        self.assertIn("dyn_dir", scan.dynamic_dir_prefixes)
        for t in ("html", "css", "javascript", "json", "xml", "image", "font", "sqlite_db", "binary", "text"):
            self.assertIn(t, scan.by_type)

        # zipalign strips empty directory entries from signed APKs, so verify empty-dir detection
        # against a ZIP archive that explicitly retains an empty assets/ directory.
        with tempfile.NamedTemporaryFile(suffix=".apk") as raw_zip:
            with zipfile.ZipFile(raw_zip.name, "w") as zf:
                zf.writestr(zipfile.ZipInfo("assets/empty_dir/"), b"")
                zf.writestr("assets/sample.txt", b"ok")
            raw_scan = scan_apk_assets(Path(raw_zip.name))
            self.assertIn("assets/empty_dir/", raw_scan.empty_dirs)

    def test_e2e_assets_protection_scenarios(self) -> None:
        scenarios = [
            # (label, dex_on, mf_on, arsc_on, algo, runtime_dec, unicode_dirs, ascii_compat)
            ("aes_ascii", False, False, False, ALGO_AES_GCM, True, False, True),
            ("aes_unicode", False, False, False, ALGO_AES_GCM, True, True, False),
            ("aes_vault_no_runtime_key", False, False, False, ALGO_AES_GCM, False, False, True),
            ("all_four_systems_combined", True, True, True, ALGO_AES_GCM, True, False, True),
        ]
        for label, dex_on, mf_on, arsc_on, algo, rt_dec, uni, asc in scenarios:
            with self.subTest(scenario=label):
                up_code, up_job = self.client.post_multipart(
                    "/api/upload",
                    files=[("file", f"{label}.apk", self.apk_path.read_bytes(), "application/vnd.android.package-archive")],
                )
                self.assertEqual(up_code, 200, str(up_job))
                job_id = up_job["job_id"]

                p_code, prev = self.client.get_json(f"/api/jobs/{job_id}/assets-preview")
                self.assertEqual(p_code, 200)
                assert isinstance(prev, dict)
                self.assertEqual(prev["total_assets"], len(self.expected_assets))
                self.assertIsInstance(prev["empty_dirs_count"], int)

                settings = {
                    "enable_dex_protection": dex_on,
                    "enable_manifest_protection": mf_on,
                    "enable_arsc_protection": arsc_on,
                    "arsc_full_safe": arsc_on,
                    "enable_assets_protection": True,
                    "assets_unreadable_dirs": True,
                    "assets_randomize_names": True,
                    "assets_encrypt_contents": True,
                    "assets_runtime_decryption": rt_dec,
                    "assets_secure_temp_cache": True,
                    "assets_verify_integrity": True,
                    "assets_unicode_dirs": uni,
                    "assets_ascii_compat_mode": asc,
                    "assets_algorithm": algo,
                    "algorithm": "aes-256-gcm-chunked-v1",
                    "key_length": 32,
                    "unique_key_per_build": True,
                    "runtime_integrity_verification": True,
                    "apk_signing": True,
                    "signing_mode": "test_keystore",
                    "debug_logging": False,
                    "output_verification": True,
                    "acknowledge_signing_warning": True,
                }
                proc_code, proc_resp = self.client.post_multipart(
                    f"/api/jobs/{job_id}/process",
                    fields={"settings_json": json.dumps(settings)},
                )
                self.assertEqual(proc_code, 200, str(proc_resp))
                final = self._wait_job(job_id)
                self.assertEqual(final["status"], "completed", final.get("error_message"))
                self.assertTrue(final["verification"]["verified"])

                checks = {c["name"]: c["status"] for c in final["verification"]["checks"]}
                self.assertEqual(checks["APK signature verification"], "pass")
                self.assertEqual(checks["Protected assets integrity & restoration"], "pass")
                self.assertEqual(checks["Native libraries preserved"], "pass")
                self.assertEqual(checks["Android device/emulator runtime test"], "not_performed")

                r_code, report = self.client.get_json(f"/api/jobs/{job_id}/assets-report")
                self.assertEqual(r_code, 200)
                assert isinstance(report, dict)
                self.assertEqual(report["total_assets_found"], len(self.expected_assets))
                self.assertEqual(report["total_assets_protected"], len(self.expected_assets))
                self.assertEqual(report["algorithm"], algo)
                self.assertEqual(report["unicode_dirs_used"], uni)
                self.assertEqual(report["installation_test_status"], "not_performed")
                self.assertEqual(report["runtime_test_status"], "not_performed")

                dl_code, dl_bytes = self.client.request("GET", f"/api/jobs/{job_id}/download")
                self.assertEqual(dl_code, 200)
                with tempfile.NamedTemporaryFile(suffix=".apk") as tf:
                    tf.write(dl_bytes)
                    tf.flush()
                    with zipfile.ZipFile(tf.name, "r") as zf:
                        names = set(zf.namelist())
                        # Vault mode MUST NOT bundle split shares in the APK!
                        if rt_dec:
                            self.assertIn("assets/shield/assets_k_a.dat", names)
                            self.assertIn("assets/shield/assets_k_b.dat", names)
                        else:
                            self.assertNotIn("assets/shield/assets_k_a.dat", names)
                            self.assertNotIn("assets/shield/assets_k_b.dat", names)
                        self.assertNotIn("assets/shield/assets_key.bin", names)
                        self.assertNotIn("assets/shield/key.bin", names)
                        # Unreferenced asset (e.g. notes.txt) MUST be removed from original path
                        self.assertNotIn("assets/notes.txt", names)
                        # Native / DEX / dynamic referenced assets MUST be safely preserved!
                        self.assertIn("assets/native_data.bin", names)
                        self.assertIn("assets/dex_ref.json", names)
                        self.assertIn("assets/dyn_dir/part1.txt", names)
                        # Check Unicode dir names actually generated in Unicode mode
                        amap = json.loads(zf.read("assets/shield/assets_map.json").decode("utf-8"))
                        if uni:
                            self.assertTrue(any(ord(ch) > 127 for ch in amap["entries"][0]["protectedPath"]))
                        # Confirm protected stub DEX includes ProtectedAssetManager & AssetCipherDecoder
                        if dex_on:
                            tmp_d = Path(tf.name).with_suffix(".dex")
                            tmp_d.write_bytes(zf.read("classes.dex"))
                            dd = _run([discover_toolchain().dexdump, "-f", str(tmp_d)])
                            self.assertIn("Lcom/apkshield/runtime/ProtectedAssetManager;", dd.stdout)
                            self.assertIn("Lcom/apkshield/runtime/AssetCipherDecoder;", dd.stdout)
                            tmp_d.unlink(missing_ok=True)

                self.client.request("DELETE", f"/api/jobs/{job_id}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
