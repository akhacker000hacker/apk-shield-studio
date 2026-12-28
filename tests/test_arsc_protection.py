from __future__ import annotations

import json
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
from backend.pipeline.arsc import analyze_arsc, obfuscate_arsc_bytes, parse_arsc
from tests.test_pipeline_e2e import HttpSession


def _make_tiny_png(width: int = 2, height: int = 2, rgb: tuple[int, int, int] = (34, 255, 122)) -> bytes:
    """Creates a minimal valid RGB PNG byte sequence using stdlib zlib."""
    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    raw_rows = b"".join(b"\x00" + bytes(rgb) * width for _ in range(height))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw_rows))
        + chunk(b"IEND", b"")
    )


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed ({cmd[0]}): {proc.stderr.strip() or proc.stdout.strip()}")
    return proc


def build_rich_resource_apk(out_apk: Path) -> None:
    """
    Compiles a real APK with:
    - Multiple resource types: bool, color, dimen, drawable, id, integer, layout, plurals, string, style, xml
    - Multiple configs: default, values-night, drawable-hdpi, drawable-xhdpi
    - Multiple locales: default, values-fr, values-bn
    - Complex layout & style references + framework theme parent
    - Format strings, URLs, styled strings, booleans, numerics, manifest-referenced app_name
    - Multidex (classes.dex + classes2.dex)
    - Synthetic native libraries (.so)
    - Dynamic getIdentifier() call in Java referencing `dyn_lookup_target`
    """
    tc = discover_toolchain()
    pkg = "com.example.arsctest"

    with tempfile.TemporaryDirectory(prefix="arsc_rich_") as tmp:
        root = Path(tmp)
        res = root / "res"
        (res / "values").mkdir(parents=True)
        (res / "values-fr").mkdir(parents=True)
        (res / "values-bn").mkdir(parents=True)
        (res / "values-night").mkdir(parents=True)
        (res / "drawable").mkdir(parents=True)
        (res / "drawable-hdpi").mkdir(parents=True)
        (res / "drawable-xhdpi").mkdir(parents=True)
        (res / "layout").mkdir(parents=True)
        (res / "xml").mkdir(parents=True)

        (res / "values" / "strings.xml").write_text(
            """<resources>
    <string name="app_name">ArscRichApp</string>
    <string name="welcome_banner">Welcome to Shield Studio</string>
    <string name="login_title">Sign in to continue</string>
    <string name="dyn_lookup_target">Dynamic Lookup Safe</string>
    <string name="greeting_fmt">Hello %1$s, you have %2$d alerts</string>
    <string name="docs_url">https://example.com/docs</string>
    <string name="styled_msg">This is <b>important</b> text</string>
    <string name="flag_text">true</string>
    <string name="port_num">8080</string>
    <plurals name="items_count">
        <item quantity="one">%d item</item>
        <item quantity="other">%d items</item>
    </plurals>
</resources>
""",
            encoding="utf-8",
        )
        (res / "values-fr" / "strings.xml").write_text(
            '<resources><string name="welcome_banner">Bienvenue dans Shield Studio</string></resources>\n',
            encoding="utf-8",
        )
        (res / "values-bn" / "strings.xml").write_text(
            '<resources><string name="welcome_banner">শিল্ড স্টুডিওতে স্বাগতম</string></resources>\n',
            encoding="utf-8",
        )
        (res / "values" / "colors.xml").write_text(
            """<resources>
    <color name="main_background">#050607</color>
    <color name="primary_accent">#22ff7a</color>
    <color name="card_surface">#101214</color>
</resources>
""",
            encoding="utf-8",
        )
        (res / "values-night" / "colors.xml").write_text(
            '<resources><color name="main_background">#000000</color></resources>\n',
            encoding="utf-8",
        )
        (res / "values" / "dimens.xml").write_text(
            """<resources>
    <dimen name="screen_padding">16dp</dimen>
    <dimen name="title_text_size">20sp</dimen>
</resources>
""",
            encoding="utf-8",
        )
        (res / "values" / "bools.xml").write_text(
            '<resources><bool name="feature_enabled">true</bool></resources>\n',
            encoding="utf-8",
        )
        (res / "values" / "integers.xml").write_text(
            '<resources><integer name="retry_limit">3</integer></resources>\n',
            encoding="utf-8",
        )
        (res / "values" / "styles.xml").write_text(
            """<resources>
    <style name="AppBaseTheme" parent="@android:style/Theme.Material">
        <item name="android:colorPrimary">@color/primary_accent</item>
        <item name="android:windowBackground">@color/main_background</item>
    </style>
    <style name="PrimaryButtonStyle" parent="@android:style/Widget.Button">
        <item name="android:textSize">@dimen/title_text_size</item>
        <item name="android:background">@drawable/btn_bg</item>
    </style>
</resources>
""",
            encoding="utf-8",
        )
        (res / "drawable" / "btn_bg.xml").write_text(
            """<shape xmlns:android="http://schemas.android.com/apk/res/android">
    <solid android:color="@color/primary_accent" />
    <corners android:radius="8dp" />
</shape>
""",
            encoding="utf-8",
        )
        (res / "drawable-hdpi" / "ic_launcher_badge.png").write_bytes(_make_tiny_png(4, 4, (34, 255, 122)))
        (res / "drawable-xhdpi" / "ic_launcher_badge.png").write_bytes(_make_tiny_png(8, 8, (34, 255, 122)))
        (res / "layout" / "activity_main.xml").write_text(
            """<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android"
    android:id="@+id/root_container"
    android:layout_width="match_parent"
    android:layout_height="match_parent"
    android:background="@color/main_background"
    android:padding="@dimen/screen_padding"
    android:orientation="vertical">
    <TextView
        android:id="@+id/login_title_view"
        android:layout_width="wrap_content"
        android:layout_height="wrap_content"
        android:text="@string/login_title"
        android:textSize="@dimen/title_text_size" />
    <Button
        android:id="@+id/primary_button"
        style="@style/PrimaryButtonStyle"
        android:layout_width="wrap_content"
        android:layout_height="wrap_content"
        android:text="@string/welcome_banner" />
</LinearLayout>
""",
            encoding="utf-8",
        )
        (res / "xml" / "app_config.xml").write_text(
            '<paths><cache-path name="cache" path="." /></paths>\n',
            encoding="utf-8",
        )

        manifest = root / "AndroidManifest.xml"
        manifest.write_text(
            f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="{pkg}"
    android:versionCode="5"
    android:versionName="3.1.0">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35" />
    <application
        android:label="@string/app_name"
        android:theme="@style/AppBaseTheme"
        android:icon="@drawable/ic_launcher_badge"
        android:allowBackup="false">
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
        _run([tc.aapt2, "compile", "--dir", str(res), "-o", str(compiled)])
        _run([
            tc.aapt2, "link",
            "-I", tc.android_jar,
            "--manifest", str(manifest),
            "--java", str(root / "gen"),
            "-o", str(base_apk),
            str(compiled),
        ])

        # Compile Java sources with dynamic getIdentifier lookup + second DEX file.
        src1 = root / "src1" / Path(*pkg.split("."))
        src1.mkdir(parents=True)
        (src1 / "MainActivity.java").write_text(
            f"""package {pkg};

import android.app.Activity;
import android.os.Bundle;

public class MainActivity extends Activity {{
    @Override
    protected void onCreate(Bundle savedInstanceState) {{
        super.onCreate(savedInstanceState);
        int dynId = getResources().getIdentifier("dyn_lookup_target", "string", getPackageName());
        if (dynId != 0) {{
            getString(dynId);
        }}
        setContentView(R.layout.activity_main);
    }}
}}
""",
            encoding="utf-8",
        )
        cls1 = root / "cls1"
        cls1.mkdir()
        java1 = [str(p) for p in src1.rglob("*.java")] + [str(p) for p in (root / "gen").rglob("*.java")]
        _run([tc.javac, "--release", "11", "-cp", tc.android_jar, "-d", str(cls1), *java1])
        dex1 = root / "dex1"
        dex1.mkdir()
        _run([tc.d8, "--min-api", "24", "--lib", tc.android_jar, "--output", str(dex1), *[str(p) for p in cls1.rglob("*.class")]])

        src2 = root / "src2" / Path(*pkg.split("."))
        src2.mkdir(parents=True)
        (src2 / "ExtraHelper.java").write_text(
            f"package {pkg};\npublic final class ExtraHelper {{ public static int val() {{ return 42; }} }}\n",
            encoding="utf-8",
        )
        cls2 = root / "cls2"
        cls2.mkdir()
        _run([tc.javac, "--release", "11", "-cp", tc.android_jar, "-d", str(cls2), str(src2 / "ExtraHelper.java")])
        dex2 = root / "dex2"
        dex2.mkdir()
        _run([tc.d8, "--min-api", "24", "--lib", tc.android_jar, "--output", str(dex2), *[str(p) for p in cls2.rglob("*.class")]])

        unsigned = root / "unsigned.apk"
        with zipfile.ZipFile(base_apk, "r") as zin, zipfile.ZipFile(unsigned, "w") as zout:
            for item in zin.infolist():
                zi = zipfile.ZipInfo(item.filename, date_time=(2024, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_STORED if item.filename == "resources.arsc" else item.compress_type
                zout.writestr(zi, zin.read(item.filename))
            zout.writestr("classes.dex", (dex1 / "classes.dex").read_bytes())
            zout.writestr("classes2.dex", (dex2 / "classes.dex").read_bytes())
            elf_stub = b"\x7fELF\x02\x01\x01" + b"\x00" * 57
            for abi in ("arm64-v8a", "armeabi-v7a"):
                zi = zipfile.ZipInfo(f"lib/{abi}/libcore.so", date_time=(2024, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_STORED
                zout.writestr(zi, elf_stub)

        aligned = root / "aligned.apk"
        _run([tc.zipalign, "-p", "-f", "4", str(unsigned), str(aligned)])
        ks = root / "k.p12"
        pw = secrets.token_urlsafe(12)
        _run([
            tc.keytool, "-genkeypair", "-keystore", str(ks), "-storetype", "PKCS12",
            "-storepass", pw, "-keypass", pw, "-alias", "t",
            "-keyalg", "RSA", "-keysize", "2048", "-validity", "365",
            "-dname", "CN=ArscTest,O=Shield,C=US", "-noprompt",
        ])
        out_apk.parent.mkdir(parents=True, exist_ok=True)
        _run([
            tc.apksigner, "sign", "--ks", str(ks), "--ks-key-alias", "t",
            "--ks-pass", f"pass:{pw}", "--key-pass", f"pass:{pw}",
            "--min-sdk-version", "24", "--out", str(out_apk), str(aligned),
        ])


class TestArscProtectionUnitAndE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="arsc_suite_")
        cls.rich_apk = Path(cls._tmpdir.name) / "rich_arsc.apk"
        build_rich_resource_apk(cls.rich_apk)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmpdir.cleanup()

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

    def test_unit_dynamic_discovery_and_obfuscation(self) -> None:
        with zipfile.ZipFile(self.rich_apk, "r") as zf:
            arsc_bytes = zf.read("resources.arsc")
            zip_names = set(zf.namelist())

        analysis = analyze_arsc(arsc_bytes, dynamic_lookup_names={"dyn_lookup_target"})
        type_names = {t["type_name"] for t in analysis["types"]}
        for expected_type in ("bool", "color", "dimen", "drawable", "id", "integer", "layout", "plurals", "string", "style", "xml"):
            self.assertIn(expected_type, type_names)

        self.assertIn("fr", analysis["locales"])
        self.assertIn("bn", analysis["locales"])
        self.assertGreater(analysis["framework_reference_count"], 0)
        self.assertGreater(analysis["complex_entry_count"], 0)
        self.assertGreater(analysis["string_analysis"]["eligible_strings"], 0)
        self.assertGreater(analysis["string_analysis"]["skipped_strings"], 0)

        out = obfuscate_arsc_bytes(
            arsc_bytes,
            obfuscate_names=True,
            obfuscate_metadata_paths=True,
            existing_zip_entries=zip_names,
            dynamic_lookup_names={"dyn_lookup_target"},
        )
        re_parsed = parse_arsc(out["rebuilt_bytes"])
        all_keys = set(re_parsed.packages[0].key_strings.strings)
        # Dynamic lookup target MUST be preserved!
        self.assertIn("dyn_lookup_target", all_keys)
        # Regular entry names MUST be replaced with opaque tokens!
        self.assertNotIn("activity_main", all_keys)
        self.assertNotIn("primary_button", all_keys)
        self.assertNotIn("login_title", all_keys)
        # Resource file paths MUST be mapped to res/r/... keeping extensions!
        self.assertGreater(len(out["path_mapping"]), 0)
        for orig, new in out["path_mapping"].items():
            self.assertTrue(new.startswith("res/r/"))
            if orig.endswith(".xml"):
                self.assertTrue(new.endswith(".xml"))
            if orig.endswith(".png"):
                self.assertTrue(new.endswith(".png"))

    def test_e2e_all_arsc_modes_and_combined_protection(self) -> None:
        scenarios = [
            ("mode_a_names", False, False, True, False, False, False),
            ("mode_b_strings", False, False, False, True, False, False),
            ("mode_c_paths", False, False, False, False, True, False),
            ("mode_d_full_plus_dex_manifest", True, True, True, True, True, True),
        ]
        for label, dex_on, mf_on, name_on, str_on, meta_on, full_on in scenarios:
            with self.subTest(scenario=label):
                up_code, up_job = self.client.post_multipart(
                    "/api/upload",
                    files=[("file", f"{label}.apk", self.rich_apk.read_bytes(), "application/vnd.android.package-archive")],
                )
                self.assertEqual(up_code, 200, str(up_job))
                job_id = up_job["job_id"]

                # Preview endpoint must return dynamically discovered resource types before build!
                p_code, preview = self.client.get_json(f"/api/jobs/{job_id}/arsc-preview")
                self.assertEqual(p_code, 200)
                assert isinstance(preview, dict)
                self.assertTrue(preview["has_resources_arsc"])
                self.assertTrue(preview["dynamic_lookup_guard_active"])

                settings = {
                    "enable_dex_protection": dex_on,
                    "enable_manifest_protection": mf_on,
                    "enable_arsc_protection": True,
                    "arsc_name_obfuscation": name_on,
                    "arsc_string_obfuscation": str_on,
                    "arsc_metadata_obfuscation": meta_on,
                    "arsc_full_safe": full_on,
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
                self.assertEqual(checks["RESOURCES.ARSC integrity & references"], "pass")
                self.assertEqual(checks["aapt2 resource table validation"], "pass")
                self.assertEqual(checks["aapt2 badging validation"], "pass")
                self.assertEqual(checks["Native libraries preserved"], "pass")
                self.assertEqual(checks["Android device/emulator runtime test"], "not_performed")

                r_code, report = self.client.get_json(f"/api/jobs/{job_id}/arsc-report")
                self.assertEqual(r_code, 200)
                assert isinstance(report, dict)
                self.assertEqual(report["failed_transformations"], 0)
                self.assertEqual(report["reference_validation_status"], "pass")
                self.assertEqual(report["apk_rebuild_status"], "pass")
                self.assertEqual(report["apk_signature_status"], "pass")
                self.assertEqual(report["installation_test_status"], "not_performed")

                if name_on or full_on:
                    self.assertGreater(report["total_names_obfuscated"], 0)
                if str_on or full_on:
                    self.assertGreater(report["total_strings_transformed"], 0)
                    self.assertIsNotNone(report["string_key_id"])
                if meta_on or full_on:
                    self.assertGreater(report["total_paths_obfuscated"], 0)

                # Confirm output APK preserves uncompressed resources.arsc and all native libs.
                dl_code, dl_bytes = self.client.request("GET", f"/api/jobs/{job_id}/download")
                self.assertEqual(dl_code, 200)
                with tempfile.NamedTemporaryFile(suffix=".apk") as tf:
                    tf.write(dl_bytes)
                    tf.flush()
                    with zipfile.ZipFile(tf.name, "r") as zf:
                        self.assertEqual(zf.getinfo("resources.arsc").compress_type, zipfile.ZIP_STORED)
                        self.assertIn("lib/arm64-v8a/libcore.so", zf.namelist())
                        self.assertIn("lib/armeabi-v7a/libcore.so", zf.namelist())
                        if str_on or full_on:
                            self.assertIn("assets/shield/arsc_strings.gcm", zf.namelist())
                        if name_on or full_on:
                            re_arsc = parse_arsc(zf.read("resources.arsc"))
                            self.assertIn("dyn_lookup_target", re_arsc.packages[0].key_strings.strings)

                # If Manifest AES-256-GCM was also enabled, verify restoration still works seamlessly!
                if mf_on:
                    rc, rdata = self.client.post_multipart(f"/api/jobs/{job_id}/restore-manifest")
                    self.assertEqual(rc, 200, str(rdata))
                    self.assertTrue(rdata["restored"])
                    self.assertEqual(rdata["package_name"], "com.example.arsctest")

                self.client.request("DELETE", f"/api/jobs/{job_id}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
