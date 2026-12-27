from __future__ import annotations

import secrets
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

from .config import discover_toolchain

SAMPLE_TYPES = {
    "single-dex": "Single-DEX Sample (API 24-35)",
    "multidex": "Multidex Sample (3 DEX files)",
    "native-libs": "Native Libraries Sample (arm64-v8a / armeabi-v7a)",
    "custom-app": "Custom Application & Existing MultiDex Init",
}


def build_sample_apk(sample_type: str, output_apk: Path) -> str:
    """
    Compiles a real, valid, signed Android APK using the local Android SDK toolchain
    (aapt2, javac, d8, zipalign, keytool, apksigner).
    """
    if sample_type not in SAMPLE_TYPES:
        raise ValueError(f"Unknown sample type: {sample_type}")

    tc = discover_toolchain()
    for req in ("aapt2", "javac", "d8", "zipalign", "keytool", "apksigner", "android_jar"):
        if not getattr(tc, req):
            raise RuntimeError(f"Cannot build sample APK: missing SDK tool '{req}'.")

    with tempfile.TemporaryDirectory(prefix="shield_sample_") as tmp:
        root = Path(tmp)
        res_dir = root / "res" / "values"
        res_dir.mkdir(parents=True)
        src_dir = root / "src"
        src_dir.mkdir()

        pkg = f"com.example.shieldtest.{sample_type.replace('-', '')}"
        app_name_attr = ""
        min_sdk = 24 if sample_type != "custom-app" else 21
        target_sdk = 35
        app_label = f"ShieldTest {sample_type}"

        if sample_type == "custom-app":
            app_name_attr = ' android:name=".SampleApp"'

        manifest_xml = f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="{pkg}"
    android:versionCode="12"
    android:versionName="1.2.0">
    <uses-sdk android:minSdkVersion="{min_sdk}" android:targetSdkVersion="{target_sdk}" />
    <uses-permission android:name="android.permission.INTERNET" />
    <application
        android:label="@string/app_name"
        android:allowBackup="false"{app_name_attr}>
        <activity
            android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
"""
        (root / "AndroidManifest.xml").write_text(manifest_xml, encoding="utf-8")
        (res_dir / "strings.xml").write_text(
            f'<resources><string name="app_name">{app_label}</string></resources>\n',
            encoding="utf-8",
        )

        # Link resources with aapt2.
        compiled_res = root / "compiled.zip"
        base_apk = root / "base.apk"
        _run([tc.aapt2, "compile", "--dir", str(root / "res"), "-o", str(compiled_res)])
        _run([
            tc.aapt2, "link",
            "-I", tc.android_jar,
            "--manifest", str(root / "AndroidManifest.xml"),
            "-o", str(base_apk),
            str(compiled_res),
        ])

        # Generate Java sources.
        pkg_dir = src_dir / Path(*pkg.split("."))
        pkg_dir.mkdir(parents=True)
        (pkg_dir / "MainActivity.java").write_text(
            f"""package {pkg};

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public class MainActivity extends Activity {{
    @Override
    protected void onCreate(Bundle savedInstanceState) {{
        super.onCreate(savedInstanceState);
        TextView tv = new TextView(this);
        tv.setText("{app_label}");
        setContentView(tv);
    }}
}}
""",
            encoding="utf-8",
        )

        dex_files: list[tuple[str, Path]] = []

        if sample_type == "custom-app":
            (pkg_dir / "SampleApp.java").write_text(
                f"""package {pkg};

import android.app.Application;
import android.content.Context;
import android.util.Log;

public class SampleApp extends Application {{
    private static boolean initialized = false;

    @Override
    protected void attachBaseContext(Context base) {{
        super.attachBaseContext(base);
        Log.i("SampleApp", "attachBaseContext called");
    }}

    @Override
    public void onCreate() {{
        super.onCreate();
        initialized = true;
        Log.i("SampleApp", "onCreate called");
    }}

    public static boolean isInitialized() {{
        return initialized;
    }}
}}
""",
                encoding="utf-8",
            )

        classes1 = root / "classes1"
        classes1.mkdir()
        java1 = sorted(str(p) for p in src_dir.rglob("*.java"))
        _run([tc.javac, "--release", "11", "-cp", tc.android_jar, "-d", str(classes1), *java1])
        dex1_dir = root / "dex1"
        dex1_dir.mkdir()
        _run([tc.d8, "--min-api", str(min_sdk), "--lib", tc.android_jar, "--output", str(dex1_dir), *[str(p) for p in classes1.rglob("*.class")]])
        dex_files.append(("classes.dex", dex1_dir / "classes.dex"))

        if sample_type in ("multidex", "custom-app"):
            # Build genuine secondary DEX files (classes2.dex, classes3.dex).
            dex_count = 3 if sample_type == "multidex" else 2
            for idx in range(2, dex_count + 1):
                extra_src = root / f"extra_src_{idx}" / Path(*pkg.split("."))
                extra_src.mkdir(parents=True)
                (extra_src / f"FeatureModule{idx}.java").write_text(
                    f"""package {pkg};

public final class FeatureModule{idx} {{
    public static String describe() {{
        return "Module {idx} loaded from classes{idx}.dex";
    }}
}}
""",
                    encoding="utf-8",
                )
                cdir = root / f"classes_{idx}"
                cdir.mkdir()
                _run([tc.javac, "--release", "11", "-cp", tc.android_jar, "-d", str(cdir), str(extra_src / f"FeatureModule{idx}.java")])
                ddir = root / f"dex_{idx}"
                ddir.mkdir()
                _run([tc.d8, "--min-api", str(min_sdk), "--lib", tc.android_jar, "--output", str(ddir), *[str(p) for p in cdir.rglob("*.class")]])
                dex_files.append((f"classes{idx}.dex", ddir / "classes.dex"))

        # Assemble unsigned APK.
        unsigned_apk = root / "unsigned.apk"
        with zipfile.ZipFile(base_apk, "r") as zin, zipfile.ZipFile(unsigned_apk, "w") as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                zi = zipfile.ZipInfo(item.filename, date_time=(2024, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_STORED if item.filename == "resources.arsc" else item.compress_type
                zout.writestr(zi, data)
            for dex_name, dex_path in dex_files:
                zi = zipfile.ZipInfo(dex_name, date_time=(2024, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_DEFLATED
                zout.writestr(zi, dex_path.read_bytes())

            zout.writestr("assets/sample_info.txt", f"Sample APK type: {sample_type}\n")

            if sample_type == "native-libs":
                # Synthetic placeholder ELF headers for structural preservation tests (never executed).
                elf_stub = b"\x7fELF\x02\x01\x01" + b"\x00" * 57
                for abi in ("arm64-v8a", "armeabi-v7a"):
                    zi = zipfile.ZipInfo(f"lib/{abi}/libsamplecore.so", date_time=(2024, 1, 1, 0, 0, 0))
                    zi.compress_type = zipfile.ZIP_STORED
                    zout.writestr(zi, elf_stub)

        aligned_apk = root / "aligned.apk"
        _run([tc.zipalign, "-p", "-f", "4", str(unsigned_apk), str(aligned_apk)])

        # Sign sample APK with ephemeral key.
        ks = root / "sample.p12"
        pw = secrets.token_urlsafe(12)
        _run([
            tc.keytool, "-genkeypair",
            "-keystore", str(ks), "-storetype", "PKCS12",
            "-storepass", pw, "-keypass", pw, "-alias", "sample",
            "-keyalg", "RSA", "-keysize", "2048", "-validity", "365",
            "-dname", "CN=Sample Test APK,O=APK Shield Studio,C=US", "-noprompt",
        ])
        output_apk.parent.mkdir(parents=True, exist_ok=True)
        _run([
            tc.apksigner, "sign",
            "--ks", str(ks), "--ks-key-alias", "sample",
            "--ks-pass", f"pass:{pw}", "--key-pass", f"pass:{pw}",
            "--min-sdk-version", str(min_sdk),
            "--out", str(output_apk),
            str(aligned_apk),
        ])
        return f"sample-{sample_type}.apk"


def _run(cmd: list[str]) -> None:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed ({cmd[0]}): {proc.stderr.strip() or proc.stdout.strip()}")
