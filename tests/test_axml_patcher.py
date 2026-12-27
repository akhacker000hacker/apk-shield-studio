from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.config import RUNTIME_APPLICATION_CLASS, discover_toolchain
from backend.pipeline.axml import parse_axml
from backend.sample_builder import build_sample_apk


class TestAxmlPatcher(unittest.TestCase):
    def _compile_manifest_apk(self, root: Path, app_attrs: str, min_sdk: int = 21, target_sdk: int = 35) -> Path:
        tc = discover_toolchain()
        res_dir = root / "res" / "values"
        res_dir.mkdir(parents=True, exist_ok=True)
        (res_dir / "strings.xml").write_text(
            '<resources><string name="app_name">AxmlTest</string></resources>', encoding="utf-8"
        )
        manifest = f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.axmltest"
    android:versionCode="7"
    android:versionName="2.0.1">
    <uses-sdk android:minSdkVersion="{min_sdk}" android:targetSdkVersion="{target_sdk}" />
    <application android:label="@string/app_name" {app_attrs}>
        <activity android:name=".MainActivity" android:exported="true" />
    </application>
</manifest>
"""
        mf = root / "AndroidManifest.xml"
        mf.write_text(manifest, encoding="utf-8")
        compiled = root / "res.zip"
        apk = root / "test.apk"
        subprocess.run([tc.aapt2, "compile", "--dir", str(root / "res"), "-o", str(compiled)], check=True)
        subprocess.run(
            [tc.aapt2, "link", "-I", tc.android_jar, "--manifest", str(mf), "-o", str(apk), str(compiled)],
            check=True,
        )
        return apk

    def _verify_patched_with_aapt2(self, apk_path: Path, patched_bytes: bytes, tmp_dir: Path) -> str:
        tc = discover_toolchain()
        out_apk = tmp_dir / "patched.apk"
        with zipfile.ZipFile(apk_path, "r") as zin, zipfile.ZipFile(out_apk, "w") as zout:
            for item in zin.infolist():
                if item.filename == "AndroidManifest.xml":
                    zout.writestr(item, patched_bytes)
                else:
                    zout.writestr(item, zin.read(item.filename))
        proc = subprocess.run(
            [tc.aapt2, "dump", "xmltree", str(out_apk), "--file", "AndroidManifest.xml"],
            capture_output=True,
            text=True,
            check=True,
        )
        return proc.stdout

    def test_insert_missing_application_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            apk = self._compile_manifest_apk(t, app_attrs='android:allowBackup="true"')
            with zipfile.ZipFile(apk, "r") as zf:
                raw = zf.read("AndroidManifest.xml")
            parsed = parse_axml(raw)
            self.assertIsNone(parsed.extract_metadata()["application_class"])
            orig = parsed.set_application_class(RUNTIME_APPLICATION_CLASS)
            self.assertIsNone(orig)
            patched = parsed.to_bytes()
            reparsed = parse_axml(patched).extract_metadata()
            self.assertEqual(reparsed["application_class"], RUNTIME_APPLICATION_CLASS)
            self.assertEqual(reparsed["package_name"], "com.example.axmltest")

            xmltree = self._verify_patched_with_aapt2(apk, patched, t)
            self.assertIn(RUNTIME_APPLICATION_CLASS, xmltree)

    def test_replace_relative_application_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            apk = self._compile_manifest_apk(t, app_attrs='android:name=".MyCustomApp"')
            with zipfile.ZipFile(apk, "r") as zf:
                raw = zf.read("AndroidManifest.xml")
            parsed = parse_axml(raw)
            orig = parsed.set_application_class(RUNTIME_APPLICATION_CLASS)
            self.assertEqual(orig, ".MyCustomApp")
            patched = parsed.to_bytes()
            reparsed = parse_axml(patched).extract_metadata()
            self.assertEqual(reparsed["application_class"], RUNTIME_APPLICATION_CLASS)
            xmltree = self._verify_patched_with_aapt2(apk, patched, t)
            self.assertIn(RUNTIME_APPLICATION_CLASS, xmltree)

    def test_replace_full_application_name_on_sample(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            apk = t / "custom.apk"
            build_sample_apk("custom-app", apk)
            with zipfile.ZipFile(apk, "r") as zf:
                raw = zf.read("AndroidManifest.xml")
            parsed = parse_axml(raw)
            meta = parsed.extract_metadata()
            self.assertEqual(meta["application_class"], ".SampleApp")
            self.assertEqual(meta["min_sdk"], 21)
            self.assertEqual(meta["target_sdk"], 35)
            orig = parsed.set_application_class(RUNTIME_APPLICATION_CLASS)
            self.assertEqual(orig, ".SampleApp")
            patched = parsed.to_bytes()
            xmltree = self._verify_patched_with_aapt2(apk, patched, t)
            self.assertIn(RUNTIME_APPLICATION_CLASS, xmltree)


if __name__ == "__main__":
    unittest.main(verbosity=2)
