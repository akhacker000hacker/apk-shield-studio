from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tests.test_pipeline_e2e import HttpSession


class TestFourProtectionCombinations(unittest.TestCase):
    def setUp(self) -> None:
        self.client = HttpSession()

    def _wait_for_job(self, job_id: str, timeout_s: float = 45.0) -> dict:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            code, data = self.client.get_json(f"/api/jobs/{job_id}")
            self.assertEqual(code, 200)
            assert isinstance(data, dict)
            if data["status"] in ("completed", "failed"):
                return data
            time.sleep(0.15)
        self.fail(f"Job {job_id} timed out")

    def _run_combo(self, sample_type: str, dex_on: bool, manifest_on: bool) -> dict:
        code, job = self.client.post_multipart(f"/api/samples/{sample_type}")
        self.assertEqual(code, 200, str(job))
        job_id = job["job_id"]

        # Read original manifest hash by comparing from source? We verify via manifest_restoration
        # matching original APK manifest inside restore check!
        settings = {
            "enable_dex_protection": dex_on,
            "enable_manifest_protection": manifest_on,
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
        p_code, p_resp = self.client.post_multipart(
            f"/api/jobs/{job_id}/process",
            fields={"settings_json": json.dumps(settings)},
        )
        self.assertEqual(p_code, 200, str(p_resp))
        final = self._wait_for_job(job_id)
        self.assertEqual(final["status"], "completed", final.get("error_message"))
        self.assertTrue(final["download_ready"])
        self.assertTrue(final["verification"]["verified"])
        return final

    def test_combo_1_none_off_off(self) -> None:
        final = self._run_combo("single-dex", dex_on=False, manifest_on=False)
        job_id = final["job_id"]
        self.assertEqual(final["key_metadata"]["restoration_mode"], "none")
        self.assertFalse(final["key_metadata"]["dex_protected"])
        self.assertFalse(final["key_metadata"]["manifest_protected"])
        self.assertFalse(final["manifest_restore_ready"])

        code, apk_bytes = self.client.request("GET", f"/api/jobs/{job_id}/download")
        self.assertEqual(code, 200)
        with tempfile.NamedTemporaryFile(suffix=".apk") as tf:
            tf.write(apk_bytes)
            tf.flush()
            with zipfile.ZipFile(tf.name, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("classes.dex", names)
                self.assertNotIn("assets/shield/manifest.json", names)
                self.assertNotIn("assets/shield/manifest_payload/AndroidManifest.axml.gcm", names)
                self.assertNotIn("assets/shield/protection_meta.json", names)
        self.client.request("DELETE", f"/api/jobs/{job_id}")

    def test_combo_2_dex_only_on_off(self) -> None:
        final = self._run_combo("multidex", dex_on=True, manifest_on=False)
        job_id = final["job_id"]
        self.assertEqual(final["key_metadata"]["restoration_mode"], "runtime_classloader")
        self.assertTrue(final["key_metadata"]["dex_protected"])
        self.assertFalse(final["key_metadata"]["manifest_protected"])
        self.assertIsNotNone(final["key_metadata"]["dex_key_id"])
        self.assertIsNone(final["key_metadata"]["manifest_key_id"])
        self.assertFalse(final["manifest_restore_ready"])

        checks = {c["name"]: c["status"] for c in final["verification"]["checks"]}
        self.assertEqual(checks["APK signature verification"], "pass")
        self.assertEqual(checks["Protected DEX payload integrity"], "pass")
        self.assertEqual(checks["aapt2 badging validation"], "pass")
        self.assertEqual(checks["Android device/emulator runtime test"], "not_performed")

        code, apk_bytes = self.client.request("GET", f"/api/jobs/{job_id}/download")
        self.assertEqual(code, 200)
        with tempfile.NamedTemporaryFile(suffix=".apk") as tf:
            tf.write(apk_bytes)
            tf.flush()
            with zipfile.ZipFile(tf.name, "r") as zf:
                names = set(zf.namelist())
                payload_names = sorted(n for n in names if n.startswith("assets/shield/payloads/") and n.endswith(".dat"))
                self.assertEqual(len(payload_names), 3)
                self.assertIn("assets/shield/k_a.dat", names)
                self.assertIn("assets/shield/k_b.dat", names)
                self.assertNotIn("assets/shield/key.bin", names)
                self.assertNotIn("classes2.dex", names)
                self.assertNotIn("classes3.dex", names)
                for pn in payload_names:
                    self.assertNotIn(b"dex\n035\x00", zf.read(pn))
                self.assertNotIn("assets/shield/manifest_payload/AndroidManifest.axml.gcm", names)
                self.assertIn("assets/shield/protection_meta.json", names)
        self.client.request("DELETE", f"/api/jobs/{job_id}")

    def test_combo_3_manifest_only_off_on(self) -> None:
        final = self._run_combo("single-dex", dex_on=False, manifest_on=True)
        job_id = final["job_id"]
        km = final["key_metadata"]
        self.assertEqual(km["restoration_mode"], "pre_install_rebuild")
        self.assertFalse(km["dex_protected"])
        self.assertTrue(km["manifest_protected"])
        self.assertIsNone(km["dex_key_id"])
        self.assertIsNotNone(km["manifest_key_id"])
        self.assertTrue(final["manifest_restore_ready"])

        checks = {c["name"]: c["status"] for c in final["verification"]["checks"]}
        self.assertEqual(checks["APK signature verification"], "pass")
        self.assertEqual(checks["aapt2 badging validation"], "pass")
        self.assertEqual(checks["Protected AndroidManifest.xml payload integrity"], "pass")
        self.assertEqual(checks["Android device/emulator runtime test"], "not_performed")

        # Confirm NO raw DEX payloads / stub key injected when DEX protection is OFF.
        code, apk_bytes = self.client.request("GET", f"/api/jobs/{job_id}/download")
        self.assertEqual(code, 200)
        with tempfile.NamedTemporaryFile(suffix=".apk") as tf:
            tf.write(apk_bytes)
            tf.flush()
            with zipfile.ZipFile(tf.name, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("classes.dex", names)
                self.assertNotIn("assets/shield/manifest.json", names)
                self.assertNotIn("assets/shield/key.bin", names)
                self.assertIn("assets/shield/manifest_payload/AndroidManifest.axml.gcm", names)
                self.assertIn("assets/shield/protection_meta.json", names)
                orig_root_mf_hash = hashlib.sha256(zf.read("AndroidManifest.xml")).hexdigest()

        # Execute pre-install restoration workflow & verify byte-for-byte manifest match!
        r_code, r_data = self.client.post_multipart(f"/api/jobs/{job_id}/restore-manifest")
        self.assertEqual(r_code, 200, str(r_data))
        self.assertTrue(r_data["restored"])
        self.assertEqual(r_data["restored_manifest_sha256"], orig_root_mf_hash)

        d_code, restored_bytes = self.client.request("GET", f"/api/jobs/{job_id}/download-restored")
        self.assertEqual(d_code, 200)
        with tempfile.NamedTemporaryFile(suffix=".apk") as tf:
            tf.write(restored_bytes)
            tf.flush()
            with zipfile.ZipFile(tf.name, "r") as zf:
                names = set(zf.namelist())
                self.assertNotIn("assets/shield/manifest_payload/AndroidManifest.axml.gcm", names)
                actual_mf_hash = hashlib.sha256(zf.read("AndroidManifest.xml")).hexdigest()
                self.assertEqual(actual_mf_hash, orig_root_mf_hash)

        self.client.request("DELETE", f"/api/jobs/{job_id}")

    def test_combo_4_both_dex_and_manifest_on_on(self) -> None:
        final = self._run_combo("multidex", dex_on=True, manifest_on=True)
        job_id = final["job_id"]
        km = final["key_metadata"]
        self.assertEqual(km["restoration_mode"], "runtime_classloader+pre_install_rebuild")
        self.assertTrue(km["dex_protected"])
        self.assertTrue(km["manifest_protected"])
        self.assertIsNotNone(km["dex_key_id"])
        self.assertIsNotNone(km["manifest_key_id"])
        self.assertNotEqual(km["dex_key_id"], km["manifest_key_id"])
        # 3 DEX payloads + 1 Manifest payload = 4 entries
        self.assertEqual(km["payload_count"], 4)
        self.assertTrue(final["manifest_restore_ready"])

        # Confirm metadata endpoint never exposes raw keys.
        m_code, meta = self.client.get_json(f"/api/jobs/{job_id}/metadata")
        self.assertEqual(m_code, 200)
        self.assertNotIn("key_bytes", json.dumps(meta))

        checks = {c["name"]: c["status"] for c in final["verification"]["checks"]}
        self.assertEqual(checks["APK signature verification"], "pass")
        self.assertEqual(checks["aapt2 badging validation"], "pass")
        self.assertEqual(checks["Protected DEX payload integrity"], "pass")
        self.assertEqual(checks["Protected AndroidManifest.xml payload integrity"], "pass")
        self.assertEqual(checks["Android device/emulator runtime test"], "not_performed")

        # Restore original compiled manifest and confirm package/app class restored cleanly.
        r_code, r_data = self.client.post_multipart(f"/api/jobs/{job_id}/restore-manifest")
        self.assertEqual(r_code, 200, str(r_data))
        self.assertTrue(r_data["restored"])
        self.assertEqual(r_data["package_name"], "com.example.shieldtest.multidex")
        # Original multidex sample had default (None) Application class before ShieldApplication wrap.
        self.assertIsNone(r_data["application_class"])

        self.client.request("DELETE", f"/api/jobs/{job_id}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
