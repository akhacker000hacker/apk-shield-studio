from __future__ import annotations

import hashlib
import json
import os
import secrets
import stat
import subprocess
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

from backend.config import SHIELD_MANIFEST_PAYLOAD_ASSET, discover_toolchain
from backend.crypto import is_valid_axml_header
from backend.crypto.aes_gcm_engine import HEADER_LEN, KEY_LEN_BYTES, NONCE_LEN, SALT_LEN, TAG_LEN
from backend.pipeline.axml import parse_axml
from backend.pipeline.manifest_protector import (
    MANIFEST_BACKUP_FORMAT,
    MANIFEST_BACKUP_VERSION,
    build_manifest_analysis_report,
    decrypt_manifest_backup,
    encrypt_manifest_bytes,
    protect_manifest_payload,
    restore_manifest_apk,
    validate_manifest_backup_header,
)
from backend.sample_builder import build_sample_apk
from tests.test_pipeline_e2e import HttpSession

BASE_URL = os.environ.get("APK_SHIELD_TEST_URL", "http://127.0.0.1:8771")


class TestManifestProtectionUnit(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="mf_prot_unit_")
        cls.tmp_dir = Path(cls._tmp.name)
        cls.sample_apk = cls.tmp_dir / "sample.apk"
        build_sample_apk("custom-app", cls.sample_apk)
        with zipfile.ZipFile(cls.sample_apk, "r") as zf:
            cls.orig_manifest = zf.read("AndroidManifest.xml")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_exact_roundtrip_and_unique_nonces(self) -> None:
        key = secrets.token_bytes(KEY_LEN_BYTES)
        self.assertEqual(len(key), 32)
        key_id = "manifest-gcm-test01"

        enc1, plain_sha1, enc_sha1 = encrypt_manifest_bytes(self.orig_manifest, key, key_id)
        enc2, plain_sha2, enc_sha2 = encrypt_manifest_bytes(self.orig_manifest, key, key_id)

        # Ciphertext must NOT start with binary AXML magic header
        self.assertFalse(is_valid_axml_header(enc1[:8]))
        # Identical plaintext encrypted twice under the same key must produce distinct 12-byte nonces
        nonce_off = 8 + 4 + SALT_LEN
        nonce1 = enc1[nonce_off : nonce_off + NONCE_LEN]
        nonce2 = enc2[nonce_off : nonce_off + NONCE_LEN]
        self.assertEqual(len(nonce1), 12)
        self.assertNotEqual(nonce1, nonce2)
        self.assertNotEqual(enc_sha1, enc_sha2)
        self.assertEqual(plain_sha1, plain_sha2)

        # Validate header fields explicitly
        hdr = validate_manifest_backup_header(enc1)
        self.assertEqual(hdr.magic, b"APKSG1")
        self.assertEqual(hdr.version, MANIFEST_BACKUP_VERSION)
        self.assertEqual(hdr.nonce_length, 12)
        self.assertEqual(hdr.tag_length, 16)

        # Exact byte-for-byte restoration
        restored = decrypt_manifest_backup(
            enc1,
            key,
            key_id,
            expected_original_size=len(self.orig_manifest),
            expected_plain_sha256=plain_sha1,
            expected_enc_sha256=enc_sha1,
        )
        self.assertEqual(restored, self.orig_manifest)

    def test_key_length_validation(self) -> None:
        for bad_len in (0, 16, 24, 31, 33, 64):
            with self.subTest(bad_len=bad_len):
                bad_key = secrets.token_bytes(bad_len)
                with self.assertRaises(ValueError):
                    encrypt_manifest_bytes(self.orig_manifest, bad_key, "k")
                with self.assertRaises(ValueError):
                    decrypt_manifest_backup(b"X" * (HEADER_LEN + 32), bad_key, "k")

    def test_rejects_bad_format_version_tamper_wrong_key_and_truncation(self) -> None:
        key = secrets.token_bytes(32)
        key_id = "manifest-gcm-auth"
        enc, plain_sha, enc_sha = encrypt_manifest_bytes(self.orig_manifest, key, key_id)

        # 1. Invalid magic header
        bad_magic = b"BADMGC" + enc[6:]
        with self.assertRaises(ValueError):
            decrypt_manifest_backup(bad_magic, key, key_id)

        # 2. Unsupported format version
        bad_ver = enc[:6] + b"\x00\x02" + enc[8:]
        with self.assertRaises(ValueError):
            decrypt_manifest_backup(bad_ver, key, key_id)

        # 3. Flipped header / AAD byte
        bad_aad = bytearray(enc)
        bad_aad[12] ^= 0x01
        with self.assertRaises(ValueError):
            decrypt_manifest_backup(bytes(bad_aad), key, key_id)

        # 4. Flipped ciphertext byte
        bad_ct = bytearray(enc)
        bad_ct[HEADER_LEN + 10] ^= 0x01
        with self.assertRaises(ValueError):
            decrypt_manifest_backup(bytes(bad_ct), key, key_id)

        # 5. Flipped 16-byte GCM authentication tag (last byte)
        bad_tag = bytearray(enc)
        bad_tag[-1] ^= 0x80
        with self.assertRaises(ValueError):
            decrypt_manifest_backup(bytes(bad_tag), key, key_id)

        # 6. Wrong 32-byte key
        wrong_key = secrets.token_bytes(32)
        with self.assertRaises(ValueError):
            decrypt_manifest_backup(enc, wrong_key, key_id)

        # 7. Wrong key_id (changes derived per-file key)
        with self.assertRaises(ValueError):
            decrypt_manifest_backup(enc, key, "manifest-gcm-other")

        # 8. Truncated backup
        with self.assertRaises(ValueError):
            decrypt_manifest_backup(enc[:-4], key, key_id)

        # 9. Trailing garbage bytes
        with self.assertRaises(ValueError):
            decrypt_manifest_backup(enc + b"\x00", key, key_id)

        # 10. Wrong expected SHA-256
        with self.assertRaises(ValueError):
            decrypt_manifest_backup(
                enc, key, key_id, expected_plain_sha256="0" * 64, expected_enc_sha256=enc_sha
            )
        self.assertEqual(
            decrypt_manifest_backup(enc, key, key_id, expected_plain_sha256=plain_sha),
            self.orig_manifest,
        )

    def test_backup_mapping_permissions_and_apk_restore_workflow(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mf_restore_") as tmp:
            t = Path(tmp)
            keys_dir = t / "keys"
            work_dir = t / "work"
            bundle = protect_manifest_payload(
                input_apk_path=self.sample_apk,
                work_dir=work_dir,
                server_keys_dir=keys_dir,
            )

            # Key and mapping JSON must be 0600 and mapping must contain zero raw key bytes
            self.assertEqual(stat.S_IMODE(bundle.key_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(bundle.backup_map_path.stat().st_mode), 0o600)
            key_hex = bundle.key_path.read_bytes().hex()
            map_txt = bundle.backup_map_path.read_text(encoding="utf-8")
            self.assertNotIn(key_hex, map_txt.lower())
            bmap = json.loads(map_txt)
            self.assertEqual(bmap["original_filename"], "AndroidManifest.xml")
            self.assertEqual(bmap["protected_filename"], SHIELD_MANIFEST_PAYLOAD_ASSET)
            self.assertEqual(bmap["format"], MANIFEST_BACKUP_FORMAT)
            self.assertEqual(bmap["key_length_bytes"], 32)
            self.assertEqual(bmap["nonce_length_bytes"], 12)
            self.assertEqual(bmap["tag_length_bytes"], 16)

            # Embed backup into a copy of the APK while keeping valid root AndroidManifest.xml
            protected_apk = t / "protected.apk"
            with zipfile.ZipFile(self.sample_apk, "r") as zin, zipfile.ZipFile(protected_apk, "w") as zout:
                for info in zin.infolist():
                    if info.filename.upper().startswith("META-INF/"):
                        continue
                    zout.writestr(info, zin.read(info.filename))
                zout.write(bundle.encrypted_path, SHIELD_MANIFEST_PAYLOAD_ASSET)

            # Verify root manifest remains intact and readable
            with zipfile.ZipFile(protected_apk, "r") as zf:
                root_mf = zf.read("AndroidManifest.xml")
                self.assertTrue(is_valid_axml_header(root_mf[:8]))
                self.assertEqual(root_mf, self.orig_manifest)
                self.assertFalse(is_valid_axml_header(zf.read(SHIELD_MANIFEST_PAYLOAD_ASSET)[:8]))

            # Run full restoration workflow (decrypt + rebuild + zipalign + sign)
            restored_apk = t / "restored.apk"
            res = restore_manifest_apk(
                protected_apk_path=protected_apk,
                manifest_key_path=bundle.key_path,
                manifest_record=bundle.record,
                output_apk_path=restored_apk,
                work_dir=t / "restore_work",
                signing_mode="test_keystore",
            )
            self.assertTrue(res["restored"])
            expected_sha = hashlib.sha256(self.orig_manifest).hexdigest()
            self.assertEqual(res["restored_manifest_sha256"], expected_sha)

            with zipfile.ZipFile(restored_apk, "r") as zf:
                self.assertNotIn(SHIELD_MANIFEST_PAYLOAD_ASSET, zf.namelist())
                self.assertEqual(zf.read("AndroidManifest.xml"), self.orig_manifest)

            tc = discover_toolchain()
            if tc.apksigner:
                vp = subprocess.run([tc.apksigner, "verify", str(restored_apk)], capture_output=True, text=True, check=False)
                self.assertEqual(vp.returncode, 0, vp.stderr)
            if tc.aapt2:
                bp = subprocess.run([tc.aapt2, "dump", "badging", str(restored_apk)], capture_output=True, text=True, check=False)
                self.assertEqual(bp.returncode, 0, bp.stderr)

            # Verify honest analysis report fields
            rep = build_manifest_analysis_report(
                root_manifest_bytes=self.orig_manifest,
                record=bundle.record,
                restoration_verified=True,
                aapt2_badging_ok=True,
            )
            self.assertEqual(rep["tool_compatibility"]["android_apk_analyzer"], "not_tested")
            self.assertEqual(rep["tool_compatibility"]["np_manager"], "not_tested")
            self.assertEqual(rep["tool_compatibility"]["mt_manager"], "not_tested")
            self.assertEqual(rep["tool_compatibility"]["apk_install_and_launch"], "not_tested")
            self.assertEqual(rep["visible_in_root_manifest"]["package_name"], parse_axml(self.orig_manifest).extract_metadata()["package_name"])

    def test_e2e_manifest_report_endpoint(self) -> None:
        client = HttpSession(BASE_URL)
        try:
            code, health = client.get_json("/api/health")
        except Exception:
            self.skipTest(f"Server not running at {BASE_URL}")
        self.assertEqual(code, 200)
        assert isinstance(health, dict)

        up_code, job = client.post_multipart(
            "/api/upload",
            files=[("file", "mf-check.apk", self.sample_apk.read_bytes(), "application/vnd.android.package-archive")],
        )
        self.assertEqual(up_code, 200, str(job))
        job_id = job["job_id"]

        settings = {
            "enable_dex_protection": True,
            "enable_manifest_protection": True,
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
        pc, _ = client.post_multipart(f"/api/jobs/{job_id}/process", fields={"settings_json": json.dumps(settings)})
        self.assertEqual(pc, 200)

        deadline = time.time() + 45
        final = None
        while time.time() < deadline:
            gc, data = client.get_json(f"/api/jobs/{job_id}")
            self.assertEqual(gc, 200)
            if data["status"] in ("completed", "failed"):
                final = data
                break
            time.sleep(0.15)
        self.assertIsNotNone(final)
        self.assertEqual(final["status"], "completed", final.get("error_message"))

        rc, rep = client.get_json(f"/api/jobs/{job_id}/manifest-report")
        self.assertEqual(rc, 200)
        self.assertEqual(rep["algorithm"], "aes-256-gcm-chunked-v1")
        self.assertEqual(rep["key_length_bytes"], 32)
        self.assertEqual(rep["nonce_length_bytes"], 12)
        self.assertEqual(rep["tag_length_bytes"], 16)
        self.assertTrue(rep["encrypted_backup"]["exact_byte_restoration_verified"])
        self.assertTrue(rep["visible_in_root_manifest"]["dex_runtime_wrapper_injected"])
        self.assertEqual(rep["tool_compatibility"]["aapt2_dump_badging"], "pass")
        self.assertEqual(rep["tool_compatibility"]["android_apk_analyzer"], "not_tested")
        self.assertEqual(rep["tool_compatibility"]["np_manager"], "not_tested")
        self.assertEqual(rep["tool_compatibility"]["mt_manager"], "not_tested")
        self.assertEqual(rep["tool_compatibility"]["apk_install_and_launch"], "not_tested")

        client.request("DELETE", f"/api/jobs/{job_id}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
