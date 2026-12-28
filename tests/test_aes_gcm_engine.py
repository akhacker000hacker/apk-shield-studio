from __future__ import annotations

import io
import os
import tempfile
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidTag

from backend.crypto import (
    ALGO_AES_GCM,
    KEY_LEN_BYTES,
    AesGcmDexCipher,
    AesGcmEncryptionEngine,
    contains_dex_magic,
    derive_master_key_from_shares,
    get_cipher,
    is_valid_dex_magic,
    list_ciphers,
)
from backend.crypto.asset_cipher import AssetEncryptionEngine


class TestAesGcmEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = AesGcmEncryptionEngine(default_chunk_size=16384)
        self.cipher = AesGcmDexCipher()

    def test_only_aes_256_gcm_registered(self) -> None:
        ciphers = list_ciphers()
        self.assertEqual(len(ciphers), 1)
        self.assertEqual(ciphers[0]["algorithm_id"], ALGO_AES_GCM)
        self.assertTrue(ciphers[0]["is_cryptographically_strong"])
        with self.assertRaises(ValueError):
            get_cipher("xor-repeating-v1")
        with self.assertRaises(ValueError):
            AssetEncryptionEngine(algorithm="xor-repeating-v1")  # type: ignore[arg-type]

    def test_package_bound_split_shares(self) -> None:
        gk = self.engine.generate_split_build_key("com.example.app", prefix="dex-gcm")
        assert gk.share_a is not None and gk.share_b is not None
        self.assertEqual(len(gk.key_bytes), KEY_LEN_BYTES)

        same = derive_master_key_from_shares(gk.share_a, gk.share_b, "com.example.app", gk.key_id)
        self.assertEqual(same, gk.key_bytes)

        other_pkg = derive_master_key_from_shares(gk.share_a, gk.share_b, "com.evil.repack", gk.key_id)
        self.assertNotEqual(other_pkg, gk.key_bytes)

        other_id = derive_master_key_from_shares(gk.share_a, gk.share_b, "com.example.app", "dex-other")
        self.assertNotEqual(other_id, gk.key_bytes)

    def test_dex_roundtrip_hides_magic_and_blocks_tamper_and_wrong_pkg(self) -> None:
        fake_dex = b"dex\n035\x00" + os.urandom(50 * 1024)
        gk = self.engine.generate_split_build_key("com.example.secure")
        assert gk.share_a is not None and gk.share_b is not None

        enc_buf = io.BytesIO()
        enc_res = self.cipher.encrypt_stream(
            io.BytesIO(fake_dex), enc_buf, gk.key_bytes, chunk_size=8192, key_id=gk.key_id
        )
        enc_bytes = enc_buf.getvalue()
        self.assertFalse(is_valid_dex_magic(enc_bytes))
        self.assertFalse(contains_dex_magic(enc_bytes))
        self.assertNotEqual(enc_bytes[:64], fake_dex[:64])

        # Exact round-trip succeeds
        dec_buf = io.BytesIO()
        dec_res = self.cipher.decrypt_stream(
            io.BytesIO(enc_bytes), dec_buf, gk.key_bytes, key_id=gk.key_id
        )
        self.assertEqual(dec_buf.getvalue(), fake_dex)
        self.assertEqual(dec_res.output_sha256, enc_res.input_sha256)

        # Wrong package derived key must fail GCM authentication
        wrong_pkg_key = derive_master_key_from_shares(
            gk.share_a, gk.share_b, "com.attacker.clone", gk.key_id
        )
        with self.assertRaises(InvalidTag):
            self.cipher.decrypt_stream(
                io.BytesIO(enc_bytes), io.BytesIO(), wrong_pkg_key, key_id=gk.key_id
            )

        # 1-bit ciphertext flip must fail GCM authentication
        tampered = bytearray(enc_bytes)
        tampered[len(tampered) // 2] ^= 0x01
        with self.assertRaises(InvalidTag):
            self.cipher.decrypt_stream(
                io.BytesIO(bytes(tampered)), io.BytesIO(), gk.key_bytes, key_id=gk.key_id
            )

        # Truncation must fail
        with self.assertRaises(ValueError):
            self.cipher.decrypt_stream(
                io.BytesIO(enc_bytes[:-5]), io.BytesIO(), gk.key_bytes, key_id=gk.key_id
            )

        # Trailing bytes must fail
        with self.assertRaises(ValueError):
            self.cipher.decrypt_stream(
                io.BytesIO(enc_bytes + b"\x00"), io.BytesIO(), gk.key_bytes, key_id=gk.key_id
            )

    def test_empty_file_xml_axml_and_key_validation(self) -> None:
        gk = self.engine.generate_build_key()
        with self.assertRaises(ValueError):
            self.engine.encrypt_stream(io.BytesIO(b"abc"), io.BytesIO(), b"short", "k")

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            empty_in = t / "empty.bin"
            empty_enc = t / "empty.gcm"
            empty_out = t / "empty.out"
            empty_in.write_bytes(b"")
            rec = self.engine.encrypt_file(
                empty_in, empty_enc, gk.key_bytes,
                key_id=gk.key_id, original_filename="empty.bin", protected_filename="empty.gcm",
                payload_type="binary", allow_empty=True,
            )
            self.engine.decrypt_file(empty_enc, empty_out, gk.key_bytes, gk.key_id, expected_record=rec)
            self.assertEqual(empty_out.read_bytes(), b"")

            xml_in = t / "sample.xml"
            xml_enc = t / "sample.xml.gcm"
            xml_out = t / "sample.xml.out"
            xml_in.write_bytes(b'<?xml version="1.0"?><app/>')
            xrec = self.engine.encrypt_file(
                xml_in, xml_enc, gk.key_bytes,
                key_id=gk.key_id, original_filename="sample.xml", protected_filename="sample.xml.gcm",
                payload_type="xml",
            )
            self.engine.decrypt_file(xml_enc, xml_out, gk.key_bytes, gk.key_id, expected_record=xrec)
            self.assertEqual(xml_out.read_bytes(), xml_in.read_bytes())

            axml_in = t / "AndroidManifest.xml"
            axml_enc = t / "AndroidManifest.axml.gcm"
            axml_out = t / "AndroidManifest.axml.out"
            axml_in.write_bytes(b"\x03\x00\x08\x00\x20\x00\x00\x00" + b"\x00" * 24)
            arec = self.engine.encrypt_file(
                axml_in, axml_enc, gk.key_bytes,
                key_id=gk.key_id, original_filename="AndroidManifest.xml",
                protected_filename="AndroidManifest.axml.gcm", payload_type="manifest_axml",
            )
            self.engine.decrypt_file(axml_enc, axml_out, gk.key_bytes, gk.key_id, expected_record=arec)
            self.assertEqual(axml_out.read_bytes(), axml_in.read_bytes())


if __name__ == "__main__":
    unittest.main(verbosity=2)
