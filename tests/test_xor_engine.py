from __future__ import annotations

import io
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.crypto import RepeatingXorCipher, get_cipher


def _make_fake_dex(size: int) -> bytes:
    header = b"dex\n035\x00"
    if size <= len(header):
        return header[:size]
    return header + os.urandom(size - len(header))


class TestXorEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.cipher = RepeatingXorCipher()

    def test_registry_lookup(self) -> None:
        c = get_cipher("xor-repeating-v1")
        self.assertIsInstance(c, RepeatingXorCipher)
        self.assertFalse(c.is_cryptographically_strong)
        self.assertEqual(c.security_classification, "OBFUSCATION_ONLY")

    def test_empty_key_rejected(self) -> None:
        data = _make_fake_dex(128)
        with self.assertRaises(ValueError):
            self.cipher.encrypt_stream(io.BytesIO(data), io.BytesIO(), b"")
        with self.assertRaises(ValueError):
            self.cipher.generate_key(0)

    def test_exact_formula_alignment_across_odd_chunks(self) -> None:
        plain = _make_fake_dex(10_000)
        key = b"\x13\x37\xab\xcd\xef\x01\x99"  # prime length 7
        enc_buf = io.BytesIO()
        enc_res = self.cipher.encrypt_stream(io.BytesIO(plain), enc_buf, key, chunk_size=13)
        encrypted = enc_buf.getvalue()

        # Verify byte-for-byte against Encrypted[i] = Original[i] XOR Key[i % KeyLength]
        expected = bytes(b ^ key[i % len(key)] for i, b in enumerate(plain))
        self.assertEqual(encrypted, expected)
        self.assertEqual(enc_res.input_size, len(plain))
        self.assertEqual(enc_res.output_size, len(plain))

        # Decrypt with a different chunk size to verify offset invariance.
        dec_buf = io.BytesIO()
        dec_res = self.cipher.decrypt_stream(io.BytesIO(encrypted), dec_buf, key, chunk_size=29)
        self.assertEqual(dec_buf.getvalue(), plain)
        self.assertEqual(dec_res.output_sha256, enc_res.input_sha256)

    def test_large_payload_streaming(self) -> None:
        # 5 MiB payload streamed in 64 KiB chunks.
        plain = _make_fake_dex(5 * 1024 * 1024)
        key = self.cipher.generate_key(64)
        enc_buf = io.BytesIO()
        enc_res = self.cipher.encrypt_stream(io.BytesIO(plain), enc_buf, key, chunk_size=65536)

        enc_buf.seek(0)
        ok, reason = self.cipher.verify_payload_integrity(
            enc_buf,
            key,
            expected_plain_size=len(plain),
            expected_enc_sha256=enc_res.output_sha256,
            expected_plain_sha256=enc_res.input_sha256,
            chunk_size=65536,
        )
        self.assertTrue(ok, reason)

    def test_unique_keys_generated(self) -> None:
        keys = {self.cipher.generate_key(32) for _ in range(25)}
        self.assertEqual(len(keys), 25)

    def test_corruption_and_truncation_detected(self) -> None:
        plain = _make_fake_dex(4096)
        key = self.cipher.generate_key(32)
        enc_buf = io.BytesIO()
        res = self.cipher.encrypt_stream(io.BytesIO(plain), enc_buf, key)
        encrypted = bytearray(enc_buf.getvalue())

        # Flip 1 bit in middle of payload.
        corrupted = bytearray(encrypted)
        corrupted[1024] ^= 0x01
        ok, msg = self.cipher.verify_payload_integrity(
            io.BytesIO(corrupted),
            key,
            len(plain),
            res.output_sha256,
            res.input_sha256,
        )
        self.assertFalse(ok)
        self.assertIn("SHA-256", msg)

        # Truncate payload.
        ok, msg = self.cipher.verify_payload_integrity(
            io.BytesIO(encrypted[:-10]),
            key,
            len(plain),
            res.output_sha256,
            res.input_sha256,
        )
        self.assertFalse(ok)
        self.assertIn("Size mismatch", msg)

        # Wrong key corrupts DEX magic header.
        wrong_key = self.cipher.generate_key(32)
        ok, msg = self.cipher.verify_payload_integrity(
            io.BytesIO(encrypted),
            wrong_key,
            len(plain),
            res.output_sha256,
            res.input_sha256,
        )
        self.assertFalse(ok)
        self.assertIn("DEX magic", msg)


class TestCentralizedXorEngine(unittest.TestCase):
    def setUp(self) -> None:
        from backend.crypto import XorEncryptionEngine

        self.engine = XorEncryptionEngine(default_chunk_size=19)  # odd chunk size to stress alignment

    def test_binary_empty_file_safe(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            src = t / "empty.bin"
            enc = t / "empty.xor"
            dec = t / "empty.dec"
            src.write_bytes(b"")

            key = self.engine.generate_build_key(24, prefix="bin")
            rec = self.engine.encrypt_file(
                src,
                enc,
                key.key_bytes,
                key_id=key.key_id,
                original_filename="empty.bin",
                protected_filename="assets/empty.xor",
                payload_type="binary",
                order_index=0,
            )
            self.assertEqual(rec.original_size, 0)
            self.assertEqual(rec.protected_size, 0)
            self.assertTrue(rec.key_id.startswith("bin-"))
            self.engine.decrypt_file(enc, dec, key.key_bytes, expected_record=rec)
            self.assertEqual(dec.read_bytes(), b"")

    def test_text_xml_and_binary_axml_round_trip(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            key = self.engine.generate_build_key(31, prefix="manifest")

            # Text XML payload
            xml_src = t / "sample.xml"
            xml_enc = t / "sample.xml.xor"
            xml_dec = t / "sample.xml.dec"
            xml_bytes = b'<?xml version="1.0" encoding="utf-8"?><manifest package="com.example.test"/>'
            xml_src.write_bytes(xml_bytes)

            xml_rec = self.engine.encrypt_file(
                xml_src,
                xml_enc,
                key.key_bytes,
                key_id=key.key_id,
                original_filename="sample.xml",
                protected_filename="sample.xml.xor",
                payload_type="xml",
                order_index=0,
            )
            self.assertNotEqual(xml_enc.read_bytes(), xml_bytes)
            self.engine.decrypt_file(xml_enc, xml_dec, key.key_bytes, expected_record=xml_rec)
            self.assertEqual(xml_dec.read_bytes(), xml_bytes)

            # Binary AXML payload (RES_XML_TYPE = 0x0003 LE)
            axml_src = t / "AndroidManifest.xml"
            axml_enc = t / "AndroidManifest.axml.xor"
            axml_dec = t / "AndroidManifest.axml.dec"
            axml_bytes = b"\x03\x00\x08\x00" + b"\x40\x00\x00\x00" + os.urandom(2048)
            axml_src.write_bytes(axml_bytes)

            axml_rec = self.engine.encrypt_file(
                axml_src,
                axml_enc,
                key.key_bytes,
                key_id=key.key_id,
                original_filename="AndroidManifest.xml",
                protected_filename="AndroidManifest.axml.xor",
                payload_type="manifest_axml",
                order_index=1,
                restoration_method="pre_install_rebuild",
                source_meta={"compress_type": 8},
            )
            self.assertEqual(axml_rec.restoration_method, "pre_install_rebuild")
            self.assertEqual(axml_rec.order_index, 1)
            self.assertNotIn(key.key_bytes.hex(), str(axml_rec.as_dict()))
            self.engine.decrypt_file(axml_enc, axml_dec, key.key_bytes, expected_record=axml_rec)
            self.assertEqual(axml_dec.read_bytes(), axml_bytes)

            # Tampered ciphertext must fail loudly
            tampered = bytearray(axml_enc.read_bytes())
            tampered[10] ^= 0xFF
            axml_enc.write_bytes(bytes(tampered))
            ok, msg = self.engine.verify_encrypted_file(axml_enc, key.key_bytes, axml_rec)
            self.assertFalse(ok)
            self.assertIn("SHA-256", msg)

    def test_invalid_key_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.engine.generate_build_key(0)
        with self.assertRaises(ValueError):
            self.engine.encrypt_stream(io.BytesIO(b"abc"), io.BytesIO(), b"")


if __name__ == "__main__":
    unittest.main(verbosity=2)
