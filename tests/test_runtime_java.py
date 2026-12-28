from __future__ import annotations

import io
import subprocess
import tempfile
import unittest
from pathlib import Path

from backend.config import discover_toolchain
from backend.crypto import AesGcmDexCipher, AesGcmEncryptionEngine
from backend.sample_builder import build_sample_apk

RUNTIME_JAVA_SRC = (
    Path(__file__).resolve().parent.parent
    / "android-runtime"
    / "src"
    / "main"
    / "java"
    / "com"
    / "apkshield"
    / "runtime"
    / "AesGcmStreamDecoder.java"
)


class TestJavaRuntimeAesGcmDecoder(unittest.TestCase):
    def test_cross_language_python_encrypt_java_decrypt_and_package_binding(self) -> None:
        tc = discover_toolchain()
        self.assertIsNotNone(tc.javac, "javac is required for runtime decoder verification")
        self.assertTrue(RUNTIME_JAVA_SRC.is_file(), "AesGcmStreamDecoder.java must exist")

        engine = AesGcmEncryptionEngine(default_chunk_size=16384)
        cipher = AesGcmDexCipher()

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            apk = tmp_dir / "sample.apk"
            build_sample_apk("single-dex", apk)

            import zipfile
            with zipfile.ZipFile(apk, "r") as zf:
                plain_dex = zf.read("classes.dex")

            pkg = "com.example.shielded"
            gk = engine.generate_split_build_key(pkg, prefix="dex-gcm")
            assert gk.share_a is not None and gk.share_b is not None

            enc_buf = io.BytesIO()
            res = cipher.encrypt_stream(
                io.BytesIO(plain_dex), enc_buf, gk.key_bytes, chunk_size=4096, key_id=gk.key_id
            )
            enc_bytes = enc_buf.getvalue()

            (tmp_dir / "plain.dex").write_bytes(plain_dex)
            (tmp_dir / "enc.dat").write_bytes(enc_bytes)
            (tmp_dir / "k_a.dat").write_bytes(gk.share_a)
            (tmp_dir / "k_b.dat").write_bytes(gk.share_b)

            corrupt = bytearray(enc_bytes)
            corrupt[len(corrupt) // 2] ^= 0x01
            (tmp_dir / "corrupt.dat").write_bytes(bytes(corrupt))

            harness = tmp_dir / "Harness.java"
            harness.write_text(
                f"""
import com.apkshield.runtime.AesGcmStreamDecoder;
import java.io.FileInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

public class Harness {{
    public static void main(String[] args) throws Exception {{
        Path dir = Path.of(args[0]);
        byte[] shareA = Files.readAllBytes(dir.resolve("k_a.dat"));
        byte[] shareB = Files.readAllBytes(dir.resolve("k_b.dat"));
        byte[] expected = Files.readAllBytes(dir.resolve("plain.dex"));
        String pkg = "{pkg}";
        String keyId = "{gk.key_id}";

        byte[] masterKey = AesGcmStreamDecoder.deriveMasterKeyFromShares(shareA, shareB, pkg, keyId);
        byte[] decoded;
        try (FileInputStream in = new FileInputStream(dir.resolve("enc.dat").toFile())) {{
            decoded = AesGcmStreamDecoder.decodeToBytes(
                in, masterKey, keyId, {res.input_size}, "{res.output_sha256}", "{res.input_sha256}", true, true, "classes.dex");
        }}
        if (!Arrays.equals(expected, decoded)) {{
            throw new AssertionError("Decoded DEX bytes do not match original.");
        }}

        // Repackaged app with different package name must fail GCM authentication!
        boolean pkgFailed = false;
        byte[] wrongPkgKey = AesGcmStreamDecoder.deriveMasterKeyFromShares(shareA, shareB, "com.evil.clone", keyId);
        try (FileInputStream in = new FileInputStream(dir.resolve("enc.dat").toFile())) {{
            AesGcmStreamDecoder.decodeToBytes(
                in, wrongPkgKey, keyId, {res.input_size}, "{res.output_sha256}", "{res.input_sha256}", true, true, "classes.dex");
        }} catch (SecurityException ex) {{
            pkgFailed = true;
        }}
        if (!pkgFailed) throw new AssertionError("Wrong package name did not fail GCM authentication.");

        // 1-bit tampered payload must fail GCM authentication!
        boolean tamperFailed = false;
        try (FileInputStream in = new FileInputStream(dir.resolve("corrupt.dat").toFile())) {{
            AesGcmStreamDecoder.decodeToBytes(
                in, masterKey, keyId, {res.input_size}, "{res.output_sha256}", "{res.input_sha256}", true, true, "classes.dex");
        }} catch (SecurityException ex) {{
            tamperFailed = true;
        }}
        if (!tamperFailed) throw new AssertionError("Tampered payload did not fail GCM authentication.");

        System.out.println("JAVA_AES_GCM_DECODE_OK");
    }}
}}
""",
                encoding="utf-8",
            )

            cls_dir = tmp_dir / "classes"
            cls_dir.mkdir()
            cp = subprocess.run(
                [tc.javac, "--release", "11", "-d", str(cls_dir), str(RUNTIME_JAVA_SRC), str(harness)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(cp.returncode, 0, cp.stderr)

            rp = subprocess.run(
                ["java", "-cp", str(cls_dir), "Harness", str(tmp_dir)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(rp.returncode, 0, rp.stderr + rp.stdout)
            self.assertIn("JAVA_AES_GCM_DECODE_OK", rp.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
