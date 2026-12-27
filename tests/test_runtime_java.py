from __future__ import annotations

import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.config import RUNTIME_DEX_PATH, discover_toolchain
from backend.crypto import RepeatingXorCipher

RUNTIME_JAVA_SRC = (
    Path(__file__).resolve().parent.parent
    / "android-runtime"
    / "src"
    / "main"
    / "java"
    / "com"
    / "apkshield"
    / "runtime"
    / "XorStreamDecoder.java"
)


class TestJavaRuntimeXorDecoder(unittest.TestCase):
    def test_cross_language_python_encrypt_java_decrypt(self) -> None:
        """
        Proves exact byte-for-byte compatibility between backend RepeatingXorCipher (Python)
        and Android runtime XorStreamDecoder (Java) using a real d8-compiled DEX payload.
        """
        tc = discover_toolchain()
        self.assertTrue(RUNTIME_DEX_PATH.is_file(), "runtime classes.dex must exist")
        self.assertTrue(RUNTIME_JAVA_SRC.is_file(), "XorStreamDecoder.java must exist")

        plain_dex = RUNTIME_DEX_PATH.read_bytes()
        cipher = RepeatingXorCipher()
        key = cipher.generate_key(37)  # non-power-of-two length

        enc_buf = io.BytesIO()
        res = cipher.encrypt_stream(io.BytesIO(plain_dex), enc_buf, key, chunk_size=1024)
        encrypted_dex = enc_buf.getvalue()

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "enc.bin").write_bytes(encrypted_dex)
            (t / "key.bin").write_bytes(key)
            (t / "expected.dex").write_bytes(plain_dex)

            corrupted = bytearray(encrypted_dex)
            corrupted[len(corrupted) // 2] ^= 0x40
            (t / "corrupt.bin").write_bytes(bytes(corrupted))

            harness = t / "Harness.java"
            harness.write_text(
                f"""
import com.apkshield.runtime.XorStreamDecoder;
import java.io.ByteArrayInputStream;
import java.io.FileInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

public class Harness {{
    public static void main(String[] args) throws Exception {{
        Path dir = Path.of(args[0]);
        byte[] key = Files.readAllBytes(dir.resolve("key.bin"));
        byte[] expected = Files.readAllBytes(dir.resolve("expected.dex"));
        String expEncHash = args[1];
        String expPlainHash = args[2];

        // 1. Valid round-trip with small odd chunk size (513) to stress buffer boundaries.
        byte[] decoded;
        try (FileInputStream in = new FileInputStream(dir.resolve("enc.bin").toFile())) {{
            decoded = XorStreamDecoder.decodeToBytes(
                in, key, 513, expected.length, expEncHash, expPlainHash, true, "classes.dex");
        }}
        if (!Arrays.equals(expected, decoded)) {{
            throw new AssertionError("Decoded bytes differ from original DEX!");
        }}

        // 2. Corrupted payload must fail loudly with SecurityException.
        boolean failed = false;
        try (FileInputStream in = new FileInputStream(dir.resolve("corrupt.bin").toFile())) {{
            XorStreamDecoder.decodeToBytes(
                in, key, 513, expected.length, expEncHash, expPlainHash, true, "corrupt.dex");
        }} catch (SecurityException ex) {{
            failed = true;
        }}
        if (!failed) {{
            throw new AssertionError("Corrupted payload did not trigger SecurityException!");
        }}

        // 3. Empty key must fail loudly with IllegalArgumentException.
        boolean emptyKeyFailed = false;
        try {{
            XorStreamDecoder.decodeToBytes(
                new ByteArrayInputStream(new byte[16]), new byte[0], 513, 16, "", "", true, "empty");
        }} catch (IllegalArgumentException ex) {{
            emptyKeyFailed = true;
        }}
        if (!emptyKeyFailed) {{
            throw new AssertionError("Empty key did not trigger IllegalArgumentException!");
        }}

        System.out.println("JAVA_RUNTIME_DECODER_OK");
    }}
}}
""",
                encoding="utf-8",
            )

            cls_dir = t / "cls"
            cls_dir.mkdir()
            subprocess.run(
                [tc.javac, "--release", "11", "-d", str(cls_dir), str(RUNTIME_JAVA_SRC), str(harness)],
                check=True,
                capture_output=True,
                text=True,
            )
            run = subprocess.run(
                ["java", "-cp", str(cls_dir), "Harness", str(t), res.output_sha256, res.input_sha256],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("JAVA_RUNTIME_DECODER_OK", run.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
