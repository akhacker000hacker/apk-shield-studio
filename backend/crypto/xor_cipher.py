from __future__ import annotations

import hashlib
from typing import BinaryIO

from .base import CipherResult, DexCipher, register_cipher


def is_valid_dex_magic(header: bytes) -> bool:
    """Checks standard Android DEX magic header: 'dex\\n03x\\x00'."""
    if len(header) < 8:
        return False
    return (
        header[:4] == b"dex\n"
        and header[4:6] == b"03"
        and 0x30 <= header[6] <= 0x39
        and header[7] == 0
    )


def _xor_chunk(data: bytes, key: bytes, offset: int) -> bytes:
    """Fast repeating-key XOR preserving exact global byte offset alignment."""
    key_len = len(key)
    data_len = len(data)
    if data_len == 0:
        return b""

    start = offset % key_len
    rotated = key[start:] + key[:start] if start else key
    repeats, rem = divmod(data_len, key_len)
    keystream = (rotated * repeats) + rotated[:rem]

    # Big-integer XOR in CPython runs in native C speed without loading extra copies of the file.
    return (
        int.from_bytes(data, "big") ^ int.from_bytes(keystream, "big")
    ).to_bytes(data_len, "big")


class RepeatingXorCipher(DexCipher):
    algorithm_id = "xor-repeating-v1"
    display_name = "Repeating-Key XOR Obfuscation"
    security_classification = "OBFUSCATION_ONLY"
    security_notice = (
        "Repeating-key XOR is lightweight obfuscation to deter casual static inspection, "
        "NOT strong cryptographic security. Because the runtime must access the key inside "
        "the APK, determined reverse engineers can recover the key and decrypted DEX payloads."
    )
    is_cryptographically_strong = False

    def _validate_inputs(self, key: bytes, chunk_size: int) -> None:
        if not key or len(key) == 0:
            raise ValueError("XOR key must never be empty.")
        if chunk_size <= 0:
            raise ValueError("Chunk size must be positive.")

    def _process_stream(
        self,
        src: BinaryIO,
        dst: BinaryIO,
        key: bytes,
        chunk_size: int,
    ) -> CipherResult:
        self._validate_inputs(key, chunk_size)
        in_hasher = hashlib.sha256()
        out_hasher = hashlib.sha256()
        offset = 0

        while True:
            chunk = src.read(chunk_size)
            if not chunk:
                break
            in_hasher.update(chunk)
            transformed = _xor_chunk(chunk, key, offset)
            out_hasher.update(transformed)
            dst.write(transformed)
            offset += len(chunk)

        return CipherResult(
            algorithm_id=self.algorithm_id,
            input_size=offset,
            output_size=offset,
            input_sha256=in_hasher.hexdigest(),
            output_sha256=out_hasher.hexdigest(),
            chunk_size=chunk_size,
        )

    def encrypt_stream(
        self,
        src: BinaryIO,
        dst: BinaryIO,
        key: bytes,
        chunk_size: int = 65536,
    ) -> CipherResult:
        return self._process_stream(src, dst, key, chunk_size)

    def decrypt_stream(
        self,
        src: BinaryIO,
        dst: BinaryIO,
        key: bytes,
        chunk_size: int = 65536,
    ) -> CipherResult:
        return self._process_stream(src, dst, key, chunk_size)

    def verify_payload_integrity(
        self,
        encrypted_stream: BinaryIO,
        key: bytes,
        expected_plain_size: int,
        expected_enc_sha256: str,
        expected_plain_sha256: str,
        chunk_size: int = 65536,
    ) -> tuple[bool, str]:
        """Streams decryption in memory without writing decrypted payload to disk."""
        self._validate_inputs(key, chunk_size)
        enc_hasher = hashlib.sha256()
        plain_hasher = hashlib.sha256()
        header = bytearray()
        offset = 0

        while True:
            chunk = encrypted_stream.read(chunk_size)
            if not chunk:
                break
            enc_hasher.update(chunk)
            plain_chunk = _xor_chunk(chunk, key, offset)
            if len(header) < 8:
                header.extend(plain_chunk[: 8 - len(header)])
            plain_hasher.update(plain_chunk)
            offset += len(chunk)

        if offset != expected_plain_size:
            return False, f"Size mismatch: expected {expected_plain_size}, got {offset}"
        if not is_valid_dex_magic(bytes(header)):
            return False, f"Invalid DEX magic header after decrypt: {bytes(header)!r}"
        if enc_hasher.hexdigest() != expected_enc_sha256:
            return False, "Encrypted payload SHA-256 mismatch (corrupted or modified payload)"
        if plain_hasher.hexdigest() != expected_plain_sha256:
            return False, "Decrypted payload SHA-256 mismatch (integrity check failed)"
        return True, "OK"


register_cipher(RepeatingXorCipher())
