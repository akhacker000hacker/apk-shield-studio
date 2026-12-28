from __future__ import annotations

from typing import BinaryIO

from .aes_gcm_engine import (
    ALGO_AES_GCM,
    KEY_LEN_BYTES,
    STRONG_CRYPTO_NOTICE,
    AesGcmEncryptionEngine,
    is_valid_dex_magic,
)
from .base import CipherResult, DexCipher, register_cipher


class AesGcmDexCipher(DexCipher):
    """Modular DexCipher adapter backed by authenticated chunked AES-256-GCM."""

    algorithm_id = ALGO_AES_GCM
    display_name = "AES-256-GCM Authenticated Encryption"
    security_classification = "AUTHENTICATED_ENCRYPTION"
    security_notice = STRONG_CRYPTO_NOTICE
    is_cryptographically_strong = True

    def __init__(self) -> None:
        self._engine = AesGcmEncryptionEngine()

    def generate_key(self, key_length: int = KEY_LEN_BYTES) -> bytes:
        return super().generate_key(KEY_LEN_BYTES)

    def encrypt_stream(
        self,
        src: BinaryIO,
        dst: BinaryIO,
        key: bytes,
        chunk_size: int = 65536,
        *,
        key_id: str = "dex-default",
    ) -> CipherResult:
        return self._engine.encrypt_stream(
            src,
            dst,
            key,
            key_id,
            chunk_size=chunk_size,
            require_dex_header=True,
            allow_empty=False,
        )

    def decrypt_stream(
        self,
        src: BinaryIO,
        dst: BinaryIO,
        key: bytes,
        chunk_size: int = 65536,
        *,
        key_id: str = "dex-default",
    ) -> CipherResult:
        return self._engine.decrypt_stream(
            src,
            dst,
            key,
            key_id,
            require_dex_header=True,
        )

    def verify_payload_integrity(
        self,
        encrypted_stream: BinaryIO,
        key: bytes,
        key_id: str,
        *,
        expected_plain_size: int,
        expected_enc_sha256: str,
        expected_plain_sha256: str,
    ) -> tuple[bool, str]:
        return self._engine.verify_encrypted_stream(
            encrypted_stream,
            key,
            key_id,
            expected_size=expected_plain_size,
            expected_enc_sha256=expected_enc_sha256,
            expected_plain_sha256=expected_plain_sha256,
            payload_type="dex",
        )


register_cipher(AesGcmDexCipher())

__all__ = ["AesGcmDexCipher", "is_valid_dex_magic"]
