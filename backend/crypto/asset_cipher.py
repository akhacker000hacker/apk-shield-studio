from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO, Literal

from .aes_gcm_engine import (
    AES_MAGIC,
    ALGO_AES_GCM,
    HEADER_LEN,
    KEY_LEN_BYTES,
    NONCE_LEN,
    SALT_LEN,
    STRONG_CRYPTO_NOTICE,
    TAG_LEN,
    AesGcmEncryptionEngine,
    build_chunk_aad,
    build_chunk_nonce,
    derive_file_key,
    derive_master_key_from_shares,
)

AssetAlgo = Literal["aes-256-gcm-chunked-v1"]

__all__ = [
    "AES_MAGIC",
    "ALGO_AES_GCM",
    "HEADER_LEN",
    "KEY_LEN_BYTES",
    "NONCE_LEN",
    "SALT_LEN",
    "TAG_LEN",
    "AssetAlgo",
    "AssetKeyBundle",
    "EncryptedAssetResult",
    "AssetEncryptionEngine",
    "build_chunk_aad",
    "build_chunk_nonce",
    "derive_file_key",
    "derive_master_key_from_shares",
]


@dataclass(frozen=True)
class AssetKeyBundle:
    key_id: str
    algorithm: AssetAlgo
    key_bytes: bytes
    key_sha256: str
    key_length: int
    security_classification: str
    created_at: str
    share_a: bytes | None = None
    share_b: bytes | None = None


@dataclass(frozen=True)
class EncryptedAssetResult:
    algorithm: AssetAlgo
    key_id: str
    original_size: int
    protected_size: int
    plain_sha256: str
    encrypted_sha256: str
    chunk_size: int


class AssetEncryptionEngine:
    """
    Streaming authenticated asset encryption engine (AES-256-GCM ONLY).
    XOR mode has been completely removed.
    """

    def __init__(self, algorithm: AssetAlgo = ALGO_AES_GCM, default_chunk_size: int = 65536) -> None:
        if algorithm != ALGO_AES_GCM:
            raise ValueError(
                f"Unsupported asset encryption algorithm: {algorithm}. "
                f"Only {ALGO_AES_GCM} is permitted (XOR has been removed)."
            )
        if default_chunk_size <= 0 or default_chunk_size > 16 * 1024 * 1024:
            raise ValueError("Invalid chunk size.")
        self.algorithm: AssetAlgo = ALGO_AES_GCM
        self.default_chunk_size = default_chunk_size
        self._engine = AesGcmEncryptionEngine(default_chunk_size=default_chunk_size)

    @property
    def security_classification(self) -> str:
        return "AUTHENTICATED_ENCRYPTION"

    @property
    def security_notice(self) -> str:
        return STRONG_CRYPTO_NOTICE

    def generate_build_key(self, package_name: str = "") -> AssetKeyBundle:
        key_id = f"asset-gcm-{uuid.uuid4().hex[:12]}"
        share_a = secrets.token_bytes(KEY_LEN_BYTES)
        share_b = secrets.token_bytes(KEY_LEN_BYTES)
        key_bytes = derive_master_key_from_shares(share_a, share_b, package_name, key_id)
        return AssetKeyBundle(
            key_id=key_id,
            algorithm=ALGO_AES_GCM,
            key_bytes=key_bytes,
            key_sha256=hashlib.sha256(key_bytes).hexdigest(),
            key_length=KEY_LEN_BYTES,
            security_classification=self.security_classification,
            created_at=datetime.now(timezone.utc).isoformat(),
            share_a=share_a,
            share_b=share_b,
        )

    def encrypt_file(
        self,
        src_path: Path,
        dst_path: Path,
        master_key: bytes,
        key_id: str,
        chunk_size: int | None = None,
    ) -> EncryptedAssetResult:
        rec = self._engine.encrypt_file(
            src_path,
            dst_path,
            master_key,
            key_id=key_id,
            original_filename=src_path.name,
            protected_filename=dst_path.name,
            payload_type="binary",
            chunk_size=chunk_size or self.default_chunk_size,
            allow_empty=True,
        )
        return EncryptedAssetResult(
            algorithm=ALGO_AES_GCM,
            key_id=key_id,
            original_size=rec.original_size,
            protected_size=rec.protected_size,
            plain_sha256=rec.integrity_hash,
            encrypted_sha256=rec.encrypted_sha256,
            chunk_size=rec.chunk_size,
        )

    def decrypt_stream(
        self,
        enc_in: BinaryIO,
        plain_out: BinaryIO,
        master_key: bytes,
        key_id: str,
        *,
        expected_plain_size: int | None = None,
        expected_plain_sha256: str | None = None,
        expected_enc_sha256: str | None = None,
        chunk_size: int | None = None,
    ) -> tuple[int, str, str]:
        _ = chunk_size
        res = self._engine.decrypt_stream(
            enc_in,
            plain_out,
            master_key,
            key_id,
            expected_plain_size=expected_plain_size,
            expected_plain_sha256=expected_plain_sha256,
            expected_enc_sha256=expected_enc_sha256,
        )
        return res.output_size, res.input_sha256, res.output_sha256

    def verify_encrypted_stream(
        self,
        enc_in: BinaryIO,
        master_key: bytes,
        key_id: str,
        *,
        expected_plain_size: int,
        expected_plain_sha256: str,
        expected_enc_sha256: str,
        chunk_size: int | None = None,
    ) -> tuple[bool, str]:
        _ = chunk_size
        return self._engine.verify_encrypted_stream(
            enc_in,
            master_key,
            key_id,
            expected_size=expected_plain_size,
            expected_enc_sha256=expected_enc_sha256,
            expected_plain_sha256=expected_plain_sha256,
            payload_type="binary",
        )

    def verify_encrypted_file(
        self,
        enc_path: Path,
        master_key: bytes,
        result: EncryptedAssetResult,
    ) -> tuple[bool, str]:
        with enc_path.open("rb") as f:
            return self.verify_encrypted_stream(
                f,
                master_key,
                result.key_id,
                expected_plain_size=result.original_size,
                expected_plain_sha256=result.plain_sha256,
                expected_enc_sha256=result.encrypted_sha256,
                chunk_size=result.chunk_size,
            )
