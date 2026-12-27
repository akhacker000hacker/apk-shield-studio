from __future__ import annotations

import hashlib
import secrets
import struct
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Literal

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .xor_engine import OBFUSCATION_NOTICE, XorEncryptionEngine

AssetAlgo = Literal["aes-256-gcm-chunked-v1", "xor-repeating-v1"]

ALGO_AES_GCM: AssetAlgo = "aes-256-gcm-chunked-v1"
ALGO_XOR: AssetAlgo = "xor-repeating-v1"

# Must match AssetCipherDecoder.java byte-for-byte!
AES_MAGIC = b"APKSG1\x00\x01"
SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
HEADER_LEN = len(AES_MAGIC) + 4 + SALT_LEN + NONCE_LEN  # 40 bytes


@dataclass(frozen=True)
class AssetKeyBundle:
    key_id: str
    algorithm: AssetAlgo
    key_bytes: bytes
    key_sha256: str
    key_length: int
    security_classification: str
    created_at: str


@dataclass(frozen=True)
class EncryptedAssetResult:
    algorithm: AssetAlgo
    key_id: str
    original_size: int
    protected_size: int
    plain_sha256: str
    encrypted_sha256: str
    chunk_size: int


def derive_file_key(master_key: bytes, key_id: str, salt: bytes) -> bytes:
    """
    Matches AssetCipherDecoder.deriveFileKey():
    SHA-256(masterKey || 0x00 || keyId || 0x00 || salt) -> 32-byte AES-256 key.
    """
    if not master_key:
        raise ValueError("Master key must not be empty.")
    md = hashlib.sha256()
    md.update(master_key)
    md.update(b"\x00")
    md.update((key_id or "").encode("utf-8"))
    md.update(b"\x00")
    md.update(salt)
    return md.digest()


def _build_chunk_nonce(base_nonce: bytes, seq: int) -> bytes:
    nonce = bytearray(base_nonce)
    seq_bytes = seq.to_bytes(8, "big")
    for i in range(8):
        nonce[4 + i] ^= seq_bytes[i]
    return bytes(nonce)


def _build_chunk_aad(header: bytes, seq: int, is_final: bool) -> bytes:
    return header + struct.pack(">Q", seq) + (b"\x01" if is_final else b"\x00")


class AssetEncryptionEngine:
    """
    Modular streaming asset encryption engine supporting:
    - aes-256-gcm-chunked-v1 (authenticated encryption with unique per-file derived key & nonce/AAD)
    - xor-repeating-v1 (optional obfuscation only, NOT strong cryptographic security)
    """

    def __init__(self, algorithm: AssetAlgo = ALGO_AES_GCM, default_chunk_size: int = 65536) -> None:
        if algorithm not in (ALGO_AES_GCM, ALGO_XOR):
            raise ValueError(f"Unsupported asset encryption algorithm: {algorithm}")
        if default_chunk_size <= 0 or default_chunk_size > 16 * 1024 * 1024:
            raise ValueError("Invalid chunk size.")
        self.algorithm: AssetAlgo = algorithm
        self.default_chunk_size = default_chunk_size
        self._xor = XorEncryptionEngine(default_chunk_size=default_chunk_size)

    @property
    def security_classification(self) -> str:
        return "AUTHENTICATED_ENCRYPTION" if self.algorithm == ALGO_AES_GCM else "OBFUSCATION_ONLY"

    @property
    def security_notice(self) -> str:
        if self.algorithm == ALGO_AES_GCM:
            return (
                "AES-256-GCM provides confidentiality and authenticated integrity against tampering. "
                "When offline runtime decryption is enabled on-device, the bundled key can still be "
                "recovered by determined reverse engineers analyzing the APK."
            )
        return OBFUSCATION_NOTICE

    def generate_build_key(self, key_length: int = 32) -> AssetKeyBundle:
        eff_len = 32 if self.algorithm == ALGO_AES_GCM else key_length
        if eff_len <= 0:
            raise ValueError("Key length must be positive.")
        key_bytes = secrets.token_bytes(eff_len)
        prefix = "asset-aes" if self.algorithm == ALGO_AES_GCM else "asset-xor"
        return AssetKeyBundle(
            key_id=f"{prefix}-{uuid.uuid4().hex[:12]}",
            algorithm=self.algorithm,
            key_bytes=key_bytes,
            key_sha256=hashlib.sha256(key_bytes).hexdigest(),
            key_length=eff_len,
            security_classification=self.security_classification,
            created_at=datetime.now(timezone.utc).isoformat(),
        )

    def encrypt_file(
        self,
        src_path: Path,
        dst_path: Path,
        master_key: bytes,
        key_id: str,
        chunk_size: int | None = None,
    ) -> EncryptedAssetResult:
        if not master_key:
            raise ValueError("Encryption key must not be empty.")
        eff_chunk = chunk_size or self.default_chunk_size
        dst_path.parent.mkdir(parents=True, exist_ok=True)

        if self.algorithm == ALGO_XOR:
            rec = self._xor.encrypt_file(
                src_path,
                dst_path,
                master_key,
                key_id=key_id,
                original_filename=src_path.name,
                protected_filename=dst_path.name,
                payload_type="binary",
                chunk_size=eff_chunk,
            )
            return EncryptedAssetResult(
                algorithm=ALGO_XOR,
                key_id=key_id,
                original_size=rec.original_size,
                protected_size=rec.protected_size,
                plain_sha256=rec.integrity_hash,
                encrypted_sha256=rec.encrypted_sha256,
                chunk_size=eff_chunk,
            )

        # Streaming chunked AES-256-GCM (constant memory even for huge assets & empty 0-byte files).
        salt = secrets.token_bytes(SALT_LEN)
        base_nonce = secrets.token_bytes(NONCE_LEN)
        header = AES_MAGIC + struct.pack(">I", eff_chunk) + salt + base_nonce
        file_key = derive_file_key(master_key, key_id, salt)
        aesgcm = AESGCM(file_key)

        plain_hasher = hashlib.sha256()
        enc_hasher = hashlib.sha256()
        total_plain = 0
        total_enc = 0
        seq = 0

        with src_path.open("rb") as src, dst_path.open("wb") as dst:
            dst.write(header)
            enc_hasher.update(header)
            total_enc += len(header)

            current = src.read(eff_chunk)
            if not current:
                # Emit authenticated empty final frame so 0-byte assets round-trip securely.
                ct = aesgcm.encrypt(_build_chunk_nonce(base_nonce, 0), b"", _build_chunk_aad(header, 0, True))
                frame = b"\x01" + struct.pack(">I", len(ct)) + ct
                dst.write(frame)
                enc_hasher.update(frame)
                total_enc += len(frame)
            else:
                while current:
                    nxt = src.read(eff_chunk)
                    is_final = len(nxt) == 0
                    plain_hasher.update(current)
                    total_plain += len(current)
                    ct = aesgcm.encrypt(
                        _build_chunk_nonce(base_nonce, seq),
                        current,
                        _build_chunk_aad(header, seq, is_final),
                    )
                    marker = b"\x01" if is_final else b"\x00"
                    frame = marker + struct.pack(">I", len(ct)) + ct
                    dst.write(frame)
                    enc_hasher.update(frame)
                    total_enc += len(frame)
                    seq += 1
                    current = nxt

        result = EncryptedAssetResult(
            algorithm=ALGO_AES_GCM,
            key_id=key_id,
            original_size=total_plain,
            protected_size=total_enc,
            plain_sha256=plain_hasher.hexdigest(),
            encrypted_sha256=enc_hasher.hexdigest(),
            chunk_size=eff_chunk,
        )

        ok, reason = self.verify_encrypted_file(dst_path, master_key, result)
        if not ok:
            dst_path.unlink(missing_ok=True)
            raise RuntimeError(f"Asset AES-GCM verification failed: {reason}")
        return result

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
        if not master_key:
            raise ValueError("Decryption key must not be empty.")
        eff_chunk = chunk_size or self.default_chunk_size

        if self.algorithm == ALGO_XOR:
            res = self._xor.decrypt_stream(enc_in, plain_out, master_key, chunk_size=eff_chunk)
            if expected_plain_size is not None and res.output_size != expected_plain_size:
                raise ValueError("XOR asset size mismatch.")
            if expected_enc_sha256 and res.input_sha256 != expected_enc_sha256:
                raise ValueError("XOR asset encrypted SHA-256 mismatch.")
            if expected_plain_sha256 and res.output_sha256 != expected_plain_sha256:
                raise ValueError("XOR asset decrypted SHA-256 mismatch.")
            return res.output_size, res.input_sha256, res.output_sha256

        header = enc_in.read(HEADER_LEN)
        if len(header) != HEADER_LEN or header[: len(AES_MAGIC)] != AES_MAGIC:
            raise ValueError("Invalid or truncated AES-GCM asset header.")
        file_chunk_size = struct.unpack_from(">I", header, len(AES_MAGIC))[0]
        salt_off = len(AES_MAGIC) + 4
        salt = header[salt_off : salt_off + SALT_LEN]
        base_nonce = header[salt_off + SALT_LEN : HEADER_LEN]
        file_key = derive_file_key(master_key, key_id, salt)
        aesgcm = AESGCM(file_key)

        enc_hasher = hashlib.sha256()
        enc_hasher.update(header)
        plain_hasher = hashlib.sha256()
        total_plain = 0
        seq = 0
        saw_final = False

        while True:
            marker_b = enc_in.read(1)
            if not marker_b:
                break
            if saw_final:
                raise ValueError("Unexpected trailing bytes after final AES-GCM frame.")
            marker = marker_b[0]
            if marker not in (0, 1):
                raise ValueError(f"Invalid AES-GCM frame marker: {marker}")
            is_final = marker == 1
            ct_len_b = enc_in.read(4)
            if len(ct_len_b) != 4:
                raise ValueError("Truncated AES-GCM frame length.")
            ct_len = struct.unpack(">I", ct_len_b)[0]
            if ct_len < TAG_LEN or ct_len > file_chunk_size + 64:
                raise ValueError(f"Invalid AES-GCM ciphertext frame size: {ct_len}")
            ct = enc_in.read(ct_len)
            if len(ct) != ct_len:
                raise ValueError("Truncated AES-GCM ciphertext frame.")
            enc_hasher.update(marker_b)
            enc_hasher.update(ct_len_b)
            enc_hasher.update(ct)

            plain = aesgcm.decrypt(
                _build_chunk_nonce(base_nonce, seq),
                ct,
                _build_chunk_aad(header, seq, is_final),
            )
            plain_hasher.update(plain)
            plain_out.write(plain)
            total_plain += len(plain)
            seq += 1
            if is_final:
                saw_final = True

        if not saw_final:
            raise ValueError("Truncated AES-GCM stream (missing final frame).")

        enc_sha = enc_hasher.hexdigest()
        plain_sha = plain_hasher.hexdigest()
        if expected_plain_size is not None and total_plain != expected_plain_size:
            raise ValueError(f"Size mismatch: expected {expected_plain_size}, got {total_plain}")
        if expected_enc_sha256 and enc_sha != expected_enc_sha256:
            raise ValueError("Encrypted asset SHA-256 mismatch.")
        if expected_plain_sha256 and plain_sha != expected_plain_sha256:
            raise ValueError("Decrypted asset SHA-256 mismatch.")
        return total_plain, enc_sha, plain_sha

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
        class _Sink:
            def write(self, _b: bytes) -> int:
                return len(_b)

        try:
            self.decrypt_stream(
                enc_in,
                _Sink(),  # type: ignore[arg-type]
                master_key,
                key_id,
                expected_plain_size=expected_plain_size,
                expected_plain_sha256=expected_plain_sha256,
                expected_enc_sha256=expected_enc_sha256,
                chunk_size=chunk_size,
            )
            return True, "OK"
        except Exception as exc:
            return False, str(exc)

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
