from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Literal

from .base import CipherResult
from .xor_cipher import RepeatingXorCipher, is_valid_dex_magic

PayloadType = Literal["dex", "manifest_axml", "xml", "binary"]
RestorationMethod = Literal["runtime_classloader", "pre_install_rebuild", "none"]

OBFUSCATION_NOTICE = (
    "Repeating-key XOR is lightweight obfuscation to deter casual static inspection, "
    "NOT strong cryptographic encryption. It must not be treated as confidentiality "
    "against determined reverse engineers."
)

# Android compiled binary XML chunk header: RES_XML_TYPE = 0x0003 (little-endian uint16).
AXML_RES_XML_TYPE = b"\x03\x00"


def is_valid_axml_header(header: bytes) -> bool:
    """Checks basic Android compiled binary XML (AXML) header signature."""
    if len(header) < 8:
        return False
    return header[:2] == AXML_RES_XML_TYPE


def is_valid_xml_header(header: bytes) -> bool:
    """Checks basic UTF-8/UTF-8-BOM plain XML document start."""
    if not header:
        return False
    stripped = header.lstrip(b"\xef\xbb\xbf \t\r\n")
    return stripped.startswith(b"<")


def generate_key_id(prefix: str = "xor") -> str:
    """Returns an opaque non-secret key identifier safe for metadata and UI display."""
    safe_prefix = "".join(c for c in prefix.lower() if c.isalnum() or c == "-") or "xor"
    return f"{safe_prefix}-{uuid.uuid4().hex[:12]}"


@dataclass(frozen=True)
class ZipEntryMeta:
    compress_type: int = 8  # ZIP_DEFLATED
    external_attr: int = 0
    create_system: int = 0
    date_time: tuple[int, int, int, int, int, int] = (2024, 1, 1, 0, 0, 0)

    def as_dict(self) -> dict[str, Any]:
        return {
            "compress_type": self.compress_type,
            "external_attr": self.external_attr,
            "create_system": self.create_system,
            "date_time": list(self.date_time),
        }


@dataclass(frozen=True)
class PayloadRecord:
    """
    Sanitized metadata describing a single XOR-protected payload.
    NEVER contains raw encryption key bytes.
    """

    original_filename: str
    protected_filename: str
    original_size: int
    protected_size: int
    algorithm: str
    key_id: str
    integrity_hash: str  # Plaintext SHA-256
    encrypted_sha256: str  # Ciphertext SHA-256
    payload_type: PayloadType
    order_index: int
    restoration_method: RestorationMethod
    chunk_size: int
    created_at: str
    source_meta: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "original_filename": self.original_filename,
            "protected_filename": self.protected_filename,
            "original_size": self.original_size,
            "protected_size": self.protected_size,
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "integrity_hash": self.integrity_hash,
            "encrypted_sha256": self.encrypted_sha256,
            "payload_type": self.payload_type,
            "order_index": self.order_index,
            "restoration_method": self.restoration_method,
            "chunk_size": self.chunk_size,
            "created_at": self.created_at,
            "source_meta": self.source_meta,
        }


@dataclass(frozen=True)
class GeneratedKey:
    key_id: str
    key_bytes: bytes
    key_sha256: str
    key_length: int
    algorithm: str
    created_at: str


class XorEncryptionEngine:
    """
    Centralized, reusable streaming repeating-key XOR engine for binary, DEX,
    compiled AXML (AndroidManifest.xml), and plain XML payloads.

    Formula: Encrypted[i] = Original[i] XOR Key[i % KeyLength]

    SECURITY NOTICE: Repeating-key XOR is obfuscation only, not strong encryption.
    """

    algorithm_id = RepeatingXorCipher.algorithm_id
    security_classification = RepeatingXorCipher.security_classification
    security_notice = OBFUSCATION_NOTICE

    def __init__(self, default_chunk_size: int = 65536) -> None:
        if default_chunk_size <= 0:
            raise ValueError("default_chunk_size must be positive.")
        self.default_chunk_size = default_chunk_size
        self._cipher = RepeatingXorCipher()

    def generate_build_key(self, key_length: int = 32, prefix: str = "xor") -> GeneratedKey:
        if key_length <= 0:
            raise ValueError("Key length must be greater than zero.")
        key_bytes = secrets.token_bytes(key_length)
        return GeneratedKey(
            key_id=generate_key_id(prefix),
            key_bytes=key_bytes,
            key_sha256=hashlib.sha256(key_bytes).hexdigest(),
            key_length=len(key_bytes),
            algorithm=self.algorithm_id,
            created_at=datetime.now(timezone.utc).isoformat(),
        )

    def _validate_key(self, key: bytes) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(key) == 0:
            raise ValueError("XOR key must be non-empty bytes.")

    def _validate_payload_header(self, header: bytes, size: int, payload_type: PayloadType) -> tuple[bool, str]:
        # Empty 0-byte files are valid for generic binary payloads, invalid for DEX/AXML.
        if size == 0:
            if payload_type == "binary":
                return True, "OK"
            if payload_type == "xml":
                return False, "Empty XML payload."
            if payload_type == "dex":
                return False, "Empty DEX payload."
            if payload_type == "manifest_axml":
                return False, "Empty AndroidManifest.xml payload."

        if payload_type == "dex" and not is_valid_dex_magic(header):
            return False, f"Invalid DEX magic header: {header!r}"
        if payload_type == "manifest_axml" and not is_valid_axml_header(header):
            return False, f"Invalid compiled AndroidManifest.xml (AXML) header: {header[:8]!r}"
        if payload_type == "xml" and not is_valid_xml_header(header):
            return False, "Invalid plain XML header (expected '<')."
        return True, "OK"

    def encrypt_stream(
        self,
        src: BinaryIO,
        dst: BinaryIO,
        key: bytes,
        chunk_size: int | None = None,
    ) -> CipherResult:
        self._validate_key(key)
        return self._cipher.encrypt_stream(src, dst, bytes(key), chunk_size=chunk_size or self.default_chunk_size)

    def decrypt_stream(
        self,
        src: BinaryIO,
        dst: BinaryIO,
        key: bytes,
        chunk_size: int | None = None,
    ) -> CipherResult:
        self._validate_key(key)
        return self._cipher.decrypt_stream(src, dst, bytes(key), chunk_size=chunk_size or self.default_chunk_size)

    def encrypt_file(
        self,
        src_path: Path,
        dst_path: Path,
        key: bytes,
        *,
        key_id: str,
        original_filename: str,
        protected_filename: str,
        payload_type: PayloadType,
        order_index: int = 0,
        restoration_method: RestorationMethod = "pre_install_rebuild",
        source_meta: dict[str, Any] | None = None,
        chunk_size: int | None = None,
    ) -> PayloadRecord:
        self._validate_key(key)
        eff_chunk = chunk_size or self.default_chunk_size
        dst_path.parent.mkdir(parents=True, exist_ok=True)

        with src_path.open("rb") as src, dst_path.open("wb") as dst:
            result = self._cipher.encrypt_stream(src, dst, bytes(key), chunk_size=eff_chunk)

        record = PayloadRecord(
            original_filename=original_filename,
            protected_filename=protected_filename,
            original_size=result.input_size,
            protected_size=result.output_size,
            algorithm=self.algorithm_id,
            key_id=key_id,
            integrity_hash=result.input_sha256,
            encrypted_sha256=result.output_sha256,
            payload_type=payload_type,
            order_index=order_index,
            restoration_method=restoration_method,
            chunk_size=eff_chunk,
            created_at=datetime.now(timezone.utc).isoformat(),
            source_meta=dict(source_meta or {}),
        )

        # Immediately verify encrypted payload can be streamed back identically.
        ok, reason = self.verify_encrypted_file(dst_path, key, record)
        if not ok:
            dst_path.unlink(missing_ok=True)
            raise RuntimeError(f"XOR integrity self-check failed for {original_filename}: {reason}")
        return record

    def decrypt_file(
        self,
        src_path: Path,
        dst_path: Path,
        key: bytes,
        *,
        expected_record: PayloadRecord | None = None,
        expected_size: int | None = None,
        expected_enc_sha256: str | None = None,
        expected_plain_sha256: str | None = None,
        payload_type: PayloadType = "binary",
        chunk_size: int | None = None,
    ) -> CipherResult:
        self._validate_key(key)
        eff_chunk = chunk_size or (expected_record.chunk_size if expected_record else self.default_chunk_size)
        eff_type = expected_record.payload_type if expected_record else payload_type
        exp_size = expected_record.original_size if expected_record else expected_size
        exp_enc = expected_record.encrypted_sha256 if expected_record else expected_enc_sha256
        exp_plain = expected_record.integrity_hash if expected_record else expected_plain_sha256

        dst_path.parent.mkdir(parents=True, exist_ok=True)
        header = bytearray()
        try:
            with src_path.open("rb") as src, dst_path.open("wb") as dst:
                enc_hasher = hashlib.sha256()
                plain_hasher = hashlib.sha256()
                offset = 0
                while True:
                    chunk = src.read(eff_chunk)
                    if not chunk:
                        break
                    enc_hasher.update(chunk)
                    plain_chunk = bytearray(len(chunk))
                    key_len = len(key)
                    # Reuse fast CPython big-int XOR from xor_cipher via RepeatingXorCipher.
                    import io

                    tmp_out = io.BytesIO()
                    self._cipher.decrypt_stream(io.BytesIO(chunk), tmp_out, _rotate_key(bytes(key), offset), chunk_size=eff_chunk)
                    dec = tmp_out.getvalue()
                    if len(header) < 64:
                        header.extend(dec[: 64 - len(header)])
                    plain_hasher.update(dec)
                    dst.write(dec)
                    offset += len(chunk)
                result = CipherResult(
                    algorithm_id=self.algorithm_id,
                    input_size=offset,
                    output_size=offset,
                    input_sha256=enc_hasher.hexdigest(),
                    output_sha256=plain_hasher.hexdigest(),
                    chunk_size=eff_chunk,
                )

            if exp_size is not None and result.output_size != exp_size:
                raise ValueError(f"Size mismatch: expected {exp_size}, got {result.output_size}")
            if exp_enc is not None and result.input_sha256 != exp_enc:
                raise ValueError("Encrypted payload SHA-256 mismatch (corrupted or tampered payload).")
            if exp_plain is not None and result.output_sha256 != exp_plain:
                raise ValueError("Decrypted payload SHA-256 mismatch (integrity check failed).")
            hdr_ok, hdr_msg = self._validate_payload_header(bytes(header), result.output_size, eff_type)
            if not hdr_ok:
                raise ValueError(hdr_msg)
            return result
        except Exception:
            dst_path.unlink(missing_ok=True)
            raise

    def verify_encrypted_stream(
        self,
        encrypted_stream: BinaryIO,
        key: bytes,
        *,
        expected_size: int,
        expected_enc_sha256: str,
        expected_plain_sha256: str,
        payload_type: PayloadType = "binary",
        chunk_size: int | None = None,
    ) -> tuple[bool, str]:
        """Streams decryption in memory without writing plaintext to disk."""
        try:
            self._validate_key(key)
        except ValueError as exc:
            return False, str(exc)

        eff_chunk = chunk_size or self.default_chunk_size
        if payload_type == "dex":
            return self._cipher.verify_payload_integrity(
                encrypted_stream,
                bytes(key),
                expected_plain_size=expected_size,
                expected_enc_sha256=expected_enc_sha256,
                expected_plain_sha256=expected_plain_sha256,
                chunk_size=eff_chunk,
            )

        enc_hasher = hashlib.sha256()
        plain_hasher = hashlib.sha256()
        header = bytearray()
        offset = 0
        key_bytes = bytes(key)

        import io

        while True:
            chunk = encrypted_stream.read(eff_chunk)
            if not chunk:
                break
            enc_hasher.update(chunk)
            tmp_out = io.BytesIO()
            self._cipher.decrypt_stream(
                io.BytesIO(chunk), tmp_out, _rotate_key(key_bytes, offset), chunk_size=eff_chunk
            )
            dec = tmp_out.getvalue()
            if len(header) < 64:
                header.extend(dec[: 64 - len(header)])
            plain_hasher.update(dec)
            offset += len(chunk)

        if offset != expected_size:
            return False, f"Size mismatch: expected {expected_size}, got {offset}"
        if enc_hasher.hexdigest() != expected_enc_sha256:
            return False, "Encrypted payload SHA-256 mismatch (corrupted or modified payload)"
        if plain_hasher.hexdigest() != expected_plain_sha256:
            return False, "Decrypted payload SHA-256 mismatch (integrity check failed)"
        hdr_ok, hdr_msg = self._validate_payload_header(bytes(header), offset, payload_type)
        if not hdr_ok:
            return False, hdr_msg
        return True, "OK"

    def verify_encrypted_file(
        self,
        encrypted_path: Path,
        key: bytes,
        record: PayloadRecord,
    ) -> tuple[bool, str]:
        with encrypted_path.open("rb") as src:
            return self.verify_encrypted_stream(
                src,
                key,
                expected_size=record.original_size,
                expected_enc_sha256=record.encrypted_sha256,
                expected_plain_sha256=record.integrity_hash,
                payload_type=record.payload_type,
                chunk_size=record.chunk_size,
            )


def _rotate_key(key: bytes, offset: int) -> bytes:
    start = offset % len(key)
    return key[start:] + key[:start] if start else key
