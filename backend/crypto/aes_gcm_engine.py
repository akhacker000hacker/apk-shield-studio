from __future__ import annotations

import hashlib
import secrets
import struct
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Literal

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .base import CipherResult

ALGO_AES_GCM = "aes-256-gcm-chunked-v1"

# Must match AesGcmStreamDecoder.java byte-for-byte!
AES_MAGIC = b"APKSG1\x00\x01"
KEY_LEN_BYTES = 32  # 256-bit AES key
SALT_LEN = 16       # 128-bit per-file salt
NONCE_LEN = 12      # 96-bit GCM base nonce
TAG_LEN = 16        # 128-bit GHASH authentication tag
HEADER_LEN = len(AES_MAGIC) + 4 + SALT_LEN + NONCE_LEN  # 40 bytes

DEX_MAGICS = (
    b"dex\n035\x00",
    b"dex\n037\x00",
    b"dex\n038\x00",
    b"dex\n039\x00",
    b"dex\n040\x00",
    b"dex\n041\x00",
)

AXML_HEADER_MAGIC = b"\x03\x00\x08\x00"

STRONG_CRYPTO_NOTICE = (
    "All payloads are encrypted with authenticated AES-256-GCM (256-bit key, 128-bit tag, "
    "unique per-file derived key, per-chunk nonce and AAD binding). Static DEX parsers (jadx, "
    "dexdump, baksmali, apktool) cannot read encrypted payloads and see no DEX magic bytes. "
    "Note: For offline self-contained APKs, runtime key shares must ship inside the app so ART "
    "can decrypt on-device; a determined dynamic analyst using runtime memory dumping or Frida "
    "on a rooted device can still inspect decrypted buffers in RAM."
)

PayloadType = Literal["dex", "manifest_axml", "xml", "binary"]
RestorationMethod = Literal["runtime_classloader", "pre_install_rebuild", "protected_asset_manager", "none"]


def is_valid_dex_magic(header: bytes) -> bool:
    return len(header) >= 8 and header[:8] in DEX_MAGICS


def contains_dex_magic(data: bytes) -> bool:
    return any(magic in data for magic in DEX_MAGICS)


def is_valid_axml_header(header: bytes) -> bool:
    """Checks compiled Android Binary XML (ResXMLTree) header magic (type 0x0003, hdrSize 0x0008)."""
    return len(header) >= 8 and header[:4] == AXML_HEADER_MAGIC


def is_valid_xml_header(data: bytes) -> bool:
    """Accepts either compiled binary AXML or UTF-8 XML text."""
    if is_valid_axml_header(data):
        return True
    stripped = data.lstrip(b"\xef\xbb\xbf \t\r\n")
    return stripped.startswith(b"<")


def generate_key_id(prefix: str = "gcm") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def derive_master_key_from_shares(
    share_a: bytes,
    share_b: bytes,
    package_name: str,
    key_id: str,
) -> bytes:
    """
    Package-bound split-share master key derivation (zero XOR):
    SHA-256(share_a || 0x00 || package_name || 0x00 || key_id || 0x00 || share_b) -> 32-byte key.
    Repackaging payloads under a different package name invalidates the derived key immediately.
    """
    if not share_a or not share_b:
        raise ValueError("Key shares must not be empty.")
    md = hashlib.sha256()
    md.update(share_a)
    md.update(b"\x00")
    md.update((package_name or "").encode("utf-8"))
    md.update(b"\x00")
    md.update((key_id or "").encode("utf-8"))
    md.update(b"\x00")
    md.update(share_b)
    return md.digest()


def derive_file_key(master_key: bytes, key_id: str, salt: bytes) -> bytes:
    """
    Derives a unique 256-bit per-file AES key:
    SHA-256(master_key || 0x00 || key_id || 0x00 || salt) -> 32-byte key.
    Must match AesGcmStreamDecoder.deriveFileKey() byte-for-byte.
    """
    if not master_key or len(master_key) != KEY_LEN_BYTES:
        raise ValueError(f"AES-256 master key must be exactly {KEY_LEN_BYTES} bytes.")
    md = hashlib.sha256()
    md.update(master_key)
    md.update(b"\x00")
    md.update((key_id or "").encode("utf-8"))
    md.update(b"\x00")
    md.update(salt)
    return md.digest()


def build_chunk_nonce(base_nonce: bytes, seq: int) -> bytes:
    """
    Unique 96-bit GCM nonce per chunk via 64-bit big-endian modular counter addition:
    nonce = base_nonce[0:4] || ((int(base_nonce[4:12]) + seq) mod 2^64).
    Must match AesGcmStreamDecoder.buildChunkNonce() byte-for-byte.
    """
    if len(base_nonce) != NONCE_LEN:
        raise ValueError(f"Base nonce must be {NONCE_LEN} bytes.")
    ctr = int.from_bytes(base_nonce[4:], "big")
    nxt = (ctr + seq) & ((1 << 64) - 1)
    return base_nonce[:4] + nxt.to_bytes(8, "big")


def build_chunk_aad(header: bytes, seq: int, is_final: bool) -> bytes:
    """
    Binds header (magic, chunk_size, salt, base_nonce), chunk sequence index, and final-frame flag
    into the GCM GHASH authentication tag to block reordering, truncation, and substitution.
    """
    return header + struct.pack(">Q", seq) + (b"\x01" if is_final else b"\x00")


@dataclass(frozen=True)
class GeneratedKey:
    key_id: str
    key_bytes: bytes
    key_sha256: str
    key_length: int
    algorithm: str
    security_classification: str
    created_at: str
    share_a: bytes | None = None
    share_b: bytes | None = None


@dataclass(frozen=True)
class PayloadRecord:
    """Sanitized metadata for one AES-256-GCM encrypted payload (NEVER contains raw key material)."""

    original_filename: str
    protected_filename: str
    original_size: int
    protected_size: int
    algorithm: str
    key_id: str
    integrity_hash: str  # SHA-256 of original plaintext
    encrypted_sha256: str  # SHA-256 of encrypted container
    payload_type: PayloadType
    order_index: int
    restoration_method: RestorationMethod
    chunk_size: int
    source_meta: dict[str, Any] = field(default_factory=dict)

    def to_sanitized_dict(self) -> dict[str, Any]:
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
        }


class AesGcmEncryptionEngine:
    """
    Centralized streaming authenticated AES-256-GCM encryption engine for:
    - DEX payloads (classes.dex, classes2.dex, ...)
    - Compiled AndroidManifest.xml vault payloads
    - RESOURCES.ARSC companion string payloads
    - APK assets payloads
    """

    algorithm_id = ALGO_AES_GCM
    security_classification = "AUTHENTICATED_ENCRYPTION"

    def __init__(self, default_chunk_size: int = 65536) -> None:
        if default_chunk_size <= 0 or default_chunk_size > 16 * 1024 * 1024:
            raise ValueError("Chunk size must be between 1 byte and 16 MiB.")
        self.default_chunk_size = default_chunk_size

    def generate_build_key(self, prefix: str = "gcm") -> GeneratedKey:
        """Generates a fresh 256-bit (32-byte) CSPRNG AES-256 master key."""
        key_bytes = secrets.token_bytes(KEY_LEN_BYTES)
        return GeneratedKey(
            key_id=generate_key_id(prefix=prefix),
            key_bytes=key_bytes,
            key_sha256=hashlib.sha256(key_bytes).hexdigest(),
            key_length=KEY_LEN_BYTES,
            algorithm=self.algorithm_id,
            security_classification=self.security_classification,
            created_at=datetime.now(timezone.utc).isoformat(),
        )

    def generate_split_build_key(self, package_name: str, prefix: str = "dex-gcm") -> GeneratedKey:
        """
        Generates two independent 32-byte CSPRNG shares and derives the package-bound
        256-bit master key via SHA-256(share_a || 0x00 || package_name || 0x00 || key_id || 0x00 || share_b).
        """
        key_id = generate_key_id(prefix=prefix)
        share_a = secrets.token_bytes(KEY_LEN_BYTES)
        share_b = secrets.token_bytes(KEY_LEN_BYTES)
        master_key = derive_master_key_from_shares(share_a, share_b, package_name, key_id)
        return GeneratedKey(
            key_id=key_id,
            key_bytes=master_key,
            key_sha256=hashlib.sha256(master_key).hexdigest(),
            key_length=KEY_LEN_BYTES,
            algorithm=self.algorithm_id,
            security_classification=self.security_classification,
            created_at=datetime.now(timezone.utc).isoformat(),
            share_a=share_a,
            share_b=share_b,
        )

    def _validate_key(self, key: bytes) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_LEN_BYTES:
            raise ValueError(f"AES-256-GCM key must be exactly {KEY_LEN_BYTES} bytes (256 bits).")

    def encrypt_stream(
        self,
        src: BinaryIO,
        dst: BinaryIO,
        master_key: bytes,
        key_id: str,
        *,
        chunk_size: int | None = None,
        require_dex_header: bool = False,
        require_axml_header: bool = False,
        require_xml_header: bool = False,
        allow_empty: bool = True,
    ) -> CipherResult:
        self._validate_key(master_key)
        eff_chunk = chunk_size or self.default_chunk_size
        if eff_chunk <= 0 or eff_chunk > 16 * 1024 * 1024:
            raise ValueError("Invalid chunk size.")

        salt = secrets.token_bytes(SALT_LEN)
        base_nonce = secrets.token_bytes(NONCE_LEN)
        header = AES_MAGIC + struct.pack(">I", eff_chunk) + salt + base_nonce
        file_key = derive_file_key(bytes(master_key), key_id, salt)
        aesgcm = AESGCM(file_key)

        plain_hasher = hashlib.sha256()
        enc_hasher = hashlib.sha256()
        total_plain = 0
        total_enc = 0
        seq = 0

        dst.write(header)
        enc_hasher.update(header)
        total_enc += len(header)

        current = src.read(eff_chunk)
        if not current:
            if not allow_empty:
                raise ValueError("Input payload is empty.")
            if require_dex_header or require_axml_header or require_xml_header:
                raise ValueError("Input payload is empty; header check failed.")
            ct = aesgcm.encrypt(
                build_chunk_nonce(base_nonce, 0),
                b"",
                build_chunk_aad(header, 0, True),
            )
            frame = b"\x01" + struct.pack(">I", len(ct)) + ct
            dst.write(frame)
            enc_hasher.update(frame)
            total_enc += len(frame)
        else:
            if require_dex_header and not is_valid_dex_magic(current):
                raise ValueError("Input stream does not start with a valid Android DEX header.")
            if require_axml_header and not is_valid_axml_header(current):
                raise ValueError("Input stream does not start with a valid compiled AXML header.")
            if require_xml_header and not is_valid_xml_header(current):
                raise ValueError("Input stream does not appear to be valid XML/AXML.")

            while current:
                nxt = src.read(eff_chunk)
                is_final = len(nxt) == 0
                plain_hasher.update(current)
                total_plain += len(current)
                ct = aesgcm.encrypt(
                    build_chunk_nonce(base_nonce, seq),
                    current,
                    build_chunk_aad(header, seq, is_final),
                )
                marker = b"\x01" if is_final else b"\x00"
                frame = marker + struct.pack(">I", len(ct)) + ct
                dst.write(frame)
                enc_hasher.update(frame)
                total_enc += len(frame)
                seq += 1
                current = nxt

        return CipherResult(
            algorithm_id=self.algorithm_id,
            input_size=total_plain,
            output_size=total_enc,
            input_sha256=plain_hasher.hexdigest(),
            output_sha256=enc_hasher.hexdigest(),
            chunk_size=eff_chunk,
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
        require_dex_header: bool = False,
        require_axml_header: bool = False,
        require_xml_header: bool = False,
    ) -> CipherResult:
        self._validate_key(master_key)

        header = enc_in.read(HEADER_LEN)
        if len(header) != HEADER_LEN or header[: len(AES_MAGIC)] != AES_MAGIC:
            raise ValueError("Invalid or truncated AES-256-GCM payload header.")

        file_chunk_size = struct.unpack_from(">I", header, len(AES_MAGIC))[0]
        if file_chunk_size <= 0 or file_chunk_size > 16 * 1024 * 1024:
            raise ValueError(f"Invalid AES-256-GCM chunk size in header: {file_chunk_size}")
        salt_off = len(AES_MAGIC) + 4
        salt = header[salt_off : salt_off + SALT_LEN]
        base_nonce = header[salt_off + SALT_LEN : HEADER_LEN]
        file_key = derive_file_key(bytes(master_key), key_id, salt)
        aesgcm = AESGCM(file_key)

        enc_hasher = hashlib.sha256()
        enc_hasher.update(header)
        plain_hasher = hashlib.sha256()
        total_enc = len(header)
        total_plain = 0
        seq = 0
        saw_final = False
        first_chunk_checked = False

        while True:
            marker_b = enc_in.read(1)
            if not marker_b:
                break
            if saw_final:
                raise ValueError("Unexpected trailing bytes after final AES-256-GCM frame.")
            marker = marker_b[0]
            if marker not in (0, 1):
                raise ValueError(f"Invalid AES-256-GCM frame marker: {marker}")
            is_final = marker == 1
            ct_len_b = enc_in.read(4)
            if len(ct_len_b) != 4:
                raise ValueError("Truncated AES-256-GCM frame length.")
            ct_len = struct.unpack(">I", ct_len_b)[0]
            if ct_len < TAG_LEN or ct_len > file_chunk_size + 64:
                raise ValueError(f"Invalid AES-256-GCM ciphertext frame size: {ct_len}")
            ct = enc_in.read(ct_len)
            if len(ct) != ct_len:
                raise ValueError("Truncated AES-256-GCM ciphertext frame.")

            enc_hasher.update(marker_b)
            enc_hasher.update(ct_len_b)
            enc_hasher.update(ct)
            total_enc += 1 + 4 + ct_len

            plain = aesgcm.decrypt(
                build_chunk_nonce(base_nonce, seq),
                ct,
                build_chunk_aad(header, seq, is_final),
            )
            if not first_chunk_checked:
                first_chunk_checked = True
                if require_dex_header and not is_valid_dex_magic(plain):
                    raise ValueError("Decrypted payload does not have a valid Android DEX header.")
                if require_axml_header and not is_valid_axml_header(plain):
                    raise ValueError("Decrypted payload does not have a valid compiled AXML header.")
                if require_xml_header and not is_valid_xml_header(plain):
                    raise ValueError("Decrypted payload does not have a valid XML/AXML header.")

            plain_hasher.update(plain)
            plain_out.write(plain)
            total_plain += len(plain)
            seq += 1
            if is_final:
                saw_final = True

        if not saw_final:
            raise ValueError("Truncated AES-256-GCM stream (missing final frame).")

        enc_sha = enc_hasher.hexdigest()
        plain_sha = plain_hasher.hexdigest()

        if expected_plain_size is not None and total_plain != expected_plain_size:
            raise ValueError(f"Size mismatch: expected {expected_plain_size}, got {total_plain}.")
        if expected_enc_sha256 and enc_sha != expected_enc_sha256:
            raise ValueError("Encrypted payload SHA-256 mismatch.")
        if expected_plain_sha256 and plain_sha != expected_plain_sha256:
            raise ValueError("Decrypted payload SHA-256 mismatch.")

        return CipherResult(
            algorithm_id=self.algorithm_id,
            input_size=total_enc,
            output_size=total_plain,
            input_sha256=enc_sha,
            output_sha256=plain_sha,
            chunk_size=file_chunk_size,
        )

    def encrypt_file(
        self,
        src_path: Path,
        dst_path: Path,
        master_key: bytes,
        *,
        key_id: str,
        original_filename: str,
        protected_filename: str,
        payload_type: PayloadType = "binary",
        order_index: int = 0,
        restoration_method: RestorationMethod = "none",
        source_meta: dict[str, Any] | None = None,
        chunk_size: int | None = None,
        allow_empty: bool = True,
    ) -> PayloadRecord:
        self._validate_key(master_key)
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        with src_path.open("rb") as src, dst_path.open("wb") as dst:
            res = self.encrypt_stream(
                src,
                dst,
                master_key,
                key_id,
                chunk_size=chunk_size,
                require_dex_header=(payload_type == "dex"),
                require_axml_header=(payload_type == "manifest_axml"),
                require_xml_header=(payload_type == "xml"),
                allow_empty=allow_empty,
            )

        record = PayloadRecord(
            original_filename=original_filename,
            protected_filename=protected_filename,
            original_size=res.input_size,
            protected_size=res.output_size,
            algorithm=self.algorithm_id,
            key_id=key_id,
            integrity_hash=res.input_sha256,
            encrypted_sha256=res.output_sha256,
            payload_type=payload_type,
            order_index=order_index,
            restoration_method=restoration_method,
            chunk_size=res.chunk_size,
            source_meta=dict(source_meta or {}),
        )

        # Round-trip self-verification immediately after writing.
        with dst_path.open("rb") as enc_in:
            ok, reason = self.verify_encrypted_stream(
                enc_in,
                master_key,
                key_id,
                expected_size=record.original_size,
                expected_enc_sha256=record.encrypted_sha256,
                expected_plain_sha256=record.integrity_hash,
                payload_type=payload_type,
            )
        if not ok:
            dst_path.unlink(missing_ok=True)
            raise RuntimeError(f"AES-256-GCM integrity self-check failed for {original_filename}: {reason}")
        return record

    def decrypt_file(
        self,
        enc_path: Path,
        plain_out_path: Path,
        master_key: bytes,
        key_id: str,
        *,
        expected_record: PayloadRecord | None = None,
        payload_type: PayloadType | None = None,
    ) -> CipherResult:
        self._validate_key(master_key)
        plain_out_path.parent.mkdir(parents=True, exist_ok=True)
        ptype = payload_type or (expected_record.payload_type if expected_record else "binary")
        with enc_path.open("rb") as enc_in, plain_out_path.open("wb") as plain_out:
            try:
                return self.decrypt_stream(
                    enc_in,
                    plain_out,
                    master_key,
                    key_id,
                    expected_plain_size=expected_record.original_size if expected_record else None,
                    expected_plain_sha256=expected_record.integrity_hash if expected_record else None,
                    expected_enc_sha256=expected_record.encrypted_sha256 if expected_record else None,
                    require_dex_header=(ptype == "dex"),
                    require_axml_header=(ptype == "manifest_axml"),
                    require_xml_header=(ptype == "xml"),
                )
            except Exception:
                plain_out_path.unlink(missing_ok=True)
                raise

    def verify_encrypted_stream(
        self,
        enc_in: BinaryIO,
        master_key: bytes,
        key_id: str,
        *,
        expected_size: int | None = None,
        expected_enc_sha256: str | None = None,
        expected_plain_sha256: str | None = None,
        payload_type: PayloadType = "binary",
    ) -> tuple[bool, str]:
        class _Sink:
            def write(self, b: bytes) -> int:
                return len(b)

        try:
            self.decrypt_stream(
                enc_in,
                _Sink(),  # type: ignore[arg-type]
                master_key,
                key_id,
                expected_plain_size=expected_size,
                expected_plain_sha256=expected_plain_sha256,
                expected_enc_sha256=expected_enc_sha256,
                require_dex_header=(payload_type == "dex"),
                require_axml_header=(payload_type == "manifest_axml"),
                require_xml_header=(payload_type == "xml"),
            )
            return True, "OK"
        except Exception as exc:
            return False, str(exc)
