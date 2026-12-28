from __future__ import annotations

import hashlib
import io
import json
import shutil
import struct
import subprocess
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidTag

from ..config import (
    DEFAULT_CHUNK_SIZE,
    SHIELD_MANIFEST_PAYLOAD_ASSET,
    discover_toolchain,
)
from ..crypto import (
    ALGO_AES_GCM,
    KEY_LEN_BYTES,
    AesGcmEncryptionEngine,
    PayloadRecord,
    is_valid_axml_header,
)
from ..crypto.aes_gcm_engine import AES_MAGIC, HEADER_LEN, NONCE_LEN, SALT_LEN, TAG_LEN
from ..security import sha256_file
from .axml import parse_axml
from .signer import sign_apk

MANIFEST_BACKUP_FORMAT = "APKSG1"
MANIFEST_BACKUP_VERSION = 1

MANIFEST_COMPATIBILITY_NOTICE = (
    "Android Package Manager must parse AndroidManifest.xml during APK installation, "
    "before application runtime starts. Therefore, the APK keeps a valid installable "
    "AndroidManifest.xml at its root while the AES-256-GCM authenticated encrypted backup "
    "of the original compiled manifest is stored separately for exact byte-for-byte "
    "restoration. APK analysis tools (Android APK Analyzer, NP Manager, MT Manager) will "
    "still be able to read the installable root manifest; the encrypted backup itself is "
    "opaque ciphertext. The 32-byte encryption key is stored strictly server-side (0600) "
    "and is never bundled inside the APK or exposed in API responses."
)


@dataclass
class ManifestBackupHeader:
    magic: bytes
    version: int
    chunk_size: int
    salt_length: int
    nonce_length: int
    tag_length: int


@dataclass
class ManifestProtectionBundle:
    key_id: str
    key_path: Path  # Strictly server-side (0600 inside job_dir/keys/)
    backup_map_path: Path  # Strictly server-side sanitized mapping (0600 inside job_dir/keys/)
    key_sha256: str
    key_length: int
    encrypted_path: Path
    zip_entry_name: str
    record: PayloadRecord
    original_manifest_sha256: str
    original_manifest_size: int
    report_dict: dict[str, Any]


def validate_manifest_backup_header(blob: bytes) -> ManifestBackupHeader:
    """
    Explicitly validates the encrypted manifest backup container format and version
    before decryption is attempted.
    """
    if len(blob) < HEADER_LEN + 1 + 4 + TAG_LEN:
        raise ValueError(
            f"Encrypted manifest backup is truncated ({len(blob)} bytes; minimum {HEADER_LEN + 1 + 4 + TAG_LEN})."
        )
    magic_prefix = blob[:6]
    if magic_prefix != b"APKSG1":
        raise ValueError("Invalid encrypted manifest backup magic header (expected APKSG1).")
    version_bytes = blob[6:8]
    if version_bytes != AES_MAGIC[6:8]:
        raise ValueError(
            f"Unsupported encrypted manifest backup format version: {version_bytes.hex()} (expected 0001)."
        )
    chunk_size = struct.unpack_from(">I", blob, len(AES_MAGIC))[0]
    if chunk_size <= 0 or chunk_size > 16 * 1024 * 1024:
        raise ValueError(f"Invalid chunk size in manifest backup header: {chunk_size}.")

    return ManifestBackupHeader(
        magic=magic_prefix,
        version=MANIFEST_BACKUP_VERSION,
        chunk_size=chunk_size,
        salt_length=SALT_LEN,
        nonce_length=NONCE_LEN,
        tag_length=TAG_LEN,
    )


def encrypt_manifest_bytes(
    manifest_bytes: bytes,
    key: bytes,
    key_id: str,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> tuple[bytes, str, str]:
    """
    Encrypts raw compiled AndroidManifest.xml bytes using trusted AES-256-GCM
    (32-byte key, 12-byte CSPRNG nonce, 16-byte authentication tag).

    Returns (encrypted_backup_bytes, plain_sha256, encrypted_sha256).
    """
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_LEN_BYTES:
        raise ValueError(f"AES-256-GCM manifest key must be exactly {KEY_LEN_BYTES} bytes.")
    if not is_valid_axml_header(manifest_bytes[:8]):
        raise ValueError("Input manifest is not a valid compiled binary XML (AXML) payload.")

    # Confirm manifest structure parses cleanly before encrypting.
    parse_axml(manifest_bytes).extract_metadata()

    engine = AesGcmEncryptionEngine(default_chunk_size=chunk_size)
    enc_buf = io.BytesIO()
    res = engine.encrypt_stream(
        io.BytesIO(manifest_bytes),
        enc_buf,
        bytes(key),
        key_id,
        chunk_size=chunk_size,
        require_axml_header=True,
        allow_empty=False,
    )
    return enc_buf.getvalue(), res.input_sha256, res.output_sha256


def decrypt_manifest_backup(
    encrypted_blob: bytes,
    key: bytes,
    key_id: str,
    *,
    expected_original_size: int | None = None,
    expected_plain_sha256: str | None = None,
    expected_enc_sha256: str | None = None,
) -> bytes:
    """
    Validates format/version, authenticates EVERY AES-256-GCM chunk tag in memory,
    verifies SHA-256 integrity and AXML header, and only then returns the exact
    original compiled AndroidManifest.xml bytes.

    Rejects invalid tags, corrupted ciphertext, wrong keys, wrong key_id,
    unsupported format versions, truncation, and trailing bytes.
    """
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_LEN_BYTES:
        raise ValueError(f"AES-256-GCM manifest key must be exactly {KEY_LEN_BYTES} bytes.")

    header = validate_manifest_backup_header(encrypted_blob)
    engine = AesGcmEncryptionEngine(default_chunk_size=header.chunk_size)

    # Authenticate ALL chunks into an in-memory buffer before accepting/returning any plaintext.
    plain_buf = io.BytesIO()
    try:
        engine.decrypt_stream(
            io.BytesIO(encrypted_blob),
            plain_buf,
            bytes(key),
            key_id,
            expected_plain_size=expected_original_size,
            expected_plain_sha256=expected_plain_sha256,
            expected_enc_sha256=expected_enc_sha256,
            require_axml_header=True,
        )
    except InvalidTag as exc:
        raise ValueError(
            "AES-256-GCM authentication tag verification failed (corrupted ciphertext, wrong key, or wrong key_id)."
        ) from exc

    restored = plain_buf.getvalue()
    # Confirm restored binary XML parses cleanly without structural corruption.
    parse_axml(restored).extract_metadata()
    return restored


def build_manifest_analysis_report(
    *,
    root_manifest_bytes: bytes,
    record: PayloadRecord,
    restoration_verified: bool,
    aapt2_badging_ok: bool | None = None,
    dex_also_protected: bool = False,
) -> dict[str, Any]:
    """
    Produces an honest analysis & compatibility report describing what remains visible
    in the installable root manifest versus what is preserved in the encrypted backup.
    """
    meta = parse_axml(root_manifest_bytes).extract_metadata()
    return {
        "enabled": True,
        "format": MANIFEST_BACKUP_FORMAT,
        "format_version": MANIFEST_BACKUP_VERSION,
        "algorithm": ALGO_AES_GCM,
        "key_length_bytes": KEY_LEN_BYTES,
        "nonce_length_bytes": NONCE_LEN,
        "tag_length_bytes": TAG_LEN,
        "key_storage": "server_side_only_0600",
        "key_id": record.key_id,
        "compatibility_notice": MANIFEST_COMPATIBILITY_NOTICE,
        "visible_in_root_manifest": {
            "package_name": meta.get("package_name"),
            "version_name": meta.get("version_name"),
            "version_code": meta.get("version_code"),
            "min_sdk": meta.get("min_sdk"),
            "target_sdk": meta.get("target_sdk"),
            "application_class": meta.get("application_class"),
            "app_component_factory": meta.get("app_component_factory"),
            "permissions_count": len(meta.get("permissions", [])),
            "permissions": list(meta.get("permissions", []))[:40],
            "root_manifest_is_valid_axml": is_valid_axml_header(root_manifest_bytes[:8]),
            "dex_runtime_wrapper_injected": dex_also_protected,
            "note": (
                "Android requires a readable binary AndroidManifest.xml at the APK root for installation. "
                "Tools such as Android APK Analyzer, NP Manager, and MT Manager will still display the root manifest fields above."
            ),
        },
        "encrypted_backup": {
            "original_filename": record.original_filename,
            "protected_filename": record.protected_filename,
            "original_size": record.original_size,
            "protected_size": record.protected_size,
            "original_sha256": record.integrity_hash,
            "encrypted_sha256": record.encrypted_sha256,
            "contains_plaintext_axml_header": False,
            "exact_byte_restoration_verified": restoration_verified,
        },
        "tool_compatibility": {
            "axml_parser": "pass" if is_valid_axml_header(root_manifest_bytes[:8]) else "fail",
            "aapt2_dump_badging": (
                "pass" if aapt2_badging_ok is True else ("fail" if aapt2_badging_ok is False else "not_tested")
            ),
            "android_apk_analyzer": "not_tested",
            "np_manager": "not_tested",
            "mt_manager": "not_tested",
            "apk_install_and_launch": "not_tested",
        },
    }


def protect_manifest_payload(
    input_apk_path: Path,
    work_dir: Path,
    server_keys_dir: Path,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    log: Callable[[str, str], None] | None = None,
) -> ManifestProtectionBundle:
    """
    Reads the complete original compiled AndroidManifest.xml, encrypts an exact backup
    with authenticated AES-256-GCM using a unique per-build 32-byte server-side key,
    persists a 0600 backup mapping JSON (no raw key bytes), and verifies exact
    authenticate-before-accept round-trip restoration.
    """
    work_dir.mkdir(parents=True, exist_ok=True)
    server_keys_dir.mkdir(parents=True, exist_ok=True)
    try:
        server_keys_dir.chmod(0o700)
    except OSError:
        pass

    with zipfile.ZipFile(input_apk_path, "r") as zf:
        if "AndroidManifest.xml" not in zf.namelist():
            raise ValueError("Input APK does not contain AndroidManifest.xml.")
        info = zf.getinfo("AndroidManifest.xml")
        source_meta = {
            "compress_type": info.compress_type,
            "external_attr": info.external_attr,
            "create_system": info.create_system,
            "date_time": list(info.date_time),
        }
        orig_bytes = zf.read(info)

    if not is_valid_axml_header(orig_bytes[:8]):
        raise ValueError("AndroidManifest.xml is not a valid compiled binary XML (AXML) file.")

    meta = parse_axml(orig_bytes).extract_metadata()
    source_meta["package_name"] = meta.get("package_name")
    source_meta["application_class"] = meta.get("application_class")

    engine = AesGcmEncryptionEngine(default_chunk_size=chunk_size)
    gen_key = engine.generate_build_key(prefix="manifest-gcm")

    # Save 32-byte key STRICTLY server-side (never bundled into the APK or exposed in API/UI).
    key_path = server_keys_dir / "manifest.key"
    key_path.write_bytes(gen_key.key_bytes)
    key_path.chmod(0o600)

    enc_bytes, plain_sha, enc_sha = encrypt_manifest_bytes(
        orig_bytes,
        gen_key.key_bytes,
        gen_key.key_id,
        chunk_size=chunk_size,
    )

    # Confirm ciphertext never carries the plaintext AXML header.
    if is_valid_axml_header(enc_bytes[:8]):
        raise RuntimeError("Security check failed: encrypted manifest backup exposed plaintext AXML header.")

    # Immediate authenticate-before-accept self-verification against exact original bytes.
    verified_bytes = decrypt_manifest_backup(
        enc_bytes,
        gen_key.key_bytes,
        gen_key.key_id,
        expected_original_size=len(orig_bytes),
        expected_plain_sha256=plain_sha,
        expected_enc_sha256=enc_sha,
    )
    if verified_bytes != orig_bytes:
        raise RuntimeError("Manifest backup round-trip verification mismatch.")

    enc_path = work_dir / "AndroidManifest.axml.gcm"
    enc_path.write_bytes(enc_bytes)

    record = PayloadRecord(
        original_filename="AndroidManifest.xml",
        protected_filename=SHIELD_MANIFEST_PAYLOAD_ASSET,
        original_size=len(orig_bytes),
        protected_size=len(enc_bytes),
        algorithm=ALGO_AES_GCM,
        key_id=gen_key.key_id,
        integrity_hash=plain_sha,
        encrypted_sha256=enc_sha,
        payload_type="manifest_axml",
        order_index=0,
        restoration_method="pre_install_rebuild",
        chunk_size=chunk_size,
        source_meta=source_meta,
    )

    # Persist sanitized server-side mapping (0600, ZERO raw key bytes).
    backup_map_path = server_keys_dir / "manifest_backup_map.json"
    backup_map_payload = {
        "schema_version": MANIFEST_BACKUP_VERSION,
        "format": MANIFEST_BACKUP_FORMAT,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "original_filename": record.original_filename,
        "protected_filename": record.protected_filename,
        "original_size": record.original_size,
        "protected_size": record.protected_size,
        "original_sha256": record.integrity_hash,
        "encrypted_sha256": record.encrypted_sha256,
        "algorithm": record.algorithm,
        "key_id": record.key_id,
        "key_length_bytes": KEY_LEN_BYTES,
        "nonce_length_bytes": NONCE_LEN,
        "tag_length_bytes": TAG_LEN,
        "source_meta": source_meta,
    }
    backup_map_path.write_text(json.dumps(backup_map_payload, indent=2), encoding="utf-8")
    try:
        backup_map_path.chmod(0o600)
    except OSError:
        pass

    report_dict = build_manifest_analysis_report(
        root_manifest_bytes=orig_bytes,
        record=record,
        restoration_verified=True,
    )

    if log:
        log(
            "INFO",
            f"AES-256-GCM backed up AndroidManifest.xml -> {SHIELD_MANIFEST_PAYLOAD_ASSET} "
            f"(format={MANIFEST_BACKUP_FORMAT} v{MANIFEST_BACKUP_VERSION}, key=32B, nonce=12B, tag=16B, "
            f"key_id={gen_key.key_id}, sha256={enc_sha[:12]}...)",
        )
        log(
            "WARN",
            "Root AndroidManifest.xml remains valid/installable for Android Package Manager "
            "(still visible in APK Analyzer / NP Manager / MT Manager). "
            "Manifest encryption key is stored strictly server-side (0600) for exact pre-install restoration.",
        )

    return ManifestProtectionBundle(
        key_id=gen_key.key_id,
        key_path=key_path,
        backup_map_path=backup_map_path,
        key_sha256=gen_key.key_sha256,
        key_length=gen_key.key_length,
        encrypted_path=enc_path,
        zip_entry_name=SHIELD_MANIFEST_PAYLOAD_ASSET,
        record=record,
        original_manifest_sha256=plain_sha,
        original_manifest_size=len(orig_bytes),
        report_dict=report_dict,
    )


def restore_manifest_apk(
    protected_apk_path: Path,
    manifest_key_path: Path,
    manifest_record: PayloadRecord,
    output_apk_path: Path,
    work_dir: Path,
    min_sdk: int = 21,
    signing_mode: str = "test_keystore",
    custom_keystore_path: Path | None = None,
    keystore_alias: str | None = None,
    keystore_password: str | None = None,
    key_password: str | None = None,
    log: Callable[[str, str], None] | None = None,
) -> dict[str, object]:
    """
    Exact pre-install restoration workflow:
    1. Extract encrypted manifest backup from protected APK.
    2. Validate format/version, authenticate ALL AES-256-GCM tags in memory, and verify SHA-256.
    3. Rebuild APK with exact original compiled AndroidManifest.xml and original ZIP metadata.
    4. Remove backup payload, zipalign, and re-sign.
    5. Re-read restored APK entry to confirm byte-for-byte SHA-256 match.
    """
    if not protected_apk_path.is_file():
        raise FileNotFoundError("Protected APK file not found.")
    if not manifest_key_path.is_file():
        raise FileNotFoundError("Server-side manifest key is unavailable or expired.")

    work_dir.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(protected_apk_path, "r") as zf:
        if manifest_record.protected_filename not in zf.namelist():
            raise ValueError(
                f"Protected manifest backup not found in APK: {manifest_record.protected_filename}"
            )
        encrypted_blob = zf.read(manifest_record.protected_filename)

    key_bytes = manifest_key_path.read_bytes()
    restored_bytes = decrypt_manifest_backup(
        encrypted_blob,
        key_bytes,
        manifest_record.key_id,
        expected_original_size=manifest_record.original_size,
        expected_plain_sha256=manifest_record.integrity_hash,
        expected_enc_sha256=manifest_record.encrypted_sha256,
    )
    restored_sha256 = hashlib.sha256(restored_bytes).hexdigest()
    restored_meta = parse_axml(restored_bytes).extract_metadata()

    unsigned_apk = work_dir / "restored_unsigned.apk"
    aligned_apk = work_dir / "restored_aligned.apk"

    def _is_old_sig(name: str) -> bool:
        up = name.upper()
        return up.startswith("META-INF/") and (
            up.endswith((".SF", ".RSA", ".DSA", ".EC")) or up == "META-INF/MANIFEST.MF"
        )

    with zipfile.ZipFile(protected_apk_path, "r") as zin, zipfile.ZipFile(unsigned_apk, "w") as zout:
        for info in zin.infolist():
            name = info.filename
            if _is_old_sig(name):
                continue
            if name == "AndroidManifest.xml":
                continue
            if name == manifest_record.protected_filename:
                continue
            zi = zipfile.ZipInfo(name, date_time=(2024, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_STORED if name == "resources.arsc" else info.compress_type
            zi.external_attr = info.external_attr
            zi.create_system = info.create_system
            with zin.open(info, "r") as src, zout.open(zi, "w") as dst:
                shutil.copyfileobj(src, dst, length=65536)

        orig_dt = manifest_record.source_meta.get("date_time")
        dt_tuple = tuple(int(x) for x in orig_dt) if isinstance(orig_dt, (list, tuple)) and len(orig_dt) == 6 else (2024, 1, 1, 0, 0, 0)
        mf_info = zipfile.ZipInfo("AndroidManifest.xml", date_time=dt_tuple)
        mf_info.compress_type = int(manifest_record.source_meta.get("compress_type", zipfile.ZIP_DEFLATED))
        mf_info.external_attr = int(manifest_record.source_meta.get("external_attr", 0))
        mf_info.create_system = int(manifest_record.source_meta.get("create_system", 0))
        zout.writestr(mf_info, restored_bytes)

    tc = discover_toolchain()
    if tc.zipalign:
        proc = subprocess.run(
            [tc.zipalign, "-p", "-f", "4", str(unsigned_apk), str(aligned_apk)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"zipalign failed on restored APK: {proc.stderr.strip()}")
    else:
        shutil.copy2(unsigned_apk, aligned_apk)

    sign_apk(
        aligned_apk_path=aligned_apk,
        output_apk_path=output_apk_path,
        work_dir=work_dir / "signing",
        min_sdk=min_sdk,
        signing_mode=signing_mode,
        custom_keystore_path=custom_keystore_path,
        keystore_alias=keystore_alias,
        keystore_password=keystore_password,
        key_password=key_password,
        log=log,
    )

    # Post-rebuild confirmation: verify restored APK actually contains byte-identical manifest.
    with zipfile.ZipFile(output_apk_path, "r") as zchk:
        actual_sha = hashlib.sha256(zchk.read("AndroidManifest.xml")).hexdigest()
        if actual_sha != restored_sha256:
            output_apk_path.unlink(missing_ok=True)
            raise RuntimeError("Post-rebuild verification failed: restored AndroidManifest.xml SHA-256 mismatch.")

    if log:
        log(
            "INFO",
            f"Restored exact original AndroidManifest.xml (sha256={restored_sha256[:12]}..., "
            f"package={restored_meta.get('package_name')}).",
        )

    return {
        "restored": True,
        "output_filename": output_apk_path.name,
        "output_size": output_apk_path.stat().st_size,
        "output_sha256": sha256_file(output_apk_path),
        "restored_manifest_sha256": restored_sha256,
        "restored_manifest_size": len(restored_bytes),
        "package_name": restored_meta.get("package_name"),
        "application_class": restored_meta.get("application_class"),
        "key_id": manifest_record.key_id,
    }
