from __future__ import annotations

import hashlib
import json
import secrets
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from ..config import (
    DEFAULT_CHUNK_SIZE,
    KEY_SHARE_A_RELATIVE,
    KEY_SHARE_B_RELATIVE,
    SHIELD_PAYLOAD_DIR,
)
from ..crypto import (
    AesGcmEncryptionEngine,
    PayloadRecord,
    contains_dex_magic,
    get_cipher,
)
from ..models import ApkInspectionReport, KeyMetadataSummary, ProtectionEntryMetadata, ProtectionSettings
from .inspector import DEX_NAME_RE, dex_sort_key


@dataclass
class ExtractedDex:
    index: int
    original_name: str
    plain_path: Path
    size: int
    sha256: str


@dataclass
class ProtectedPayload:
    index: int
    original_name: str
    asset_path: str  # Relative to assets/, e.g. shield/payloads/<rand>.dat
    zip_entry_name: str  # Full APK ZIP path
    encrypted_path: Path
    plain_size: int
    encrypted_size: int
    plain_sha256: str
    encrypted_sha256: str
    record: PayloadRecord


@dataclass
class ProtectionBundle:
    algorithm: str
    key_id: str
    key: bytes
    key_sha256: str
    share_a_path: Path
    share_b_path: Path
    package_name: str
    manifest_json_path: Path
    key_metadata: KeyMetadataSummary
    payloads: list[ProtectedPayload]


def extract_all_dex_files(
    apk_path: Path,
    extract_dir: Path,
    log: Callable[[str, str], None] | None = None,
) -> list[ExtractedDex]:
    """Dynamically discovers and streams every classes*.dex file from the APK to isolated disk."""
    extract_dir.mkdir(parents=True, exist_ok=True)
    extracted: list[ExtractedDex] = []

    with zipfile.ZipFile(apk_path, "r") as zf:
        dex_infos = [zi for zi in zf.infolist() if DEX_NAME_RE.match(zi.filename)]
        dex_infos.sort(key=lambda zi: dex_sort_key(zi.filename))

        if not dex_infos:
            raise ValueError("No classes*.dex files found in APK.")

        for idx, zi in enumerate(dex_infos):
            out_path = extract_dir / zi.filename
            hasher = hashlib.sha256()
            written = 0
            with zf.open(zi, "r") as src, out_path.open("wb") as dst:
                while True:
                    chunk = src.read(DEFAULT_CHUNK_SIZE)
                    if not chunk:
                        break
                    hasher.update(chunk)
                    dst.write(chunk)
                    written += len(chunk)
            extracted.append(
                ExtractedDex(
                    index=idx,
                    original_name=zi.filename,
                    plain_path=out_path,
                    size=written,
                    sha256=hasher.hexdigest(),
                )
            )
            if log:
                log("INFO", f"Extracted {zi.filename} ({written:,} bytes, sha256={hasher.hexdigest()[:12]}...)")

    return extracted


def _assert_no_dex_magic_leak(enc_path: Path) -> None:
    """Confirms static DEX parsers cannot discover any dex\\n03x magic inside encrypted payloads."""
    overlap = b""
    with enc_path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            window = overlap + chunk
            if contains_dex_magic(window):
                raise RuntimeError(f"Security check failed: plaintext DEX magic found inside {enc_path.name}")
            overlap = window[-16:]


def encrypt_dex_payloads(
    extracted: list[ExtractedDex],
    work_dir: Path,
    inspection: ApkInspectionReport,
    settings: ProtectionSettings,
    log: Callable[[str, str], None] | None = None,
) -> ProtectionBundle:
    """Encrypts every extracted DEX file via AES-256-GCM with package-bound split-share key derivation."""
    cipher = get_cipher(settings.algorithm)
    engine = AesGcmEncryptionEngine(default_chunk_size=DEFAULT_CHUNK_SIZE)
    payloads_dir = work_dir / "payloads"
    payloads_dir.mkdir(parents=True, exist_ok=True)

    package_name = inspection.package_name or ""
    gen_key = engine.generate_split_build_key(package_name=package_name, prefix="dex-gcm")
    assert gen_key.share_a is not None and gen_key.share_b is not None

    share_a_path = work_dir / "k_a.dat"
    share_b_path = work_dir / "k_b.dat"
    share_a_path.write_bytes(gen_key.share_a)
    share_b_path.write_bytes(gen_key.share_b)
    share_a_path.chmod(0o600)
    share_b_path.chmod(0o600)

    if log:
        log(
            "INFO",
            f"Generated package-bound 256-bit AES-GCM split shares (key_id={gen_key.key_id}, "
            f"pkg={package_name or 'unbound'}) [{cipher.security_classification}]",
        )

    protected_payloads: list[ProtectedPayload] = []
    manifest_payloads: list[dict[str, object]] = []
    entry_models: list[ProtectionEntryMetadata] = []
    used_names: set[str] = set()

    for item in extracted:
        # Opaque randomized filename with .dat extension (no .dex hint, no sequential index).
        while True:
            enc_filename = f"{secrets.token_hex(8)}.dat"
            if enc_filename not in used_names:
                used_names.add(enc_filename)
                break

        enc_path = payloads_dir / enc_filename
        asset_rel = f"shield/payloads/{enc_filename}"
        zip_entry = f"{SHIELD_PAYLOAD_DIR}/{enc_filename}"

        record = engine.encrypt_file(
            item.plain_path,
            enc_path,
            gen_key.key_bytes,
            key_id=gen_key.key_id,
            original_filename=item.original_name,
            protected_filename=zip_entry,
            payload_type="dex",
            order_index=item.index,
            restoration_method="runtime_classloader",
            source_meta={"original_dex_index": item.index},
            chunk_size=DEFAULT_CHUNK_SIZE,
            allow_empty=False,
        )

        # Ensure zero plaintext DEX magic bytes exist anywhere in ciphertext.
        _assert_no_dex_magic_leak(enc_path)

        payload = ProtectedPayload(
            index=item.index,
            original_name=item.original_name,
            asset_path=asset_rel,
            zip_entry_name=zip_entry,
            encrypted_path=enc_path,
            plain_size=record.original_size,
            encrypted_size=record.protected_size,
            plain_sha256=record.integrity_hash,
            encrypted_sha256=record.encrypted_sha256,
            record=record,
        )
        protected_payloads.append(payload)
        manifest_payloads.append(
            {
                "index": payload.index,
                "originalName": payload.original_name,
                "assetPath": payload.asset_path,
                "plainSize": payload.plain_size,
                "encryptedSize": payload.encrypted_size,
                "plainSha256": payload.plain_sha256,
                "encryptedSha256": payload.encrypted_sha256,
                "keyId": gen_key.key_id,
            }
        )
        entry_models.append(
            ProtectionEntryMetadata(
                original_filename=record.original_filename,
                protected_filename=record.protected_filename,
                original_size=record.original_size,
                protected_size=record.protected_size,
                algorithm=record.algorithm,
                key_id=record.key_id,
                integrity_hash=record.integrity_hash,
                encrypted_sha256=record.encrypted_sha256,
                payload_type="dex",
                order_index=record.order_index,
                restoration_method="runtime_classloader",
                chunk_size=record.chunk_size,
            )
        )
        if log:
            log(
                "INFO",
                f"AES-256-GCM encrypted & verified {item.original_name} -> {zip_entry} "
                f"({payload.encrypted_size:,} bytes, no DEX magic, key_id={gen_key.key_id})",
            )

    runtime_manifest = {
        "schemaVersion": 2,
        "algorithm": cipher.algorithm_id,
        "securityClassification": cipher.security_classification,
        "chunkSize": DEFAULT_CHUNK_SIZE,
        "keyLength": gen_key.key_length,
        "keyId": gen_key.key_id,
        "keyShareAAsset": KEY_SHARE_A_RELATIVE,
        "keyShareBAsset": KEY_SHARE_B_RELATIVE,
        "keySha256": gen_key.key_sha256,
        "packageName": package_name,
        "originalApplication": inspection.resolved_application_class,
        "minSdk": inspection.min_sdk or 21,
        "integrityVerification": settings.runtime_integrity_verification,
        "debugLogging": settings.debug_logging,
        "payloads": manifest_payloads,
    }
    manifest_json_path = work_dir / "manifest.json"
    manifest_json_path.write_text(json.dumps(runtime_manifest, indent=2), encoding="utf-8")

    created_at = datetime.now(timezone.utc).isoformat()
    key_meta = KeyMetadataSummary(
        algorithm=cipher.algorithm_id,
        security_classification=cipher.security_classification,
        security_notice=cipher.security_notice,
        key_length=gen_key.key_length,
        key_id=gen_key.key_id,
        key_sha256=gen_key.key_sha256,
        dex_key_id=gen_key.key_id,
        unique_per_build=settings.unique_key_per_build,
        dex_protected=True,
        manifest_protected=False,
        payload_count=len(protected_payloads),
        chunk_size=DEFAULT_CHUNK_SIZE,
        restoration_mode="runtime_classloader",
        entries=entry_models,
        created_at=created_at,
    )

    return ProtectionBundle(
        algorithm=cipher.algorithm_id,
        key_id=gen_key.key_id,
        key=gen_key.key_bytes,
        key_sha256=gen_key.key_sha256,
        share_a_path=share_a_path,
        share_b_path=share_b_path,
        package_name=package_name,
        manifest_json_path=manifest_json_path,
        key_metadata=key_meta,
        payloads=protected_payloads,
    )
