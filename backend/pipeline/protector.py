from __future__ import annotations

import hashlib
import json
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from ..config import DEFAULT_CHUNK_SIZE, KEY_ASSET_RELATIVE, SHIELD_PAYLOAD_DIR
from ..crypto import RepeatingXorCipher, get_cipher
from ..models import ApkInspectionReport, KeyMetadataSummary, ProtectionSettings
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
    asset_path: str  # Relative to assets/, e.g. shield/payloads/p_000.bin
    zip_entry_name: str  # Full APK ZIP path, e.g. assets/shield/payloads/p_000.bin
    encrypted_path: Path
    plain_size: int
    encrypted_size: int
    plain_sha256: str
    encrypted_sha256: str


@dataclass
class ProtectionBundle:
    algorithm: str
    key: bytes
    key_sha256: str
    key_path: Path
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


def encrypt_dex_payloads(
    extracted: list[ExtractedDex],
    work_dir: Path,
    inspection: ApkInspectionReport,
    settings: ProtectionSettings,
    log: Callable[[str, str], None] | None = None,
) -> ProtectionBundle:
    """Encrypts every extracted DEX file with streaming XOR and immediately verifies output."""
    cipher = get_cipher(settings.algorithm)
    payloads_dir = work_dir / "payloads"
    payloads_dir.mkdir(parents=True, exist_ok=True)

    # Always generate cryptographically random key material.
    # (Unique per build is strongly recommended and enforced by default.)
    key = cipher.generate_key(settings.key_length)
    if not key:
        raise ValueError("Generated key is empty; aborting.")
    key_sha256 = hashlib.sha256(key).hexdigest()

    key_path = work_dir / "key.bin"
    key_path.write_bytes(key)
    key_path.chmod(0o600)

    if log:
        log(
            "INFO",
            f"Generated {len(key)}-byte CSPRNG key (sha256={key_sha256[:12]}...) "
            f"[{cipher.security_classification}]",
        )

    protected_payloads: list[ProtectedPayload] = []
    manifest_payloads: list[dict[str, object]] = []

    for item in extracted:
        enc_filename = f"p_{item.index:03d}.bin"
        enc_path = payloads_dir / enc_filename
        asset_rel = f"shield/payloads/{enc_filename}"
        zip_entry = f"{SHIELD_PAYLOAD_DIR}/{enc_filename}"

        with item.plain_path.open("rb") as src, enc_path.open("wb") as dst:
            result = cipher.encrypt_stream(src, dst, key, chunk_size=DEFAULT_CHUNK_SIZE)

        # Immediately verify encrypted payload integrity by streaming decrypt in memory.
        if isinstance(cipher, RepeatingXorCipher):
            with enc_path.open("rb") as enc_src:
                ok, reason = cipher.verify_payload_integrity(
                    enc_src,
                    key,
                    expected_plain_size=item.size,
                    expected_enc_sha256=result.output_sha256,
                    expected_plain_sha256=item.sha256,
                    chunk_size=DEFAULT_CHUNK_SIZE,
                )
            if not ok:
                raise RuntimeError(f"Encrypted payload verification failed for {item.original_name}: {reason}")

        payload = ProtectedPayload(
            index=item.index,
            original_name=item.original_name,
            asset_path=asset_rel,
            zip_entry_name=zip_entry,
            encrypted_path=enc_path,
            plain_size=result.input_size,
            encrypted_size=result.output_size,
            plain_sha256=result.input_sha256,
            encrypted_sha256=result.output_sha256,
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
            }
        )
        if log:
            log(
                "INFO",
                f"Encrypted & verified {item.original_name} -> {zip_entry} "
                f"({payload.encrypted_size:,} bytes, sha256={payload.encrypted_sha256[:12]}...)",
            )

    runtime_manifest = {
        "schemaVersion": 1,
        "algorithm": cipher.algorithm_id,
        "securityClassification": cipher.security_classification,
        "chunkSize": DEFAULT_CHUNK_SIZE,
        "keyLength": len(key),
        "keyAsset": KEY_ASSET_RELATIVE,
        "keySha256": key_sha256,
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
        key_length=len(key),
        key_sha256=key_sha256,
        unique_per_build=settings.unique_key_per_build,
        payload_count=len(protected_payloads),
        chunk_size=DEFAULT_CHUNK_SIZE,
        created_at=created_at,
    )

    return ProtectionBundle(
        algorithm=cipher.algorithm_id,
        key=key,
        key_sha256=key_sha256,
        key_path=key_path,
        manifest_json_path=manifest_json_path,
        key_metadata=key_meta,
        payloads=protected_payloads,
    )
