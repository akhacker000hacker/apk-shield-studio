from __future__ import annotations

import hashlib
import json
import shutil
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from ..config import (
    DEFAULT_CHUNK_SIZE,
    SHIELD_ASSETS_KEY_SHARE_A_RELATIVE,
    SHIELD_ASSETS_KEY_SHARE_B_RELATIVE,
)
from ..crypto.asset_cipher import ALGO_AES_GCM, AssetAlgo, AssetEncryptionEngine
from ..security import sha256_file
from .assets_scanner import (
    AssetFileInfo,
    AssetScanReport,
    generate_protected_path,
    scan_apk_assets,
)
from .axml import parse_axml


@dataclass
class ProtectedAssetItem:
    original_zip_path: str
    original_rel_path: str
    protected_zip_path: str
    protected_rel_path: str
    encrypted_local_path: Path
    file_type: str
    original_size: int
    protected_size: int
    plain_sha256: str
    encrypted_sha256: str
    algorithm: str
    key_id: str
    is_encrypted: bool
    compress_type: int
    remove_original: bool


@dataclass
class AssetsProtectionBundle:
    items: list[ProtectedAssetItem]
    removed_original_paths: set[str]
    assets_map_path: Path
    assets_share_a_path: Path | None  # Bundled only when runtime_decryption=True
    assets_share_b_path: Path | None  # Bundled only when runtime_decryption=True
    server_key_path: Path | None  # Strictly server-side copy (0600) for verification/shredding
    server_mapping_path: Path  # Full server-side mapping (0600)
    sanitized_meta_path: Path  # Embedded in assets/shield/assets_meta.json (no raw keys!)
    algorithm: str
    key_id: str | None
    runtime_decryption: bool
    encrypt_contents: bool
    verify_integrity: bool
    report_dict: dict[str, Any]


def preview_apk_assets(apk_path: Path) -> dict[str, Any]:
    scan = scan_apk_assets(apk_path)
    return {
        "has_assets": scan.total_files > 0,
        "total_assets": scan.total_files,
        "total_size": scan.total_size,
        "empty_dirs_count": len(scan.empty_dirs),
        "empty_dirs": scan.empty_dirs[:20],
        "by_type": scan.by_type,
        "detected_references_count": len(scan.detected_references),
        "sample_references": scan.detected_references[:25],
        "native_asset_apis_found": scan.native_asset_apis_found,
        "java_asset_apis_found": scan.java_asset_apis_found,
        "native_referenced_count": len(scan.native_referenced_paths),
        "dex_referenced_count": len(scan.dex_referenced_paths),
        "dynamic_dir_prefixes": sorted(scan.dynamic_dir_prefixes),
    }


def _should_skip_removal(af: AssetFileInfo, scan: AssetScanReport) -> str | None:
    """
    Safety rule: Never silently delete original asset paths when native JNI code,
    dynamic path construction, or unmigrated DEX bytecode references point to them.
    """
    if af.rel_path in scan.native_referenced_paths:
        return "native_jni_reference"
    for d in scan.dynamic_dir_prefixes:
        if af.rel_path.startswith(d + "/"):
            return "dynamic_path_prefix"
    if af.rel_path in scan.dex_referenced_paths:
        return "dex_reference_requires_code_integration"
    return None


def protect_apk_assets(
    input_apk_path: Path,
    work_dir: Path,
    server_keys_dir: Path,
    *,
    algorithm: AssetAlgo = ALGO_AES_GCM,
    key_length: int = 32,
    unreadable_dirs: bool = True,
    randomize_names: bool = True,
    encrypt_contents: bool = True,
    runtime_decryption: bool = True,
    secure_temp_cache: bool = True,
    verify_integrity: bool = True,
    unicode_dirs: bool = False,
    ascii_compat_mode: bool = True,
    log: Callable[[str, str], None] | None = None,
) -> AssetsProtectionBundle:
    """
    Executes the complete Assets Content Hide & Encryption workflow:
    1. Scan assets/ recursively & inspect DEX/HTML/CSS/JS/native references.
    2. Generate unreadable directory structure (Unicode or safe ASCII).
    3. Encrypt eligible asset files using streaming AES-256-GCM (authenticated encryption).
    4. Generate mapping table & sanitized metadata (no raw keys in API/UI/public meta).
    5. Preserve original paths when unmigrated native/DEX/dynamic references exist.
    """
    work_dir.mkdir(parents=True, exist_ok=True)
    server_keys_dir.mkdir(parents=True, exist_ok=True)
    try:
        server_keys_dir.chmod(0o700)
    except OSError:
        pass

    scan = scan_apk_assets(input_apk_path)
    if scan.total_files == 0:
        raise ValueError("No files found inside APK assets/ directory.")

    # Safe ASCII mode overrides Unicode if both are somehow checked.
    use_unicode = bool(unicode_dirs and not ascii_compat_mode)
    if log:
        mode_lbl = "Unicode (NP-Manager style)" if use_unicode else "ASCII compatibility"
        log(
            "INFO",
            f"Scanned {scan.total_files} asset file(s) ({scan.total_size:,} bytes), "
            f"{len(scan.detected_references)} reference(s), mode={mode_lbl}, algo={algorithm}.",
        )

    package_name = ""
    try:
        with zipfile.ZipFile(input_apk_path, "r") as zf:
            if "AndroidManifest.xml" in zf.namelist():
                package_name = str(parse_axml(zf.read("AndroidManifest.xml")).extract_metadata().get("package_name") or "")
    except Exception:
        package_name = ""

    engine = AssetEncryptionEngine(algorithm=algorithm, default_chunk_size=DEFAULT_CHUNK_SIZE)
    key_bundle = engine.generate_build_key(package_name=package_name) if encrypt_contents else None

    server_key_path: Path | None = None
    apk_share_a_path: Path | None = None
    apk_share_b_path: Path | None = None
    if key_bundle is not None:
        assert key_bundle.share_a is not None and key_bundle.share_b is not None
        server_key_path = server_keys_dir / "assets.key"
        server_key_path.write_bytes(key_bundle.key_bytes)
        server_key_path.chmod(0o600)
        if runtime_decryption:
            apk_share_a_path = work_dir / "assets_k_a.dat"
            apk_share_b_path = work_dir / "assets_k_b.dat"
            apk_share_a_path.write_bytes(key_bundle.share_a)
            apk_share_b_path.write_bytes(key_bundle.share_b)
            apk_share_a_path.chmod(0o600)
            apk_share_b_path.chmod(0o600)
        elif log:
            log(
                "WARN",
                "Runtime decryption disabled: asset key kept strictly server-side (shares not bundled in APK).",
            )

    used_paths: set[str] = set()
    items: list[ProtectedAssetItem] = []
    removed_originals: set[str] = set()
    skipped_items: list[dict[str, str]] = []
    migration_guide: list[dict[str, str]] = []
    map_entries: list[dict[str, Any]] = []
    total_protected_size = 0

    raw_dir = work_dir / "raw"
    out_dir = work_dir / "out"
    raw_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(input_apk_path, "r") as zf:
        for idx, af in enumerate(scan.assets):
            # Generate protected obfuscated path (always keeping unique non-colliding path).
            prot_rel = generate_protected_path(
                af.rel_path,
                used_paths,
                unreadable_dirs=unreadable_dirs,
                randomize_names=randomize_names,
                unicode_dirs=use_unicode,
                depth=3,
            )
            prot_zip = f"assets/{prot_rel}"

            raw_path = raw_dir / f"a_{idx:05d}.raw"
            enc_path = out_dir / f"p_{idx:05d}.bin"
            with zf.open(af.zip_path, "r") as src, raw_path.open("wb") as dst:
                shutil.copyfileobj(src, dst, length=DEFAULT_CHUNK_SIZE)

            if encrypt_contents and key_bundle is not None:
                enc_res = engine.encrypt_file(
                    raw_path,
                    enc_path,
                    key_bundle.key_bytes,
                    key_id=key_bundle.key_id,
                    chunk_size=DEFAULT_CHUNK_SIZE,
                )
                orig_sz = enc_res.original_size
                prot_sz = enc_res.protected_size
                plain_sha = enc_res.plain_sha256
                enc_sha = enc_res.encrypted_sha256
                algo_used = enc_res.algorithm
                kid = key_bundle.key_id
            else:
                shutil.copy2(raw_path, enc_path)
                orig_sz = raw_path.stat().st_size
                prot_sz = orig_sz
                plain_sha = sha256_file(raw_path)
                enc_sha = plain_sha
                algo_used = "none"
                kid = "unencrypted"

            # Clean plaintext scratch copy immediately.
            raw_path.unlink(missing_ok=True)

            # Determine whether it is safe to drop the original asset path.
            skip_reason = _should_skip_removal(af, scan)
            remove_orig = skip_reason is None
            if remove_orig:
                removed_originals.add(af.zip_path)
            else:
                skipped_items.append(
                    {"original_path": af.rel_path, "reason": skip_reason or "preserved"}
                )
                if skip_reason == "dex_reference_requires_code_integration":
                    if af.is_sqlite:
                        suggestion = f'SQLiteDatabase.openDatabase(ProtectedAssetManager.openAsTempFile(ctx, "{af.rel_path}").getAbsolutePath(), null, SQLiteDatabase.OPEN_READWRITE)'
                    elif af.file_type == "html":
                        suggestion = f'webView.setWebViewClient(... ProtectedAssetManager.interceptWebViewRequest(ctx, req.getUrl().toString()) ...)'
                    else:
                        suggestion = f'ProtectedAssetManager.open(context, "{af.rel_path}")'
                    migration_guide.append(
                        {
                            "original_path": af.rel_path,
                            "reason": skip_reason,
                            "recommended_api": suggestion,
                        }
                    )

            total_protected_size += prot_sz
            item = ProtectedAssetItem(
                original_zip_path=af.zip_path,
                original_rel_path=af.rel_path,
                protected_zip_path=prot_zip,
                protected_rel_path=prot_rel,
                encrypted_local_path=enc_path,
                file_type=af.file_type,
                original_size=orig_sz,
                protected_size=prot_sz,
                plain_sha256=plain_sha,
                encrypted_sha256=enc_sha,
                algorithm=algo_used,
                key_id=kid,
                is_encrypted=encrypt_contents,
                compress_type=zipfile.ZIP_STORED if encrypt_contents else af.compress_type,
                remove_original=remove_orig,
            )
            items.append(item)
            map_entries.append(
                {
                    "originalPath": af.rel_path,
                    "protectedPath": prot_rel,
                    "fileType": af.file_type,
                    "originalSize": orig_sz,
                    "protectedSize": prot_sz,
                    "algorithm": algo_used,
                    "keyId": kid,
                    "integrityHash": plain_sha,
                    "encryptedSha256": enc_sha,
                    "encrypted": encrypt_contents,
                }
            )

    # Write runtime assets_map.json (NO raw key bytes!).
    runtime_map = {
        "schemaVersion": 2,
        "algorithm": algorithm if encrypt_contents else "none",
        "securityClassification": engine.security_classification if encrypt_contents else "PATH_OBFUSCATION_ONLY",
        "encrypted": encrypt_contents,
        "verifyIntegrity": verify_integrity,
        "secureCache": secure_temp_cache,
        "chunkSize": DEFAULT_CHUNK_SIZE,
        "keyId": key_bundle.key_id if (key_bundle and runtime_decryption) else "",
        "keyShareAAsset": SHIELD_ASSETS_KEY_SHARE_A_RELATIVE if (encrypt_contents and runtime_decryption) else "",
        "keyShareBAsset": SHIELD_ASSETS_KEY_SHARE_B_RELATIVE if (encrypt_contents and runtime_decryption) else "",
        "keySha256": key_bundle.key_sha256 if (key_bundle and runtime_decryption) else "",
        "entries": map_entries,
    }
    assets_map_path = work_dir / "assets_map.json"
    assets_map_path.write_text(json.dumps(runtime_map, ensure_ascii=False, indent=2), encoding="utf-8")

    # Save full mapping strictly server-side (0600).
    server_mapping_path = server_keys_dir / "assets_mapping.json"
    server_mapping_path.write_text(
        json.dumps(
            {
                "created_at": datetime.now(timezone.utc).isoformat(),
                "algorithm": algorithm if encrypt_contents else "none",
                "key_id": key_bundle.key_id if key_bundle else None,
                "unicode_dirs": use_unicode,
                "entries": map_entries,
                "preserved_originals": skipped_items,
                "migration_guide": migration_guide,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    try:
        server_mapping_path.chmod(0o600)
    except OSError:
        pass

    # Build sanitized report (zero raw keys).
    unsupported_refs = [
        r for r in scan.detected_references if r.get("migration_status") in ("unsupported_native_access", "requires_code_integration")
    ]
    report_dict: dict[str, Any] = {
        "enabled": True,
        "algorithm": algorithm if encrypt_contents else "none",
        "security_classification": engine.security_classification if encrypt_contents else "PATH_OBFUSCATION_ONLY",
        "security_notice": engine.security_notice if encrypt_contents else "Files were relocated without content encryption.",
        "key_id": key_bundle.key_id if key_bundle else None,
        "unicode_dirs_used": use_unicode,
        "runtime_decryption_enabled": runtime_decryption,
        "secure_temp_cache_enabled": secure_temp_cache,
        "verify_integrity_enabled": verify_integrity,
        "total_assets_found": scan.total_files,
        "total_assets_protected": len(items),
        "total_originals_replaced": len(removed_originals),
        "total_assets_skipped_removal": len(skipped_items),
        "empty_dirs_detected": len(scan.empty_dirs),
        "total_original_size": scan.total_size,
        "total_protected_size": total_protected_size,
        "by_type": scan.by_type,
        "mapping_status": "generated",
        "references_detected": len(scan.detected_references),
        "references_migrated": 0,  # Honest: compiled DEX bytecode calls are not rewritten blindly!
        "references_unsupported_or_manual": len(unsupported_refs),
        "reference_migration_status": (
            "requires_code_integration" if unsupported_refs else "no_unresolved_refs"
        ),
        "native_asset_apis_found": scan.native_asset_apis_found,
        "java_asset_apis_found": scan.java_asset_apis_found,
        "preserved_originals": skipped_items[:30],
        "migration_guide": migration_guide[:30],
        "sample_mappings": [
            {
                "original_path": e["originalPath"],
                "protected_path": e["protectedPath"],
                "file_type": e["fileType"],
                "original_size": e["originalSize"],
                "encrypted": e["encrypted"],
                "removed_original": (f"assets/{e['originalPath']}" in removed_originals),
            }
            for e in map_entries[:25]
        ],
        "installation_test_status": "not_performed",
        "runtime_test_status": "not_performed",
    }

    sanitized_meta_path = work_dir / "assets_meta.json"
    sanitized_meta_path.write_text(json.dumps(report_dict, ensure_ascii=False, indent=2), encoding="utf-8")

    if log:
        log(
            "INFO",
            f"Protected {len(items)} asset(s) ({len(removed_originals)} original paths replaced, "
            f"{len(skipped_items)} preserved safely for unresolved DEX/native/dynamic references).",
        )

    return AssetsProtectionBundle(
        items=items,
        removed_original_paths=removed_originals,
        assets_map_path=assets_map_path,
        assets_share_a_path=apk_share_a_path,
        assets_share_b_path=apk_share_b_path,
        server_key_path=server_key_path,
        server_mapping_path=server_mapping_path,
        sanitized_meta_path=sanitized_meta_path,
        algorithm=algorithm if encrypt_contents else "none",
        key_id=key_bundle.key_id if key_bundle else None,
        runtime_decryption=runtime_decryption,
        encrypt_contents=encrypt_contents,
        verify_integrity=verify_integrity,
        report_dict=report_dict,
    )
