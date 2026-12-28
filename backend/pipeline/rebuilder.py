from __future__ import annotations

import shutil
import subprocess
import zipfile
from pathlib import Path
from typing import Callable

from ..config import (
    SHIELD_ARSC_META_ASSET,
    SHIELD_ARSC_STRINGS_ASSET,
    SHIELD_ASSETS_KEY_SHARE_A_ASSET,
    SHIELD_ASSETS_KEY_SHARE_B_ASSET,
    SHIELD_ASSETS_MAP_ASSET,
    SHIELD_ASSETS_META_ASSET,
    SHIELD_KEY_SHARE_A_ASSET,
    SHIELD_KEY_SHARE_B_ASSET,
    SHIELD_MANIFEST_ASSET,
    SHIELD_PROTECTION_META_ASSET,
    discover_toolchain,
)
from .arsc_protector import ArscProtectionBundle
from .assets_protector import AssetsProtectionBundle
from .inspector import DEX_NAME_RE
from .manifest_protector import ManifestProtectionBundle
from .protector import ProtectionBundle
from .runtime_integrator import RuntimeArtifacts


def _is_old_signature_file(entry_name: str) -> bool:
    upper = entry_name.upper()
    if not upper.startswith("META-INF/"):
        return False
    return upper.endswith((".SF", ".RSA", ".DSA", ".EC")) or upper == "META-INF/MANIFEST.MF"


def _preferred_compress_type(info: zipfile.ZipInfo) -> int:
    # Android 11+ (R) requires resources.arsc to be stored uncompressed and 4-byte aligned.
    if info.filename == "resources.arsc":
        return zipfile.ZIP_STORED
    return info.compress_type


def rebuild_apk(
    input_apk_path: Path,
    unsigned_apk_path: Path,
    aligned_apk_path: Path,
    bundle: ProtectionBundle | None,
    runtime: RuntimeArtifacts | None,
    enable_dex_protection: bool,
    manifest_bundle: ManifestProtectionBundle | None = None,
    enable_manifest_protection: bool = False,
    protection_meta_path: Path | None = None,
    arsc_bundle: ArscProtectionBundle | None = None,
    enable_arsc_protection: bool = False,
    assets_bundle: AssetsProtectionBundle | None = None,
    enable_assets_protection: bool = False,
    log: Callable[[str, str], None] | None = None,
) -> Path:
    """
    Rebuilds APK preserving resources, assets, and native libraries, then runs zipalign.
    Supports all independent combinations of DEX AES-256-GCM, Manifest AES-256-GCM, RESOURCES.ARSC, and Assets protection.
    """
    copied_entries = 0
    skipped_dex = 0
    skipped_sigs = 0
    renamed_res = 0
    replaced_assets = 0
    path_map = arsc_bundle.path_mapping if (enable_arsc_protection and arsc_bundle is not None) else {}
    removed_assets = assets_bundle.removed_original_paths if (enable_assets_protection and assets_bundle is not None) else set()

    with zipfile.ZipFile(input_apk_path, "r") as zin, zipfile.ZipFile(
        unsigned_apk_path, "w"
    ) as zout:
        for info in zin.infolist():
            name = info.filename
            if _is_old_signature_file(name):
                skipped_sigs += 1
                continue

            if enable_dex_protection and DEX_NAME_RE.match(name):
                skipped_dex += 1
                continue
            if enable_dex_protection and name == "AndroidManifest.xml":
                continue
            if enable_arsc_protection and arsc_bundle is not None and name == "resources.arsc":
                continue
            if enable_assets_protection and name in removed_assets:
                replaced_assets += 1
                continue
            if (enable_dex_protection or enable_manifest_protection or enable_arsc_protection or enable_assets_protection) and name.startswith("assets/shield/"):
                continue

            target_name = path_map.get(name, name)
            if target_name != name:
                renamed_res += 1

            new_info = zipfile.ZipInfo(filename=target_name, date_time=(2024, 1, 1, 0, 0, 0))
            new_info.compress_type = _preferred_compress_type(info)
            new_info.external_attr = info.external_attr
            new_info.create_system = info.create_system

            with zin.open(info, "r") as src, zout.open(new_info, "w") as dst:
                shutil.copyfileobj(src, dst, length=65536)
            copied_entries += 1

        if enable_assets_protection and assets_bundle is not None:
            for item in assets_bundle.items:
                ai = zipfile.ZipInfo(filename=item.protected_zip_path, date_time=(2024, 1, 1, 0, 0, 0))
                ai.compress_type = item.compress_type
                with item.encrypted_local_path.open("rb") as src, zout.open(ai, "w") as dst:
                    shutil.copyfileobj(src, dst, length=65536)

            am_info = zipfile.ZipInfo(SHIELD_ASSETS_MAP_ASSET, date_time=(2024, 1, 1, 0, 0, 0))
            am_info.compress_type = zipfile.ZIP_DEFLATED
            with assets_bundle.assets_map_path.open("rb") as src, zout.open(am_info, "w") as dst:
                shutil.copyfileobj(src, dst, length=65536)

            if (
                assets_bundle.assets_share_a_path
                and assets_bundle.assets_share_a_path.is_file()
                and assets_bundle.assets_share_b_path
                and assets_bundle.assets_share_b_path.is_file()
            ):
                aka_info = zipfile.ZipInfo(SHIELD_ASSETS_KEY_SHARE_A_ASSET, date_time=(2024, 1, 1, 0, 0, 0))
                aka_info.compress_type = zipfile.ZIP_STORED
                with assets_bundle.assets_share_a_path.open("rb") as src, zout.open(aka_info, "w") as dst:
                    shutil.copyfileobj(src, dst, length=65536)

                akb_info = zipfile.ZipInfo(SHIELD_ASSETS_KEY_SHARE_B_ASSET, date_time=(2024, 1, 1, 0, 0, 0))
                akb_info.compress_type = zipfile.ZIP_STORED
                with assets_bundle.assets_share_b_path.open("rb") as src, zout.open(akb_info, "w") as dst:
                    shutil.copyfileobj(src, dst, length=65536)

            ast_meta = zipfile.ZipInfo(SHIELD_ASSETS_META_ASSET, date_time=(2024, 1, 1, 0, 0, 0))
            ast_meta.compress_type = zipfile.ZIP_DEFLATED
            with assets_bundle.sanitized_meta_path.open("rb") as src, zout.open(ast_meta, "w") as dst:
                shutil.copyfileobj(src, dst, length=65536)

        if enable_arsc_protection and arsc_bundle is not None:
            # resources.arsc MUST be stored uncompressed (ZIP_STORED) and 4-byte aligned (Android 11+).
            arsc_info = zipfile.ZipInfo("resources.arsc", date_time=(2024, 1, 1, 0, 0, 0))
            arsc_info.compress_type = zipfile.ZIP_STORED
            with arsc_bundle.rebuilt_arsc_path.open("rb") as src, zout.open(arsc_info, "w") as dst:
                shutil.copyfileobj(src, dst, length=65536)

            if arsc_bundle.string_payload_path and arsc_bundle.string_payload_path.is_file():
                sp_info = zipfile.ZipInfo(SHIELD_ARSC_STRINGS_ASSET, date_time=(2024, 1, 1, 0, 0, 0))
                sp_info.compress_type = zipfile.ZIP_STORED
                with arsc_bundle.string_payload_path.open("rb") as src, zout.open(sp_info, "w") as dst:
                    shutil.copyfileobj(src, dst, length=65536)

            am_info = zipfile.ZipInfo(SHIELD_ARSC_META_ASSET, date_time=(2024, 1, 1, 0, 0, 0))
            am_info.compress_type = zipfile.ZIP_DEFLATED
            with arsc_bundle.sanitized_meta_path.open("rb") as src, zout.open(am_info, "w") as dst:
                shutil.copyfileobj(src, dst, length=65536)

        if enable_dex_protection and bundle is not None and runtime is not None:
            # Write patched binary AndroidManifest.xml (still valid & installable for Package Manager).
            mf_info = zipfile.ZipInfo("AndroidManifest.xml", date_time=(2024, 1, 1, 0, 0, 0))
            mf_info.compress_type = zipfile.ZIP_DEFLATED
            with runtime.patched_manifest_path.open("rb") as src, zout.open(mf_info, "w") as dst:
                shutil.copyfileobj(src, dst, length=65536)

            # Write compiled runtime component as sole top-level classes.dex.
            dex_info = zipfile.ZipInfo("classes.dex", date_time=(2024, 1, 1, 0, 0, 0))
            dex_info.compress_type = zipfile.ZIP_DEFLATED
            with runtime.stub_dex_path.open("rb") as src, zout.open(dex_info, "w") as dst:
                shutil.copyfileobj(src, dst, length=65536)

            # Store encrypted DEX payloads uncompressed (ZIP_STORED) for fast random/streaming access.
            for payload in bundle.payloads:
                p_info = zipfile.ZipInfo(payload.zip_entry_name, date_time=(2024, 1, 1, 0, 0, 0))
                p_info.compress_type = zipfile.ZIP_STORED
                with payload.encrypted_path.open("rb") as src, zout.open(p_info, "w") as dst:
                    shutil.copyfileobj(src, dst, length=65536)

            # Write runtime manifest metadata (used by ShieldApplication on-device).
            cfg_info = zipfile.ZipInfo(SHIELD_MANIFEST_ASSET, date_time=(2024, 1, 1, 0, 0, 0))
            cfg_info.compress_type = zipfile.ZIP_DEFLATED
            with bundle.manifest_json_path.open("rb") as src, zout.open(cfg_info, "w") as dst:
                shutil.copyfileobj(src, dst, length=65536)

            # Write package-bound split key shares (never a raw master key.bin).
            ka_info = zipfile.ZipInfo(SHIELD_KEY_SHARE_A_ASSET, date_time=(2024, 1, 1, 0, 0, 0))
            ka_info.compress_type = zipfile.ZIP_STORED
            with bundle.share_a_path.open("rb") as src, zout.open(ka_info, "w") as dst:
                shutil.copyfileobj(src, dst, length=65536)

            kb_info = zipfile.ZipInfo(SHIELD_KEY_SHARE_B_ASSET, date_time=(2024, 1, 1, 0, 0, 0))
            kb_info.compress_type = zipfile.ZIP_STORED
            with bundle.share_b_path.open("rb") as src, zout.open(kb_info, "w") as dst:
                shutil.copyfileobj(src, dst, length=65536)

        if enable_manifest_protection and manifest_bundle is not None:
            # Store encrypted original compiled AndroidManifest.xml separately.
            # NOTE: Manifest encryption key is NEVER written into the APK.
            mp_info = zipfile.ZipInfo(manifest_bundle.zip_entry_name, date_time=(2024, 1, 1, 0, 0, 0))
            mp_info.compress_type = zipfile.ZIP_STORED
            with manifest_bundle.encrypted_path.open("rb") as src, zout.open(mp_info, "w") as dst:
                shutil.copyfileobj(src, dst, length=65536)

        if (enable_dex_protection or enable_manifest_protection) and protection_meta_path and protection_meta_path.is_file():
            # Sanitized file-mapping metadata (zero raw encryption keys).
            pm_info = zipfile.ZipInfo(SHIELD_PROTECTION_META_ASSET, date_time=(2024, 1, 1, 0, 0, 0))
            pm_info.compress_type = zipfile.ZIP_DEFLATED
            with protection_meta_path.open("rb") as src, zout.open(pm_info, "w") as dst:
                shutil.copyfileobj(src, dst, length=65536)

    if log:
        parts = [f"preserved {copied_entries} entries", f"cleared {skipped_sigs} old signature entries"]
        if enable_dex_protection:
            parts.append(f"replaced {skipped_dex} original DEX file(s)")
        if enable_manifest_protection:
            parts.append("attached encrypted manifest payload (root manifest stays valid)")
        if enable_arsc_protection:
            parts.append(f"rebuilt resources.arsc (renamed {renamed_res} resource file path(s))")
        if enable_assets_protection and assets_bundle is not None:
            parts.append(f"protected {len(assets_bundle.items)} asset(s) ({replaced_assets} original path(s) removed)")
        log("INFO", f"Rebuilt unsigned APK: {', '.join(parts)}.")

    # Validate rebuilt ZIP structure immediately.
    with zipfile.ZipFile(unsigned_apk_path, "r") as zcheck:
        bad_entry = zcheck.testzip()
        if bad_entry is not None:
            raise RuntimeError(f"Rebuilt APK ZIP integrity failure on entry: {bad_entry}")

    toolchain = discover_toolchain()
    if toolchain.zipalign:
        proc = subprocess.run(
            [toolchain.zipalign, "-p", "-f", "4", str(unsigned_apk_path), str(aligned_apk_path)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode != 0 or not aligned_apk_path.is_file():
            raise RuntimeError(f"zipalign failed: {proc.stderr.strip() or proc.stdout.strip()}")
        if log:
            log("INFO", "Aligned APK with zipalign -p -f 4 (page-aligns uncompressed native libs).")
        return aligned_apk_path

    if log:
        log("WARN", "zipalign not found; proceeding with unaligned APK.")
    shutil.copy2(unsigned_apk_path, aligned_apk_path)
    return aligned_apk_path
