from __future__ import annotations

import shutil
import subprocess
import zipfile
from pathlib import Path
from typing import Callable

from ..config import (
    SHIELD_KEY_ASSET,
    SHIELD_MANIFEST_ASSET,
    discover_toolchain,
)
from .inspector import DEX_NAME_RE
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
    log: Callable[[str, str], None] | None = None,
) -> Path:
    """
    Rebuilds APK preserving resources, assets, and native libraries, then runs zipalign.
    Strips previous META-INF signature entries so apksigner can produce a clean signature.
    """
    copied_entries = 0
    skipped_dex = 0
    skipped_sigs = 0

    with zipfile.ZipFile(input_apk_path, "r") as zin, zipfile.ZipFile(
        unsigned_apk_path, "w"
    ) as zout:
        for info in zin.infolist():
            name = info.filename
            if _is_old_signature_file(name):
                skipped_sigs += 1
                continue

            if enable_dex_protection:
                if DEX_NAME_RE.match(name):
                    skipped_dex += 1
                    continue
                if name == "AndroidManifest.xml":
                    continue
                if name.startswith("assets/shield/"):
                    continue

            new_info = zipfile.ZipInfo(filename=name, date_time=(2024, 1, 1, 0, 0, 0))
            new_info.compress_type = _preferred_compress_type(info)
            new_info.external_attr = info.external_attr
            new_info.create_system = info.create_system

            with zin.open(info, "r") as src, zout.open(new_info, "w") as dst:
                shutil.copyfileobj(src, dst, length=65536)
            copied_entries += 1

        if enable_dex_protection and bundle is not None and runtime is not None:
            # Write patched binary AndroidManifest.xml.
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

            # Write runtime manifest metadata.
            cfg_info = zipfile.ZipInfo(SHIELD_MANIFEST_ASSET, date_time=(2024, 1, 1, 0, 0, 0))
            cfg_info.compress_type = zipfile.ZIP_DEFLATED
            with bundle.manifest_json_path.open("rb") as src, zout.open(cfg_info, "w") as dst:
                shutil.copyfileobj(src, dst, length=65536)

            # Write build key asset.
            key_info = zipfile.ZipInfo(SHIELD_KEY_ASSET, date_time=(2024, 1, 1, 0, 0, 0))
            key_info.compress_type = zipfile.ZIP_STORED
            with bundle.key_path.open("rb") as src, zout.open(key_info, "w") as dst:
                shutil.copyfileobj(src, dst, length=65536)

    if log:
        log(
            "INFO",
            f"Rebuilt unsigned APK: preserved {copied_entries} entries, "
            f"replaced {skipped_dex} original DEX file(s), cleared {skipped_sigs} old signature entries.",
        )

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
