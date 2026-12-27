from __future__ import annotations

import shutil
import subprocess
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from ..config import (
    DEFAULT_CHUNK_SIZE,
    SHIELD_MANIFEST_PAYLOAD_ASSET,
    discover_toolchain,
)
from ..crypto import PayloadRecord, XorEncryptionEngine, is_valid_axml_header
from ..security import sha256_file
from .axml import parse_axml
from .signer import sign_apk


MANIFEST_COMPATIBILITY_NOTICE = (
    "Android Package Manager must parse AndroidManifest.xml during APK installation, "
    "before application runtime starts. Therefore, the APK keeps a valid installable "
    "AndroidManifest.xml at its root while the XOR-protected copy of the original compiled "
    "manifest is stored separately for pre-install restoration and verification. "
    "The manifest encryption key is stored strictly server-side (never inside the APK or API responses)."
)


@dataclass
class ManifestProtectionBundle:
    key_id: str
    key_path: Path  # Strictly server-side (0600 inside job_dir/keys/)
    key_sha256: str
    key_length: int
    encrypted_path: Path
    zip_entry_name: str
    record: PayloadRecord
    original_manifest_sha256: str
    original_manifest_size: int


def protect_manifest_payload(
    input_apk_path: Path,
    work_dir: Path,
    server_keys_dir: Path,
    key_length: int = 32,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    log: Callable[[str, str], None] | None = None,
) -> ManifestProtectionBundle:
    """
    Extracts the original compiled AndroidManifest.xml, applies streaming repeating-key XOR
    using a unique per-build server-side key, verifies round-trip integrity, and prepares
    the encrypted payload asset without breaking APK installability.
    """
    work_dir.mkdir(parents=True, exist_ok=True)
    server_keys_dir.mkdir(parents=True, exist_ok=True)
    try:
        server_keys_dir.chmod(0o700)
    except OSError:
        pass

    orig_manifest_path = work_dir / "original_AndroidManifest.xml"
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
        with zf.open(info, "r") as src, orig_manifest_path.open("wb") as dst:
            shutil.copyfileobj(src, dst, length=chunk_size)

    header = orig_manifest_path.read_bytes()[:8]
    if not is_valid_axml_header(header):
        raise ValueError("AndroidManifest.xml is not a valid compiled binary XML (AXML) file.")

    # Confirm manifest parses cleanly before protecting it.
    meta = parse_axml(orig_manifest_path.read_bytes()).extract_metadata()
    source_meta["package_name"] = meta.get("package_name")
    source_meta["application_class"] = meta.get("application_class")

    engine = XorEncryptionEngine(default_chunk_size=chunk_size)
    gen_key = engine.generate_build_key(key_length=key_length, prefix="manifest")

    # Save key STRICTLY server-side (never bundled into the APK or exposed in API/UI).
    key_path = server_keys_dir / "manifest.key"
    key_path.write_bytes(gen_key.key_bytes)
    key_path.chmod(0o600)

    enc_path = work_dir / "AndroidManifest.axml.xor"
    record = engine.encrypt_file(
        orig_manifest_path,
        enc_path,
        gen_key.key_bytes,
        key_id=gen_key.key_id,
        original_filename="AndroidManifest.xml",
        protected_filename=SHIELD_MANIFEST_PAYLOAD_ASSET,
        payload_type="manifest_axml",
        order_index=0,
        restoration_method="pre_install_rebuild",
        source_meta=source_meta,
        chunk_size=chunk_size,
    )

    # Remove plaintext temporary extraction promptly.
    orig_manifest_path.unlink(missing_ok=True)

    if log:
        log(
            "INFO",
            f"Protected AndroidManifest.xml -> {SHIELD_MANIFEST_PAYLOAD_ASSET} "
            f"(key_id={gen_key.key_id}, size={record.protected_size:,} bytes, "
            f"sha256={record.encrypted_sha256[:12]}...)",
        )
        log(
            "WARN",
            "Root AndroidManifest.xml remains valid/installable for Android Package Manager. "
            "Manifest encryption key is stored strictly server-side for pre-install restoration.",
        )

    return ManifestProtectionBundle(
        key_id=gen_key.key_id,
        key_path=key_path,
        key_sha256=gen_key.key_sha256,
        key_length=gen_key.key_length,
        encrypted_path=enc_path,
        zip_entry_name=SHIELD_MANIFEST_PAYLOAD_ASSET,
        record=record,
        original_manifest_sha256=record.integrity_hash,
        original_manifest_size=record.original_size,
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
    Pre-install restoration workflow:
    1. Extract encrypted manifest payload from protected APK.
    2. Decrypt using the isolated server-side key.
    3. Verify exact SHA-256, size, and AXML header integrity.
    4. Rebuild APK with restored original compiled AndroidManifest.xml (and strip manifest_payload).
    5. Align and re-sign so the restored APK is installable on Android.
    """
    if not protected_apk_path.is_file():
        raise FileNotFoundError("Protected APK file not found.")
    if not manifest_key_path.is_file():
        raise FileNotFoundError("Server-side manifest key is unavailable or expired.")

    work_dir.mkdir(parents=True, exist_ok=True)
    enc_manifest_path = work_dir / "extracted.axml.xor"
    restored_manifest_path = work_dir / "restored_AndroidManifest.xml"

    with zipfile.ZipFile(protected_apk_path, "r") as zf:
        if manifest_record.protected_filename not in zf.namelist():
            raise ValueError(
                f"Protected manifest payload not found in APK: {manifest_record.protected_filename}"
            )
        with zf.open(manifest_record.protected_filename, "r") as src, enc_manifest_path.open("wb") as dst:
            shutil.copyfileobj(src, dst, length=manifest_record.chunk_size)

    key_bytes = manifest_key_path.read_bytes()
    engine = XorEncryptionEngine(default_chunk_size=manifest_record.chunk_size)
    dec_res = engine.decrypt_file(
        enc_manifest_path,
        restored_manifest_path,
        key_bytes,
        expected_record=manifest_record,
    )

    # Confirm restored binary XML parses cleanly.
    restored_bytes = restored_manifest_path.read_bytes()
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

        mf_info = zipfile.ZipInfo("AndroidManifest.xml", date_time=(2024, 1, 1, 0, 0, 0))
        mf_info.compress_type = int(manifest_record.source_meta.get("compress_type", zipfile.ZIP_DEFLATED))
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

    if log:
        log(
            "INFO",
            f"Restored original compiled AndroidManifest.xml (sha256={dec_res.output_sha256[:12]}..., "
            f"package={restored_meta.get('package_name')}).",
        )

    return {
        "restored": True,
        "output_filename": output_apk_path.name,
        "output_size": output_apk_path.stat().st_size,
        "output_sha256": sha256_file(output_apk_path),
        "restored_manifest_sha256": dec_res.output_sha256,
        "restored_manifest_size": dec_res.output_size,
        "package_name": restored_meta.get("package_name"),
        "application_class": restored_meta.get("application_class"),
        "key_id": manifest_record.key_id,
    }
