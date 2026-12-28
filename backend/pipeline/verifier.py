from __future__ import annotations

import json
import re
import subprocess
import zipfile
from pathlib import Path
from typing import Callable

from ..config import (
    RUNTIME_APPLICATION_CLASS,
    SHIELD_ARSC_META_ASSET,
    SHIELD_ARSC_STRINGS_ASSET,
    SHIELD_ASSETS_MAP_ASSET,
    SHIELD_ASSETS_META_ASSET,
    SHIELD_KEY_SHARE_A_ASSET,
    SHIELD_KEY_SHARE_B_ASSET,
    SHIELD_MANIFEST_ASSET,
    SHIELD_MANIFEST_PAYLOAD_ASSET,
    SHIELD_PROTECTION_META_ASSET,
    discover_toolchain,
)
from ..crypto import (
    AesGcmDexCipher,
    AesGcmEncryptionEngine,
    PayloadRecord,
    contains_dex_magic,
    derive_master_key_from_shares,
)
from ..crypto.asset_cipher import AssetEncryptionEngine
from ..models import ApkInspectionReport, VerificationCheck, VerificationReport
from ..security import sha256_file
from .arsc import parse_arsc
from .axml import parse_axml
from .inspector import _run_aapt2_badging


def _sha256_zip_entry(zf: zipfile.ZipFile, entry_name: str) -> str:
    import hashlib

    h = hashlib.sha256()
    with zf.open(entry_name, "r") as src:
        while True:
            chunk = src.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_output_apk(
    output_apk_path: Path,
    original_inspection: ApkInspectionReport,
    enable_dex_protection: bool,
    apk_signed: bool,
    signing_mode_used: str | None,
    enable_manifest_protection: bool = False,
    manifest_key_path: Path | None = None,
    manifest_record: PayloadRecord | None = None,
    enable_arsc_protection: bool = False,
    arsc_string_key_path: Path | None = None,
    arsc_string_record: PayloadRecord | None = None,
    enable_assets_protection: bool = False,
    assets_server_key_path: Path | None = None,
    assets_algorithm: str = "aes-256-gcm-chunked-v1",
    log: Callable[[str, str], None] | None = None,
) -> VerificationReport:
    """
    Runs comprehensive static, cryptographic, structural, and signature checks against the
    final APK. Explicitly marks checks that cannot be run in this environment as not_performed.
    """
    checks: list[VerificationCheck] = []
    toolchain = discover_toolchain()
    signature_schemes: list[str] = []
    signer_sha256: str | None = None
    signer_subject: str | None = None

    if not output_apk_path.is_file():
        return VerificationReport(
            verified=False,
            checks=[
                VerificationCheck(
                    name="Output file exists",
                    status="fail",
                    detail="Rebuilt APK file was not produced.",
                )
            ],
        )

    output_size = output_apk_path.stat().st_size
    output_sha256 = sha256_file(output_apk_path)

    # 1. ZIP structure & CRC check
    try:
        with zipfile.ZipFile(output_apk_path, "r") as zf:
            bad = zf.testzip()
            names = set(zf.namelist())
        if bad is not None:
            checks.append(
                VerificationCheck(
                    name="ZIP archive integrity",
                    status="fail",
                    detail=f"CRC mismatch on entry: {bad}",
                )
            )
        else:
            checks.append(
                VerificationCheck(
                    name="ZIP archive integrity",
                    status="pass",
                    detail=f"All {len(names)} archive entries passed CRC verification.",
                )
            )
    except Exception as exc:
        checks.append(
            VerificationCheck(
                name="ZIP archive integrity",
                status="fail",
                detail=str(exc),
            )
        )
        names = set()

    # 2. zipalign check
    if toolchain.zipalign:
        proc = subprocess.run(
            [toolchain.zipalign, "-c", "-p", "4", str(output_apk_path)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode == 0:
            checks.append(
                VerificationCheck(
                    name="ZIP alignment (4-byte / page)",
                    status="pass",
                    detail="zipalign -c -p 4 succeeded.",
                )
            )
        else:
            checks.append(
                VerificationCheck(
                    name="ZIP alignment (4-byte / page)",
                    status="warning",
                    detail="zipalign verification reported unaligned entries.",
                )
            )
    else:
        checks.append(
            VerificationCheck(
                name="ZIP alignment (4-byte / page)",
                status="not_performed",
                detail="zipalign tool not installed in this environment.",
            )
        )

    # 3. Signature verification via apksigner
    if apk_signed:
        if toolchain.apksigner:
            proc = subprocess.run(
                [
                    toolchain.apksigner,
                    "verify",
                    "--verbose",
                    "--print-certs",
                    str(output_apk_path),
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            out = (proc.stdout or "") + "\n" + (proc.stderr or "")
            if proc.returncode == 0:
                if "Verified using v1 scheme (JAR signing): true" in out:
                    signature_schemes.append("v1")
                if "Verified using v2 scheme (APK Signature Scheme v2): true" in out:
                    signature_schemes.append("v2")
                if "Verified using v3 scheme (APK Signature Scheme v3): true" in out:
                    signature_schemes.append("v3")
                dn_m = re.search(r"Signer #1 certificate DN:\s*(.+)", out)
                if dn_m:
                    signer_subject = dn_m.group(1).strip()
                sha_m = re.search(r"Signer #1 certificate SHA-256 digest:\s*([0-9a-fA-F]+)", out)
                if sha_m:
                    signer_sha256 = sha_m.group(1).strip()
                checks.append(
                    VerificationCheck(
                        name="APK signature verification",
                        status="pass",
                        detail=f"Verified via apksigner (schemes: {', '.join(signature_schemes) or 'unknown'}).",
                    )
                )
            else:
                checks.append(
                    VerificationCheck(
                        name="APK signature verification",
                        status="fail",
                        detail=f"apksigner verify failed: {out.strip()[:300]}",
                    )
                )
        else:
            checks.append(
                VerificationCheck(
                    name="APK signature verification",
                    status="not_performed",
                    detail="apksigner tool not available.",
                )
            )
    else:
        checks.append(
            VerificationCheck(
                name="APK signature verification",
                status="warning",
                detail="APK signing was disabled; output APK is UNSIGNED and cannot be installed directly on Android.",
            )
        )

    # 4. Package metadata preservation check
    try:
        with zipfile.ZipFile(output_apk_path, "r") as zf:
            manifest_data = zf.read("AndroidManifest.xml")
        meta = parse_axml(manifest_data).extract_metadata()
        pkg_match = (
            original_inspection.package_name is None
            or meta.get("package_name") == original_inspection.package_name
        )
        app_ok = (
            not enable_dex_protection
            or meta.get("application_class") == RUNTIME_APPLICATION_CLASS
        )
        if pkg_match and app_ok:
            checks.append(
                VerificationCheck(
                    name="Manifest & package preservation",
                    status="pass",
                    detail=(
                        f"package={meta.get('package_name')}, "
                        f"application={meta.get('application_class') or '<default>'}"
                    ),
                )
            )
        else:
            checks.append(
                VerificationCheck(
                    name="Manifest & package preservation",
                    status="fail",
                    detail=(
                        f"Unexpected manifest state: package={meta.get('package_name')} "
                        f"(expected {original_inspection.package_name}), "
                        f"application={meta.get('application_class')}"
                    ),
                )
            )
    except Exception as exc:
        checks.append(
            VerificationCheck(
                name="Manifest & package preservation",
                status="fail",
                detail=f"Failed to re-parse output AndroidManifest.xml: {exc}",
            )
        )

    # 5. aapt2 badging cross-check
    if toolchain.aapt2:
        badging = _run_aapt2_badging(output_apk_path)
        if badging.get("package_name"):
            checks.append(
                VerificationCheck(
                    name="aapt2 badging validation",
                    status="pass",
                    detail=(
                        f"aapt2 parsed package='{badging.get('package_name')}', "
                        f"version='{badging.get('version_name')}', "
                        f"minSdk={badging.get('min_sdk')}, targetSdk={badging.get('target_sdk')}."
                    ),
                )
            )
        else:
            checks.append(
                VerificationCheck(
                    name="aapt2 badging validation",
                    status="fail",
                    detail="aapt2 dump badging could not parse output APK.",
                )
            )
    else:
        checks.append(
            VerificationCheck(
                name="aapt2 badging validation",
                status="not_performed",
                detail="aapt2 tool not available.",
            )
        )

    # 6. Encrypted payload round-trip integrity & anti-DEX-parser verification inside final APK
    if enable_dex_protection:
        try:
            cipher = AesGcmDexCipher()
            with zipfile.ZipFile(output_apk_path, "r") as zf:
                leaked_dex = [n for n in names if re.match(r"^classes\d+\.dex$", n)]
                if leaked_dex:
                    raise ValueError(f"Unencrypted secondary DEX file(s) leaked in APK: {', '.join(sorted(leaked_dex))}")
                cfg = json.loads(zf.read(SHIELD_MANIFEST_ASSET).decode("utf-8"))
                share_a = zf.read(SHIELD_KEY_SHARE_A_ASSET)
                share_b = zf.read(SHIELD_KEY_SHARE_B_ASSET)
                if not share_a or not share_b:
                    raise ValueError("Bundled split key shares are empty.")
                pkg_name = str(cfg.get("packageName", ""))
                key_id = str(cfg.get("keyId", ""))
                key = derive_master_key_from_shares(share_a, share_b, pkg_name, key_id)
                if len(key) != cfg.get("keyLength"):
                    raise ValueError("Derived AES-256 key length does not match manifest.json.")

                payloads = cfg.get("payloads", [])
                if len(payloads) != original_inspection.total_dex_files:
                    raise ValueError(
                        f"Payload count mismatch: expected {original_inspection.total_dex_files}, got {len(payloads)}"
                    )
                for p in payloads:
                    entry_name = f"assets/{p['assetPath']}"
                    if entry_name.lower().endswith(".dex"):
                        raise ValueError(f"Encrypted payload must not expose .dex extension: {entry_name}")
                    raw_enc = zf.read(entry_name)
                    if contains_dex_magic(raw_enc):
                        raise ValueError(f"Plaintext DEX magic bytes detected inside encrypted payload: {entry_name}")
                    with zf.open(entry_name, "r") as enc_stream:
                        ok, reason = cipher.verify_payload_integrity(
                            enc_stream,
                            key,
                            str(p.get("keyId", key_id)),
                            expected_plain_size=int(p["plainSize"]),
                            expected_enc_sha256=str(p["encryptedSha256"]),
                            expected_plain_sha256=str(p["plainSha256"]),
                        )
                    if not ok:
                        raise ValueError(f"{p['originalName']}: {reason}")
            checks.append(
                VerificationCheck(
                    name="Protected DEX payload integrity",
                    status="pass",
                    detail=(
                        f"All {len(payloads)} AES-256-GCM payload(s) passed GHASH auth, SHA-256, DEX magic restore, "
                        "and anti-parser checks (zero plaintext DEX magic, no leaked classes2.dex+)."
                    ),
                )
            )
        except Exception as exc:
            checks.append(
                VerificationCheck(
                    name="Protected DEX payload integrity",
                    status="fail",
                    detail=str(exc),
                )
            )

        # 7. Stub classes.dex validation via dexdump
        if toolchain.dexdump:
            tmp_dex = output_apk_path.parent / "_verify_stub.dex"
            try:
                with zipfile.ZipFile(output_apk_path, "r") as zf:
                    tmp_dex.write_bytes(zf.read("classes.dex"))
                proc = subprocess.run(
                    [toolchain.dexdump, "-f", str(tmp_dex)],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
                if (
                    proc.returncode == 0
                    and "Lcom/apkshield/runtime/ShieldApplication;" in proc.stdout
                    and "Lcom/apkshield/runtime/AesGcmStreamDecoder;" in proc.stdout
                ):
                    checks.append(
                        VerificationCheck(
                            name="Runtime stub DEX validation",
                            status="pass",
                            detail="dexdump verified classes.dex contains ShieldApplication & AesGcmStreamDecoder.",
                        )
                    )
                else:
                    checks.append(
                        VerificationCheck(
                            name="Runtime stub DEX validation",
                            status="fail",
                            detail="dexdump did not find ShieldApplication/AesGcmStreamDecoder in classes.dex.",
                        )
                    )
            except Exception as exc:
                checks.append(
                    VerificationCheck(
                        name="Runtime stub DEX validation",
                        status="fail",
                        detail=str(exc),
                    )
                )
            finally:
                tmp_dex.unlink(missing_ok=True)
        else:
            checks.append(
                VerificationCheck(
                    name="Runtime stub DEX validation",
                    status="not_performed",
                    detail="dexdump tool not available.",
                )
            )

    # 7b. Protected AndroidManifest.xml payload integrity & pre-install restoration check
    if enable_manifest_protection:
        try:
            from .manifest_protector import decrypt_manifest_backup
            from ..crypto import is_valid_axml_header

            if manifest_record is None or manifest_key_path is None or not manifest_key_path.is_file():
                raise ValueError("Missing server-side manifest key or metadata record for verification.")
            key_bytes = manifest_key_path.read_bytes()
            with zipfile.ZipFile(output_apk_path, "r") as zf:
                if SHIELD_MANIFEST_PAYLOAD_ASSET not in zf.namelist():
                    raise ValueError(f"Missing encrypted manifest backup: {SHIELD_MANIFEST_PAYLOAD_ASSET}")
                if SHIELD_PROTECTION_META_ASSET not in zf.namelist():
                    raise ValueError(f"Missing protection metadata file: {SHIELD_PROTECTION_META_ASSET}")
                meta_text = zf.read(SHIELD_PROTECTION_META_ASSET).decode("utf-8")
                if key_bytes.hex() in meta_text.lower():
                    raise ValueError("Security check failed: raw manifest key detected inside protection_meta.json.")
                enc_blob = zf.read(SHIELD_MANIFEST_PAYLOAD_ASSET)
                if is_valid_axml_header(enc_blob[:8]):
                    raise ValueError("Security check failed: encrypted manifest backup exposed plaintext AXML header.")
                decrypt_manifest_backup(
                    enc_blob,
                    key_bytes,
                    manifest_record.key_id,
                    expected_original_size=manifest_record.original_size,
                    expected_plain_sha256=manifest_record.integrity_hash,
                    expected_enc_sha256=manifest_record.encrypted_sha256,
                )
            checks.append(
                VerificationCheck(
                    name="Protected AndroidManifest.xml payload integrity",
                    status="pass",
                    detail=(
                        f"AES-256-GCM backup verified (key_id={manifest_record.key_id}, format=APKSG1 v1, "
                        "32B key / 12B nonce / 16B tag; restores exact compiled AXML matching SHA-256). "
                        "Root manifest remains installable; key is server-side only."
                    ),
                )
            )
        except Exception as exc:
            checks.append(
                VerificationCheck(
                    name="Protected AndroidManifest.xml payload integrity",
                    status="fail",
                    detail=str(exc),
                )
            )

    # 7c. RESOURCES.ARSC reference, aapt2 dump resources, and companion string checks
    if enable_arsc_protection:
        try:
            with zipfile.ZipFile(output_apk_path, "r") as zf:
                if "resources.arsc" not in zf.namelist():
                    raise ValueError("Output APK is missing resources.arsc.")
                arsc_info = zf.getinfo("resources.arsc")
                if arsc_info.compress_type != zipfile.ZIP_STORED:
                    raise ValueError("resources.arsc must be stored uncompressed (ZIP_STORED) for Android 11+.")
                arsc_bytes = zf.read("resources.arsc")
                parsed_arsc = parse_arsc(arsc_bytes)
                missing_paths: list[str] = []
                total_paths = 0
                for pkg in parsed_arsc.packages:
                    for idx in pkg.file_path_indices:
                        if 0 <= idx < len(parsed_arsc.global_strings.strings):
                            total_paths += 1
                            p_str = parsed_arsc.global_strings.strings[idx]
                            if p_str not in names:
                                missing_paths.append(p_str)
                if missing_paths:
                    raise ValueError(
                        f"Dangling resource path reference(s) in resources.arsc: {', '.join(missing_paths[:5])}"
                    )
                if SHIELD_ARSC_META_ASSET not in zf.namelist():
                    raise ValueError(f"Missing ARSC metadata asset: {SHIELD_ARSC_META_ASSET}")
                if arsc_string_record is not None and arsc_string_key_path is not None:
                    if not arsc_string_key_path.is_file():
                        raise ValueError("Missing server-side ARSC string key for verification.")
                    s_key = arsc_string_key_path.read_bytes()
                    arsc_meta_txt = zf.read(SHIELD_ARSC_META_ASSET).decode("utf-8")
                    if s_key.hex() in arsc_meta_txt.lower():
                        raise ValueError("Security check failed: raw ARSC string key leaked into arsc_meta.json.")
                    if SHIELD_ARSC_STRINGS_ASSET not in zf.namelist():
                        raise ValueError(f"Missing ARSC string companion payload: {SHIELD_ARSC_STRINGS_ASSET}")
                    engine = AesGcmEncryptionEngine(default_chunk_size=arsc_string_record.chunk_size)
                    with zf.open(SHIELD_ARSC_STRINGS_ASSET, "r") as enc_s:
                        ok, reason = engine.verify_encrypted_stream(
                            enc_s,
                            s_key,
                            arsc_string_record.key_id,
                            expected_size=arsc_string_record.original_size,
                            expected_enc_sha256=arsc_string_record.encrypted_sha256,
                            expected_plain_sha256=arsc_string_record.integrity_hash,
                            payload_type="binary",
                        )
                    if not ok:
                        raise ValueError(f"ARSC companion string payload check failed: {reason}")
            checks.append(
                VerificationCheck(
                    name="RESOURCES.ARSC integrity & references",
                    status="pass",
                    detail=(
                        f"Uncompressed resources.arsc valid ({len(parsed_arsc.packages)} pkg(s), "
                        f"all {total_paths} res/ file path reference(s) resolve inside APK)."
                    ),
                )
            )
        except Exception as exc:
            checks.append(
                VerificationCheck(
                    name="RESOURCES.ARSC integrity & references",
                    status="fail",
                    detail=str(exc),
                )
            )

        if toolchain.aapt2:
            proc = subprocess.run(
                [toolchain.aapt2, "dump", "resources", str(output_apk_path)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if proc.returncode == 0:
                checks.append(
                    VerificationCheck(
                        name="aapt2 resource table validation",
                        status="pass",
                        detail="aapt2 dump resources parsed the obfuscated resources.arsc cleanly.",
                    )
                )
            else:
                checks.append(
                    VerificationCheck(
                        name="aapt2 resource table validation",
                        status="fail",
                        detail=f"aapt2 dump resources failed: {(proc.stderr or proc.stdout).strip()[:250]}",
                    )
                )
        else:
            checks.append(
                VerificationCheck(
                    name="aapt2 resource table validation",
                    status="not_performed",
                    detail="aapt2 tool not available.",
                )
            )

    # 7d. Protected assets content, path existence, round-trip decrypt & zero-key-leak check
    if enable_assets_protection:
        try:
            with zipfile.ZipFile(output_apk_path, "r") as zf:
                if SHIELD_ASSETS_MAP_ASSET not in zf.namelist():
                    raise ValueError(f"Missing protected asset map: {SHIELD_ASSETS_MAP_ASSET}")
                if SHIELD_ASSETS_META_ASSET not in zf.namelist():
                    raise ValueError(f"Missing sanitized assets report: {SHIELD_ASSETS_META_ASSET}")
                map_txt = zf.read(SHIELD_ASSETS_MAP_ASSET).decode("utf-8")
                meta_txt = zf.read(SHIELD_ASSETS_META_ASSET).decode("utf-8")
                amap = json.loads(map_txt)
                entries = amap.get("entries", [])
                if not entries:
                    raise ValueError("assets_map.json declares zero entries.")

                is_enc = bool(amap.get("encrypted", False))
                algo = str(amap.get("algorithm", assets_algorithm))
                key_bytes = b""
                if is_enc:
                    if assets_server_key_path is None or not assets_server_key_path.is_file():
                        raise ValueError("Server-side asset encryption key unavailable for verification.")
                    key_bytes = assets_server_key_path.read_bytes()
                    if key_bytes.hex() in map_txt.lower() or key_bytes.hex() in meta_txt.lower():
                        raise ValueError("Security check failed: raw asset key leaked into metadata JSON.")

                engine = AssetEncryptionEngine(
                    algorithm=algo if is_enc else "aes-256-gcm-chunked-v1",  # type: ignore[arg-type]
                    default_chunk_size=int(amap.get("chunkSize", 65536)),
                )
                for e in entries:
                    prot_zip = f"assets/{e['protectedPath']}"
                    if prot_zip not in names:
                        raise ValueError(f"Protected asset missing at generated path: {prot_zip}")
                    if is_enc:
                        with zf.open(prot_zip, "r") as enc_s:
                            ok, reason = engine.verify_encrypted_stream(
                                enc_s,
                                key_bytes,
                                str(e["keyId"]),
                                expected_plain_size=int(e["originalSize"]),
                                expected_plain_sha256=str(e["integrityHash"]),
                                expected_enc_sha256=str(e["encryptedSha256"]),
                                chunk_size=int(amap.get("chunkSize", 65536)),
                            )
                        if not ok:
                            raise ValueError(f"Asset decrypt verification failed ({e['originalPath']}): {reason}")
                    else:
                        h = _sha256_zip_entry(zf, prot_zip)
                        if h != e["integrityHash"]:
                            raise ValueError(f"Relocated asset hash mismatch: {e['originalPath']}")
            checks.append(
                VerificationCheck(
                    name="Protected assets integrity & restoration",
                    status="pass",
                    detail=(
                        f"All {len(entries)} asset(s) exist at generated paths and passed "
                        f"{algo if is_enc else 'hash'} verification with zero key leakage in metadata."
                    ),
                )
            )
        except Exception as exc:
            checks.append(
                VerificationCheck(
                    name="Protected assets integrity & restoration",
                    status="fail",
                    detail=str(exc),
                )
            )

    # 8. Native library preservation check
    if original_inspection.native_libraries:
        missing_libs = [lib for lib in original_inspection.native_libraries if lib not in names]
        if not missing_libs:
            checks.append(
                VerificationCheck(
                    name="Native libraries preserved",
                    status="pass",
                    detail=f"All {len(original_inspection.native_libraries)} native .so file(s) preserved.",
                )
            )
        else:
            checks.append(
                VerificationCheck(
                    name="Native libraries preserved",
                    status="fail",
                    detail=f"Missing native libraries: {', '.join(missing_libs[:5])}",
                )
            )

    # 9. Honest report of checks that CANNOT run without a live Android device/emulator
    checks.append(
        VerificationCheck(
            name="Android device/emulator runtime test",
            status="not_performed",
            detail=(
                "No Android emulator or physical device is connected to this server. "
                "Install, startup, navigation, and logcat crash checks must be run on target Android devices."
            ),
        )
    )

    has_fail = any(c.status == "fail" for c in checks)
    verified = not has_fail

    if log:
        for c in checks:
            lvl = "INFO" if c.status == "pass" else ("WARN" if c.status in ("warning", "not_performed") else "ERROR")
            log(lvl, f"[Verify] {c.name}: {c.status.upper()} — {c.detail}")

    return VerificationReport(
        verified=verified,
        output_filename=output_apk_path.name,
        output_size=output_size,
        output_sha256=output_sha256,
        signature_schemes=signature_schemes,
        signer_sha256=signer_sha256,
        signer_subject=signer_subject,
        signing_mode_used=signing_mode_used,
        checks=checks,
    )
