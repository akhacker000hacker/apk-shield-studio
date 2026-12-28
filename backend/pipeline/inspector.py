from __future__ import annotations

import hashlib
import re
import subprocess
import zipfile
from pathlib import Path

from ..config import RUNTIME_APPLICATION_CLASS, SHIELD_MANIFEST_ASSET, discover_toolchain
from ..crypto.aes_gcm_cipher import is_valid_dex_magic
from ..models import ApkInspectionReport, CompatibilityWarning, DexFileInfo
from ..security import sha256_file, validate_apk_zip_safety

DEX_NAME_RE = re.compile(r"^classes(\d*)\.dex$")


def dex_sort_key(entry_name: str) -> int:
    match = DEX_NAME_RE.match(entry_name)
    if not match:
        return 10**9
    num = match.group(1)
    if num == "":
        return 1
    return int(num)


def _format_magic(header: bytes) -> str:
    return header.decode("ascii", errors="replace").replace("\n", "\\n").replace("\x00", "\\0")


def _resolve_class_name(package_name: str | None, app_class: str | None) -> str | None:
    if not app_class:
        return None
    if app_class.startswith(".") and package_name:
        return f"{package_name}{app_class}"
    if "." not in app_class and package_name:
        return f"{package_name}.{app_class}"
    return app_class


def _run_aapt2_badging(apk_path: Path) -> dict[str, object]:
    toolchain = discover_toolchain()
    if not toolchain.aapt2:
        return {}
    try:
        proc = subprocess.run(
            [toolchain.aapt2, "dump", "badging", str(apk_path)],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if proc.returncode != 0:
            return {}
        out = proc.stdout
    except (OSError, subprocess.SubprocessError):
        return {}

    result: dict[str, object] = {}
    pkg_match = re.search(
        r"package:\s+name='([^']+)'\s+versionCode='([^']*)'\s+versionName='([^']*)'",
        out,
    )
    if pkg_match:
        result["package_name"] = pkg_match.group(1)
        result["version_code"] = pkg_match.group(2)
        result["version_name"] = pkg_match.group(3)
    compile_match = re.search(r"compileSdkVersion='(\d+)'", out)
    if compile_match:
        result["compile_sdk"] = int(compile_match.group(1))
    min_match = re.search(r"sdkVersion:'(\d+)'", out)
    if min_match:
        result["min_sdk"] = int(min_match.group(1))
    target_match = re.search(r"targetSdkVersion:'(\d+)'", out)
    if target_match:
        result["target_sdk"] = int(target_match.group(1))
    perms = re.findall(r"uses-permission:\s+name='([^']+)'", out)
    if perms:
        result["permissions"] = perms
    return result


def inspect_apk(apk_path: Path, display_filename: str | None = None) -> ApkInspectionReport:
    """
    Validates APK structure without executing it, dynamically discovers every DEX file,
    inspects binary AndroidManifest.xml (and cross-checks with aapt2), and produces
    honest compatibility warnings.
    """
    infos = validate_apk_zip_safety(apk_path)
    file_size = apk_path.stat().st_size
    file_sha256 = sha256_file(apk_path)

    has_manifest = False
    has_resources_arsc = False
    is_already_shielded = False
    dex_entries: list[zipfile.ZipInfo] = []
    native_libs: list[str] = []
    native_abis: set[str] = set()
    signature_entries: list[str] = []
    asset_count = 0
    res_count = 0

    for info in infos:
        name = info.filename
        if name == "AndroidManifest.xml":
            has_manifest = True
        elif name == "resources.arsc":
            has_resources_arsc = True
        elif name == SHIELD_MANIFEST_ASSET:
            is_already_shielded = True
        elif DEX_NAME_RE.match(name):
            dex_entries.append(info)
        elif name.startswith("lib/") and name.endswith(".so"):
            native_libs.append(name)
            parts = name.split("/")
            if len(parts) >= 3:
                native_abis.add(parts[1])
        elif name.startswith("assets/"):
            asset_count += 1
        elif name.startswith("res/"):
            res_count += 1
        elif name.startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC", ".SF")):
            signature_entries.append(name)

    dex_entries.sort(key=lambda zi: dex_sort_key(zi.filename))

    dex_files: list[DexFileInfo] = []
    total_dex_size = 0
    manifest_bytes: bytes | None = None

    with zipfile.ZipFile(apk_path, "r") as zf:
        if has_manifest:
            manifest_bytes = zf.read("AndroidManifest.xml")

        for order_idx, zi in enumerate(dex_entries):
            hasher = hashlib.sha256()
            header = bytearray()
            size = 0
            with zf.open(zi, "r") as src:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    if len(header) < 8:
                        header.extend(chunk[: 8 - len(header)])
                    hasher.update(chunk)
                    size += len(chunk)
            total_dex_size += size
            valid_hdr = is_valid_dex_magic(bytes(header))
            dex_files.append(
                DexFileInfo(
                    name=zi.filename,
                    index=order_idx,
                    size=size,
                    compressed_size=zi.compress_size,
                    sha256=hasher.hexdigest(),
                    magic=_format_magic(bytes(header)),
                    valid_header=valid_hdr,
                )
            )

    # Parse manifest via AXML first, then enrich/verify via aapt2.
    warnings: list[CompatibilityWarning] = []
    inspection_source = "zip"
    manifest_meta: dict[str, object] = {}
    if manifest_bytes:
        try:
            from .axml import parse_axml

            parsed = parse_axml(manifest_bytes)
            manifest_meta = parsed.extract_metadata()
            inspection_source = "zip+axml"
        except Exception as exc:
            warnings.append(
                CompatibilityWarning(
                    level="warning",
                    code="AXML_PARSE_ERROR",
                    title="Binary manifest parsing issue",
                    detail=f"AXML parser encountered an error: {exc}",
                )
            )

    aapt2_meta = _run_aapt2_badging(apk_path)
    if aapt2_meta:
        inspection_source = f"{inspection_source}+aapt2"

    package_name = (aapt2_meta.get("package_name") or manifest_meta.get("package_name"))
    version_name = (aapt2_meta.get("version_name") or manifest_meta.get("version_name"))
    version_code = (aapt2_meta.get("version_code") or manifest_meta.get("version_code"))
    min_sdk = manifest_meta.get("min_sdk") if manifest_meta.get("min_sdk") is not None else aapt2_meta.get("min_sdk")
    target_sdk = (
        manifest_meta.get("target_sdk")
        if manifest_meta.get("target_sdk") is not None
        else aapt2_meta.get("target_sdk")
    )
    compile_sdk = (
        manifest_meta.get("compile_sdk")
        if manifest_meta.get("compile_sdk") is not None
        else aapt2_meta.get("compile_sdk")
    )
    app_class = manifest_meta.get("application_class")
    resolved_app_class = _resolve_class_name(
        str(package_name) if package_name else None,
        str(app_class) if app_class else None,
    )
    app_component_factory = manifest_meta.get("app_component_factory")
    multidex_enabled = manifest_meta.get("multidex_enabled")
    extract_native_libs = manifest_meta.get("extract_native_libs")
    is_split_apk = bool(manifest_meta.get("is_split_apk"))
    permissions = list(manifest_meta.get("permissions") or aapt2_meta.get("permissions") or [])

    # Generate honest compatibility warnings.
    if not has_manifest:
        warnings.append(
            CompatibilityWarning(
                level="error",
                code="MISSING_MANIFEST",
                title="Missing AndroidManifest.xml",
                detail="This archive does not contain AndroidManifest.xml and is not a valid Android APK.",
            )
        )
    if len(dex_files) == 0:
        warnings.append(
            CompatibilityWarning(
                level="error",
                code="NO_DEX_FILES",
                title="No DEX files found",
                detail="No classes*.dex files were found in the APK root directory.",
            )
        )
    bad_dex = [d.name for d in dex_files if not d.valid_header]
    if bad_dex:
        warnings.append(
            CompatibilityWarning(
                level="error",
                code="INVALID_DEX_HEADER",
                title="Invalid DEX header detected",
                detail=f"Unexpected magic header in: {', '.join(bad_dex)}",
            )
        )
    if is_already_shielded or resolved_app_class == RUNTIME_APPLICATION_CLASS:
        warnings.append(
            CompatibilityWarning(
                level="warning",
                code="ALREADY_SHIELDED",
                title="APK appears already wrapped",
                detail="Detected existing APK Shield runtime metadata or ShieldApplication. Double-wrapping is discouraged.",
            )
        )
    if is_split_apk:
        warnings.append(
            CompatibilityWarning(
                level="error",
                code="SPLIT_APK",
                title="Split APK detected",
                detail="Only standalone monolithic APKs are supported. Split APKs/App Bundle modules cannot be reliably wrapped.",
            )
        )
    if isinstance(min_sdk, int) and min_sdk < 21:
        warnings.append(
            CompatibilityWarning(
                level="warning",
                code="LOW_MIN_SDK",
                title=f"minSdk {min_sdk} includes Dalvik (pre-API 21)",
                detail="The runtime decryption component targets Android 5.0+ (API 21+ ART). Devices below API 21 will fail with UnsupportedOperationException.",
            )
        )
    if isinstance(target_sdk, int) and target_sdk >= 34:
        warnings.append(
            CompatibilityWarning(
                level="info",
                code="TARGET_SDK_34_PLUS",
                title=f"targetSdk {target_sdk} W^X dynamic code rules",
                detail="Android 14+ enforces read-only dynamic DEX files. Runtime prefers InMemoryDexClassLoader (API 27+) and sets read-only permissions on disk fallback.",
            )
        )
    if app_component_factory:
        warnings.append(
            CompatibilityWarning(
                level="warning",
                code="CUSTOM_APP_COMPONENT_FACTORY",
                title="Custom appComponentFactory detected",
                detail=(
                    f"Manifest declares android:appComponentFactory='{app_component_factory}'. "
                    "On Android 9+ (API 28+), component instantiation may run before standard Application delegation completes."
                ),
            )
        )
    if resolved_app_class and resolved_app_class != RUNTIME_APPLICATION_CLASS:
        warnings.append(
            CompatibilityWarning(
                level="info",
                code="CUSTOM_APPLICATION_CLASS",
                title="Custom Application class will be delegated",
                detail=f"Original Application '{resolved_app_class}' will be preserved in metadata and delegated from ShieldApplication.",
            )
        )
    if len(dex_files) > 1:
        warnings.append(
            CompatibilityWarning(
                level="info",
                code="MULTIDEX_APK",
                title=f"Multidex APK ({len(dex_files)} DEX files)",
                detail="All DEX files will be encrypted individually and loaded in their original numeric order.",
            )
        )
    if total_dex_size > 40 * 1024 * 1024:
        warnings.append(
            CompatibilityWarning(
                level="warning",
                code="LARGE_DEX_PAYLOAD",
                title="Large total DEX payload (> 40 MB)",
                detail="InMemoryDexClassLoader on API 27+ loads all decrypted DEX buffers into memory at startup, which may increase launch RAM on low-end devices.",
            )
        )
    if native_libs:
        warnings.append(
            CompatibilityWarning(
                level="info",
                code="NATIVE_LIBS_PRESENT",
                title=f"Native libraries detected ({', '.join(sorted(native_abis))})",
                detail="Native .so libraries will be preserved untouched and page-aligned with zipalign -p 4.",
            )
        )
    warnings.append(
        CompatibilityWarning(
            level="info",
            code="RUNTIME_REFLECTION_NOTE",
            title="ART ClassLoader compatibility notice",
            detail=(
                "Runtime class-loader integration uses BaseDexClassLoader.pathList/dexElements reflection "
                "(AndroidX MultiDex pattern). Test on your target Android OS versions before distributing."
            ),
        )
    )
    if signature_entries:
        warnings.append(
            CompatibilityWarning(
                level="warning",
                code="EXISTING_SIGNATURE_WILL_CHANGE",
                title="Re-signing required after modification",
                detail="Modifying an APK invalidates its original signature. To publish updates to an existing app, sign with the original keystore.",
            )
        )

    return ApkInspectionReport(
        filename=display_filename or apk_path.name,
        file_size=file_size,
        file_sha256=file_sha256,
        total_zip_entries=len(infos),
        has_manifest=has_manifest,
        has_resources_arsc=has_resources_arsc,
        package_name=str(package_name) if package_name else None,
        version_name=str(version_name) if version_name else None,
        version_code=str(version_code) if version_code else None,
        min_sdk=int(min_sdk) if isinstance(min_sdk, int) else None,
        target_sdk=int(target_sdk) if isinstance(target_sdk, int) else None,
        compile_sdk=int(compile_sdk) if isinstance(compile_sdk, int) else None,
        application_class=str(app_class) if app_class else None,
        resolved_application_class=resolved_app_class,
        app_component_factory=str(app_component_factory) if app_component_factory else None,
        multidex_enabled_flag=bool(multidex_enabled) if isinstance(multidex_enabled, bool) else None,
        extract_native_libs=bool(extract_native_libs) if isinstance(extract_native_libs, bool) else None,
        is_split_apk=is_split_apk,
        is_already_shielded=is_already_shielded,
        total_dex_files=len(dex_files),
        total_dex_size=total_dex_size,
        dex_files=dex_files,
        native_abis=sorted(native_abis),
        native_library_count=len(native_libs),
        native_libraries=sorted(native_libs),
        asset_count=asset_count,
        res_count=res_count,
        signature_entries=sorted(signature_entries),
        permissions=permissions,
        warnings=warnings,
        inspection_source=inspection_source,
    )
