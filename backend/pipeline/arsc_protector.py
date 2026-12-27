from __future__ import annotations

import json
import re
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from ..config import (
    DEFAULT_CHUNK_SIZE,
    SHIELD_ARSC_META_ASSET,
    SHIELD_ARSC_STRINGS_ASSET,
)
from ..crypto import PayloadRecord, XorEncryptionEngine
from .arsc import analyze_arsc, obfuscate_arsc_bytes
from .axml import parse_axml
from .inspector import DEX_NAME_RE

IDENT_RE = re.compile(r"[a-z][a-z0-9_]{2,63}")


@dataclass
class ArscProtectionBundle:
    rebuilt_arsc_path: Path
    path_mapping: dict[str, str]  # orig res/... -> obfuscated res/r/...
    string_payload_path: Path | None
    string_record: PayloadRecord | None
    string_key_path: Path | None  # Strictly server-side (0600)
    mapping_path: Path  # Reversible server-side mapping (0600)
    sanitized_meta_path: Path  # Embedded in assets/shield/arsc_meta.json (no raw keys)
    report_dict: dict[str, Any]


def _scan_manifest_strings(zf: zipfile.ZipFile) -> set[str]:
    """Collects strings referenced in AndroidManifest.xml so they are never flagged for string transformation."""
    result: set[str] = set()
    if "AndroidManifest.xml" not in zf.namelist():
        return result
    try:
        parsed = parse_axml(zf.read("AndroidManifest.xml"))
        for s in parsed.strings:
            if s:
                result.add(s)
    except Exception:
        pass
    return result


def _scan_dex_dynamic_resource_names(zf: zipfile.ZipFile) -> set[str]:
    """
    Conservative static guard: if a DEX file references `getIdentifier`, collect ASCII
    resource-like identifier tokens present in DEX files so dynamically looked-up names
    are preserved instead of renamed blindly.
    """
    guarded: set[str] = set()
    dex_names = [n for n in zf.namelist() if DEX_NAME_RE.match(n)]
    has_get_identifier = False
    dex_blobs: list[bytes] = []

    for dname in dex_names:
        # Cap scan size per DEX to 16 MB for memory safety.
        if zf.getinfo(dname).file_size > 16 * 1024 * 1024:
            continue
        blob = zf.read(dname)
        if b"getIdentifier" in blob:
            has_get_identifier = True
            dex_blobs.append(blob)

    if not has_get_identifier:
        return guarded

    # Extract ASCII identifier-like literals around plausible resource names (capped for speed).
    for blob in dex_blobs:
        for m in re.finditer(rb"[\x20-\x7e]{3,64}", blob):
            token = m.group(0).decode("ascii", errors="ignore")
            if IDENT_RE.fullmatch(token):
                guarded.add(token)
            if len(guarded) >= 15000:
                return guarded
    return guarded


def preview_apk_arsc(apk_path: Path) -> dict[str, Any]:
    """Analyzes resources.arsc inside an APK without modifying anything."""
    with zipfile.ZipFile(apk_path, "r") as zf:
        if "resources.arsc" not in zf.namelist():
            return {
                "has_resources_arsc": False,
                "message": "This APK does not contain resources.arsc.",
            }
        arsc_bytes = zf.read("resources.arsc")
        mf_strings = _scan_manifest_strings(zf)
        dyn_names = _scan_dex_dynamic_resource_names(zf)

    analysis = analyze_arsc(
        arsc_bytes,
        dynamic_lookup_names=dyn_names,
        manifest_strings=mf_strings,
    )
    analysis["has_resources_arsc"] = True
    analysis["dynamic_lookup_guard_active"] = len(dyn_names) > 0
    analysis["dynamic_lookup_guard_tokens"] = len(dyn_names)
    return analysis


def protect_arsc(
    input_apk_path: Path,
    work_dir: Path,
    server_keys_dir: Path,
    *,
    name_obfuscation: bool,
    string_obfuscation: bool,
    metadata_obfuscation: bool,
    key_length: int = 32,
    log: Callable[[str, str], None] | None = None,
) -> ArscProtectionBundle:
    """
    Applies safe, Android-valid RESOURCES.ARSC protections:
      - Mode A: Resource entry name obfuscation (keyStrings pool; IDs preserved)
      - Mode B: Eligible string value analysis + encrypted reversible companion payload
                (live resources.arsc values stay readable so getString()/XML inflation never break)
      - Mode C: Resource file path obfuscation (res/... -> res/r/... in both ARSC and ZIP)
    """
    work_dir.mkdir(parents=True, exist_ok=True)
    server_keys_dir.mkdir(parents=True, exist_ok=True)
    try:
        server_keys_dir.chmod(0o700)
    except OSError:
        pass

    with zipfile.ZipFile(input_apk_path, "r") as zf:
        if "resources.arsc" not in zf.namelist():
            raise ValueError("APK does not contain resources.arsc.")
        orig_arsc_bytes = zf.read("resources.arsc")
        existing_entries = set(zf.namelist())
        mf_strings = _scan_manifest_strings(zf)
        dyn_names = _scan_dex_dynamic_resource_names(zf)

    before_analysis = analyze_arsc(
        orig_arsc_bytes,
        dynamic_lookup_names=dyn_names,
        manifest_strings=mf_strings,
    )
    if dyn_names and log:
        log(
            "INFO",
            f"Detected getIdentifier reference in DEX; guarding {len(dyn_names)} identifier token(s) from renaming.",
        )

    result = obfuscate_arsc_bytes(
        orig_arsc_bytes,
        obfuscate_names=name_obfuscation,
        obfuscate_metadata_paths=metadata_obfuscation,
        existing_zip_entries=existing_entries,
        dynamic_lookup_names=dyn_names,
        manifest_strings=mf_strings,
    )

    rebuilt_arsc_bytes = result["rebuilt_bytes"]
    rebuilt_arsc_path = work_dir / "resources.arsc"
    rebuilt_arsc_path.write_bytes(rebuilt_arsc_bytes)

    after_analysis = analyze_arsc(
        rebuilt_arsc_bytes,
        dynamic_lookup_names=dyn_names,
        manifest_strings=mf_strings,
    )

    # Merge protected counts into before/after type comparison table.
    protected_by_type = result["protected_res_ids_by_type"]
    comparison_types: list[dict[str, Any]] = []
    for t in before_analysis["types"]:
        tname = t["type_name"]
        prot_cnt = int(protected_by_type.get(tname, 0))
        comparison_types.append(
            {
                "type_name": tname,
                "total_entries": t["total_entries"],
                "eligible_entries": t["eligible_entries"],
                "protected_entries": prot_cnt,
                "skipped_entries": t["total_entries"] - prot_cnt if name_obfuscation else t["skipped_entries"],
            }
        )

    # Mode B: Encrypt eligible strings into a reversible companion payload (server-side key).
    string_payload_path: Path | None = None
    string_record: PayloadRecord | None = None
    string_key_path: Path | None = None
    strings_transformed = 0
    string_key_id: str | None = None

    if string_obfuscation:
        eligible_strings = result["eligible_strings"]
        strings_json_path = work_dir / "arsc_strings_plain.json"
        strings_json_path.write_text(
            json.dumps({"schemaVersion": 1, "strings": eligible_strings}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        engine = XorEncryptionEngine(default_chunk_size=DEFAULT_CHUNK_SIZE)
        gen_key = engine.generate_build_key(key_length=key_length, prefix="arsc-str")
        string_key_id = gen_key.key_id
        string_key_path = server_keys_dir / "arsc_strings.key"
        string_key_path.write_bytes(gen_key.key_bytes)
        string_key_path.chmod(0o600)

        string_payload_path = work_dir / "arsc_strings.xor"
        string_record = engine.encrypt_file(
            strings_json_path,
            string_payload_path,
            gen_key.key_bytes,
            key_id=gen_key.key_id,
            original_filename="resources.arsc#strings",
            protected_filename=SHIELD_ARSC_STRINGS_ASSET,
            payload_type="binary",
            order_index=0,
            restoration_method="pre_install_rebuild",
            source_meta={"string_count": len(eligible_strings)},
            chunk_size=DEFAULT_CHUNK_SIZE,
        )
        strings_json_path.unlink(missing_ok=True)
        strings_transformed = len(eligible_strings)
        if log:
            log(
                "INFO",
                f"Protected {strings_transformed} eligible string value(s) into companion payload "
                f"{SHIELD_ARSC_STRINGS_ASSET} (key_id={string_key_id}). Live ARSC strings remain readable "
                "for Android getString()/XML compatibility.",
            )

    if log:
        log(
            "INFO",
            f"RESOURCES.ARSC processed: names obfuscated={len(result['name_mapping'])}, "
            f"resource paths renamed={len(result['path_mapping'])}, "
            f"size {before_analysis['arsc_size']:,} -> {after_analysis['arsc_size']:,} bytes.",
        )

    # Save reversible mapping strictly server-side (0600).
    mapping_payload = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "original_arsc_sha256": before_analysis["arsc_sha256"],
        "rebuilt_arsc_sha256": after_analysis["arsc_sha256"],
        "name_mapping": result["name_mapping"],
        "path_records": result["path_records"],
        "string_key_id": string_key_id,
    }
    mapping_path = server_keys_dir / "arsc_mapping.json"
    mapping_path.write_text(json.dumps(mapping_payload, indent=2), encoding="utf-8")
    try:
        mapping_path.chmod(0o600)
    except OSError:
        pass

    # Build sanitized summary for UI + APK assets/shield/arsc_meta.json (zero raw keys).
    before_after_samples = [
        {
            "kind": "entry_name",
            "types": m["types"],
            "resource_ids": m["resource_ids"][:2],
            "before": m["original_name"],
            "after": m["obfuscated_name"],
        }
        for m in result["name_mapping"][:25]
    ]
    for pr in result["path_records"][:15]:
        before_after_samples.append(
            {
                "kind": "file_path",
                "types": ["res_file"],
                "resource_ids": [],
                "before": pr["original_path"],
                "after": pr["obfuscated_path"],
            }
        )

    modes_active: list[str] = []
    if name_obfuscation:
        modes_active.append("name_obfuscation")
    if string_obfuscation:
        modes_active.append("string_obfuscation")
    if metadata_obfuscation:
        modes_active.append("metadata_obfuscation")

    report_dict: dict[str, Any] = {
        "enabled": True,
        "modes_active": modes_active,
        "package_count": before_analysis["package_count"],
        "config_count": before_analysis["config_count"],
        "locale_count": before_analysis["locale_count"],
        "locales": before_analysis["locales"],
        "original_arsc_size": before_analysis["arsc_size"],
        "rebuilt_arsc_size": after_analysis["arsc_size"],
        "original_arsc_sha256": before_analysis["arsc_sha256"],
        "rebuilt_arsc_sha256": after_analysis["arsc_sha256"],
        "total_resource_types": before_analysis["total_resource_types"],
        "total_entries_discovered": before_analysis["total_entries"],
        "total_eligible_entries": before_analysis["total_eligible"],
        "total_names_obfuscated": len(result["name_mapping"]),
        "total_paths_obfuscated": len(result["path_mapping"]),
        "total_strings_analyzed": before_analysis["string_analysis"]["total_strings"],
        "total_strings_eligible": before_analysis["string_analysis"]["eligible_strings"],
        "total_strings_transformed": strings_transformed,
        "string_key_id": string_key_id,
        "string_compatibility_note": (
            "In-place ciphertext is NOT injected into live resources.arsc string values without "
            "bytecode getString() rewriting, so Android UI text and format strings remain valid. "
            "Eligible strings are stored in an encrypted reversible companion payload."
            if string_obfuscation
            else None
        ),
        "string_skip_reasons": before_analysis["string_analysis"]["skip_reasons"],
        "entries_preserved_count": len(result["skipped_entries_detail"]),
        "skip_reasons": before_analysis["skip_reasons"],
        "failed_transformations": len(result["failed_transforms"]),
        "types_comparison": comparison_types,
        "before_after_samples": before_after_samples,
        "dynamic_lookup_guard_active": len(dyn_names) > 0,
        "reference_validation_status": "pending",
        "apk_rebuild_status": "pending",
        "apk_signature_status": "pending",
        "installation_test_status": "not_performed",
    }

    sanitized_meta_path = work_dir / "arsc_meta.json"
    sanitized_export = {
        "schemaVersion": 1,
        "enabled": True,
        "modesActive": modes_active,
        "originalArscSha256": before_analysis["arsc_sha256"],
        "rebuiltArscSha256": after_analysis["arsc_sha256"],
        "namesObfuscated": len(result["name_mapping"]),
        "pathsObfuscated": len(result["path_mapping"]),
        "stringsProtectedCompanion": strings_transformed,
        "stringKeyId": string_key_id,
        "notice": "resources.arsc remains valid and Android-installable. No raw encryption keys are stored here.",
    }
    sanitized_meta_path.write_text(json.dumps(sanitized_export, indent=2), encoding="utf-8")

    return ArscProtectionBundle(
        rebuilt_arsc_path=rebuilt_arsc_path,
        path_mapping=result["path_mapping"],
        string_payload_path=string_payload_path,
        string_record=string_record,
        string_key_path=string_key_path,
        mapping_path=mapping_path,
        sanitized_meta_path=sanitized_meta_path,
        report_dict=report_dict,
    )
