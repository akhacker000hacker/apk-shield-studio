from __future__ import annotations

import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from ..config import RUNTIME_APPLICATION_CLASS, RUNTIME_DEX_PATH
from ..crypto.aes_gcm_cipher import is_valid_dex_magic
from .axml import parse_axml


@dataclass
class RuntimeArtifacts:
    stub_dex_path: Path
    patched_manifest_path: Path
    original_application_class: str | None


def prepare_runtime_component(
    input_apk_path: Path,
    work_dir: Path,
    log: Callable[[str, str], None] | None = None,
) -> RuntimeArtifacts:
    """
    Validates the compiled Android runtime DEX stub and surgically patches the APK's
    binary AndroidManifest.xml so ShieldApplication wraps the original Application class.
    """
    if not RUNTIME_DEX_PATH.is_file():
        raise FileNotFoundError(
            f"Compiled Android runtime stub not found at {RUNTIME_DEX_PATH}. "
            "Run android-runtime/build_runtime.sh first."
        )

    stub_bytes = RUNTIME_DEX_PATH.read_bytes()
    if not is_valid_dex_magic(stub_bytes[:8]):
        raise RuntimeError("Runtime stub classes.dex does not have a valid DEX magic header.")

    work_dir.mkdir(parents=True, exist_ok=True)
    stub_copy = work_dir / "runtime_classes.dex"
    stub_copy.write_bytes(stub_bytes)
    if log:
        log("INFO", f"Prepared runtime stub classes.dex ({len(stub_bytes):,} bytes).")

    with zipfile.ZipFile(input_apk_path, "r") as zf:
        if "AndroidManifest.xml" not in zf.namelist():
            raise ValueError("Input APK is missing AndroidManifest.xml.")
        raw_manifest = zf.read("AndroidManifest.xml")

    parsed = parse_axml(raw_manifest)
    original_app = parsed.set_application_class(RUNTIME_APPLICATION_CLASS)
    patched_bytes = parsed.to_bytes()

    # Round-trip self-check immediately after patching.
    re_parsed = parse_axml(patched_bytes)
    re_meta = re_parsed.extract_metadata()
    if re_meta.get("application_class") != RUNTIME_APPLICATION_CLASS:
        raise RuntimeError("Manifest patch verification failed: ShieldApplication not persisted.")

    patched_manifest_path = work_dir / "AndroidManifest.xml"
    patched_manifest_path.write_bytes(patched_bytes)

    if log:
        if original_app:
            log(
                "INFO",
                f"Patched AndroidManifest.xml: {original_app} -> {RUNTIME_APPLICATION_CLASS} (delegation preserved).",
            )
        else:
            log(
                "INFO",
                f"Patched AndroidManifest.xml: inserted android:name={RUNTIME_APPLICATION_CLASS}.",
            )

    return RuntimeArtifacts(
        stub_dex_path=stub_copy,
        patched_manifest_path=patched_manifest_path,
        original_application_class=original_app,
    )
