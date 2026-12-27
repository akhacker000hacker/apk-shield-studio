from __future__ import annotations

import secrets
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from ..config import discover_toolchain
from ..security import shred_and_remove_file


@dataclass
class SigningResult:
    signed_apk_path: Path
    signing_mode: str
    keystore_note: str


def generate_test_keystore(
    work_dir: Path,
    log: Callable[[str, str], None] | None = None,
) -> tuple[Path, str, str, str]:
    """Generates a fresh PKCS12 keystore strictly for testing/development builds."""
    toolchain = discover_toolchain()
    if not toolchain.keytool:
        raise RuntimeError("keytool is not available on this server.")

    work_dir.mkdir(parents=True, exist_ok=True)
    ks_path = work_dir / "test_signing.p12"
    alias = "apkshield_test"
    # Hex-only password avoids CLI option parsing issues when a random token starts with '-'.
    password = secrets.token_hex(18)

    cmd = [
        toolchain.keytool,
        "-genkeypair",
        "-keystore",
        str(ks_path),
        "-storetype",
        "PKCS12",
        "-storepass",
        password,
        "-alias",
        alias,
        "-keypass",
        password,
        "-keyalg",
        "RSA",
        "-keysize",
        "2048",
        "-validity",
        "10000",
        "-dname",
        "CN=APK Shield Test Key,OU=Development,O=APK Shield Studio,C=US",
        "-noprompt",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0 or not ks_path.is_file():
        raise RuntimeError(f"Failed to generate test keystore: {proc.stderr.strip() or proc.stdout.strip()}")

    ks_path.chmod(0o600)
    if log:
        log("WARN", "Generated ephemeral TEST keystore (RSA 2048, PKCS12). Do not use for production updates.")
    return ks_path, alias, password, password


def sign_apk(
    aligned_apk_path: Path,
    output_apk_path: Path,
    work_dir: Path,
    min_sdk: int,
    signing_mode: str,
    custom_keystore_path: Path | None = None,
    keystore_alias: str | None = None,
    keystore_password: str | None = None,
    key_password: str | None = None,
    log: Callable[[str, str], None] | None = None,
) -> SigningResult:
    """Signs an aligned APK with apksigner using modern APK Signature Schemes (v1/v2/v3)."""
    toolchain = discover_toolchain()
    if not toolchain.apksigner:
        raise RuntimeError("apksigner is not available on this server.")

    generated_ks: Path | None = None
    try:
        if signing_mode == "custom_keystore":
            if not custom_keystore_path or not custom_keystore_path.is_file():
                raise ValueError("Custom keystore file is required for custom_keystore signing mode.")
            if not keystore_alias or not keystore_password:
                raise ValueError("Keystore alias and password are required for custom keystore signing.")
            ks_path = custom_keystore_path
            alias = keystore_alias
            store_pass = keystore_password
            k_pass = key_password or keystore_password
            note = "Signed with user-provided keystore."
            if log:
                log("INFO", f"Signing APK with user-provided keystore (alias='{alias}').")
        else:
            ks_path, alias, store_pass, k_pass = generate_test_keystore(work_dir, log=log)
            generated_ks = ks_path
            note = "Signed with newly generated test keystore (not valid for updating existing store apps)."

        effective_min_sdk = max(min_sdk, 21)
        # Enable v1 for pre-Android 7.0 compatibility, v2 for Android 7.0+, v3 for Android 9+.
        v1_enabled = "true" if effective_min_sdk < 24 else "false"
        cmd = [
            toolchain.apksigner,
            "sign",
            "--ks",
            str(ks_path),
            "--ks-key-alias",
            alias,
            "--ks-pass",
            f"pass:{store_pass}",
            "--key-pass",
            f"pass:{k_pass}",
            "--min-sdk-version",
            str(effective_min_sdk),
            "--v1-signing-enabled",
            v1_enabled,
            "--v2-signing-enabled",
            "true",
            "--v3-signing-enabled",
            "true",
            "--out",
            str(output_apk_path),
            str(aligned_apk_path),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
        if proc.returncode != 0 or not output_apk_path.is_file():
            stderr = (proc.stderr or proc.stdout or "").strip()
            # Ensure password never leaks into error messages or logs.
            stderr = stderr.replace(store_pass, "***").replace(k_pass, "***")
            raise RuntimeError(f"apksigner failed: {stderr}")

        if log:
            schemes = "v1+v2+v3" if v1_enabled == "true" else "v2+v3"
            log(
                "INFO",
                f"Signed APK successfully using schemes {schemes} (minSdk={effective_min_sdk}).",
            )
        return SigningResult(
            signed_apk_path=output_apk_path,
            signing_mode=signing_mode,
            keystore_note=note,
        )
    finally:
        # Shred ephemeral or uploaded keystore files promptly after signing completes.
        if generated_ks is not None:
            shred_and_remove_file(generated_ks)
        if custom_keystore_path is not None:
            shred_and_remove_file(custom_keystore_path)
