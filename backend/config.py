from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("APK_SHIELD_DATA_DIR", BASE_DIR / "data")).resolve()
JOBS_DIR = DATA_DIR / "jobs"
FRONTEND_DIR = BASE_DIR / "frontend"
RUNTIME_DEX_PATH = BASE_DIR / "android-runtime" / "dist" / "classes.dex"

# Safety & resource limits
MAX_UPLOAD_SIZE_BYTES = int(os.environ.get("APK_SHIELD_MAX_UPLOAD_MB", "250")) * 1024 * 1024
MAX_UNCOMPRESSED_SIZE_BYTES = int(os.environ.get("APK_SHIELD_MAX_UNZIP_MB", "1024")) * 1024 * 1024
MAX_ZIP_ENTRIES = int(os.environ.get("APK_SHIELD_MAX_ZIP_ENTRIES", "50000"))
MAX_COMPRESSION_RATIO = float(os.environ.get("APK_SHIELD_MAX_ZIP_RATIO", "100.0"))
JOB_RETENTION_MINUTES = int(os.environ.get("APK_SHIELD_RETENTION_MINUTES", "60"))
CLEANUP_INTERVAL_SECONDS = int(os.environ.get("APK_SHIELD_CLEANUP_INTERVAL", "300"))
DEFAULT_CHUNK_SIZE = 65536
WORKER_THREADS = int(os.environ.get("APK_SHIELD_WORKERS", "2"))

RUNTIME_APPLICATION_CLASS = "com.apkshield.runtime.ShieldApplication"
SHIELD_ASSET_DIR = "assets/shield"
SHIELD_PAYLOAD_DIR = "assets/shield/payloads"
SHIELD_MANIFEST_ASSET = "assets/shield/manifest.json"
SHIELD_MANIFEST_PAYLOAD_DIR = "assets/shield/manifest_payload"
SHIELD_MANIFEST_PAYLOAD_ASSET = "assets/shield/manifest_payload/AndroidManifest.axml.gcm"
SHIELD_PROTECTION_META_ASSET = "assets/shield/protection_meta.json"
SHIELD_ARSC_STRINGS_ASSET = "assets/shield/arsc_strings.gcm"
SHIELD_ARSC_META_ASSET = "assets/shield/arsc_meta.json"
SHIELD_ASSETS_MAP_ASSET = "assets/shield/assets_map.json"
SHIELD_ASSETS_KEY_SHARE_A_ASSET = "assets/shield/assets_k_a.dat"
SHIELD_ASSETS_KEY_SHARE_B_ASSET = "assets/shield/assets_k_b.dat"
SHIELD_ASSETS_META_ASSET = "assets/shield/assets_meta.json"
SHIELD_KEY_SHARE_A_ASSET = "assets/shield/k_a.dat"
SHIELD_KEY_SHARE_B_ASSET = "assets/shield/k_b.dat"
KEY_SHARE_A_RELATIVE = "shield/k_a.dat"
KEY_SHARE_B_RELATIVE = "shield/k_b.dat"
SHIELD_ASSETS_KEY_SHARE_A_RELATIVE = "shield/assets_k_a.dat"
SHIELD_ASSETS_KEY_SHARE_B_RELATIVE = "shield/assets_k_b.dat"


@dataclass(frozen=True)
class AndroidToolchain:
    android_home: str | None
    build_tools_dir: str | None
    aapt2: str | None
    aapt: str | None
    zipalign: str | None
    apksigner: str | None
    d8: str | None
    dexdump: str | None
    keytool: str | None
    jarsigner: str | None
    javac: str | None
    android_jar: str | None

    def as_dict(self) -> dict[str, object]:
        return {
            "android_home": self.android_home,
            "build_tools_dir": self.build_tools_dir,
            "tools": {
                "aapt2": self.aapt2 is not None,
                "aapt": self.aapt is not None,
                "zipalign": self.zipalign is not None,
                "apksigner": self.apksigner is not None,
                "d8": self.d8 is not None,
                "dexdump": self.dexdump is not None,
                "keytool": self.keytool is not None,
                "jarsigner": self.jarsigner is not None,
                "javac": self.javac is not None,
                "android_jar": self.android_jar is not None,
            },
            "runtime_stub_ready": RUNTIME_DEX_PATH.is_file(),
            "runtime_stub_size": RUNTIME_DEX_PATH.stat().st_size if RUNTIME_DEX_PATH.is_file() else 0,
        }


def _pick_latest_dir(parent: Path) -> Path | None:
    if not parent.is_dir():
        return None
    dirs = [p for p in parent.iterdir() if p.is_dir()]
    if not dirs:
        return None

    def sort_key(path: Path) -> tuple[int, ...]:
        parts = []
        for token in path.name.replace("android-", "").split("."):
            if token.isdigit():
                parts.append(int(token))
        return tuple(parts) if parts else (0,)

    return max(dirs, key=sort_key)


def _find_tool(name: str, extra_dirs: list[Path]) -> str | None:
    for d in extra_dirs:
        candidate = d / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which(name)


def discover_toolchain() -> AndroidToolchain:
    android_home_str = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if not android_home_str and Path("/opt/android-sdk").is_dir():
        android_home_str = "/opt/android-sdk"

    extra_dirs: list[Path] = []
    build_tools_dir: Path | None = None
    android_jar: str | None = None

    if android_home_str:
        sdk = Path(android_home_str)
        build_tools_dir = _pick_latest_dir(sdk / "build-tools")
        if build_tools_dir:
            extra_dirs.append(build_tools_dir)
        cmdline_bin = sdk / "cmdline-tools" / "latest" / "bin"
        if cmdline_bin.is_dir():
            extra_dirs.append(cmdline_bin)
        platform_dir = _pick_latest_dir(sdk / "platforms")
        if platform_dir and (platform_dir / "android.jar").is_file():
            android_jar = str(platform_dir / "android.jar")

    return AndroidToolchain(
        android_home=android_home_str,
        build_tools_dir=str(build_tools_dir) if build_tools_dir else None,
        aapt2=_find_tool("aapt2", extra_dirs),
        aapt=_find_tool("aapt", extra_dirs),
        zipalign=_find_tool("zipalign", extra_dirs),
        apksigner=_find_tool("apksigner", extra_dirs),
        d8=_find_tool("d8", extra_dirs),
        dexdump=_find_tool("dexdump", extra_dirs),
        keytool=_find_tool("keytool", extra_dirs),
        jarsigner=_find_tool("jarsigner", extra_dirs),
        javac=_find_tool("javac", extra_dirs),
        android_jar=android_jar,
    )


def ensure_dirs() -> None:
    JOBS_DIR.mkdir(parents=True, exist_ok=True)
