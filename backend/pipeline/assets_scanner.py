from __future__ import annotations

import posixpath
import re
import secrets
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .inspector import DEX_NAME_RE

# NP-Manager-inspired unreadable Unicode directory segments (Arabic combining/annotation symbols).
UNICODE_DIR_ALPHABET = ["ۦ", "ۖ", "۫", "ۧ", "ۘ", "ۙ", "ۚ", "ۛ", "ۜ", "۟", "۠", "ۡ", "ۢ", "ۣ", "ۤ"]
ASCII_DIR_ALPHABET = "0123456789abcdef"

SQLITE_MAGIC = b"SQLite format 3\x00"

EXTENSION_TYPES: dict[str, str] = {
    ".html": "html",
    ".htm": "html",
    ".css": "css",
    ".js": "javascript",
    ".mjs": "javascript",
    ".json": "json",
    ".xml": "xml",
    ".txt": "text",
    ".cfg": "config",
    ".conf": "config",
    ".ini": "config",
    ".properties": "config",
    ".yaml": "config",
    ".yml": "config",
    ".png": "image",
    ".jpg": "image",
    ".jpeg": "image",
    ".webp": "image",
    ".gif": "image",
    ".svg": "image",
    ".ico": "image",
    ".ttf": "font",
    ".otf": "font",
    ".woff": "font",
    ".woff2": "font",
    ".db": "sqlite_db",
    ".sqlite": "sqlite_db",
    ".sqlite3": "sqlite_db",
    ".mp3": "media",
    ".ogg": "media",
    ".wav": "media",
    ".mp4": "media",
    ".zip": "archive",
    ".bin": "binary",
}

HTML_REF_RE = re.compile(r"""(?:src|href|data)\s*=\s*["']([^"'#?]+)""", re.IGNORECASE)
CSS_URL_RE = re.compile(r"""url\(\s*["']?([^"')#?]+)""", re.IGNORECASE)
JS_FETCH_RE = re.compile(r"""(?:fetch|open)\s*\(\s*["']([^"'#?]+)""", re.IGNORECASE)
ANDROID_ASSET_URL_RE = re.compile(r"""file:///android_asset/([^"'#?\s)]+)""", re.IGNORECASE)

NATIVE_ASSET_APIS = (
    b"AAssetManager_open",
    b"AAssetManager_openDir",
    b"AAsset_read",
    b"AAsset_getBuffer",
    b"AAsset_openFileDescriptor",
)

JAVA_ASSET_APIS = (
    b"getAssets",
    b"AssetManager",
    b"loadUrl",
    b"loadDataWithBaseURL",
    b"createFromAsset",
    b"openDatabase",
    b"FileInputStream",
)


@dataclass
class AssetFileInfo:
    zip_path: str  # Full ZIP entry e.g. assets/config.json
    rel_path: str  # Relative to assets/ e.g. config.json
    file_type: str
    extension: str
    size: int
    compressed_size: int
    compress_type: int
    is_sqlite: bool = False
    references: list[dict[str, str]] = field(default_factory=list)


@dataclass
class AssetScanReport:
    assets: list[AssetFileInfo]
    empty_dirs: list[str]
    by_type: dict[str, int]
    total_files: int
    total_size: int
    detected_references: list[dict[str, str]]
    native_asset_apis_found: list[str]
    java_asset_apis_found: list[str]
    native_referenced_paths: set[str]
    dex_referenced_paths: set[str]
    dynamic_dir_prefixes: set[str]
    web_internal_refs: dict[str, list[dict[str, str]]]


def _detect_file_type(rel_path: str, header: bytes) -> tuple[str, bool]:
    if header.startswith(SQLITE_MAGIC):
        return "sqlite_db", True
    ext = Path(rel_path).suffix.lower()
    ftype = EXTENSION_TYPES.get(ext, "binary")
    if ftype == "binary" and header:
        stripped = header.lstrip(b"\xef\xbb\xbf \t\r\n")
        if stripped.startswith(b"<!DOCTYPE html") or stripped.startswith(b"<html"):
            return "html", False
        if stripped.startswith(b"<?xml") or stripped.startswith(b"<"):
            return "xml", False
    return ftype, (ftype == "sqlite_db")


def _resolve_relative_asset(current_rel: str, ref: str) -> str | None:
    ref = ref.strip()
    if not ref or ref.startswith(("http://", "https://", "data:", "javascript:", "mailto:", "tel:")):
        return None
    if ref.lower().startswith("file:///android_asset/"):
        norm = posixpath.normpath(ref[len("file:///android_asset/") :].lstrip("/"))
        return None if norm.startswith("..") else norm
    if ref.startswith("/"):
        return None
    base_dir = posixpath.dirname(current_rel)
    joined = posixpath.normpath(posixpath.join(base_dir, ref)) if base_dir else posixpath.normpath(ref)
    if joined.startswith(".."):
        return None
    return joined


def scan_apk_assets(apk_path: Path) -> AssetScanReport:
    """Recursively scans assets/, detects file types & empty dirs, and inspects DEX/web/native references."""
    assets: list[AssetFileInfo] = []
    empty_dirs: list[str] = []
    by_type: dict[str, int] = {}
    asset_rel_set: set[str] = set()
    asset_dirs: set[str] = set()
    total_size = 0

    with zipfile.ZipFile(apk_path, "r") as zf:
        infos = zf.infolist()
        for info in infos:
            name = info.filename
            if not name.startswith("assets/"):
                continue
            # Never touch our own shield runtime/metadata directory.
            if name.startswith("assets/shield/"):
                continue
            if name.endswith("/"):
                if name != "assets/":
                    empty_dirs.append(name)
                continue

            rel = name[len("assets/") :]
            if not rel:
                continue
            parent = posixpath.dirname(rel)
            while parent and parent != ".":
                asset_dirs.add(parent)
                parent = posixpath.dirname(parent)

            with zf.open(info, "r") as src:
                header = src.read(64)
            ftype, is_sqlite = _detect_file_type(rel, header)
            ext = Path(rel).suffix.lower()
            by_type[ftype] = by_type.get(ftype, 0) + 1
            total_size += info.file_size
            asset_rel_set.add(rel)
            assets.append(
                AssetFileInfo(
                    zip_path=name,
                    rel_path=rel,
                    file_type=ftype,
                    extension=ext,
                    size=info.file_size,
                    compressed_size=info.compress_size,
                    compress_type=info.compress_type,
                    is_sqlite=is_sqlite,
                )
            )

        # Scan HTML / CSS / JS internal references.
        web_internal_refs: dict[str, list[dict[str, str]]] = {}
        detected_references: list[dict[str, str]] = []

        for af in assets:
            if af.file_type not in ("html", "css", "javascript") or af.size > 4 * 1024 * 1024:
                continue
            text = zf.read(af.zip_path).decode("utf-8", errors="ignore")
            patterns: list[tuple[str, re.Pattern[str]]] = []
            if af.file_type == "html":
                patterns.append(("html_ref", HTML_REF_RE))
                patterns.append(("css_url", CSS_URL_RE))
                patterns.append(("webview_asset_url", ANDROID_ASSET_URL_RE))
            elif af.file_type == "css":
                patterns.append(("css_url", CSS_URL_RE))
            else:
                patterns.append(("js_fetch", JS_FETCH_RE))
                patterns.append(("webview_asset_url", ANDROID_ASSET_URL_RE))

            refs_for_file: list[dict[str, str]] = []
            for kind, pat in patterns:
                for m in pat.finditer(text):
                    raw_ref = m.group(1)
                    resolved = _resolve_relative_asset(af.rel_path, raw_ref)
                    if resolved and resolved in asset_rel_set:
                        rec = {
                            "source": af.rel_path,
                            "source_kind": kind,
                            "raw_ref": raw_ref,
                            "target": resolved,
                            "migration_status": "web_reference_detected",
                        }
                        refs_for_file.append(rec)
                        detected_references.append(rec)
            if refs_for_file:
                web_internal_refs[af.rel_path] = refs_for_file

        # Scan DEX files for asset API usage and literal asset path references (no execution).
        dex_referenced_paths: set[str] = set()
        dynamic_dir_prefixes: set[str] = set()
        java_apis_found: set[str] = set()

        for dinfo in infos:
            if not DEX_NAME_RE.match(dinfo.filename) or dinfo.file_size > 16 * 1024 * 1024:
                continue
            blob = zf.read(dinfo.filename)
            for api in JAVA_ASSET_APIS:
                if api in blob:
                    java_apis_found.add(api.decode("ascii"))
            # Check exact asset path literals and WebView asset URLs.
            for m in ANDROID_ASSET_URL_RE.finditer(blob.decode("latin-1", errors="ignore")):
                target = _resolve_relative_asset("", m.group(0))
                if target and target in asset_rel_set:
                    dex_referenced_paths.add(target)
                    detected_references.append(
                        {
                            "source": dinfo.filename,
                            "source_kind": "dex_webview_url",
                            "raw_ref": m.group(0),
                            "target": target,
                            "migration_status": "requires_code_integration",
                        }
                    )
            for rel in asset_rel_set:
                needle = rel.encode("utf-8")
                if len(rel) >= 4 and needle in blob:
                    dex_referenced_paths.add(rel)
                    detected_references.append(
                        {
                            "source": dinfo.filename,
                            "source_kind": "dex_literal_path",
                            "raw_ref": rel,
                            "target": rel,
                            "migration_status": "requires_code_integration",
                        }
                    )
            # Detect directory prefix literals (possible dynamic concatenation like `"data/" + name`).
            if b"StringBuilder" in blob or b"AssetManager" in blob:
                for d in asset_dirs:
                    prefix_b = (d + "/").encode("utf-8")
                    if len(d) >= 3 and prefix_b in blob:
                        dynamic_dir_prefixes.add(d)

        # Scan native libraries (.so) for AAssetManager APIs and literal asset paths.
        native_apis_found: set[str] = set()
        native_referenced_paths: set[str] = set()

        for ninfo in infos:
            if not (ninfo.filename.startswith("lib/") and ninfo.filename.endswith(".so")):
                continue
            if ninfo.file_size > 24 * 1024 * 1024:
                continue
            blob = zf.read(ninfo.filename)
            has_api = False
            for api in NATIVE_ASSET_APIS:
                if api in blob:
                    native_apis_found.add(api.decode("ascii"))
                    has_api = True
            if has_api:
                for rel in asset_rel_set:
                    if len(rel) >= 4 and rel.encode("utf-8") in blob:
                        native_referenced_paths.add(rel)
                        detected_references.append(
                            {
                                "source": ninfo.filename,
                                "source_kind": "native_jni_asset",
                                "raw_ref": rel,
                                "target": rel,
                                "migration_status": "unsupported_native_access",
                            }
                        )

    return AssetScanReport(
        assets=assets,
        empty_dirs=sorted(empty_dirs),
        by_type=dict(sorted(by_type.items())),
        total_files=len(assets),
        total_size=total_size,
        detected_references=detected_references,
        native_asset_apis_found=sorted(native_apis_found),
        java_asset_apis_found=sorted(java_apis_found),
        native_referenced_paths=native_referenced_paths,
        dex_referenced_paths=dex_referenced_paths,
        dynamic_dir_prefixes=dynamic_dir_prefixes,
        web_internal_refs=web_internal_refs,
    )


def generate_protected_path(
    rel_path: str,
    used_paths: set[str],
    *,
    unreadable_dirs: bool = True,
    randomize_names: bool = True,
    unicode_dirs: bool = False,
    depth: int = 3,
) -> str:
    """
    Generates a collision-free protected asset path relative to `assets/`.
    Supports both safe ASCII compatibility mode and NP-Manager-style Unicode directory mode.
    """
    def _rand_dir() -> str:
        if unicode_dirs:
            return "".join(secrets.choice(UNICODE_DIR_ALPHABET) for _ in range(3))
        return "".join(secrets.choice(ASCII_DIR_ALPHABET) for _ in range(3))

    def _rand_filename() -> str:
        return f"{secrets.token_hex(4)}.bin"

    orig_dir = posixpath.dirname(rel_path)
    orig_name = posixpath.basename(rel_path)

    for _ in range(200):
        if unreadable_dirs:
            dir_part = "/".join(_rand_dir() for _ in range(max(1, min(depth, 4))))
        else:
            dir_part = orig_dir

        name_part = _rand_filename() if randomize_names else orig_name
        cand = f"{dir_part}/{name_part}" if dir_part else name_part
        # Ensure we never collide with our own shield metadata folder.
        if cand.startswith("shield/"):
            continue
        if cand not in used_paths:
            used_paths.add(cand)
            return cand

    # Guaranteed unique fallback
    fallback = f"a/{secrets.token_hex(8)}.bin"
    used_paths.add(fallback)
    return fallback
