from __future__ import annotations

import hashlib
import os
import posixpath
import secrets
import shutil
import stat
import zipfile
from pathlib import Path

from fastapi import Request, Response

from .config import (
    MAX_COMPRESSION_RATIO,
    MAX_UNCOMPRESSED_SIZE_BYTES,
    MAX_ZIP_ENTRIES,
)

SESSION_COOKIE_NAME = "shield_session"
SESSION_HEADER_NAME = "X-Session-Token"


class ZipSecurityError(ValueError):
    """Raised when an uploaded archive violates safety checks."""


def generate_session_token() -> str:
    return secrets.token_urlsafe(32)


def hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def extract_session_token(request: Request) -> str | None:
    header_tok = request.headers.get(SESSION_HEADER_NAME)
    if header_tok and len(header_tok.strip()) >= 16:
        return header_tok.strip()
    cookie_tok = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_tok and len(cookie_tok.strip()) >= 16:
        return cookie_tok.strip()
    return None


def set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=60 * 60 * 24,
        path="/",
    )


def sanitize_filename(filename: str, fallback: str = "app.apk") -> str:
    base = Path(filename or fallback).name
    cleaned = "".join(c if (c.isalnum() or c in "._-") else "_" for c in base).strip("._")
    if not cleaned:
        cleaned = fallback
    if not cleaned.lower().endswith(".apk"):
        cleaned = f"{cleaned}.apk"
    return cleaned[:120]


def validate_zip_entry_name(name: str) -> None:
    if not name:
        raise ZipSecurityError("Archive contains an empty entry name.")
    if "\x00" in name:
        raise ZipSecurityError("Archive entry contains null byte.")
    if name.startswith("/") or name.startswith("\\"):
        raise ZipSecurityError(f"Absolute path entry rejected: {name}")
    # Check Windows drive letters like C:\foo
    if len(name) >= 2 and name[1] == ":" and name[0].isalpha():
        raise ZipSecurityError(f"Drive-prefixed path entry rejected: {name}")

    normalized = posixpath.normpath(name.replace("\\", "/"))
    parts = name.replace("\\", "/").split("/")
    if ".." in parts or normalized.startswith("../") or normalized == "..":
        raise ZipSecurityError(f"Path traversal entry rejected: {name}")


def is_symlink_entry(info: zipfile.ZipInfo) -> bool:
    mode = info.external_attr >> 16
    return stat.S_ISLNK(mode)


def validate_apk_zip_safety(apk_path: Path) -> list[zipfile.ZipInfo]:
    if not apk_path.is_file():
        raise ZipSecurityError("Uploaded file does not exist.")
    if not zipfile.is_zipfile(apk_path):
        raise ZipSecurityError("File is not a valid ZIP/APK archive.")

    total_uncompressed = 0
    seen_names: set[str] = set()

    with zipfile.ZipFile(apk_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) == 0:
            raise ZipSecurityError("Archive is empty.")
        if len(infos) > MAX_ZIP_ENTRIES:
            raise ZipSecurityError(
                f"Archive exceeds maximum allowed entry count ({len(infos)} > {MAX_ZIP_ENTRIES})."
            )

        for info in infos:
            validate_zip_entry_name(info.filename)
            if is_symlink_entry(info):
                raise ZipSecurityError(f"Symlink entry rejected: {info.filename}")
            if info.file_size < 0 or info.compress_size < 0:
                raise ZipSecurityError(f"Invalid entry size metadata: {info.filename}")

            total_uncompressed += info.file_size
            if total_uncompressed > MAX_UNCOMPRESSED_SIZE_BYTES:
                raise ZipSecurityError(
                    "Archive uncompressed size exceeds configured safety limit."
                )

            if info.compress_size > 0 and info.file_size > 1024 * 1024:
                ratio = info.file_size / info.compress_size
                if ratio > MAX_COMPRESSION_RATIO:
                    raise ZipSecurityError(
                        f"Suspicious compression ratio ({ratio:.1f}x) detected on entry: {info.filename}"
                    )

            seen_names.add(info.filename)

    return infos


def sha256_file(path: Path, chunk_size: int = 65536) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def shred_and_remove_file(path: Path | None) -> None:
    if path is None or not path.exists():
        return
    try:
        if path.is_file():
            size = path.stat().st_size
            if size > 0 and size <= 10 * 1024 * 1024:
                with path.open("r+b") as f:
                    f.write(b"\x00" * size)
                    f.flush()
                    os.fsync(f.fileno())
            path.unlink(missing_ok=True)
    except OSError:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def safe_rmtree(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path, ignore_errors=True)
