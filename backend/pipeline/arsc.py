from __future__ import annotations

import hashlib
import re
import secrets
import struct
from dataclasses import dataclass, field
from typing import Any

# Android binary resource table chunk types (from AOSP ResourceTypes.h)
RES_NULL_TYPE = 0x0000
RES_STRING_POOL_TYPE = 0x0001
RES_TABLE_TYPE = 0x0002
RES_TABLE_PACKAGE_TYPE = 0x0200
RES_TABLE_TYPE_TYPE = 0x0201
RES_TABLE_TYPE_SPEC_TYPE = 0x0202
RES_TABLE_LIBRARY_TYPE = 0x0203
RES_TABLE_OVERLAYABLE_TYPE = 0x0204
RES_TABLE_STAGED_ALIAS_TYPE = 0x0206

# StringPool flags
SORTED_FLAG = 0x00000001
UTF8_FLAG = 0x00000100

# ResTable_type flags
TYPE_FLAG_SPARSE = 0x01
TYPE_FLAG_OFFSET16 = 0x02

# ResTable_entry flags
ENTRY_FLAG_COMPLEX = 0x0001
ENTRY_FLAG_PUBLIC = 0x0002
ENTRY_FLAG_WEAK = 0x0004
ENTRY_FLAG_COMPACT = 0x0008

NO_ENTRY = 0xFFFFFFFF
NO_ENTRY_16 = 0xFFFF

# Res_value data types
TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

# Common Android framework reference prefix (android package = 0x01)
FRAMEWORK_PKG_ID = 0x01

FORMAT_SPEC_RE = re.compile(r"%(?:\d+\$)?[-+# 0,(]*(?:\d+)?(?:\.\d+)?[a-zA-Z%]")
URL_LIKE_RE = re.compile(r"^(?:https?|ftp|content|file|market|mailto|tel|intent)://", re.IGNORECASE)
RES_PATH_RE = re.compile(r"^res/[a-zA-Z0-9_.\-/]+$")


class ArscError(ValueError):
    """Raised when resources.arsc cannot be parsed or rewritten safely."""


def _encode_utf8_len(value: int) -> bytes:
    if value < 0x80:
        return bytes([value])
    return bytes([((value >> 8) & 0x7F) | 0x80, value & 0xFF])


def _decode_utf8_len(buf: bytes, pos: int) -> tuple[int, int]:
    first = buf[pos]
    if first & 0x80:
        second = buf[pos + 1]
        return ((first & 0x7F) << 8) | second, pos + 2
    return first, pos + 1


def _encode_utf16_len(value: int) -> bytes:
    if value < 0x8000:
        return struct.pack("<H", value)
    high = ((value >> 16) & 0x7FFF) | 0x8000
    low = value & 0xFFFF
    return struct.pack("<HH", high, low)


def _decode_utf16_len(buf: bytes, pos: int) -> tuple[int, int]:
    first = struct.unpack_from("<H", buf, pos)[0]
    if first & 0x8000:
        second = struct.unpack_from("<H", buf, pos + 2)[0]
        return ((first & 0x7FFF) << 16) | second, pos + 4
    return first, pos + 2


def _encode_pool_string(text: str, is_utf8: bool) -> bytes:
    if is_utf8:
        raw = text.encode("utf-8")
        utf16_len = len(text.encode("utf-16-le")) // 2
        return _encode_utf8_len(utf16_len) + _encode_utf8_len(len(raw)) + raw + b"\x00"
    raw = text.encode("utf-16-le")
    return _encode_utf16_len(len(raw) // 2) + raw + b"\x00\x00"


@dataclass
class ResStringPool:
    strings: list[str]
    flags: int
    style_count: int
    style_offsets: list[int]
    styles_data: bytes
    header_size: int = 28

    @property
    def is_utf8(self) -> bool:
        return bool(self.flags & UTF8_FLAG)

    @property
    def is_sorted(self) -> bool:
        return bool(self.flags & SORTED_FLAG)

    def to_bytes(self, preserve_sorted_flag: bool = True) -> bytes:
        flags = self.flags if preserve_sorted_flag else (self.flags & ~SORTED_FLAG)
        offsets: list[int] = []
        encoded_strings = bytearray()
        is_utf8 = bool(flags & UTF8_FLAG)
        for s in self.strings:
            offsets.append(len(encoded_strings))
            encoded_strings.extend(_encode_pool_string(s, is_utf8))

        while len(encoded_strings) % 4 != 0:
            encoded_strings.append(0)

        header_size = 28
        strings_start = header_size + 4 * len(self.strings) + 4 * self.style_count
        styles_blob = bytearray()
        styles_start = 0
        if self.style_count > 0 and self.styles_data:
            styles_start = strings_start + len(encoded_strings)
            styles_blob = bytearray(self.styles_data)
            while len(styles_blob) % 4 != 0:
                styles_blob.append(0)

        chunk_size = strings_start + len(encoded_strings) + len(styles_blob)
        out = bytearray()
        out.extend(
            struct.pack(
                "<HHIIIIII",
                RES_STRING_POOL_TYPE,
                header_size,
                chunk_size,
                len(self.strings),
                self.style_count,
                flags,
                strings_start,
                styles_start,
            )
        )
        for off in offsets:
            out.extend(struct.pack("<I", off))
        for off in self.style_offsets:
            out.extend(struct.pack("<I", off))
        out.extend(encoded_strings)
        out.extend(styles_blob)
        return bytes(out)


def parse_string_pool(buf: bytes, offset: int) -> tuple[ResStringPool, int]:
    if offset + 28 > len(buf):
        raise ArscError(f"Truncated string pool header at offset {offset}.")
    c_type, c_header_size, c_size = struct.unpack_from("<HHI", buf, offset)
    if c_type != RES_STRING_POOL_TYPE:
        raise ArscError(f"Expected RES_STRING_POOL_TYPE at {offset}, got 0x{c_type:04X}.")
    if offset + c_size > len(buf):
        raise ArscError(f"String pool extends beyond file at offset {offset}.")

    str_count, style_count, flags, strings_start, styles_start = struct.unpack_from(
        "<IIIII", buf, offset + 8
    )
    is_utf8 = bool(flags & UTF8_FLAG)
    offsets = [
        struct.unpack_from("<I", buf, offset + c_header_size + i * 4)[0]
        for i in range(str_count)
    ]
    style_offsets = [
        struct.unpack_from("<I", buf, offset + c_header_size + (str_count + i) * 4)[0]
        for i in range(style_count)
    ]
    str_base = offset + strings_start
    strings: list[str] = []
    for off in offsets:
        sp = str_base + off
        if sp >= offset + c_size:
            strings.append("")
            continue
        if is_utf8:
            _u16_len, sp = _decode_utf8_len(buf, sp)
            byte_len, sp = _decode_utf8_len(buf, sp)
            strings.append(buf[sp : sp + byte_len].decode("utf-8", errors="replace"))
        else:
            u16_len, sp = _decode_utf16_len(buf, sp)
            strings.append(buf[sp : sp + u16_len * 2].decode("utf-16-le", errors="replace"))

    styles_data = b""
    if style_count > 0 and styles_start > 0:
        styles_data = buf[offset + styles_start : offset + c_size]

    pool = ResStringPool(
        strings=strings,
        flags=flags,
        style_count=style_count,
        style_offsets=style_offsets,
        styles_data=styles_data,
        header_size=c_header_size,
    )
    return pool, offset + c_size


@dataclass
class ResourceEntryRecord:
    res_id: int
    package_id: int
    package_name: str
    type_id: int
    type_name: str
    entry_index: int
    key_index: int
    entry_name: str
    config_label: str
    is_complex: bool
    is_public: bool
    is_compact: bool
    value_type: int | None = None
    value_data: int | None = None
    value_string: str | None = None
    is_styled_string: bool = False
    references: list[int] = field(default_factory=list)


@dataclass
class ArscPackage:
    pkg_id: int
    name: str
    header_size: int
    header_bytes: bytes  # Original package header (284 or 288+ bytes)
    type_strings_offset: int
    last_public_type: int
    key_strings_offset: int
    last_public_key: int
    type_strings: ResStringPool
    key_strings: ResStringPool
    sub_chunks: list[tuple[int, int, bytes]]  # (chunk_type, orig_rel_offset, raw_bytes)
    raw_order: list[str]  # Tracks exact ordering of "typeStrings", "keyStrings", "sub:<idx>"
    entries: list[ResourceEntryRecord] = field(default_factory=list)
    configs: set[str] = field(default_factory=set)
    locales: set[str] = field(default_factory=set)
    framework_ref_count: int = 0
    app_ref_count: int = 0
    complex_entry_count: int = 0
    file_path_indices: set[int] = field(default_factory=set)


@dataclass
class ParsedArsc:
    package_count: int
    global_strings: ResStringPool
    packages: list[ArscPackage]
    header_size: int = 12
    trailing_chunks: list[bytes] = field(default_factory=list)

    def to_bytes(self) -> bytes:
        global_pool_bytes = self.global_strings.to_bytes(preserve_sorted_flag=True)
        pkg_blobs: list[bytes] = []

        for pkg in self.packages:
            # Rebuild package body keeping exact relative order of typeStrings, keyStrings, and sub-chunks.
            # Sorting keyStrings might be invalidated by obfuscation, so clear SORTED_FLAG on keyStrings.
            type_pool_bytes = pkg.type_strings.to_bytes(preserve_sorted_flag=True)
            key_pool_bytes = pkg.key_strings.to_bytes(preserve_sorted_flag=False)

            body = bytearray()
            new_type_off = pkg.type_strings_offset
            new_key_off = pkg.key_strings_offset
            base_off = pkg.header_size

            for token in pkg.raw_order:
                if token == "typeStrings":
                    new_type_off = base_off + len(body)
                    body.extend(type_pool_bytes)
                elif token == "keyStrings":
                    new_key_off = base_off + len(body)
                    body.extend(key_pool_bytes)
                elif token.startswith("sub:"):
                    idx = int(token.split(":", 1)[1])
                    body.extend(pkg.sub_chunks[idx][2])

            hdr = bytearray(pkg.header_bytes)
            total_pkg_size = len(hdr) + len(body)
            struct.pack_into("<I", hdr, 4, total_pkg_size)
            # Update typeStrings (offset 268) and keyStrings (offset 276) relative to package chunk start.
            struct.pack_into("<I", hdr, 268, new_type_off)
            struct.pack_into("<I", hdr, 276, new_key_off)
            pkg_blobs.append(bytes(hdr) + bytes(body))

        table_body = bytearray(global_pool_bytes)
        for blob in pkg_blobs:
            table_body.extend(blob)
        for extra in self.trailing_chunks:
            table_body.extend(extra)

        total_size = 12 + len(table_body)
        return struct.pack("<HHII", RES_TABLE_TYPE, 12, total_size, len(self.packages)) + bytes(table_body)


def _format_config(cfg_bytes: bytes) -> tuple[str, str | None]:
    """Extracts readable config label and optional BCP-47-like locale from ResTable_config."""
    if len(cfg_bytes) < 28:
        return "default", None
    _size, _mcc, _mnc = struct.unpack_from("<IHH", cfg_bytes, 0)
    lang = cfg_bytes[8:10]
    country = cfg_bytes[10:12]
    _orient, _touch, density = struct.unpack_from("<BBH", cfg_bytes, 12)
    sdk_ver = struct.unpack_from("<H", cfg_bytes, 24)[0] if len(cfg_bytes) >= 26 else 0

    parts: list[str] = []
    locale_str: str | None = None

    def _decode_lang(pair: bytes) -> str:
        if pair == b"\x00\x00":
            return ""
        if pair[0] & 0x80:
            # Packed 3-letter ISO-639-2 code
            a = ((pair[0] & 0x1F) + ord("a"))
            b = ((((pair[0] & 0x60) >> 5) | ((pair[1] & 0xE0) >> 3)) + ord("a"))
            c = ((pair[1] & 0x1F) + ord("a"))
            return chr(a) + chr(b) + chr(c)
        return pair.decode("ascii", errors="ignore").strip("\x00")

    l_code = _decode_lang(lang)
    c_code = country.decode("ascii", errors="ignore").strip("\x00")
    if l_code:
        locale_str = f"{l_code}-{c_code}" if c_code else l_code
        parts.append(locale_str)
    if density == 120:
        parts.append("ldpi")
    elif density == 160:
        parts.append("mdpi")
    elif density == 240:
        parts.append("hdpi")
    elif density == 320:
        parts.append("xhdpi")
    elif density == 480:
        parts.append("xxhdpi")
    elif density == 640:
        parts.append("xxxhdpi")
    elif density == 0xFFFE:
        parts.append("anydpi")
    elif density == 0xFFFF:
        parts.append("nodpi")
    elif density != 0:
        parts.append(f"{density}dpi")
    if sdk_ver > 0:
        parts.append(f"v{sdk_ver}")
    return "-".join(parts) if parts else "default", locale_str


def _extract_package_entries(pkg: ArscPackage, global_strings: ResStringPool) -> None:
    """Parses all RES_TABLE_TYPE_TYPE chunks inside a package to populate entries and refs."""
    global_count = len(global_strings.strings)
    style_count = global_strings.style_count

    for c_type, _rel_off, raw in pkg.sub_chunks:
        if c_type != RES_TABLE_TYPE_TYPE or len(raw) < 20:
            continue
        _t, header_size, chunk_size = struct.unpack_from("<HHI", raw, 0)
        type_id = raw[8]
        type_flags = raw[9]
        entry_count = struct.unpack_from("<I", raw, 12)[0]
        entries_start = struct.unpack_from("<I", raw, 16)[0]
        cfg_bytes = raw[20:header_size]
        cfg_label, locale_str = _format_config(cfg_bytes)
        pkg.configs.add(cfg_label)
        if locale_str:
            pkg.locales.add(locale_str)

        type_name = (
            pkg.type_strings.strings[type_id - 1]
            if 1 <= type_id <= len(pkg.type_strings.strings)
            else f"type_{type_id:02x}"
        )

        # Resolve per-entry offsets (dense uint32, offset16, or sparse uint16 pairs).
        entry_offsets: list[tuple[int, int]] = []
        offsets_base = header_size
        if type_flags & TYPE_FLAG_SPARSE:
            for i in range(entry_count):
                pos = offsets_base + i * 4
                if pos + 4 > len(raw):
                    break
                idx16, off16 = struct.unpack_from("<HH", raw, pos)
                entry_offsets.append((idx16, off16 * 4))
        elif type_flags & TYPE_FLAG_OFFSET16:
            for i in range(entry_count):
                pos = offsets_base + i * 2
                if pos + 2 > len(raw):
                    break
                off16 = struct.unpack_from("<H", raw, pos)[0]
                if off16 != NO_ENTRY_16:
                    entry_offsets.append((i, off16 * 4))
        else:
            for i in range(entry_count):
                pos = offsets_base + i * 4
                if pos + 4 > len(raw):
                    break
                off32 = struct.unpack_from("<I", raw, pos)[0]
                if off32 != NO_ENTRY:
                    entry_offsets.append((i, off32))

        for entry_idx, rel_entry_off in entry_offsets:
            ep = entries_start + rel_entry_off
            if ep + 8 > chunk_size or ep + 8 > len(raw):
                continue

            e_size, e_flags = struct.unpack_from("<HH", raw, ep)
            is_compact = bool(e_flags & ENTRY_FLAG_COMPACT)
            is_public = bool(e_flags & ENTRY_FLAG_PUBLIC)
            is_complex = bool(e_flags & ENTRY_FLAG_COMPLEX) and not is_compact
            res_id = (pkg.pkg_id << 24) | (type_id << 16) | entry_idx

            value_type: int | None = None
            value_data: int | None = None
            value_str: str | None = None
            is_styled = False
            refs: list[int] = []

            if is_compact:
                key_idx = e_size
                value_type = raw[ep + 3]
                value_data = struct.unpack_from("<I", raw, ep + 4)[0]
            else:
                key_idx = struct.unpack_from("<I", raw, ep + 4)[0]
                if is_complex:
                    pkg.complex_entry_count += 1
                    if ep + 16 <= len(raw):
                        parent_id, map_count = struct.unpack_from("<II", raw, ep + 8)
                        if parent_id != 0:
                            refs.append(parent_id)
                        mp = ep + e_size
                        for _ in range(min(map_count, 5000)):
                            if mp + 12 > len(raw):
                                break
                            attr_name_id, _vs, _vr0, v_type, v_data = struct.unpack_from("<IHBBI", raw, mp)
                            if attr_name_id != 0:
                                refs.append(attr_name_id)
                            if v_type in (TYPE_REFERENCE, TYPE_ATTRIBUTE) and v_data != 0:
                                refs.append(v_data)
                            elif v_type == TYPE_STRING and 0 <= v_data < global_count:
                                if v_data < style_count:
                                    is_styled = True
                            mp += 12
                else:
                    if ep + e_size + 8 <= len(raw):
                        _vs, _vr0, value_type, value_data = struct.unpack_from("<HBBI", raw, ep + e_size)

            if value_type in (TYPE_REFERENCE, TYPE_ATTRIBUTE) and value_data:
                refs.append(value_data)
            elif value_type == TYPE_STRING and value_data is not None and 0 <= value_data < global_count:
                value_str = global_strings.strings[value_data]
                is_styled = value_data < style_count
                if RES_PATH_RE.match(value_str):
                    pkg.file_path_indices.add(value_data)

            for rid in refs:
                ref_pkg = (rid >> 24) & 0xFF
                if ref_pkg == FRAMEWORK_PKG_ID:
                    pkg.framework_ref_count += 1
                elif ref_pkg == pkg.pkg_id:
                    pkg.app_ref_count += 1

            entry_name = (
                pkg.key_strings.strings[key_idx]
                if 0 <= key_idx < len(pkg.key_strings.strings)
                else ""
            )
            pkg.entries.append(
                ResourceEntryRecord(
                    res_id=res_id,
                    package_id=pkg.pkg_id,
                    package_name=pkg.name,
                    type_id=type_id,
                    type_name=type_name,
                    entry_index=entry_idx,
                    key_index=key_idx,
                    entry_name=entry_name,
                    config_label=cfg_label,
                    is_complex=is_complex,
                    is_public=is_public,
                    is_compact=is_compact,
                    value_type=value_type,
                    value_data=value_data,
                    value_string=value_str,
                    is_styled_string=is_styled,
                    references=refs,
                )
            )


def parse_arsc(data: bytes) -> ParsedArsc:
    if len(data) < 12:
        raise ArscError("resources.arsc is too short.")
    t_type, t_header_size, t_size, pkg_count = struct.unpack_from("<HHII", data, 0)
    if t_type != RES_TABLE_TYPE:
        raise ArscError(f"Expected RES_TABLE_TYPE (0x0002), got 0x{t_type:04X}.")
    if t_size > len(data):
        raise ArscError("resources.arsc is truncated.")

    global_strings, pos = parse_string_pool(data, t_header_size)
    packages: list[ArscPackage] = []
    trailing_chunks: list[bytes] = []

    while pos + 8 <= t_size:
        c_type, c_header_size, c_size = struct.unpack_from("<HHI", data, pos)
        if c_size < 8 or pos + c_size > t_size:
            raise ArscError(f"Invalid chunk at offset {pos}: size={c_size}")

        if c_type == RES_TABLE_PACKAGE_TYPE:
            pkg_end = pos + c_size
            pkg_header = data[pos : pos + c_header_size]
            pkg_id = struct.unpack_from("<I", data, pos + 8)[0]
            raw_name = data[pos + 12 : pos + 268]
            pkg_name = raw_name.decode("utf-16-le", errors="replace").split("\x00", 1)[0]
            type_strings_off, last_pub_type, key_strings_off, last_pub_key = struct.unpack_from(
                "<IIII", data, pos + 268
            )

            type_pool_abs = pos + type_strings_off
            key_pool_abs = pos + key_strings_off
            type_pool: ResStringPool | None = None
            key_pool: ResStringPool | None = None
            sub_chunks: list[tuple[int, int, bytes]] = []
            raw_order: list[str] = []

            sp = pos + c_header_size
            while sp + 8 <= pkg_end:
                sc_type, _sc_hdr, sc_size = struct.unpack_from("<HHI", data, sp)
                if sc_size < 8 or sp + sc_size > pkg_end:
                    raise ArscError(f"Invalid package sub-chunk at offset {sp}.")
                if sp == type_pool_abs and sc_type == RES_STRING_POOL_TYPE:
                    type_pool, _ = parse_string_pool(data, sp)
                    raw_order.append("typeStrings")
                elif sp == key_pool_abs and sc_type == RES_STRING_POOL_TYPE:
                    key_pool, _ = parse_string_pool(data, sp)
                    raw_order.append("keyStrings")
                else:
                    raw_order.append(f"sub:{len(sub_chunks)}")
                    sub_chunks.append((sc_type, sp - pos, data[sp : sp + sc_size]))
                sp += sc_size

            if type_pool is None or key_pool is None:
                raise ArscError(f"Package '{pkg_name}' missing typeStrings or keyStrings pool.")

            pkg = ArscPackage(
                pkg_id=pkg_id,
                name=pkg_name,
                header_size=c_header_size,
                header_bytes=pkg_header,
                type_strings_offset=type_strings_off,
                last_public_type=last_pub_type,
                key_strings_offset=key_strings_off,
                last_public_key=last_pub_key,
                type_strings=type_pool,
                key_strings=key_pool,
                sub_chunks=sub_chunks,
                raw_order=raw_order,
            )
            _extract_package_entries(pkg, global_strings)
            packages.append(pkg)
        else:
            trailing_chunks.append(data[pos : pos + c_size])

        pos += c_size

    return ParsedArsc(
        package_count=pkg_count,
        global_strings=global_strings,
        packages=packages,
        header_size=t_header_size,
        trailing_chunks=trailing_chunks,
    )


def classify_string_eligibility(
    value: str,
    type_name: str,
    is_styled: bool,
    is_complex: bool,
    manifest_strings: set[str],
) -> tuple[bool, str | None]:
    """Determines whether a string resource value is eligible for safe companion protection."""
    if type_name != "string":
        return False, f"non_string_type:{type_name}"
    if is_complex:
        return False, "complex_or_plural_entry"
    if is_styled:
        return False, "styled_html_string"
    if not value or not value.strip():
        return False, "empty_or_whitespace"
    if RES_PATH_RE.match(value):
        return False, "resource_file_path"
    if value in manifest_strings:
        return False, "manifest_referenced_string"
    if FORMAT_SPEC_RE.search(value):
        return False, "format_specifier"
    if URL_LIKE_RE.match(value.strip()):
        return False, "url_or_uri"
    if value.lower() in ("true", "false"):
        return False, "boolean_literal"
    if re.fullmatch(r"-?\d+(?:\.\d+)?", value.strip()):
        return False, "numeric_literal"
    if value.startswith("@") or value.startswith("?"):
        return False, "resource_reference_syntax"
    return True, None


def _is_entry_name_eligible(
    pkg: ArscPackage,
    entry: ResourceEntryRecord,
    dynamic_names: set[str],
) -> tuple[bool, str | None]:
    if pkg.pkg_id == FRAMEWORK_PKG_ID:
        return False, "framework_package"
    if not entry.entry_name:
        return False, "empty_name"
    # Keep attr / styleable names readable for custom view XML inflation & aapt2 tools.
    if entry.type_name in ("attr", "styleable", "^attr-private"):
        return False, f"reserved_type:{entry.type_name}"
    if entry.is_public:
        return False, "public_entry"
    if entry.entry_name in dynamic_names:
        return False, "dynamic_getidentifier_guard"
    # Skip entries already obfuscated by a prior pass.
    if re.fullmatch(r"r_[0-9a-f]{6,10}", entry.entry_name):
        return False, "already_obfuscated"
    return True, None


def analyze_arsc(
    arsc_bytes: bytes,
    dynamic_lookup_names: set[str] | None = None,
    manifest_strings: set[str] | None = None,
) -> dict[str, Any]:
    """
    Dynamically discovers all resource types, packages, configs, locales, references,
    and computes honest eligibility counts (no hardcoded resource-type list).
    """
    parsed = parse_arsc(arsc_bytes)
    dyn = dynamic_lookup_names or set()
    mf_strs = manifest_strings or set()

    # Deduplicate by resource ID for accurate entry counts across configs while preserving config info.
    type_stats: dict[str, dict[str, int]] = {}
    seen_res_ids_by_type: dict[str, set[int]] = {}
    eligible_res_ids_by_type: dict[str, set[int]] = {}
    skip_reasons: dict[str, int] = {}
    all_configs: set[str] = set()
    all_locales: set[str] = set()
    total_framework_refs = 0
    total_app_refs = 0
    total_complex = 0
    string_total = 0
    string_eligible = 0
    string_skip_reasons: dict[str, int] = {}
    seen_string_ids: set[int] = set()
    packages_info: list[dict[str, Any]] = []

    for pkg in parsed.packages:
        all_configs.update(pkg.configs)
        all_locales.update(pkg.locales)
        total_framework_refs += pkg.framework_ref_count
        total_app_refs += pkg.app_ref_count
        total_complex += pkg.complex_entry_count
        packages_info.append(
            {
                "package_id": f"0x{pkg.pkg_id:02x}",
                "package_name": pkg.name,
                "type_count": len(pkg.type_strings.strings),
                "key_string_count": len(pkg.key_strings.strings),
                "config_count": len(pkg.configs),
                "locale_count": len(pkg.locales),
                "locales": sorted(pkg.locales),
            }
        )

        # Build key_index -> any skip reason across its entries so shared keys stay consistent.
        key_ineligible: dict[int, str] = {}
        for entry in pkg.entries:
            ok, reason = _is_entry_name_eligible(pkg, entry, dyn)
            if not ok and reason:
                key_ineligible[entry.key_index] = reason

        for entry in pkg.entries:
            tname = entry.type_name
            seen_res_ids_by_type.setdefault(tname, set())
            eligible_res_ids_by_type.setdefault(tname, set())
            if tname not in type_stats:
                type_stats[tname] = {
                    "total_entries": 0,
                    "eligible_entries": 0,
                    "protected_entries": 0,
                    "skipped_entries": 0,
                }

            if entry.res_id not in seen_res_ids_by_type[tname]:
                seen_res_ids_by_type[tname].add(entry.res_id)
                type_stats[tname]["total_entries"] += 1
                if entry.key_index in key_ineligible:
                    r = key_ineligible[entry.key_index]
                    type_stats[tname]["skipped_entries"] += 1
                    skip_reasons[r] = skip_reasons.get(r, 0) + 1
                else:
                    eligible_res_ids_by_type[tname].add(entry.res_id)
                    type_stats[tname]["eligible_entries"] += 1

            # String value eligibility (deduplicated by global string index)
            if entry.type_name == "string" and entry.value_type == TYPE_STRING and entry.value_data is not None:
                if entry.value_data not in seen_string_ids:
                    seen_string_ids.add(entry.value_data)
                    string_total += 1
                    s_ok, s_reason = classify_string_eligibility(
                        entry.value_string or "",
                        entry.type_name,
                        entry.is_styled_string,
                        entry.is_complex,
                        mf_strs,
                    )
                    if s_ok:
                        string_eligible += 1
                    elif s_reason:
                        string_skip_reasons[s_reason] = string_skip_reasons.get(s_reason, 0) + 1

    types_list = [
        {"type_name": tname, **stats}
        for tname, stats in sorted(type_stats.items(), key=lambda kv: kv[0])
    ]
    total_entries = sum(s["total_entries"] for s in type_stats.values())
    total_eligible = sum(s["eligible_entries"] for s in type_stats.values())
    total_skipped = sum(s["skipped_entries"] for s in type_stats.values())
    total_file_paths = sum(len(pkg.file_path_indices) for pkg in parsed.packages)

    return {
        "arsc_size": len(arsc_bytes),
        "arsc_sha256": hashlib.sha256(arsc_bytes).hexdigest(),
        "package_count": len(parsed.packages),
        "packages": packages_info,
        "global_string_count": len(parsed.global_strings.strings),
        "global_styled_count": parsed.global_strings.style_count,
        "config_count": len(all_configs),
        "configs": sorted(all_configs),
        "locale_count": len(all_locales),
        "locales": sorted(all_locales),
        "framework_reference_count": total_framework_refs,
        "app_reference_count": total_app_refs,
        "complex_entry_count": total_complex,
        "resource_file_path_count": total_file_paths,
        "total_resource_types": len(types_list),
        "total_entries": total_entries,
        "total_eligible": total_eligible,
        "total_skipped": total_skipped,
        "types": types_list,
        "skip_reasons": skip_reasons,
        "string_analysis": {
            "total_strings": string_total,
            "eligible_strings": string_eligible,
            "skipped_strings": string_total - string_eligible,
            "skip_reasons": string_skip_reasons,
        },
    }


def _gen_opaque_token(used: set[str], prefix: str = "r_") -> str:
    while True:
        cand = f"{prefix}{secrets.token_hex(3)}"
        if cand not in used:
            used.add(cand)
            return cand


def _rename_res_path(orig_path: str, used_paths: set[str]) -> str:
    """Preserves critical Android file extensions (.9.png, .xml, .png, .webp, etc.)."""
    lower = orig_path.lower()
    if lower.endswith(".9.png"):
        ext = ".9.png"
    elif "." in orig_path.rsplit("/", 1)[-1]:
        ext = "." + orig_path.rsplit(".", 1)[-1]
    else:
        ext = ""
    while True:
        cand = f"res/r/{secrets.token_hex(4)}{ext}"
        if cand not in used_paths:
            used_paths.add(cand)
            return cand


def obfuscate_arsc_bytes(
    arsc_bytes: bytes,
    *,
    obfuscate_names: bool,
    obfuscate_metadata_paths: bool,
    existing_zip_entries: set[str],
    dynamic_lookup_names: set[str] | None = None,
    manifest_strings: set[str] | None = None,
) -> dict[str, Any]:
    """
    Rebuilds a valid, Android-installable resources.arsc with:
      - Mode A: Resource entry name obfuscation (keyStrings replacement; IDs 100% preserved)
      - Mode C: Resource file path/metadata obfuscation (global string pool res/... paths
                renamed identically in APK ZIP, preserving extensions like .9.png / .xml)

    Note: Mode B (string values) is handled via reversible companion payload in arsc_protector.py
    so live Android Resources.getString() calls are never silently garbled.
    """
    parsed = parse_arsc(arsc_bytes)
    dyn = dynamic_lookup_names or set()
    mf_strs = manifest_strings or set()

    name_mapping: list[dict[str, Any]] = []
    path_mapping: dict[str, str] = {}
    path_records: list[dict[str, Any]] = []
    skipped_entries_detail: list[dict[str, Any]] = []
    protected_res_ids_by_type: dict[str, set[int]] = {}
    failed_transforms: list[dict[str, str]] = []

    if obfuscate_names:
        for pkg in parsed.packages:
            if pkg.pkg_id == FRAMEWORK_PKG_ID:
                continue
            used_names: set[str] = set(pkg.key_strings.strings)
            key_reasons: dict[int, str] = {}
            key_to_types: dict[int, set[str]] = {}
            key_to_res_ids: dict[int, set[int]] = {}

            for entry in pkg.entries:
                key_to_types.setdefault(entry.key_index, set()).add(entry.type_name)
                key_to_res_ids.setdefault(entry.key_index, set()).add(entry.res_id)
                ok, reason = _is_entry_name_eligible(pkg, entry, dyn)
                if not ok and reason:
                    key_reasons[entry.key_index] = reason

            for key_idx, orig_name in enumerate(list(pkg.key_strings.strings)):
                if key_idx not in key_to_types:
                    continue
                if key_idx in key_reasons:
                    for tname in key_to_types[key_idx]:
                        skipped_entries_detail.append(
                            {
                                "package": pkg.name,
                                "type": tname,
                                "name": orig_name,
                                "reason": key_reasons[key_idx],
                            }
                        )
                    continue
                new_name = _gen_opaque_token(used_names, prefix="r_")
                pkg.key_strings.strings[key_idx] = new_name
                types_list = sorted(key_to_types[key_idx])
                res_ids = sorted(key_to_res_ids[key_idx])
                for tname in types_list:
                    protected_res_ids_by_type.setdefault(tname, set()).update(res_ids)
                name_mapping.append(
                    {
                        "package": pkg.name,
                        "key_index": key_idx,
                        "types": types_list,
                        "resource_ids": [f"0x{rid:08x}" for rid in res_ids],
                        "original_name": orig_name,
                        "obfuscated_name": new_name,
                    }
                )

    if obfuscate_metadata_paths:
        used_paths: set[str] = set(existing_zip_entries)
        candidate_indices: set[int] = set()
        for pkg in parsed.packages:
            if pkg.pkg_id == FRAMEWORK_PKG_ID:
                continue
            candidate_indices.update(pkg.file_path_indices)

        # Preserve res/raw/ paths by default (often accessed via URI/getIdentifier)
        # and skip styled entries or paths missing from the ZIP.
        for str_idx in sorted(candidate_indices):
            if str_idx < parsed.global_strings.style_count:
                continue
            orig_path = parsed.global_strings.strings[str_idx]
            if not RES_PATH_RE.match(orig_path):
                continue
            if orig_path not in existing_zip_entries:
                continue
            if orig_path.startswith("res/raw/") or orig_path.startswith("res/raw-"):
                skipped_entries_detail.append(
                    {"package": "*", "type": "raw_path", "name": orig_path, "reason": "raw_resource_path_preserved"}
                )
                continue
            new_path = _rename_res_path(orig_path, used_paths)
            parsed.global_strings.strings[str_idx] = new_path
            path_mapping[orig_path] = new_path
            path_records.append(
                {
                    "global_string_index": str_idx,
                    "original_path": orig_path,
                    "obfuscated_path": new_path,
                }
            )

    rebuilt_bytes = parsed.to_bytes()

    # Immediate structural round-trip self-check!
    re_parsed = parse_arsc(rebuilt_bytes)
    if len(re_parsed.packages) != len(parsed.packages):
        raise ArscError("Rebuilt resources.arsc package count mismatch.")

    # Compute before/after eligible string list for companion protection (Mode B)
    eligible_strings: list[dict[str, Any]] = []
    seen_sidx: set[int] = set()
    for pkg in parsed.packages:
        for entry in pkg.entries:
            if entry.type_name == "string" and entry.value_type == TYPE_STRING and entry.value_data is not None:
                if entry.value_data in seen_sidx:
                    continue
                seen_sidx.add(entry.value_data)
                s_ok, _ = classify_string_eligibility(
                    entry.value_string or "",
                    entry.type_name,
                    entry.is_styled_string,
                    entry.is_complex,
                    mf_strs,
                )
                if s_ok:
                    eligible_strings.append(
                        {
                            "resource_id": f"0x{entry.res_id:08x}",
                            "package": pkg.name,
                            "config": entry.config_label,
                            "global_string_index": entry.value_data,
                            "value": entry.value_string or "",
                        }
                    )

    return {
        "rebuilt_bytes": rebuilt_bytes,
        "name_mapping": name_mapping,
        "path_mapping": path_mapping,
        "path_records": path_records,
        "protected_res_ids_by_type": {k: len(v) for k, v in protected_res_ids_by_type.items()},
        "skipped_entries_detail": skipped_entries_detail,
        "failed_transforms": failed_transforms,
        "eligible_strings": eligible_strings,
    }
