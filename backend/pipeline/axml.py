from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

# Android binary XML chunk types
RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104
RES_XML_RESOURCE_MAP_TYPE = 0x0180

# String pool flags
UTF8_FLAG = 0x00000100

# TypedValue types
TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

# Well-known Android framework attribute resource IDs
ANDROID_NS_URI = "http://schemas.android.com/apk/res/android"
ATTR_ID_NAME = 0x01010003
ATTR_ID_VERSION_CODE = 0x0101021B
ATTR_ID_VERSION_NAME = 0x0101021C
ATTR_ID_MIN_SDK = 0x0101020C
ATTR_ID_TARGET_SDK = 0x01010270
ATTR_ID_COMPILE_SDK = 0x01010572
ATTR_ID_EXTRACT_NATIVE_LIBS = 0x010104EA
ATTR_ID_APP_COMPONENT_FACTORY = 0x0101057A
ATTR_ID_MULTIDEX_ENABLED = 0x010104F1

NO_INDEX = 0xFFFFFFFF


class AxmlError(ValueError):
    """Raised when binary AndroidManifest.xml cannot be parsed or patched safely."""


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
        # Android UTF-8 string pool prefix encodes UTF-16 code unit length, then UTF-8 byte length.
        utf16_len = len(text.encode("utf-16-le")) // 2
        return _encode_utf8_len(utf16_len) + _encode_utf8_len(len(raw)) + raw + b"\x00"
    raw = text.encode("utf-16-le")
    return _encode_utf16_len(len(raw) // 2) + raw + b"\x00\x00"


@dataclass
class AxmlAttribute:
    ns_idx: int
    name_idx: int
    raw_value_idx: int
    value_size: int
    res0: int
    data_type: int
    data: int


@dataclass
class AxmlChunk:
    chunk_type: int
    header_size: int
    header_extra: bytes
    body: bytes


@dataclass
class ParsedAxml:
    strings: list[str]
    is_utf8: bool
    string_pool_flags: int
    style_count: int
    style_offsets: list[int]
    styles_data: bytes
    resource_map: list[int]
    chunks: list[AxmlChunk]
    xml_header_size: int = 8

    def get_str(self, idx: int) -> str | None:
        if idx == NO_INDEX or idx < 0 or idx >= len(self.strings):
            return None
        return self.strings[idx]

    def _parse_attrs(self, body: bytes, attr_start: int, attr_size: int, attr_count: int) -> list[AxmlAttribute]:
        attrs: list[AxmlAttribute] = []
        # ResXMLTree_attrExt.attributeStart is measured from the start of ResXMLTree_attrExt (chunk body).
        base = attr_start
        for i in range(attr_count):
            off = base + i * attr_size
            ns_idx, name_idx, raw_idx, v_size, res0, data_type, data = struct.unpack_from(
                "<IIIHBBI", body, off
            )
            attrs.append(
                AxmlAttribute(ns_idx, name_idx, raw_idx, v_size, res0, data_type, data)
            )
        return attrs

    def _write_attrs(self, body: bytes, attr_start: int, attr_size: int, attrs: list[AxmlAttribute]) -> bytes:
        base = attr_start
        prefix = body[:base]
        encoded = bytearray()
        for a in attrs:
            entry = struct.pack(
                "<IIIHBBI",
                a.ns_idx,
                a.name_idx,
                a.raw_value_idx,
                a.value_size,
                a.res0,
                a.data_type,
                a.data,
            )
            if len(entry) < attr_size:
                entry += b"\x00" * (attr_size - len(entry))
            encoded.extend(entry[:attr_size])
        return prefix + bytes(encoded)

    def _attr_resource_id(self, name_idx: int) -> int:
        if 0 <= name_idx < len(self.resource_map):
            return self.resource_map[name_idx]
        return 0

    def _shift_indices(self, insert_idx: int) -> None:
        """Increment all string pool indices >= insert_idx after inserting into string pool."""
        def bump(idx: int) -> int:
            if idx != NO_INDEX and idx >= insert_idx:
                return idx + 1
            return idx

        new_chunks: list[AxmlChunk] = []
        for ch in self.chunks:
            t = ch.chunk_type
            body = bytearray(ch.body)
            if t in (RES_XML_START_NAMESPACE_TYPE, RES_XML_END_NAMESPACE_TYPE):
                prefix, uri = struct.unpack_from("<II", body, 0)
                struct.pack_into("<II", body, 0, bump(prefix), bump(uri))
            elif t == RES_XML_END_ELEMENT_TYPE:
                ns, name = struct.unpack_from("<II", body, 0)
                struct.pack_into("<II", body, 0, bump(ns), bump(name))
            elif t == RES_XML_CDATA_TYPE:
                data_idx = struct.unpack_from("<I", body, 0)[0]
                struct.pack_into("<I", body, 0, bump(data_idx))
            elif t == RES_XML_START_ELEMENT_TYPE:
                ns, name, attr_start, attr_size, attr_count = struct.unpack_from("<IIHHH", body, 0)
                struct.pack_into("<II", body, 0, bump(ns), bump(name))
                attrs = self._parse_attrs(bytes(body), attr_start, attr_size, attr_count)
                for a in attrs:
                    a.ns_idx = bump(a.ns_idx)
                    a.name_idx = bump(a.name_idx)
                    a.raw_value_idx = bump(a.raw_value_idx)
                    if a.data_type == TYPE_STRING:
                        a.data = bump(a.data)
                body = bytearray(self._write_attrs(bytes(body), attr_start, attr_size, attrs))
            new_chunks.append(AxmlChunk(ch.chunk_type, ch.header_size, ch.header_extra, bytes(body)))
        self.chunks = new_chunks

    def extract_metadata(self) -> dict[str, Any]:
        meta: dict[str, Any] = {
            "package_name": None,
            "version_code": None,
            "version_name": None,
            "min_sdk": None,
            "target_sdk": None,
            "compile_sdk": None,
            "application_class": None,
            "app_component_factory": None,
            "multidex_enabled": None,
            "extract_native_libs": None,
            "permissions": [],
            "is_split_apk": False,
        }
        android_ns_indices: set[int] = set()

        for ch in self.chunks:
            if ch.chunk_type == RES_XML_START_NAMESPACE_TYPE:
                _prefix, uri_idx = struct.unpack_from("<II", ch.body, 0)
                if self.get_str(uri_idx) == ANDROID_NS_URI:
                    android_ns_indices.add(uri_idx)
                continue

            if ch.chunk_type != RES_XML_START_ELEMENT_TYPE:
                continue

            _ns, name_idx, attr_start, attr_size, attr_count = struct.unpack_from("<IIHHH", ch.body, 0)
            tag = self.get_str(name_idx)
            attrs = self._parse_attrs(ch.body, attr_start, attr_size, attr_count)

            def attr_val(a: AxmlAttribute) -> Any:
                if a.data_type == TYPE_STRING:
                    return self.get_str(a.data) or self.get_str(a.raw_value_idx)
                if a.data_type == TYPE_INT_DEC:
                    return struct.unpack("<i", struct.pack("<I", a.data))[0]
                if a.data_type == TYPE_INT_HEX:
                    return a.data
                if a.data_type == TYPE_INT_BOOLEAN:
                    return a.data != 0
                if a.raw_value_idx != NO_INDEX:
                    return self.get_str(a.raw_value_idx)
                return a.data

            if tag == "manifest":
                for a in attrs:
                    aname = self.get_str(a.name_idx)
                    res_id = self._attr_resource_id(a.name_idx)
                    if aname == "package" and a.ns_idx == NO_INDEX:
                        meta["package_name"] = attr_val(a)
                    elif aname == "split" and a.ns_idx == NO_INDEX:
                        meta["is_split_apk"] = True
                    elif res_id == ATTR_ID_VERSION_CODE or aname == "versionCode":
                        val = attr_val(a)
                        meta["version_code"] = str(val) if val is not None else None
                    elif res_id == ATTR_ID_VERSION_NAME or aname == "versionName":
                        val = attr_val(a)
                        meta["version_name"] = str(val) if val is not None else None
                    elif res_id == ATTR_ID_COMPILE_SDK or aname == "compileSdkVersion":
                        val = attr_val(a)
                        if isinstance(val, int):
                            meta["compile_sdk"] = val

            elif tag == "uses-sdk":
                for a in attrs:
                    aname = self.get_str(a.name_idx)
                    res_id = self._attr_resource_id(a.name_idx)
                    if res_id == ATTR_ID_MIN_SDK or aname == "minSdkVersion":
                        val = attr_val(a)
                        if isinstance(val, int):
                            meta["min_sdk"] = val
                        elif isinstance(val, str) and val.isdigit():
                            meta["min_sdk"] = int(val)
                    elif res_id == ATTR_ID_TARGET_SDK or aname == "targetSdkVersion":
                        val = attr_val(a)
                        if isinstance(val, int):
                            meta["target_sdk"] = val
                        elif isinstance(val, str) and val.isdigit():
                            meta["target_sdk"] = int(val)

            elif tag == "uses-permission":
                for a in attrs:
                    aname = self.get_str(a.name_idx)
                    res_id = self._attr_resource_id(a.name_idx)
                    if res_id == ATTR_ID_NAME or aname == "name":
                        val = attr_val(a)
                        if isinstance(val, str) and val not in meta["permissions"]:
                            meta["permissions"].append(val)

            elif tag == "application":
                for a in attrs:
                    aname = self.get_str(a.name_idx)
                    res_id = self._attr_resource_id(a.name_idx)
                    is_android = a.ns_idx in android_ns_indices or res_id != 0
                    if not is_android:
                        continue
                    if res_id == ATTR_ID_NAME or (res_id == 0 and aname == "name"):
                        val = attr_val(a)
                        if isinstance(val, str):
                            meta["application_class"] = val
                    elif res_id == ATTR_ID_APP_COMPONENT_FACTORY or aname == "appComponentFactory":
                        val = attr_val(a)
                        if isinstance(val, str):
                            meta["app_component_factory"] = val
                    elif res_id == ATTR_ID_MULTIDEX_ENABLED or aname == "multiDexEnabled":
                        val = attr_val(a)
                        if isinstance(val, bool):
                            meta["multidex_enabled"] = val
                    elif res_id == ATTR_ID_EXTRACT_NATIVE_LIBS or aname == "extractNativeLibs":
                        val = attr_val(a)
                        if isinstance(val, bool):
                            meta["extract_native_libs"] = val

        return meta

    def set_application_class(self, new_app_class: str) -> str | None:
        """
        Replaces or inserts android:name on <application>.
        Returns the original android:name value (or None if not previously set).
        """
        android_ns_idx: int | None = None
        for ch in self.chunks:
            if ch.chunk_type == RES_XML_START_NAMESPACE_TYPE:
                _prefix, uri_idx = struct.unpack_from("<II", ch.body, 0)
                if self.get_str(uri_idx) == ANDROID_NS_URI:
                    android_ns_idx = uri_idx
                    break
        if android_ns_idx is None:
            raise AxmlError("Android XML namespace not found in AndroidManifest.xml.")

        # Locate <application> element first.
        app_chunk_idx: int | None = None
        for i, ch in enumerate(self.chunks):
            if ch.chunk_type == RES_XML_START_ELEMENT_TYPE:
                _ns, name_idx = struct.unpack_from("<II", ch.body, 0)
                if self.get_str(name_idx) == "application":
                    app_chunk_idx = i
                    break
        if app_chunk_idx is None:
            raise AxmlError("No <application> element found in AndroidManifest.xml.")

        # Append the new Application class name to the end of the string pool so no existing indices shift.
        new_class_idx = len(self.strings)
        self.strings.append(new_app_class)

        ch = self.chunks[app_chunk_idx]
        ns, elem_name, attr_start, attr_size, attr_count, id_idx, class_idx, style_idx = struct.unpack_from(
            "<IIHHHHHH", ch.body, 0
        )
        attrs = self._parse_attrs(ch.body, attr_start, attr_size, attr_count)

        # Case 1: android:name already exists on <application> -> update in place.
        for a in attrs:
            res_id = self._attr_resource_id(a.name_idx)
            aname = self.get_str(a.name_idx)
            if a.ns_idx == android_ns_idx and (res_id == ATTR_ID_NAME or (res_id == 0 and aname == "name")):
                original = self.get_str(a.data) if a.data_type == TYPE_STRING else self.get_str(a.raw_value_idx)
                a.raw_value_idx = new_class_idx
                a.data_type = TYPE_STRING
                a.data = new_class_idx
                a.value_size = 8
                a.res0 = 0
                new_body = self._write_attrs(ch.body, attr_start, attr_size, attrs)
                self.chunks[app_chunk_idx] = AxmlChunk(ch.chunk_type, ch.header_size, ch.header_extra, new_body)
                return original

        # Case 2: android:name does NOT exist on <application>.
        # Prefer reusing an existing "name" entry mapped to 0x01010003.
        name_attr_idx: int | None = None
        for idx, res_id in enumerate(self.resource_map):
            if res_id == ATTR_ID_NAME and idx < len(self.strings):
                name_attr_idx = idx
                break

        if name_attr_idx is None:
            # Insert "name" right at the end of resource_map so Android can resolve its resource ID.
            insert_idx = len(self.resource_map)
            if self.style_count > 0:
                raise AxmlError(
                    "Cannot safely insert missing android:name resource entry when style spans are present."
                )
            self.strings.insert(insert_idx, "name")
            self.resource_map.append(ATTR_ID_NAME)
            self._shift_indices(insert_idx)
            # Re-resolve indices that may have shifted.
            if android_ns_idx >= insert_idx:
                android_ns_idx += 1
            if new_class_idx >= insert_idx:
                new_class_idx += 1
            name_attr_idx = insert_idx
            # Re-read <application> chunk after shift.
            ch = self.chunks[app_chunk_idx]
            ns, elem_name, attr_start, attr_size, attr_count, id_idx, class_idx, style_idx = struct.unpack_from(
                "<IIHHHHHH", ch.body, 0
            )
            attrs = self._parse_attrs(ch.body, attr_start, attr_size, attr_count)

        new_attr = AxmlAttribute(
            ns_idx=android_ns_idx,
            name_idx=name_attr_idx,
            raw_value_idx=new_class_idx,
            value_size=8,
            res0=0,
            data_type=TYPE_STRING,
            data=new_class_idx,
        )

        # Insert sorted by resource ID (Android ResXMLTree expects sorted resource-mapped attributes).
        insert_pos = len(attrs)
        for i, existing in enumerate(attrs):
            existing_id = self._attr_resource_id(existing.name_idx)
            if existing_id == 0 or existing_id > ATTR_ID_NAME:
                insert_pos = i
                break
        attrs.insert(insert_pos, new_attr)

        # Adjust id_idx / class_idx / style_idx (1-based; 0 means none).
        def adj(val: int) -> int:
            return val + 1 if val > insert_pos else val

        new_count = len(attrs)
        prefix = struct.pack(
            "<IIHHHHHH",
            ns,
            elem_name,
            attr_start,
            attr_size,
            new_count,
            adj(id_idx),
            adj(class_idx),
            adj(style_idx),
        )
        base = attr_start
        if base > len(prefix):
            prefix += ch.body[len(prefix):base]
        encoded = bytearray()
        for a in attrs:
            entry = struct.pack(
                "<IIIHBBI",
                a.ns_idx,
                a.name_idx,
                a.raw_value_idx,
                a.value_size,
                a.res0,
                a.data_type,
                a.data,
            )
            if len(entry) < attr_size:
                entry += b"\x00" * (attr_size - len(entry))
            encoded.extend(entry[:attr_size])
        self.chunks[app_chunk_idx] = AxmlChunk(
            ch.chunk_type, ch.header_size, ch.header_extra, prefix + bytes(encoded)
        )
        return None

    def to_bytes(self) -> bytes:
        # 1. Serialize string pool.
        offsets: list[int] = []
        encoded_strings = bytearray()
        for s in self.strings:
            offsets.append(len(encoded_strings))
            encoded_strings.extend(_encode_pool_string(s, self.is_utf8))

        while len(encoded_strings) % 4 != 0:
            encoded_strings.append(0)

        header_size = 28
        strings_start = header_size + 4 * len(self.strings) + 4 * self.style_count
        styles_start = 0
        if self.style_count > 0 and self.styles_data:
            styles_start = strings_start + len(encoded_strings)
            styles_blob = bytearray(self.styles_data)
            while len(styles_blob) % 4 != 0:
                styles_blob.append(0)
        else:
            styles_blob = bytearray()

        pool_size = strings_start + len(encoded_strings) + len(styles_blob)
        pool = bytearray()
        pool.extend(
            struct.pack(
                "<HHIIIIII",
                RES_STRING_POOL_TYPE,
                header_size,
                pool_size,
                len(self.strings),
                self.style_count,
                self.string_pool_flags,
                strings_start,
                styles_start,
            )
        )
        for off in offsets:
            pool.extend(struct.pack("<I", off))
        for off in self.style_offsets:
            pool.extend(struct.pack("<I", off))
        pool.extend(encoded_strings)
        pool.extend(styles_blob)

        # 2. Serialize resource map if present.
        res_map_chunk = b""
        if self.resource_map:
            rm_size = 8 + 4 * len(self.resource_map)
            rm = bytearray(struct.pack("<HHI", RES_XML_RESOURCE_MAP_TYPE, 8, rm_size))
            for rid in self.resource_map:
                rm.extend(struct.pack("<I", rid))
            res_map_chunk = bytes(rm)

        # 3. Serialize remaining XML chunks.
        body = bytearray(pool)
        body.extend(res_map_chunk)
        for ch in self.chunks:
            total_size = ch.header_size + len(ch.body)
            body.extend(struct.pack("<HHI", ch.chunk_type, ch.header_size, total_size))
            body.extend(ch.header_extra)
            body.extend(ch.body)

        total_file_size = self.xml_header_size + len(body)
        return struct.pack("<HHI", RES_XML_TYPE, self.xml_header_size, total_file_size) + bytes(body)


def parse_axml(data: bytes) -> ParsedAxml:
    if len(data) < 8:
        raise AxmlError("AndroidManifest.xml is too short to be valid binary XML.")

    xml_type, xml_header_size, xml_size = struct.unpack_from("<HHI", data, 0)
    if xml_type != RES_XML_TYPE:
        raise AxmlError(f"Expected RES_XML_TYPE (0x0003), got 0x{xml_type:04X}.")
    if xml_size > len(data):
        raise AxmlError("AndroidManifest.xml is truncated.")

    pos = xml_header_size
    strings: list[str] = []
    is_utf8 = False
    pool_flags = 0
    style_count = 0
    style_offsets: list[int] = []
    styles_data = b""
    resource_map: list[int] = []
    chunks: list[AxmlChunk] = []

    while pos + 8 <= xml_size:
        c_type, c_header_size, c_size = struct.unpack_from("<HHI", data, pos)
        if c_size < 8 or pos + c_size > xml_size:
            raise AxmlError(f"Invalid chunk size at offset {pos}: {c_size}")

        if c_type == RES_STRING_POOL_TYPE:
            str_count, style_count, pool_flags, strings_start, styles_start = struct.unpack_from(
                "<IIIII", data, pos + 8
            )
            is_utf8 = bool(pool_flags & UTF8_FLAG)
            offsets = [
                struct.unpack_from("<I", data, pos + c_header_size + i * 4)[0]
                for i in range(str_count)
            ]
            style_offsets = [
                struct.unpack_from("<I", data, pos + c_header_size + (str_count + i) * 4)[0]
                for i in range(style_count)
            ]
            str_base = pos + strings_start
            strings = []
            for off in offsets:
                sp = str_base + off
                if is_utf8:
                    _u16_len, sp = _decode_utf8_len(data, sp)
                    byte_len, sp = _decode_utf8_len(data, sp)
                    strings.append(data[sp : sp + byte_len].decode("utf-8", errors="replace"))
                else:
                    u16_len, sp = _decode_utf16_len(data, sp)
                    strings.append(data[sp : sp + u16_len * 2].decode("utf-16-le", errors="replace"))
            if style_count > 0 and styles_start > 0:
                styles_data = data[pos + styles_start : pos + c_size]

        elif c_type == RES_XML_RESOURCE_MAP_TYPE:
            count = (c_size - c_header_size) // 4
            resource_map = list(struct.unpack_from(f"<{count}I", data, pos + c_header_size))

        else:
            header_extra = data[pos + 8 : pos + c_header_size]
            body = data[pos + c_header_size : pos + c_size]
            chunks.append(AxmlChunk(c_type, c_header_size, header_extra, body))

        pos += c_size

    return ParsedAxml(
        strings=strings,
        is_utf8=is_utf8,
        string_pool_flags=pool_flags,
        style_count=style_count,
        style_offsets=style_offsets,
        styles_data=styles_data,
        resource_map=resource_map,
        chunks=chunks,
        xml_header_size=xml_header_size,
    )
