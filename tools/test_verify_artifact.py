#!/usr/bin/env python3
"""Focused tests for Android manifest permission and legacy-string scanning."""
import contextlib
import importlib.util
import io
import struct
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "verify_artifact", Path(__file__).with_name("verify_artifact.py"))
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


def u8_length(value):
    if value < 0x80:
        return bytes((value,))
    return bytes(((value >> 8) | 0x80, value & 0xff))


def string_pool(strings):
    encoded = bytearray()
    offsets = []
    for text in strings:
        raw = text.encode("utf-8")
        offsets.append(len(encoded))
        encoded += u8_length(len(text)) + u8_length(len(raw)) + raw + b"\0"
    strings_start = 28 + 4 * len(strings)
    size = strings_start + len(encoded)
    chunk = struct.pack("<HHIIIIII", 1, 28, size, len(strings), 0,
                        0x100, strings_start, 0)
    chunk += struct.pack("<" + "I" * len(offsets), *offsets) + encoded
    return chunk


def start_element(name_index, strings, permission_index=None):
    attributes = b""
    attribute_count = 0
    if permission_index is not None:
        android_ns = strings.index(
            "http://schemas.android.com/apk/res/android")
        name_attr = strings.index("name")
        attributes = struct.pack(
            "<IIIHBBI", android_ns, name_attr, permission_index,
            8, 0, 3, permission_index)
        attribute_count = 1
    ext = struct.pack("<IIHHHHHH", 0xffffffff, name_index, 20, 20,
                      attribute_count, 0, 0, 0)
    size = 16 + len(ext) + len(attributes)
    return struct.pack("<HHIII", 0x0102, 16, size, 1, 0xffffffff) + ext + attributes


def end_element(name_index):
    return struct.pack("<HHIII", 0x0103, 16, 24, 1, 0xffffffff) + \
        struct.pack("<II", 0xffffffff, name_index)


def manifest(permission_count):
    strings = [
        "manifest", "uses-permission",
        "http://schemas.android.com/apk/res/android", "name",
        "android.permission.INTERNET", "application",
    ]
    chunks = [string_pool(strings), start_element(0, strings)]
    for _ in range(permission_count):
        chunks.extend((start_element(1, strings, 4), end_element(1)))
    chunks.extend((start_element(5, strings), end_element(5), end_element(0)))
    body = b"".join(chunks)
    return struct.pack("<HHI", 3, 8, 8 + len(body)) + body


assert verify.count_internet_permission_declarations(manifest(0)) == 0
assert verify.count_internet_permission_declarations(manifest(1)) == 1
assert verify.count_internet_permission_declarations(manifest(2)) == 2
for key in (b"v=2", b"a=app", b"p=package", b"oa=application", b"pr=provider"):
    assert verify.OLD_PROPERTY_LINE.search(key), key
with contextlib.redirect_stderr(io.StringIO()):
    try:
        verify.check_strings("legacy fixture",
                             b"v=2\na=io.qpair.sample\np=io.qpair.sample\n"
                             b"oa=io.qpair.sample.SampleApplication\n", bad=())
    except SystemExit:
        pass
    else:
        raise AssertionError("legacy properties content was not rejected")
verify.check_strings("binary fixture", b"\x00a=\x00p=", bad=())

print("artifact verifier manifest and legacy-key checks OK")
