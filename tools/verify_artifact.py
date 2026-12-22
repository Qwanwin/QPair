#!/usr/bin/env python3
"""Verify release contents, opaque asset layout, and packaged strings."""
import io
import re
import struct
import sys
import zipfile
from pathlib import Path

BAD = [
    b"supabase", b"anon_key", b"apikey", b"wrapped_key", b"p_license_key",
    b"p_sig_hash", b"p_build_hash", b"p_device_id", b"p_app_id", b"p_platform",
    b"key_b64",
    b"libqpair_native", b"NativeSupabase", b"SupabaseKeyClient",
    b"NativeTransport", b"QPairConfig", b"com.pairip", b"bin.mt.signature",
    b"KillerApplication", b"qp.properties", b"qp.bin", b"qp.pub", b"qp.sig",
    b"assets/qpair",
]
OLD_PROPERTY_LINE = re.compile(
    rb"(?:^|[\x00\r\n])(?:v|a|p|oa|ol|of|cs|bh|ri|st|mv|vm|pr)="
)
MAGIC = bytes((0x93, 0x2d, 0xc7, 0x51))
NEUTRAL_PATH = re.compile(r"assets/[0-9a-f]{16}/[0-9a-f]{16}\Z")
PACKER_LAYOUT_BAD = (
    b"qp.properties", b"qp.bin", b"qp.pub", b"qp.sig", b"assets/qpair",
    b"key_b64",
)


def fail(message):
    print("[verify] FAIL:", message, file=sys.stderr)
    raise SystemExit(1)


def check_strings(name, data, config_values=(), bad=BAD):
    lowered = data.lower()
    strings = re.findall(rb"[\x20-\x7e]{4,}", data)
    for forbidden in bad:
        if forbidden.lower() in lowered:
            fail(f"{name} contains forbidden string {forbidden.decode(errors='replace')}")
        if any(forbidden.lower() in value.lower() for value in strings):
            fail(f"{name} strings contain forbidden value {forbidden.decode(errors='replace')}")
    if any(OLD_PROPERTY_LINE.search(value) for value in strings):
        fail(f"{name} contains a plaintext legacy config key")
    for value in config_values:
        if value and value in data:
            fail(f"{name} contains plaintext config value {value.decode(errors='replace')}")
    if re.search(rb"https?://[a-z0-9.-]+\.(supabase|co)/", lowered):
        fail(f"{name} contains a license-server URL")


def read_zip(path):
    with zipfile.ZipFile(path) as archive:
        entries = {item.filename: archive.read(item.filename)
                   for item in archive.infolist() if not item.is_dir()}
        sizes = {item.filename: item.file_size for item in archive.infolist()
                 if not item.is_dir()}
        return entries, sizes


def fixture_config_values():
    # These are values stored only in the packer's signed state; derive them
    # from the source fixture rather than including them in the Android stub.
    values = []
    for path in Path("sample-android/src").rglob("*.java"):
        text = path.read_text(encoding="utf-8")
        package = re.search(r"^\s*package\s+([\w.]+)\s*;", text, re.MULTILINE)
        if package:
            values.append((package.group(1) + "." + path.stem).encode())
    return tuple(values)


def verify_asset_layout(label, entries, sizes, config_values, require_blob):
    assets = [(name, data) for name, data in entries.items()
              if name.startswith("assets/")]
    feature = [(name, data) for name, data in assets if data.startswith(MAGIC)]
    if len(feature) != (1 if require_blob else 0):
        fail(f"{label} has {len(feature)} protected blob assets; expected "
             f"{1 if require_blob else 0}")
    for name, data in assets:
        if "qpair" in name.lower() or re.search(r"(^|/)qp", name.lower()):
            fail(f"{label} has a revealing asset path: {name}")
        check_strings(label + ":" + name, name.encode() + data, config_values)
    if feature:
        name, data = feature[0]
        if not NEUTRAL_PATH.fullmatch(name):
            fail(f"{label} protected asset path is not neutral: {name}")
        print(f"[verify] {label} assets: " +
              ", ".join(f"{n} ({sizes[n]} bytes)" for n, _ in assets))
        print(f"[verify] {label} protected blob: {name} ({len(data)} bytes)")


def _read_length8(data, offset):
    first = data[offset]
    if first & 0x80:
        return ((first & 0x7f) << 8) | data[offset + 1], offset + 2
    return first, offset + 1


def _read_length16(data, offset):
    first = struct.unpack_from("<H", data, offset)[0]
    if first & 0x8000:
        second = struct.unpack_from("<H", data, offset + 2)[0]
        return ((first & 0x7fff) << 16) | second, offset + 4
    return first, offset + 2


def _parse_string_pool(data, offset, size):
    if size < 28:
        fail("Android manifest has a truncated string pool")
    count, _, flags, strings_start = struct.unpack_from("<IIII", data, offset + 8)
    if count > 100_000 or 28 + count * 4 > size:
        fail("Android manifest string pool is invalid")
    utf8 = bool(flags & 0x100)
    strings = []
    for index in range(count):
        relative = struct.unpack_from("<I", data, offset + 28 + index * 4)[0]
        cursor = offset + strings_start + relative
        if cursor >= offset + size:
            fail("Android manifest string offset is invalid")
        if utf8:
            _, cursor = _read_length8(data, cursor)
            byte_length, cursor = _read_length8(data, cursor)
            end = cursor + byte_length
            if end >= offset + size:
                fail("Android manifest UTF-8 string is truncated")
            strings.append(data[cursor:end].decode("utf-8"))
        else:
            char_length, cursor = _read_length16(data, cursor)
            end = cursor + char_length * 2
            if end + 2 > offset + size:
                fail("Android manifest UTF-16 string is truncated")
            strings.append(data[cursor:end].decode("utf-16le"))
    return strings


def count_internet_permission_declarations(manifest):
    if len(manifest) < 8 or struct.unpack_from("<H", manifest)[0] != 0x0003:
        fail("AndroidManifest.xml is not binary XML")
    strings = []
    count = 0
    offset = 8
    while offset + 8 <= len(manifest):
        chunk_type, header_size, size = struct.unpack_from("<HHI", manifest, offset)
        if size < 8 or offset + size > len(manifest):
            fail("Android manifest contains an invalid chunk")
        if chunk_type == 0x0001:
            strings = _parse_string_pool(manifest, offset, size)
        elif chunk_type == 0x0102:
            ext = offset + header_size
            if ext + 20 > offset + size:
                fail("Android manifest start-element chunk is truncated")
            element_name = struct.unpack_from("<I", manifest, ext + 4)[0]
            attribute_start, attribute_size, attribute_count = struct.unpack_from(
                "<HHH", manifest, ext + 8
            )
            if element_name >= len(strings) or attribute_size < 20:
                fail("Android manifest start-element metadata is invalid")
            element = strings[element_name]
            if element in ("uses-permission", "uses-permission-sdk-23"):
                attrs = ext + attribute_start
                for index in range(attribute_count):
                    attr = attrs + index * attribute_size
                    if attr + 20 > offset + size:
                        fail("Android manifest attribute is truncated")
                    namespace, name, raw = struct.unpack_from("<III", manifest, attr)
                    value_type = manifest[attr + 15]
                    value_data = struct.unpack_from("<I", manifest, attr + 16)[0]
                    if (namespace < len(strings) and name < len(strings)
                            and strings[namespace] ==
                            "http://schemas.android.com/apk/res/android"
                            and strings[name] == "name"):
                        value = raw if raw != 0xffffffff else value_data
                        if value_type == 0x03 and value < len(strings):
                            if strings[value] == "android.permission.INTERNET":
                                count += 1
        offset += size
    return count


def verify_internet_permission(label, manifest):
    count = count_internet_permission_declarations(manifest)
    if count != 1:
        fail(f"{label} declares android.permission.INTERNET {count} times; expected exactly once")


def verify_packer_jar(jar_path):
    jar, _ = read_zip(jar_path)
    for required in (
        "io/qpair/packer/Main.class", "io/qpair/packer/Signing.class",
        "com/android/apksig/ApkSigner.class", "io/qpair/core/classes.dex",
        "lib/arm64-v8a/libqpair.so", "lib/armeabi-v7a/libqpair.so",
        "META-INF/licenses/apksig-LICENSE",
    ):
        if required not in jar:
            fail(f"packer jar missing {required}")
    for name, data in jar.items():
        if name.startswith("io/qpair/packer/") and name.endswith(".class"):
            check_strings("packer class:" + name, data, bad=PACKER_LAYOUT_BAD)
    check_strings("embedded stub dex", jar["io/qpair/core/classes.dex"],
                  bad=BAD)
    dex = jar["io/qpair/core/classes.dex"]
    for cls in (
        b"Qpair", b"QpairFactory", b"QpairGateActivity", b"QpairService",
        b"QpairProvider", b"QpairGateActivity2", b"QpairActivity",
        b"QpairRunner", b"QpairClient", b"QpairGate", b"QpairState",
        b"QpairData", b"QpairBlob", b"QpairBootstrapResult",
    ):
        if cls not in dex:
            fail(f"stub dex missing class {cls.decode()}")
    for old in (b"Crypto", b"QPairApplication", b"QPairQpairGateActivity2",
                b"QPairQpairActivity", b"QPairProviderProxy"):
        if old in dex:
            fail(f"stub dex still contains {old.decode()}")
    print("[verify] packer jar and stub dex contain no forbidden layout strings")
    return jar


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--jar-only":
        verify_packer_jar(sys.argv[2])
        return
    if len(sys.argv) != 4:
        fail("usage: verify_artifact.py <packer.jar> <protected.apk> <protected.apks>")
    jar_path, apk_path, apks_path = sys.argv[1:]
    config_values = fixture_config_values()
    verify_packer_jar(jar_path)

    apk, apk_sizes = read_zip(apk_path)
    for required in (
        "classes.dex", "AndroidManifest.xml",
        "lib/arm64-v8a/libqpair.so", "lib/armeabi-v7a/libqpair.so",
    ):
        if required not in apk:
            fail(f"protected APK missing {required}")
    verify_asset_layout("protected APK", apk, apk_sizes, config_values, True)
    verify_internet_permission("protected APK", apk["AndroidManifest.xml"])
    for name, data in apk.items():
        check_strings("protected APK:" + name, data, config_values)
    if b"QPAIR_SAMPLE_OK" in apk["classes.dex"]:
        fail("protected APK classes.dex contains plaintext sample")
    manifest = apk["AndroidManifest.xml"]
    for marker in (
        "Qpair", "QpairFactory", "QpairGateActivity", "QpairService",
        "QpairProvider", "QpairGateActivity2", "appComponentFactory",
        "io.qpair.core.QpairProvider",
    ):
        if marker.encode() not in manifest and marker.encode("utf-16le") not in manifest:
            fail(f"protected manifest missing {marker}")

    apks_data = Path(apks_path).read_bytes()
    check_strings("protected APKS", apks_data, config_values)
    with zipfile.ZipFile(apks_path) as bundle:
        splits = [name for name in bundle.namelist() if name.endswith(".apk")]
        if len(splits) < 2:
            fail("protected APKS has fewer than 2 splits")
        for split_name in splits:
            split_data = bundle.read(split_name)
            check_strings("protected APKS:" + split_name, split_data, config_values)
            with zipfile.ZipFile(io.BytesIO(split_data)) as split:
                entries = {name: split.read(name) for name in split.namelist()
                           if not name.endswith("/")}
                sizes = {item.filename: item.file_size for item in split.infolist()
                         if not item.filename.endswith("/")}
                for entry_name, entry_data in entries.items():
                    check_strings("protected APKS:" + split_name + ":" + entry_name,
                                  entry_name.encode() + entry_data, config_values)
                verify_asset_layout("protected APKS:" + split_name, entries, sizes,
                                    config_values, split_name.endswith("base.apk"))
                if split_name.endswith("base.apk"):
                    if "classes.dex" not in entries:
                        fail("protected APKS base split missing stub dex")
                    if "AndroidManifest.xml" not in entries:
                        fail("protected APKS base split missing manifest")
                    verify_internet_permission("protected APKS base split",
                                               entries["AndroidManifest.xml"])
                elif any(name.endswith(".dex") for name in entries):
                    fail(f"{split_name} still carries a plaintext dex")
    print(f"[verify] OK jar={jar_path} apk={apk_path} apks={apks_path} "
          f"splits={len(splits)}")


if __name__ == "__main__":
    main()
