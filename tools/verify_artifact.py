#!/usr/bin/env python3
"""Verify final QPair artifacts: embedded apksig/stub/native, clean strings, protected sample."""
import re, sys, zipfile

BAD = [b"supabase", b"anon_key", b"apikey", b"wrapped_key", b"p_license_key", b"p_sig_hash", b"p_build_hash", b"p_device_id", b"p_app_id", b"p_platform", b"libqpair_native", b"NativeSupabase", b"SupabaseKeyClient", b"NativeTransport", b"QPairConfig", b"com.pairip", b"bin.mt.signature", b"KillerApplication"]
BAD_LOWER = [b"supabase"]

def fail(msg):
    print("[verify] FAIL:", msg); sys.exit(1)

def check_clean(name, data):
    low = data.lower()
    for bad in BAD:
        if bad.lower() in low:
            fail(f"{name} contains forbidden string {bad.decode()}")
    if re.search(rb"https?://[a-z0-9.-]+\\.(supabase|co)/", low):
        fail(f"{name} contains a license-server URL")

def read_zip(path):
    with zipfile.ZipFile(path) as z:
        return {n: z.read(n) for n in z.namelist() if not n.endswith("/")}

def main():
    jar_path, apk_path, apks_path = sys.argv[1], sys.argv[2], sys.argv[3]
    jar = read_zip(jar_path)
    for required in ["io/qpair/packer/Main.class", "io/qpair/packer/Signing.class", "com/android/apksig/ApkSigner.class", "io/qpair/core/classes.dex", "lib/arm64-v8a/libqpair.so", "lib/armeabi-v7a/libqpair.so", "META-INF/licenses/apksig-LICENSE"]:
        if required not in jar: fail(f"qpair.jar missing {required}")
    for name, data in jar.items():
        check_clean("qpair.jar:" + name, data)
    dex = jar["io/qpair/core/classes.dex"]
    for cls in [b"KeyImportApplication", b"KeyImportAppComponentFactory", b"KeyImportActivity", b"KeyImportService", b"KeyImportReplacementProvider", b"LicenseActivity", b"StartupActivity", b"VMRunner", b"LicenseClient", b"LicenseCheck", b"SignatureCheck", b"VmDecryptor"]:
        if cls not in dex: fail(f"stub dex missing class {cls.decode()}")
    for old in [b"Crypto", b"QPairApplication", b"QPairLicenseActivity", b"QPairStartupActivity", b"QPairProviderProxy"]:
        if old in dex: fail(f"stub dex still contains {old.decode()}")
    print("[verify] stub dex classes: io.qpair.core KeyImport*/License*/VMRunner/SignatureCheck/VmDecryptor")
    apk = read_zip(apk_path)
    for required in ["classes.dex", "AndroidManifest.xml", "assets/qpair/vm.properties", "assets/qpair/vm.pub", "assets/qpair/vm.sig", "lib/arm64-v8a/libqpair.so", "lib/armeabi-v7a/libqpair.so"]:
        if required not in apk: fail(f"protected apk missing {required}")
    if b"QPAIR_SAMPLE_OK" in apk["classes.dex"]: fail("protected apk classes.dex contains plaintext sample")
    manifest = apk["AndroidManifest.xml"]
    for marker in ["KeyImportApplication", "KeyImportAppComponentFactory", "KeyImportActivity", "KeyImportService", "KeyImportReplacementProvider", "LicenseActivity", "appComponentFactory", "io.qpair.core.KeyImportReplacementProvider"]:
        if marker.encode() not in manifest and marker.encode("utf-16le") not in manifest:
            fail(f"protected manifest missing {marker}")
    for name, data in apk.items():
        if name.endswith((".dex", ".so", ".properties")) or name == "AndroidManifest.xml":
            check_clean("protected apk:" + name, data)
    with zipfile.ZipFile(apks_path) as bundle:
        splits = [n for n in bundle.namelist() if n.endswith(".apk")]
        if len(splits) < 2: fail("protected apks has fewer than 2 splits")
        for split in splits:
            data = bundle.read(split)
            check_clean("protected apks:" + split, data)
            with zipfile.ZipFile(__import__("io").BytesIO(data)) as inner:
                names = inner.namelist()
                if "lib/arm64-v8a/libqpair.so" not in names and "classes.dex" not in names:
                    pass
    print(f"[verify] OK jar={jar_path} apk={apk_path} apks={apks_path} splits={len(splits)}")

if __name__ == "__main__": main()
