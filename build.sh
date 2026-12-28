#!/usr/bin/env bash
#
# Created by Qwanwin
#



set -euo pipefail
cd "$(dirname "$0")"
export QPAIR_LICENSE_URL="${QPAIR_LICENSE_URL:-${QPAIR_SUPABASE_URL:-}}"
export QPAIR_LICENSE_ANON_KEY="${QPAIR_LICENSE_ANON_KEY:-${QPAIR_SUPABASE_ANON_KEY:-}}"
export QPAIR_ANDROID_LICENSE_URL="${QPAIR_ANDROID_LICENSE_URL:-${QPAIR_ANDROID_SUPABASE_URL:-}}"
export QPAIR_ANDROID_LICENSE_ANON_KEY="${QPAIR_ANDROID_LICENSE_ANON_KEY:-${QPAIR_ANDROID_SUPABASE_ANON_KEY:-}}"

JAVA_HOME="${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")}"
rm -rf build dist
mkdir -p build/classes build/android-classes build/android/lib
if [ "${QPAIR_ALLOW_INSECURE_LOCAL:-}" = "1" ] \
    && [ -z "${QPAIR_ACTIVATION_VERIFY_KEY:-}" ]; then
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
    -out build/qpair-test-signing.pem 2>/dev/null
  openssl pkcs8 -topk8 -nocrypt -in build/qpair-test-signing.pem \
    -outform DER | base64 -w0 > build/qpair-test-signing.pk8.b64
  export QPAIR_ACTIVATION_VERIFY_KEY="$(
    openssl pkey -in build/qpair-test-signing.pem -pubout -outform DER \
      | base64 -w0
  )"
fi
python3 tools/gen_release_config.py "${QPAIR_RELEASE_CONFIG:-config/release.properties}" \
  build/embedded/io/qpair/packer/release.properties

if [ "${QPAIR_SELFHOST:-}" != "1" ]; then
  grep -Eq '^supabase_url=.+' build/embedded/io/qpair/packer/release.properties
  grep -Eq '^publishable_key=.+' build/embedded/io/qpair/packer/release.properties
  grep -Eq '^activation_verify_key=.+' build/embedded/io/qpair/packer/release.properties
fi
if [ -n "${QPAIR_ANDROID_LICENSE_URL:-}" ]; then
  QPAIR_LICENSE_URL="$QPAIR_ANDROID_LICENSE_URL" python3 tools/gen_vm_header.py build/generated/android/vm_header.h
else
  python3 tools/gen_vm_header.py build/generated/android/vm_header.h
fi


APKSIG_VERSION=8.7.3
APKSIG_SHA256=c070ed1394629d74641aa0906f60b2ffa1ee77e6366a1f93437f59717b1aeb89
APKSIG_JAR=build/deps/apksig-$APKSIG_VERSION.jar
mkdir -p build/deps dist
fetch_dep() { f=build/deps/$1; [ -f $f ] || curl -fsSL -o $f https://repo1.maven.org/maven2/$2; echo $3  $f | sha256sum -c -; }
fetch_dep dexlib2-2.5.2.jar org/smali/dexlib2/2.5.2/dexlib2-2.5.2.jar 5a5c8982d8bd7d6e3bb1a0713049e3c78b719ec32b20f6b619885cec30a0dd61
fetch_dep guava-31.1-jre.jar com/google/guava/guava/31.1-jre/guava-31.1-jre.jar a42edc9cab792e39fe39bb94f3fca655ed157ff87a8af78e1d6ba5b07c4a00ab
fetch_dep jsr305-3.0.2.jar com/google/code/findbugs/jsr305/3.0.2/jsr305-3.0.2.jar 766ad2a0783f2687962c8ad74ceecc38a28b9f72a2d085ee438b7813e928d0c7
fetch_dep antlr-runtime-3.5.2.jar org/antlr/antlr-runtime/3.5.2/antlr-runtime-3.5.2.jar ce3fc8ecb10f39e9a3cddcbb2ce350d272d9cd3d0b1e18e6fe73c3b9389c8734
DEXLIB_CP=build/deps/dexlib2-2.5.2.jar:build/deps/guava-31.1-jre.jar:build/deps/jsr305-3.0.2.jar:build/deps/antlr-runtime-3.5.2.jar
if [ ! -f "$APKSIG_JAR" ]; then curl -fsSL -o "$APKSIG_JAR" "https://dl.google.com/dl/android/maven2/com/android/tools/build/apksig/$APKSIG_VERSION/apksig-$APKSIG_VERSION.jar"; fi
echo "$APKSIG_SHA256  $APKSIG_JAR" | sha256sum -c -
find packer/src/main/java -name '*.java' > build/sources.txt
echo runtime/src/main/java/io/qpair/core/QpairData.java >> build/sources.txt
echo runtime/src/main/java/io/qpair/core/QpairBlob.java >> build/sources.txt
javac --release 17 -cp "$APKSIG_JAR:$DEXLIB_CP" -d build/classes @build/sources.txt
mkdir -p build/jar-classes/META-INF/licenses
cp -r build/classes/. build/jar-classes/
mkdir -p build/jar-classes/io/qpair/packer
cp build/embedded/io/qpair/packer/release.properties \
  build/jar-classes/io/qpair/packer/release.properties
cp packer/src/main/resources/io/qpair/packer/exclude-classes.rules \
  build/jar-classes/io/qpair/packer/exclude-classes.rules
(cd build/jar-classes && jar xf ../../$APKSIG_JAR && jar xf ../deps/dexlib2-2.5.2.jar && jar xf ../deps/guava-31.1-jre.jar && jar xf ../deps/jsr305-3.0.2.jar && jar xf ../deps/antlr-runtime-3.5.2.jar)
rm -rf build/jar-classes/META-INF/MANIFEST.MF
mv build/jar-classes/LICENSE build/jar-classes/META-INF/licenses/apksig-LICENSE 2>/dev/null || true
mv build/jar-classes/NOTICE build/jar-classes/META-INF/licenses/apksig-NOTICE 2>/dev/null || true
printf 'Main-Class: io.qpair.packer.Main\n' > build/manifest.mf
jar cfm dist/qpair.jar build/manifest.mf -C build/jar-classes .
echo '[ok] dist/qpair.jar (Android packer)'
javac --release 17 -cp build/classes -d build/classes tools/tests/QpairBlobTest.java
java -cp build/classes QpairBlobTest; javac --release 17 -cp "build/classes:$DEXLIB_CP" -d build/classes tools/tests/MethodVirtualizerWideTest.java; java -cp "build/classes:$DEXLIB_CP" io.qpair.packer.MethodVirtualizerWideTest
javac --release 17 -cp build/classes -d build/classes \
  runtime/src/main/java/io/qpair/core/QpairLicenseEnvelope.java \
  tools/tests/QpairLicenseEnvelopeTest.java
java -cp build/classes QpairLicenseEnvelopeTest
javac --release 17 -cp build/classes -d build/classes tools/tests/PackTraceTest.java
java -cp build/classes io.qpair.packer.PackTraceTest
python3 tools/test_verify_artifact.py
javac --release 17 -d build/classes tools/QpairTestEnvelope.java
python3 tools/test_zero_setup.py


SDK=""
for candidate in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" \
    "$HOME/Android/Sdk" /usr/local/lib/android/sdk /opt/android-sdk \
    /usr/lib/android-sdk; do
  if [ -n "$candidate" ] && [ -d "$candidate/build-tools" ]; then
    SDK="$candidate"; break
  fi
done
NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$NDK" ] && [ -n "$SDK" ] && [ -d "$SDK/ndk" ]; then
  NDK="$(ls -d "$SDK"/ndk/* 2>/dev/null | sort -V | tail -1 || true)"
fi

if [ "${QPAIR_SKIP_ANDROID:-}" = "1" ] || [ -z "$SDK" ] || [ -z "$NDK" ]; then
  if [ "${QPAIR_REQUIRE_ANDROID:-}" = "1" ]; then
    echo "Android SDK/NDK required but not found (SDK='$SDK' NDK='$NDK')" >&2
    exit 1
  fi
  echo "Android build skipped (SDK/NDK not found; set ANDROID_HOME/ANDROID_NDK_HOME)"
else
  BUILD_TOOLS="$(ls -d "$SDK"/build-tools/* | sort -V | tail -1)"
  ANDROID_JAR="$(ls "$SDK"/platforms/android-*/android.jar | sort -V | tail -1)"
  echo "Android SDK: $SDK (build-tools $BUILD_TOOLS)"
  echo "Android NDK: $NDK"


  mkdir -p build/android-classes build/android-dex
  find runtime/src/main/java/io/qpair/core \
      -name '*.java' \
      > build/android-sources.txt
  javac -encoding UTF-8 --release 11 -classpath "$ANDROID_JAR" \
    -classpath "$ANDROID_JAR" -d build/android-classes @build/android-sources.txt
  "$BUILD_TOOLS/d8" --min-api 26 --lib "$ANDROID_JAR" \
    --output build/android-dex \
    $(find build/android-classes -name '*.class')
  cp build/android-dex/classes.dex build/android/classes.dex


  NDK_BIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
  [ -d "$NDK_BIN" ] || NDK_BIN="$NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin"
  for spec in "arm64-v8a:aarch64-linux-android26" \
              "armeabi-v7a:armv7a-linux-androideabi26"; do
    ABI="${spec%%:*}"; TARGET="${spec##*:}"
    DEPS="$PWD/.cache/qpair-native-deps/install-$ABI"
    bash tools/build_native_deps.sh "$NDK" "$ABI" "$DEPS"
    PIN_FLAG=""
    if [ -n "${QPAIR_TLS_PIN:-}" ]; then PIN_FLAG="-DQPAIR_TLS_PIN=\"$QPAIR_TLS_PIN\""; fi
    INSECURE_FLAG=""
    if [ "${QPAIR_ALLOW_INSECURE_LOCAL:-}" = "1" ]; then INSECURE_FLAG="-DQPAIR_ALLOW_INSECURE_LOCAL"; fi
    mkdir -p "build/android/lib/$ABI"
    "$NDK_BIN/$TARGET-clang++" -O2 -fPIC -shared -std=c++17 -fvisibility=hidden \
      -static-libstdc++ -s -Ibuild/generated/android -I"$DEPS/include" \
      -ffunction-sections -fdata-sections -Wl,--gc-sections \
      -Wl,--version-script=runtime/src/main/cpp/exports.map \
      -Wl,--exclude-libs,ALL $PIN_FLAG $INSECURE_FLAG \
      runtime/src/main/cpp/vm.cpp runtime/src/main/cpp/curl_transport.cpp \
      runtime/src/main/cpp/oxorany.cpp \
      "$DEPS/lib/libcurl.a" "$DEPS/lib/libmbedtls.a" \
      "$DEPS/lib/libmbedx509.a" "$DEPS/lib/libmbedcrypto.a" \
      "$DEPS/lib/libeverest.a" "$DEPS/lib/libp256m.a" \
      -o "build/android/lib/$ABI/libqpair.so"
    echo "native $ABI built"
    ls -lh "build/android/lib/$ABI/libqpair.so"
    "$NDK_BIN/llvm-readelf" -d "build/android/lib/$ABI/libqpair.so" | grep NEEDED || true


    if "$NDK_BIN/llvm-nm" -D --undefined-only "build/android/lib/$ABI/libqpair.so" \
        | grep -E "_lxy_oxor|qpair::|Java_io_qpair" ; then
      echo "undefined QPair/oxorany symbols in libqpair.so ($ABI)" >&2; exit 1
    fi
    EXPORTS="$("$NDK_BIN/llvm-nm" -D --defined-only "build/android/lib/$ABI/libqpair.so" \
      | awk '{print $NF}' | sort | tr '\n' ' ')"
    if [ "$EXPORTS" != "ExecuteProgram JNI_OnLoad " ]; then
      echo "unexpected libqpair.so exports ($ABI): $EXPORTS" >&2; exit 1
    fi
    echo "exports $ABI: $EXPORTS"
    mkdir -p build/android/licenses && cp "$DEPS/share/licenses/"* build/android/licenses/
  mkdir -p "build/sample-native/$ABI"
  "$NDK_BIN/$TARGET-clang++" -O2 -fPIC -shared -std=c++17 -s sample-android/cpp/qpair_sample.cpp -static-libstdc++ -llog -Wl,-soname,libqpair_sample.so -o "build/sample-native/$ABI/libqpair_sample.so"
  "$NDK_BIN/$TARGET-clang++" -O2 -fPIC -shared -std=c++17 -s tools/fake_libqpair.cpp -static-libstdc++ -Wl,-soname,libqpair.so -o "build/sample-native/$ABI/fake-libqpair.so"
  done


  mkdir -p build/sample-android-classes build/sample-android-dex
  find sample-android/src -name '*.java' > build/sample-android-sources.txt
  javac -encoding UTF-8 --release 11 -classpath "$ANDROID_JAR" \
    -classpath "$ANDROID_JAR" -d build/sample-android-classes \
    @build/sample-android-sources.txt
  "$BUILD_TOOLS/d8" --min-api 26 --lib "$ANDROID_JAR" \
    --output build/sample-android-dex \
    $(find build/sample-android-classes -name '*.class')
  "$BUILD_TOOLS/aapt2" link -o build/sample-unsigned.apk -I "$ANDROID_JAR" \
    --manifest sample-android/AndroidManifest.xml \
    --min-sdk-version 26 --target-sdk-version 34 \
    --version-code 1 --version-name 1.0
  python3 - <<'PY'
import zipfile
with zipfile.ZipFile('build/sample-unsigned.apk', 'a', zipfile.ZIP_DEFLATED) as apk:
    apk.write('build/sample-android-dex/classes.dex', 'classes.dex')
    for abi in ('arm64-v8a', 'armeabi-v7a'):
        apk.write(f'build/sample-native/{abi}/libqpair_sample.so', f'lib/{abi}/libqpair_sample.so', compress_type=zipfile.ZIP_STORED)
PY
  DEBUG_KS="$HOME/.android/debug.keystore"
  if [ ! -f "$DEBUG_KS" ]; then
    mkdir -p "$HOME/.android"
    keytool -genkeypair -keystore "$DEBUG_KS" -storepass android -keypass android \
      -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
      -dname "CN=Android Debug,O=Android,C=US" >/dev/null 2>&1
  fi
  "$BUILD_TOOLS/zipalign" -p -f 4 build/sample-unsigned.apk build/sample-aligned.apk
  "$BUILD_TOOLS/apksigner" sign --ks "$DEBUG_KS" --ks-key-alias androiddebugkey \
    --ks-pass pass:android --key-pass pass:android \
    --out build/sample.apk build/sample-aligned.apk


mkdir -p build/embedded/io/qpair/core build/embedded/lib
cp build/android/classes.dex build/embedded/io/qpair/core/classes.dex
cp -r build/android/lib/. build/embedded/lib/
mkdir -p build/embedded/META-INF/licenses && cp build/android/licenses/* build/embedded/META-INF/licenses/
jar uf dist/qpair.jar -C build/embedded .
echo "[ok] embedded stub dex + libqpair.so + apksig in dist/qpair.jar"

if [ "${QPAIR_COMPILE_ONLY:-}" = "1" ]; then
  python3 tools/verify_artifact.py --jar-only dist/qpair.jar
  echo "compile-only release build OK"
  exit 0
fi


  rm -rf build/f-test && mkdir -p build/f-test
  QPAIR_MOCK_REG_TOKEN=qpair-ci-registration-token \
    QPAIR_MOCK_ACTIVATION_SIGNING_KEY="$(cat build/qpair-test-signing.pk8.b64)" \
    QPAIR_MOCK_PORT=8765 \
    python3 tools/mock_license.py > build/mock-build.log 2>&1 &
  MOCK_PID=$!
  trap 'kill "$MOCK_PID" 2>/dev/null || true' EXIT
  for _ in $(seq 1 30); do
    curl -fsS http://127.0.0.1:8765/health >/dev/null 2>&1 && break
    sleep 0.3
  done
  curl -fsS http://127.0.0.1:8765/health >/dev/null
  unset QPAIR_PACKER_TOKEN QPAIR_PACKER_ENDPOINT
cp dist/qpair.jar build/sample.apk build/f-test/
(cd build/f-test && env -u ANDROID_HOME -u ANDROID_SDK_ROOT QPAIR_KS_PASS=qpair-ci-test java -jar qpair.jar -f sample.apk) | tee build/sample-pack.log
test -f build/f-test/sample-qpair.apk
cp build/f-test/sample-qpair.apk dist/sample-qpair-protected.apk
cp build/f-test/qpair.jks dist/qpair-test.jks
  {
    echo "QPAIR_MOCK_APP_ID=io.qpair.sample"
echo "QPAIR_MOCK_BUILD_ID=$(sed -n 's/^Build registration complete: //p' build/sample-pack.log)"
} > build/sample-pack.env
  "$BUILD_TOOLS/apksigner" verify --verbose dist/sample-qpair-protected.apk

rm -rf build/f-test-apk2apks && mkdir -p build/f-test-apk2apks
cp dist/qpair.jar build/f-test-apk2apks/
cp build/sample.apk build/f-test-apk2apks/app.apk
(cd build/f-test-apk2apks && env -u ANDROID_HOME -u ANDROID_SDK_ROOT java -jar qpair.jar -f app.apk --apks) | tee build/sample-apk2apks-pack.log
test -f build/f-test-apk2apks/app-qpair.apks
cp build/f-test-apk2apks/app-qpair.apks dist/sample-qpair-protected-from-apk.apks
python3 tools/test-native-link.py dist/sample-qpair-protected.apk dist/sample-qpair-protected-from-apk.apks build/sample-native/arm64-v8a/fake-libqpair.so
cp build/sample-native/arm64-v8a/fake-libqpair.so dist/fake-libqpair.so
python3 tools/test-native-audit.py dist/sample-qpair-protected.apk; python3 tools/test-tamper.py dist/sample-qpair-protected.apk
  "$BUILD_TOOLS/aapt2" dump badging dist/sample-qpair-protected.apk | head -5


  mkdir -p build/sample-kill-classes build/sample-kill-dex
  find sample-android/src sample-kill/src -name "*.java" > build/sample-kill-sources.txt
  javac -source 8 -target 8 -cp "$ANDROID_JAR" -d build/sample-kill-classes @build/sample-kill-sources.txt
  "$BUILD_TOOLS/d8" --lib "$ANDROID_JAR" --min-api 26 --output build/sample-kill-dex $(find build/sample-kill-classes -name "*.class")
  "$BUILD_TOOLS/aapt2" link -o build/sample_kill-unsigned.apk -I "$ANDROID_JAR" --manifest sample-kill/AndroidManifest.xml --min-sdk-version 26 --target-sdk-version 34
  python3 - <<PY
import zipfile
with zipfile.ZipFile("build/sample_kill-unsigned.apk", "a", zipfile.ZIP_DEFLATED) as apk:
    apk.write("build/sample-kill-dex/classes.dex", "classes.dex")
    for abi in ("arm64-v8a", "armeabi-v7a"):
        apk.write(f"build/sample-native/{abi}/libqpair_sample.so", f"lib/{abi}/libqpair_sample.so", compress_type=zipfile.ZIP_STORED)
PY
  "$BUILD_TOOLS/zipalign" -p -f 4 build/sample_kill-unsigned.apk build/sample_kill-aligned.apk
  "$BUILD_TOOLS/apksigner" sign --ks "$DEBUG_KS" --ks-key-alias androiddebugkey --ks-pass pass:android --key-pass pass:android --out build/sample_kill.apk build/sample_kill-aligned.apk
  rm -rf build/f-test-kill && mkdir -p build/f-test-kill
  cp dist/qpair.jar build/sample_kill.apk build/f-test-kill/
  (cd build/f-test-kill && env -u ANDROID_HOME -u ANDROID_SDK_ROOT java -jar qpair.jar -f sample_kill.apk) | tee build/sample-kill-pack.log
  cp build/f-test-kill/sample_kill-qpair.apk dist/sample-kill-qpair-protected.apk
  grep -qE "signature-killer:.*(stored original Application io.qpair.sample.SampleApplication|only Application subclass is io.qpair.sample.SampleApplication)" build/sample-kill-pack.log
  grep -q "signature-killer: removed" build/sample-kill-pack.log
  { echo "QPAIR_MOCK_APP_ID=io.qpair.sample"; echo "QPAIR_MOCK_BUILD_ID=$(sed -n 's/^Build registration complete: //p' build/sample-kill-pack.log)"; } > dist/sample-kill-pack.env
  python3 - <<'PY'
import sys, zipfile
sys.path.insert(0, "tools")
from verify_artifact import verify_internet_permission
with zipfile.ZipFile("dist/sample-kill-qpair-protected.apk") as apk:
    assets = [n for n in apk.namelist() if n.startswith("assets/") and not n.endswith("/")]
    assert len(assets) == 1 and apk.read(assets[0]).startswith(bytes((0x93, 0x2d, 0xc7, 0x51)))
    assert b"KillerApplication" not in apk.read("classes.dex")
    verify_internet_permission("sample_kill", apk.read("AndroidManifest.xml"))
print("sample_kill protected OK, original Application restored, INTERNET unique")
PY


  cat > build/split-manifest.xml <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="io.qpair.sample" split="config.en">
    <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34" />
    <application android:hasCode="true" />
</manifest>
XML
  "$BUILD_TOOLS/aapt2" link -o build/split-unsigned.apk -I "$ANDROID_JAR" \
    --manifest build/split-manifest.xml \
    --min-sdk-version 26 --target-sdk-version 34
  python3 - <<'PY'
import zipfile
with zipfile.ZipFile('build/split-unsigned.apk', 'a', zipfile.ZIP_DEFLATED) as apk:
    apk.write('build/sample-android-dex/classes.dex', 'classes.dex')
with zipfile.ZipFile('build/sample.apks', 'w', zipfile.ZIP_STORED) as bundle:
    bundle.write('build/sample.apk', 'base.apk')
    bundle.write('build/split-unsigned.apk', 'splits/config.en.apk')
    bundle.writestr('toc.pb', b'')
PY
  rm -rf build/f-test-apks && mkdir -p build/f-test-apks
cp dist/qpair.jar build/f-test-apks/
cp build/sample.apks build/f-test-apks/app.apks
(cd build/f-test-apks && env -u ANDROID_HOME -u ANDROID_SDK_ROOT java -jar qpair.jar -f app.apks) | tee build/sample-apks-pack.log
test -f build/f-test-apks/app-qpair.apks
cp build/f-test-apks/app-qpair.apks dist/sample-qpair-protected.apks


  python3 - <<'PY'
import io, zipfile

def names(path):
    with zipfile.ZipFile(path) as z:
        return z.namelist(), {n: z.read(n) for n in z.namelist()}

apk_names, apk = names('dist/sample-qpair-protected.apk')
for required in ('classes.dex',
                 'lib/arm64-v8a/libqpair.so',
                 'lib/armeabi-v7a/libqpair.so'):
    assert required in apk_names, f'missing {required} in packed APK'
blobs = [n for n in apk_names if n.startswith('assets/') and apk[n].startswith(bytes((0x93,0x2d,0xc7,0x51)))]
assert len(blobs) == 1, f'expected one protected asset blob, found {blobs}'
assert blobs[0].count('/') == 2 and 'qp' not in blobs[0].lower()
assert not any(n.startswith('assets/qpair/') for n in apk_names)
manifest = apk['AndroidManifest.xml']
for marker in ('Qpair', 'QpairActivity',
               'QpairGateActivity2', 'QpairProvider', 'QpairGateActivity', 'QpairService', 'QpairFactory', 'io.qpair.core.QpairProvider',
               'android.permission.INTERNET'):
    assert marker.encode('utf-16-le') in manifest, f'manifest missing {marker}'
assert b'QPAIR_SAMPLE_OK' not in apk['classes.dex'], 'original code leaked into stub dex'
assert b'SampleApplication' not in apk['classes.dex']

apks_names, apks = names('dist/sample-qpair-protected.apks')
assert 'base.apk' in apks_names and 'splits/config.en.apk' in apks_names
with zipfile.ZipFile(io.BytesIO(apks['splits/config.en.apk'])) as split:
    split_names = split.namelist()
assert 'classes.dex' not in split_names, 'split still carries plaintext dex'
assert not any(n.startswith('assets/') for n in split_names), 'unexpected split asset'
print('packed APK/APKS structure OK')
PY
test -f build/f-test-apks/qpair.jks
test -f build/f-test-apks/keystore.properties
grep -q '^storePassword=' build/f-test-apks/keystore.properties
python3 tools/check_signing.py "$BUILD_TOOLS/apksigner" dist/sample-qpair-protected.apk dist/sample-kill-qpair-protected.apk dist/sample-qpair-protected.apks dist/sample-qpair-protected-from-apk.apks
python3 tools/test_registration.py dist/qpair.jar build/sample.apk
fi

"$BUILD_TOOLS/zipalign" -c -p -v 4 dist/sample-qpair-protected.apk
"$BUILD_TOOLS/apksigner" verify --verbose dist/sample-qpair-protected.apk
python3 tools/verify_artifact.py dist/qpair.jar dist/sample-qpair-protected.apk dist/sample-qpair-protected.apks


for secret in "${QPAIR_LICENSE_URL:-}" "${QPAIR_ANDROID_LICENSE_URL:-}" \
              "${QPAIR_LICENSE_ANON_KEY:-}"; do
  if [ -n "$secret" ]; then
    for artifact in dist/qpair.jar \
        dist/sample-qpair-protected.apk dist/sample-qpair-protected.apks; do
      if [ -f "$artifact" ] && grep -a -F -q "$secret" "$artifact"; then
        echo "SECRET LEAK: License link found in plaintext in $artifact" >&2
        exit 1
      fi
    done
  fi
done

rm -rf build/f-test-clean && mkdir -p build/f-test-clean/home && cp dist/qpair.jar build/sample.apk build/f-test-clean/ && (cd build/f-test-clean && test ! -e config && env -u ANDROID_HOME -u ANDROID_SDK_ROOT -u QPAIR_SUPABASE_URL -u QPAIR_SUPABASE_PUBLISHABLE_KEY -u QPAIR_SUPABASE_ANON_KEY -u QPAIR_ACTIVATION_VERIFY_KEY HOME="$PWD/home" java -jar qpair.jar -f sample.apk --apks > clean-apks.log 2>&1) && ! grep -q "operator configuration required" build/f-test-clean/clean-apks.log && echo "clean-dir embedded config OK: java -jar qpair.jar -f sample.apk --apks (no config folder)"; echo "build OK"
ls -R dist | head -50
