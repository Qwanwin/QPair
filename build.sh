#!/usr/bin/env bash
# QPair build: desktop JAR packer/runtime + Android APK/APKS shell.
#
# Outputs:
#   dist/qpair.jar                  all-in-one packer (JAR/APK/APKS) + runtime
#   dist/qpair-runtime.jar          desktop runtime + native libs
#   dist/native/<platform>/         desktop native library
#   dist/android/classes.dex        Android stub dex
#   dist/android/lib/<abi>/         Android native libraries
#   dist/sample-qpair.jar           packed desktop sample
#   dist/sample.apk                 unpacked Android sample (debug-signed)
#   dist/sample-qpair.apk           packed Android sample (debug-signed)
#   dist/sample-qpair.apks          packed APKS sample (base + config split)
#
# The Supabase link is baked hidden into the native libraries from
# QPAIR_SUPABASE_URL + QPAIR_SUPABASE_ANON_KEY (CI secrets). Android may use
# a different origin via QPAIR_ANDROID_SUPABASE_URL (emulator mock tests use
# http://10.0.2.2:8765 while desktop uses http://127.0.0.1:8765). Without
# them the native lib reports supabaseConfigured=false and fails closed.
#
# Needs: JDK 17+, Python 3, a C++ compiler. Android outputs additionally
# need an SDK (build-tools + platform) and NDK; set QPAIR_REQUIRE_ANDROID=1
# to fail instead of skipping Android when they are missing (CI does).
set -euo pipefail
cd "$(dirname "$0")"

OS="$(uname -s)"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
esac
case "$OS" in
  Linux) PLATFORM="linux-$ARCH"; LIB="libqpair_native.so" ;;
  Darwin) PLATFORM="macos-$ARCH"; LIB="libqpair_native.dylib" ;;
  *) echo "unsupported OS for native build: $OS" >&2; exit 1 ;;
esac

JAVA_HOME="${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")}"
CXX="${CXX:-$(command -v g++ || command -v clang++)}"
rm -rf build dist
mkdir -p build/classes build/generated/desktop build/generated/android \
  "dist/native/$PLATFORM" dist/android/lib

# ---------- native config (desktop + Android origins) ----------
python3 tools/gen_native_config.py build/generated/desktop/qpair_config.h
if [ -n "${QPAIR_ANDROID_SUPABASE_URL:-}" ]; then
  QPAIR_SUPABASE_URL="$QPAIR_ANDROID_SUPABASE_URL" \
    python3 tools/gen_native_config.py build/generated/android/qpair_config.h
else
  cp build/generated/desktop/qpair_config.h build/generated/android/qpair_config.h
fi

# ---------- desktop Java (core runtime + packer, no Android sources) ----------
find runtime/src/main/java/io/qpair/core packer/src/main/java -name '*.java' \
  > build/sources.txt
javac -encoding UTF-8 -d build/classes @build/sources.txt

# ---------- desktop native ----------
"$CXX" -O2 -fPIC -shared -std=c++17 -fvisibility=hidden \
  -Ibuild/generated/desktop \
  -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/linux" -I"$JAVA_HOME/include/darwin" \
  runtime/src/main/cpp/qpair_native.cpp -o "dist/native/$PLATFORM/$LIB" \
  -ldl 2>/dev/null || \
"$CXX" -O2 -fPIC -shared -std=c++17 -fvisibility=hidden \
  -Ibuild/generated/desktop \
  -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/linux" -I"$JAVA_HOME/include/darwin" \
  runtime/src/main/cpp/qpair_native.cpp -o "dist/native/$PLATFORM/$LIB"
mkdir -p "build/classes/natives/$PLATFORM"
cp "dist/native/$PLATFORM/$LIB" "build/classes/natives/$PLATFORM/$LIB"

printf 'Main-Class: io.qpair.packer.Main\n' > build/manifest.mf
jar cfm dist/qpair.jar build/manifest.mf -C build/classes .
jar cf dist/qpair-runtime.jar -C build/classes io -C build/classes natives

echo "== native check =="
java -jar dist/qpair.jar native-check

# ---------- desktop sample: pack + run through the mock Supabase ----------
mkdir -p build/sample-classes
find sample -name '*.java' > build/sample-sources.txt
javac -encoding UTF-8 -d build/sample-classes @build/sample-sources.txt
jar cfe build/sample.jar demo.Hello -C build/sample-classes .
java -jar dist/qpair.jar --in build/sample.jar --out dist/sample-qpair.jar \
  --main demo.Hello --app-id demo.hello | tee build/sample-jar-pack.log
JAR_LICENSE="$(sed -n 's/.*license_key  = //p' build/sample-jar-pack.log | awk '{print $1}')"
JAR_KEY="$(sed -n 's/.*key_b64      = //p' build/sample-jar-pack.log | awk '{print $1}')"
case "${QPAIR_SUPABASE_URL:-}" in
  *127.0.0.1*|*localhost*)
    echo "== desktop sample run (mock Supabase) =="
    QPAIR_MOCK_APP_ID=demo.hello QPAIR_MOCK_LICENSE="$JAR_LICENSE" \
      QPAIR_MOCK_KEY_B64="$JAR_KEY" QPAIR_MOCK_PORT=8765 \
      python3 tools/mock_supabase.py > build/mock.log 2>&1 &
    MOCK_PID=$!
    trap 'kill $MOCK_PID 2>/dev/null || true' EXIT
    for _ in $(seq 1 30); do
      curl -fsS http://127.0.0.1:8765/health >/dev/null 2>&1 && break
      sleep 0.3
    done
    QPAIR_LICENSE_KEY="$JAR_LICENSE" java -jar dist/sample-qpair.jar
    kill "$MOCK_PID" 2>/dev/null || true
    trap - EXIT
    ;;
  *)
    echo "desktop sample run skipped (needs a local mock Supabase URL)"
    ;;
esac

# ---------- Android ----------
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

  # Stub dex: core (minus desktop-only launcher/classloader) + android shell.
  mkdir -p build/android-classes build/android-dex
  find runtime/src/main/java/io/qpair/core runtime/src/main/java/io/qpair/android \
      -name '*.java' ! -name 'QPairLauncher.java' ! -name 'QPairClassLoader.java' \
      > build/android-sources.txt
  javac -encoding UTF-8 -source 11 -target 11 -bootclasspath "$ANDROID_JAR" \
    -classpath "$ANDROID_JAR" -d build/android-classes @build/android-sources.txt
  "$BUILD_TOOLS/d8" --min-api 26 --lib "$ANDROID_JAR" \
    --output build/android-dex \
    $(find build/android-classes -name '*.class')
  cp build/android-dex/classes.dex dist/android/classes.dex

  # Native libraries per ABI (static libc++: no extra .so in the APK).
  NDK_BIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
  [ -d "$NDK_BIN" ] || NDK_BIN="$NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin"
  for spec in "arm64-v8a:aarch64-linux-android26" \
              "armeabi-v7a:armv7a-linux-androideabi26" \
              "x86_64:x86_64-linux-android26" \
              "x86:i686-linux-android26"; do
    ABI="${spec%%:*}"; TARGET="${spec##*:}"
    mkdir -p "dist/android/lib/$ABI"
    "$NDK_BIN/$TARGET-clang++" -O2 -fPIC -shared -std=c++17 -fvisibility=hidden \
      -static-libstdc++ -s -Ibuild/generated/android \
      runtime/src/main/cpp/qpair_native.cpp \
      -o "dist/android/lib/$ABI/libqpair_native.so"
    echo "native $ABI built"
  done

  # Sample APK (original, debug-signed) with aapt2 + d8, no Gradle.
  mkdir -p build/sample-android-classes build/sample-android-dex
  find sample-android/src -name '*.java' > build/sample-android-sources.txt
  javac -encoding UTF-8 -source 11 -target 11 -bootclasspath "$ANDROID_JAR" \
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
    --out dist/sample.apk build/sample-aligned.apk

  # Pack the sample APK; capture license/share for the emulator VM test.
  ANDROID_HOME="$SDK" java -jar dist/qpair.jar \
    --input dist/sample.apk --output dist/sample-qpair.apk --debug-sign \
    | tee build/sample-pack.log
  {
    echo "QPAIR_MOCK_APP_ID=io.qpair.sample"
    echo "QPAIR_MOCK_LICENSE=$(sed -n 's/.*license_key  = //p' build/sample-pack.log | awk '{print $1}')"
    echo "QPAIR_MOCK_KEY_B64=$(sed -n 's/.*key_b64      = //p' build/sample-pack.log | awk '{print $1}')"
  } > build/sample-pack.env
  "$BUILD_TOOLS/apksigner" verify --verbose dist/sample-qpair.apk
  "$BUILD_TOOLS/aapt2" dump badging dist/sample-qpair.apk | head -5

  # APKS sample: base.apk + a config split carrying its own dex.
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
    bundle.write('dist/sample.apk', 'base.apk')
    bundle.write('build/split-unsigned.apk', 'splits/config.en.apk')
    bundle.writestr('toc.pb', b'')
PY
  ANDROID_HOME="$SDK" java -jar dist/qpair.jar \
    --input build/sample.apks --output dist/sample-qpair.apks --debug-sign \
    | tee build/sample-apks-pack.log

  # Structural verification of the packed artifacts.
  python3 - <<'PY'
import io, zipfile

def names(path):
    with zipfile.ZipFile(path) as z:
        return z.namelist(), {n: z.read(n) for n in z.namelist()}

apk_names, apk = names('dist/sample-qpair.apk')
for required in ('classes.dex', 'assets/qpair/config.properties',
                 'assets/qpair/payload/base-classes.qdex',
                 'lib/arm64-v8a/libqpair_native.so',
                 'lib/x86_64/libqpair_native.so'):
    assert required in apk_names, f'missing {required} in packed APK'
manifest = apk['AndroidManifest.xml']
for marker in ('QPairApplication', 'QPairStartupActivity',
               'QPairLicenseActivity', 'QPairProviderProxy',
               'android.permission.INTERNET'):
    assert marker.encode('utf-16-le') in manifest, f'manifest missing {marker}'
assert b'QPAIR_SAMPLE_OK' not in apk['classes.dex'], 'original code leaked into stub dex'
assert b'SampleApplication' not in apk['classes.dex']

apks_names, apks = names('dist/sample-qpair.apks')
assert 'base.apk' in apks_names and 'splits/config.en.apk' in apks_names
with zipfile.ZipFile(io.BytesIO(apks['splits/config.en.apk'])) as split:
    split_names = split.namelist()
assert any(n.startswith('assets/qpair/payload/') and n.endswith('.qdex')
           for n in split_names), 'split dex was not encrypted'
assert 'classes.dex' not in split_names, 'split still carries plaintext dex'
print('packed APK/APKS structure OK')
PY
fi

# The Supabase link must never appear in plaintext in any artifact.
for secret in "${QPAIR_SUPABASE_URL:-}" "${QPAIR_ANDROID_SUPABASE_URL:-}" \
              "${QPAIR_SUPABASE_ANON_KEY:-}"; do
  if [ -n "$secret" ]; then
    for artifact in dist/qpair.jar dist/sample-qpair.jar \
        dist/sample-qpair.apk dist/sample-qpair.apks; do
      if [ -f "$artifact" ] && grep -a -F -q "$secret" "$artifact"; then
        echo "SECRET LEAK: Supabase link found in plaintext in $artifact" >&2
        exit 1
      fi
    done
  fi
done

echo "build OK"
ls -R dist | head -50
