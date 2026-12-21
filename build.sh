#!/usr/bin/env bash
# QPair build: ONE all-in-one jar (dist/qpair.jar = packer + runtime +
# native C++ Supabase lib), plus a packed sample smoke test.
#
# The Supabase link is baked hidden into the native lib at build time from
# QPAIR_SUPABASE_URL + QPAIR_SUPABASE_ANON_KEY (GitHub secrets in CI).
# Never commit those values; without them the build still succeeds but the
# native lib reports supabaseConfigured=false.
#
# Needs: JDK 17+, a C++ compiler (g++/clang++), python3, system libcurl
# at runtime. No Maven/Gradle.
set -euo pipefail
cd "$(dirname "$0")"

OS="$(uname -s)"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
esac
case "$OS" in
  Linux)  PLATFORM="linux-$ARCH";  LIB="libqpair_native.so";    JNI_OS=linux;  LDL="-ldl" ;;
  Darwin) PLATFORM="macos-$ARCH";  LIB="libqpair_native.dylib"; JNI_OS=darwin; LDL="" ;;
  *) echo "unsupported OS for native build: $OS (build on Linux/macOS)" >&2; exit 1 ;;
esac
CXX="${CXX:-$(command -v g++ || command -v clang++ || true)}"
[ -n "$CXX" ] || { echo "need g++ or clang++" >&2; exit 1; }
command -v python3 >/dev/null || { echo "need python3" >&2; exit 1; }
if [ -z "${JAVA_HOME:-}" ]; then
  JAVA_HOME="$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")"
fi
echo "platform=$PLATFORM cxx=$CXX java_home=$JAVA_HOME"

rm -rf build dist
mkdir -p "build/classes/natives/$PLATFORM" build/generated build/sample dist

echo "== native config (hidden Supabase link, from build secrets) =="
python3 tools/gen_native_config.py build/generated/qpair_config.h

echo "== native C++ Supabase lib =="
# shellcheck disable=SC2086
"$CXX" -O2 -std=c++17 -fPIC -shared -fvisibility=hidden -s \
  -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/$JNI_OS" -Ibuild/generated \
  runtime/src/main/cpp/qpair_native.cpp \
  -o "build/classes/natives/$PLATFORM/$LIB" $LDL

echo "== runtime + packer (one jar) =="
find runtime/src/main/java packer/src/main/java -name '*.java' > build/sources.txt
javac -d build/classes @build/sources.txt
jar --create --file dist/qpair.jar --main-class io.qpair.packer.Main -C build/classes .

echo "== native-check =="
NATIVE_CHECK="$(java -jar dist/qpair.jar native-check)"
echo "$NATIVE_CHECK"
case "$NATIVE_CHECK" in *qpair-native*) ;; *) echo "native-check failed" >&2; exit 1 ;; esac

echo "== sample app =="
find sample/src/main/java -name '*.java' > build/sample-sources.txt
javac -d build/sample @build/sample-sources.txt
jar --create --file build/sample.jar --main-class demo.Hello -C build/sample .

echo "== pack sample (all-in-one) =="
PACK_OUT="$(java -jar dist/qpair.jar --in build/sample.jar --out dist/sample-packed.jar --main demo.Hello --app-id sample)"
echo "$PACK_OUT"
KEY_B64="$(printf '%s\n' "$PACK_OUT" | sed -n 's/^KEY_B64=//p')"
test -n "$KEY_B64"

echo "== verify jars: runtime+native inside, no Class-Path, no plaintext link =="
python3 - "$PLATFORM" "$LIB" <<'PY'
import os, sys, zipfile
platform, lib = sys.argv[1], sys.argv[2]
for path in ("dist/qpair.jar", "dist/sample-packed.jar"):
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        manifest = z.read("META-INF/MANIFEST.MF").decode()
        blob = b"".join(z.read(n) for n in names)
    assert "io/qpair/core/QPairLauncher.class" in names, path
    assert "io/qpair/core/NativeSupabase.class" in names, path
    assert f"natives/{platform}/{lib}" in names, (path, names)
    assert "Class-Path" not in manifest, (path, manifest)
    for secret in (os.environ.get("QPAIR_SUPABASE_URL", ""),
                   os.environ.get("QPAIR_SUPABASE_ANON_KEY", ""),
                   os.environ.get("QPAIR_SUPABASE_ANON", "")):
        if secret:
            assert secret.encode() not in blob, f"plaintext secret leaked into {path}"
    print(path, "OK", len(names), "entries")
with zipfile.ZipFile("dist/sample-packed.jar") as z:
    assert "qpair/index.enc" in z.namelist()
assert not os.path.exists("dist/qpair-runtime.jar"), "separate runtime jar must not exist"
print("verify OK: single all-in-one jars, Supabase link hidden in native lib")
PY

echo "== smoke: packed sample ALONE in a temp dir (no runtime jar beside it) =="
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cp dist/sample-packed.jar "$TMP/"
OUT="$(cd "$TMP" && QPAIR_KEY_B64="$KEY_B64" java -jar sample-packed.jar QPair)"
echo "$OUT"
case "$OUT" in *Hello*) ;; *) echo "smoke output unexpected" >&2; exit 1 ;; esac

if [ -z "${QPAIR_SUPABASE_URL:-}" ]; then
  echo "== smoke: native Supabase path (no link baked in this build) =="
  set +e
  NATIVE_OUT="$(cd "$TMP" && QPAIR_LICENSE_KEY=demo java -jar sample-packed.jar QPair 2>&1)"
  NATIVE_RC=$?
  set -e
  echo "$NATIVE_OUT"
  [ "$NATIVE_RC" -ne 0 ]
  case "$NATIVE_OUT" in *"not baked"*) ;; *) echo "expected native not-baked error" >&2; exit 1 ;; esac
fi

echo "== dist =="
ls -lh dist
echo "BUILD OK: dist/qpair.jar (all-in-one) + dist/sample-packed.jar (single runnable jar)"
