#!/usr/bin/env bash
# Builds pinned, SHA256-verified static libcurl + mbedTLS for one Android ABI.
# Usage: build_native_deps.sh <NDK_DIR> <ABI> <INSTALL_PREFIX>
# Results are cached under .cache/qpair-native-deps (keyed by versions+ABI);
# consumers never run this: it is build-time only, zero consumer setup.
set -euo pipefail

NDK="${1:?NDK dir}"
ABI="${2:?ABI}"
PREFIX="${3:?install prefix}"

CURL_VERSION="8.24.0"
CURL_SHA256="879678355aba249bff88332d297dae28c606dbd435720faa52d166c2abf15ef4"
CURL_URL="https://curl.se/download/curl-${CURL_VERSION}.tar.gz"
# mbedTLS 3.6 LTS (supported to Mar 2027). Revisit 4.x once curl's backend
# support is proven in CI; do not bump without re-running emulator + TLS tests.
MBEDTLS_VERSION="3.6.8"
MBEDTLS_SHA256="bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b"
MBEDTLS_URL="https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-${MBEDTLS_VERSION}/mbedtls-${MBEDTLS_VERSION}.tar.bz2"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CACHE="${QPAIR_DEPS_CACHE:-$ROOT/.cache/qpair-native-deps}"
SRC="$CACHE/src"
MARKER="$PREFIX/.qpair-deps-curl${CURL_VERSION}-mbedtls${MBEDTLS_VERSION}-$ABI"
if [ -f "$MARKER" ] && [ -f "$PREFIX/lib/libcurl.a" ]; then
  echo "native deps cache hit: $ABI curl $CURL_VERSION mbedtls $MBEDTLS_VERSION"
  exit 0
fi
command -v cmake >/dev/null || { echo "cmake required to build native deps" >&2; exit 1; }
mkdir -p "$SRC" "$PREFIX"

fetch() {  # url sha256 outfile
  if [ ! -f "$3" ]; then curl -fsSL --retry 3 -o "$3.tmp" "$1" && mv "$3.tmp" "$3"; fi
  python3 - "$2" "$3" <<'PY'
import hashlib, sys
want, path = sys.argv[1], sys.argv[2]
got = hashlib.sha256(open(path, 'rb').read()).hexdigest()
if got != want:
    sys.exit(f"SHA256 mismatch for {path}: {got} != {want}")
print(f"SHA256 OK {path}")
PY
}
fetch "$CURL_URL" "$CURL_SHA256" "$SRC/curl-${CURL_VERSION}.tar.gz"
fetch "$MBEDTLS_URL" "$MBEDTLS_SHA256" "$SRC/mbedtls-${MBEDTLS_VERSION}.tar.bz2"
[ -d "$SRC/curl-${CURL_VERSION}" ] || tar -xzf "$SRC/curl-${CURL_VERSION}.tar.gz" -C "$SRC"
[ -d "$SRC/mbedtls-${MBEDTLS_VERSION}" ] || tar -xjf "$SRC/mbedtls-${MBEDTLS_VERSION}.tar.bz2" -C "$SRC"

TOOLCHAIN="$NDK/build/cmake/android.toolchain.cmake"
[ -f "$TOOLCHAIN" ] || { echo "Android CMake toolchain not found: $TOOLCHAIN" >&2; exit 1; }
JOBS="$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"
COMMON=(-DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN" -DANDROID_ABI="$ABI"
        -DANDROID_PLATFORM=android-26 -DCMAKE_BUILD_TYPE=Release
        -DCMAKE_C_FLAGS="-Os -ffunction-sections -fdata-sections -fvisibility=hidden"
        -DCMAKE_INSTALL_PREFIX="$PREFIX")

MBED_BUILD="$CACHE/build-mbedtls-$ABI"
cmake -S "$SRC/mbedtls-${MBEDTLS_VERSION}" -B "$MBED_BUILD" "${COMMON[@]}" \
  -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF \
  -DUSE_SHARED_MBEDTLS_LIBRARY=OFF -DUSE_STATIC_MBEDTLS_LIBRARY=ON \
  -DMBEDTLS_FATAL_WARNINGS=OFF >/dev/null
cmake --build "$MBED_BUILD" -j"$JOBS" >/dev/null
cmake --install "$MBED_BUILD" >/dev/null

CURL_BUILD="$CACHE/build-curl-$ABI"
cmake -S "$SRC/curl-${CURL_VERSION}" -B "$CURL_BUILD" "${COMMON[@]}" \
  -DBUILD_SHARED_LIBS=OFF -DBUILD_STATIC_LIBS=ON -DBUILD_CURL_EXE=OFF \
  -DBUILD_TESTING=OFF -DBUILD_EXAMPLES=OFF -DBUILD_LIBCURL_DOCS=OFF \
  -DENABLE_CURL_MANUAL=OFF -DHTTP_ONLY=ON \
  -DCURL_USE_MBEDTLS=ON -DCURL_DEFAULT_SSL_BACKEND=mbedtls \
  -DCMAKE_PREFIX_PATH="$PREFIX" \
  -DMBEDTLS_INCLUDE_DIRS="$PREFIX/include" \
  -DMBEDTLS_LIBRARY="$PREFIX/lib/libmbedtls.a" \
  -DMBEDX509_LIBRARY="$PREFIX/lib/libmbedx509.a" \
  -DMBEDCRYPTO_LIBRARY="$PREFIX/lib/libmbedcrypto.a" \
  -DCURL_CA_BUNDLE=none -DCURL_CA_PATH=none -DCURL_CA_FALLBACK=OFF \
  -DCURL_ZLIB=OFF -DCURL_BROTLI=OFF -DCURL_ZSTD=OFF -DUSE_NGHTTP2=OFF \
  -DUSE_NGTCP2=OFF -DCURL_USE_LIBSSH2=OFF -DCURL_USE_GSSAPI=OFF \
  -DUSE_LIBIDN2=OFF -DCURL_USE_LIBPSL=OFF -DENABLE_THREADED_RESOLVER=OFF \
  -DENABLE_IPV6=ON >/dev/null
cmake --build "$CURL_BUILD" -j"$JOBS" >/dev/null
cmake --install "$CURL_BUILD" >/dev/null

mkdir -p "$PREFIX/share/licenses"
cp "$SRC/curl-${CURL_VERSION}/COPYING" "$PREFIX/share/licenses/curl-COPYING"
cp "$SRC/mbedtls-${MBEDTLS_VERSION}/LICENSE" "$PREFIX/share/licenses/mbedtls-LICENSE" 2>/dev/null || \
  cp "$SRC/mbedtls-${MBEDTLS_VERSION}/LICENSES/Apache-2.0.txt" "$PREFIX/share/licenses/mbedtls-LICENSE"
touch "$MARKER"
echo "native deps built: $ABI curl $CURL_VERSION mbedtls $MBEDTLS_VERSION -> $PREFIX"
ls -lh "$PREFIX/lib/libcurl.a" "$PREFIX/lib/libmbedtls.a" "$PREFIX/lib/libmbedcrypto.a"
