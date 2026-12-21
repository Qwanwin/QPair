#!/usr/bin/env bash
# QPair build: runtime lib (separate) + packer + packed sample smoke test.
# No dependencies beyond JDK 17+ (javac/jar) - no Maven/Gradle needed.
set -euo pipefail
cd "$(dirname "$0")"
rm -rf build dist
mkdir -p build/runtime build/packer build/sample dist

echo "== runtime lib =="
find runtime/src/main/java -name '*.java' > build/runtime-sources.txt
javac -d build/runtime @build/runtime-sources.txt
jar --create --file dist/qpair-runtime.jar -C build/runtime .

echo "== packer =="
find packer/src/main/java -name '*.java' > build/packer-sources.txt
javac -cp dist/qpair-runtime.jar -d build/packer @build/packer-sources.txt
# Packer is standalone: shade only Crypto (encryption) into it.
mkdir -p build/packer/io/qpair/core
cp build/runtime/io/qpair/core/Crypto.class build/packer/io/qpair/core/
jar --create --file dist/qpair-packer.jar --main-class io.qpair.packer.Main -C build/packer .

echo "== sample app =="
find sample/src/main/java -name '*.java' > build/sample-sources.txt
javac -d build/sample @build/sample-sources.txt
jar --create --file build/sample.jar --main-class demo.Hello -C build/sample .

echo "== pack sample =="
PACK_OUT="$(java -jar dist/qpair-packer.jar --in build/sample.jar --out dist/sample-packed.jar --main demo.Hello --app-id sample)"
echo "$PACK_OUT"
KEY_B64="$(printf '%s\n' "$PACK_OUT" | sed -n 's/^KEY_B64=//p')"
test -n "$KEY_B64"

echo "== smoke: packed sample via separate runtime lib =="
# qpair-runtime.jar must sit next to sample-packed.jar (manifest Class-Path).
OUT="$(QPAIR_KEY_B64="$KEY_B64" java -jar dist/sample-packed.jar QPair)"
echo "$OUT"
case "$OUT" in
  *"Hello from packed QPair, QPair!"*) echo "SMOKE OK" ;;
  *) echo "SMOKE FAILED" >&2; exit 1 ;;
esac

echo "== smoke: no key must fail =="
if QPAIR_KEY_B64= QPAIR_SUPABASE_URL= QPAIR_SUPABASE_ANON_KEY= QPAIR_LICENSE_KEY= java -jar dist/sample-packed.jar 2>/dev/null; then
  echo "EXPECTED FAILURE WITHOUT KEY" >&2; exit 1
else
  echo "NO-KEY CORRECTLY REJECTED"
fi

ls -l dist
