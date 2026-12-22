#!/usr/bin/env bash
# VM test: packed sample APK in an Android emulator against the mock
# License on the host (10.0.2.2). Run by CI after the emulator boots;
# also runnable locally with an emulator/device attached and
# dist/sample-qpair-protected.apk + build/sample-pack.env present.
set -euo pipefail
cd "$(dirname "$0")/.."

# shellcheck disable=SC1091
set -a; . build/sample-pack.env; set +a
PKG=io.qpair.sample

QPAIR_MOCK_PORT=8765 QPAIR_MOCK_HOST=0.0.0.0 python3 tools/mock_license.py > build/mock-emulator.log 2>&1 &
MOCK_PID=$!
trap 'kill $MOCK_PID 2>/dev/null || true' EXIT
for _ in $(seq 1 30); do
  curl -fsS http://127.0.0.1:8765/health >/dev/null 2>&1 && break
  sleep 0.3
done
curl -fsS http://127.0.0.1:8765/health

dump_ui() {
  adb shell uiautomator dump /sdcard/qpair-ui.xml >/dev/null 2>&1 || true
  adb shell cat /sdcard/qpair-ui.xml 2>/dev/null || true
}

ui_contains() {
  local pattern="$1" tries="${2:-20}" ui
  for _ in $(seq 1 "$tries"); do
    ui=$(dump_ui)
    if printf %s "$ui" | grep -q "$pattern"; then return 0; fi
    if printf %s "$ui" | grep -q responding; then adb shell input tap 855 1363 >/dev/null 2>&1 || true; fi
  sleep 2
 done
 return 1
}

wait_for_log() {
  local pattern="$1" tries="${2:-40}"
  for _ in $(seq 1 "$tries"); do
    if adb logcat -d 2>/dev/null | grep -q "$pattern"; then return 0; fi
    sleep 1
  done
  echo "timed out waiting for log: $pattern" >&2
  adb logcat -d | grep -E 'QPAIR|QPair|AndroidRuntime|FATAL' | tail -60 >&2 || true
  cat build/mock-emulator.log >&2 || true; dump_ui >&2 || true
  return 1
}

echo "== install packed sample =="
adb install -r dist/sample-qpair-protected.apk
adb shell pm clear "$PKG" >/dev/null
adb logcat -c

echo "== first launch must show the license gate, not the app =="
adb shell am start -n "$PKG/io.qpair.core.StartupActivity"
sleep 12
if dump_ui | grep -q 'QPAIR_SAMPLE_OK'; then
  echo "FAIL: original app ran before activation" >&2; exit 1
fi
ui_contains 'License required' 25 \
  || { echo "FAIL: license activity not shown" >&2; dump_ui >&2; adb logcat -d | grep -E 'QPAIR|QPair|AndroidRuntime|FATAL' | tail -80 >&2 || true; exit 1; }
echo "license gate OK"

echo "== wrong license must not activate =="
adb logcat -c
adb shell am start -n "$PKG/io.qpair.core.StartupActivity" \
  --es qpair_license QPAIR-wrong-license-for-test
sleep 6
if adb logcat -d | grep -q 'QPAIR_SAMPLE_OK'; then
  echo "FAIL: wrong license activated the app" >&2; exit 1
fi
echo "wrong license rejected OK"

echo "== correct license activates (debuggable sample test hook) =="
adb shell pm clear "$PKG" >/dev/null
adb logcat -c
adb shell am start -n "$PKG/io.qpair.core.StartupActivity" \
  --es qpair_license "$QPAIR_MOCK_LICENSE"
wait_for_log 'QPAIR_SAMPLE_APP_OK'
wait_for_log 'QPAIR_SAMPLE_PROVIDER_OK'
wait_for_log 'QPAIR_SAMPLE_OK'
sleep 2
dump_ui | grep -q 'QPAIR_SAMPLE_OK' \
  || { echo "FAIL: sample UI not visible after activation" >&2; dump_ui >&2; adb logcat -d | grep -E 'QPAIR|QPair|AndroidRuntime|FATAL' | tail -80 >&2 || true; exit 1; }
curl -fsS http://127.0.0.1:8765/health
echo

echo "== relaunch uses stored license =="
adb shell am force-stop "$PKG"
adb logcat -c
adb shell am start -n "$PKG/io.qpair.core.StartupActivity"
wait_for_log 'QPAIR_SAMPLE_OK'

echo "EMULATOR VM TEST OK"
