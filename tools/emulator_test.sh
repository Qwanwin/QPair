#!/usr/bin/env bash
#
# Created by Qwanwin
#



set -euox pipefail
cd "$(dirname "$0")/.."

PKG=io.qpair.sample
export QPAIR_ALLOW_INSECURE_LOCAL=1
test -f dist/qpair.jar
test -f build/sample.apk
test -f build/sample_kill.apk

mkdir -p build dist
QPAIR_MOCK_REG_TOKEN=emulator-test-registration-token \
  QPAIR_MOCK_ACTIVATION_SIGNING_KEY="$(cat build/qpair-test-signing.pk8.b64)" \
  QPAIR_MOCK_PORT=8765 QPAIR_MOCK_HOST=0.0.0.0 \
  python3 tools/mock_license.py > build/mock-emulator.log 2>&1 &
MOCK_PID=$!
trap 'kill $MOCK_PID 2>/dev/null || true' EXIT
for _ in $(seq 1 30); do
  curl -fsS http://127.0.0.1:8765/health >/dev/null 2>&1 && break
  sleep 0.3
done
curl -fsS http://127.0.0.1:8765/health
unset QPAIR_PACKER_TOKEN
export QPAIR_PACKER_ENDPOINT=http://127.0.0.1:8765/functions/v1/register-build
export QPAIR_STATE_ORIGIN=http://10.0.2.2:8765
export QPAIR_PACKER_PUBLISHABLE_KEY=qpair-test-anon-key-not-a-secret
base64 -d build/qpair-test-signing.pk8.b64 > build/qpair-test-signing.pk8.der
QPAIR_ACTIVATION_VERIFY_KEY="$(openssl pkey -inform DER -in build/qpair-test-signing.pk8.der -pubout -outform DER 2>/dev/null | base64 -w0)"
export QPAIR_ACTIVATION_VERIFY_KEY
test -n "$QPAIR_ACTIVATION_VERIFY_KEY"
export QPAIR_KS_PASS=qpair-ci-test

echo "== pack and auto-register emulator sample =="
java -jar dist/qpair.jar -f build/sample.apk -o dist/sample-qpair-protected.apk \
  --native-link --debug-sign | tee build/emulator-sample-pack.log
QPAIR_MOCK_APP_ID=io.qpair.sample
QPAIR_MOCK_BUILD_ID=$(sed -n 's/^Build registration complete: //p' build/emulator-sample-pack.log)
test -n "$QPAIR_MOCK_BUILD_ID"

echo "== pack and auto-register signature-killer sample =="
java -jar dist/qpair.jar -f build/sample_kill.apk \
  -o dist/sample-kill-qpair-protected.apk --debug-sign \
  | tee build/emulator-kill-pack.log
QPAIR_KILL_BUILD_ID=$(sed -n 's/^Build registration complete: //p' build/emulator-kill-pack.log)
test -n "$QPAIR_KILL_BUILD_ID"

dump_ui() {
  adb shell rm -f /sdcard/qpair-ui.xml >/dev/null 2>&1 || true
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

tap_retry() {
  local ui xy label
  ui=$(dump_ui)
  if printf %s "$ui" | grep -q "isn't responding"; then label=Wait;
  elif printf %s "$ui" | grep -q 'Activation is temporarily unavailable'; then label=RETRY;
  else return 1; fi
  xy=$(printf %s "$ui" | LABEL="$label" python3 -c 'import os,re,sys; m=re.search(r"text=\""+os.environ["LABEL"]+r"\"[^>]*bounds=\"\[(\d+),(\d+)\]\[(\d+),(\d+)\]\"" ,sys.stdin.read()); print((int(m.group(1))+int(m.group(3)))//2,(int(m.group(2))+int(m.group(4)))//2) if m else sys.exit(1)') || return 1
  echo "gate dialog visible, tapping $label at $xy"
  adb shell input tap $xy >/dev/null 2>&1 || true
}

wait_for_log_retry() {
  local pattern="$1" tries="${2:-90}" i
  for i in $(seq 1 "$tries"); do
    if adb logcat -d 2>/dev/null | grep -q "$pattern"; then return 0; fi
    if [ $((i % 15)) -eq 0 ]; then tap_retry || true; fi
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

echo "== first launch auto-activates without a license prompt =="
adb shell am start -n "$PKG/io.qpair.core.QpairActivity"
wait_for_log_retry 'QPAIR_SAMPLE_APP_OK' 90
wait_for_log 'QPAIR_SAMPLE_PROVIDER_OK'
wait_for_log 'QPAIR_SAMPLE_OK'
sleep 2
ui_contains 'QPAIR_SAMPLE_OK' 20 \
  || { echo "FAIL: sample UI not visible after automatic activation" >&2; dump_ui >&2; adb logcat -d | grep -E 'QPAIR|QPair|AndroidRuntime|FATAL' | tail -80 >&2 || true; exit 1; }
if dump_ui | grep -qE 'License key|License required'; then
  echo "FAIL: default flow exposed a license-entry UI" >&2; exit 1
fi
echo "automatic activation OK"
echo "native-link: sample library must report ExecuteProgram=0"
adb logcat -d | grep -E "QPairSample.*ExecuteProgram=0" || { echo "FAIL: no QPairSample ExecuteProgram=0 log"; adb logcat -d | tail -n 80; exit 1; }
adb logcat -d | grep method-vm || true
adb logcat -d | grep -q "method-vm vmSample=114" || { echo "FAIL: method VM sample !=114"; adb logcat -d | tail -n 80; exit 1; }
curl -fsS http://127.0.0.1:8765/health
echo

echo "== relaunch uses stored automatic activation =="
adb shell am force-stop "$PKG"
adb logcat -c
adb shell am start -n "$PKG/io.qpair.core.QpairActivity"
wait_for_log_retry 'QPAIR_SAMPLE_OK' 60

echo "== failed activation offers retry, not a license-entry form =="
curl -fsS "http://127.0.0.1:8765/test/activation?enabled=0" >/dev/null
adb shell am force-stop "$PKG"
adb shell pm clear "$PKG" >/dev/null
adb logcat -c
adb shell am start -n "$PKG/io.qpair.core.QpairActivity"
wait_for_log 'unlock failed'
ui_contains 'App activation' 25 \
  || { echo "FAIL: activation failure screen missing"; dump_ui >&2; exit 1; }
if dump_ui | grep -q 'License key'; then
  echo "FAIL: default automatic build exposed license input" >&2; exit 1
fi
adb shell am start -n "$PKG/io.qpair.core.QpairActivity" \
  --es qpair_license QPAIR-wrong-license-for-test
sleep 6
if adb logcat -d | grep -q 'QPAIR_SAMPLE_OK'; then
  echo "FAIL: wrong debug license activated the app" >&2; exit 1
fi
curl -fsS "http://127.0.0.1:8765/test/activation?enabled=1" >/dev/null
adb shell am force-stop "$PKG"
adb shell pm clear "$PKG" >/dev/null
adb logcat -c
adb shell am start -n "$PKG/io.qpair.core.QpairActivity"
wait_for_log_retry 'QPAIR_SAMPLE_OK' 90

echo "anti signature-kill: activation rejects a mismatched cert/build"
nonce=$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')
now=$(date +%s)
zeros=$(printf '%064d' 0)
code=$(curl -s -o /dev/null -w '%{http_code}' \
  -X POST http://127.0.0.1:8765/functions/v1/activate-license \
  -H 'Content-Type: application/json' \
  -H 'apikey: qpair-test-anon-key-not-a-secret' \
  -d "{\"buildId\":\"$QPAIR_MOCK_BUILD_ID\",\"appId\":\"$QPAIR_MOCK_APP_ID\",\"packageName\":\"$PKG\",\"certSha256\":\"$zeros\",\"buildHash\":\"$zeros\",\"deviceId\":\"$zeros\",\"devicePublicKey\":\"AA==\",\"nonce\":\"$nonce\",\"timestamp\":$now}")
[ "$code" = 403 ] || { echo "FAIL: server accepted mismatched cert/build ($code)"; exit 1; }
echo "anti signature-kill: re-signed protected APK must fail closed"
APKSIGNER=$(ls $ANDROID_HOME/build-tools/*/apksigner 2>/dev/null | sort -V | tail -1)
[ -n "$APKSIGNER" ] || APKSIGNER=$(command -v apksigner || true)
[ -n "$APKSIGNER" ] || { echo "FAIL: apksigner not available for re-sign test"; exit 1; }
keytool -genkeypair -keystore /tmp/attacker.keystore -alias attacker -keyalg RSA -keysize 2048 -validity 365 -storepass android -keypass android -dname "CN=Attacker,O=Test,C=US" >/dev/null 2>&1
"$APKSIGNER" sign --ks /tmp/attacker.keystore --ks-pass pass:android --key-pass pass:android --out /tmp/sample-resigned.apk dist/sample-qpair-protected.apk
adb uninstall io.qpair.sample >/dev/null 2>&1 || true
adb install /tmp/sample-resigned.apk
adb logcat -c
adb shell am start -n io.qpair.sample/io.qpair.core.QpairActivity || true
sleep 8
if dump_ui | grep -q QPAIR_SAMPLE_OK; then echo "FAIL: re-signed APK opened sample"; exit 1; fi
adb logcat -d | grep -E "INTEGRITY|signing certificate mismatch" || { echo "FAIL: no integrity failure for re-signed APK"; adb logcat -d | tail -n 80; exit 1; }
echo "anti signature-kill OK"
echo "fake libqpair.so: ExecuteProgram-only stub must fail closed"
python3 -c "import zipfile; src=zipfile.ZipFile('dist/sample-qpair-protected.apk'); out=zipfile.ZipFile('/tmp/sample-fake-lib.apk','w'); [out.writestr(i, open('dist/fake-libqpair.so','rb').read() if i.filename.endswith('/libqpair.so') else src.read(i.filename)) for i in src.infolist() if not i.filename.startswith('META-INF/')]; out.close()"
ZIPALIGN=$(ls $ANDROID_HOME/build-tools/*/zipalign 2>/dev/null | sort -V | tail -1)
[ -n "$ZIPALIGN" ] && "$ZIPALIGN" -p -f 4 /tmp/sample-fake-lib.apk /tmp/sample-fake-lib-aligned.apk && mv /tmp/sample-fake-lib-aligned.apk /tmp/sample-fake-lib.apk || true
"$APKSIGNER" sign --ks qpair.jks --ks-pass pass:qpair-ci-test --key-pass pass:qpair-ci-test --ks-key-alias qpair --out /tmp/sample-fake-lib-signed.apk /tmp/sample-fake-lib.apk
adb uninstall io.qpair.sample >/dev/null 2>&1 || true
adb install /tmp/sample-fake-lib-signed.apk
adb logcat -c
adb shell am start -n io.qpair.sample/io.qpair.core.QpairActivity || true
sleep 8
if dump_ui | grep -q QPAIR_SAMPLE_OK; then echo "FAIL: fake libqpair.so opened sample"; exit 1; fi
echo "fake libqpair.so fail-closed OK"
echo "sample_kill: signature-killer APK protected by QPair must run with restored Application"
adb uninstall io.qpair.sample >/dev/null 2>&1 || true
adb install dist/sample-kill-qpair-protected.apk
adb logcat -c
adb shell am start -n io.qpair.sample/io.qpair.core.QpairActivity || true
wait_for_log_retry 'QPAIR_SAMPLE_OK' 90 || { echo "FAIL: sample_kill protected APK did not open"; exit 1; }
adb logcat -d | grep method-vm || true
adb logcat -d | grep -q "method-vm vmSample=114" || { echo "FAIL: sample_kill method VM result missing"; adb logcat -d | tail -n 80; exit 1; }
echo "sample_kill signature-killer recovery OK"

echo "EMULATOR VM TEST OK"
