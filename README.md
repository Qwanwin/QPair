# QPair

QPair Quick PairIP Protection - `io.qpair.core` / `io.qpair.android`.

PairIP-style shell protection for **Android APK/APKS** and **JAR** apps:
the real code is encrypted with AES-256-GCM, a small stub starts first,
checks the license through **Supabase** from native (C++) code, and only
then decrypts and runs the original app. The decryption key is split -
the server share lives in Supabase, the other share is patched into the
native library at pack time - so neither the APK/JAR alone, nor a leaked
server response alone, can decrypt the app.

## How it flows (Android, PairIP-like)

```
packer:  classes*.dex (base + splits) --AES-256-GCM--> assets/qpair/payload/*.qdex
         stub dex -> classes.dex, lib/<abi>/libqpair_native.so (share patched in)
         binary manifest rewrite: Application -> QPairApplication,
           launcher -> QPairStartupActivity, providers -> QPairProviderProxy,
           + QPairLicenseActivity, + INTERNET permission
         signed config (ECDSA) pins package, original classes, cert SHA-256
         strip old signature -> zipalign -> apksigner (your keystore)

runtime: QPairApplication.attachBaseContext
           verify signed config + package + pinned signing certificate
           native integrity VM (tracer/debugger, strict: root/emulator)
           license from encrypted store (entered once, never in the APK)
           native Supabase RPC qpair_get_key_v2 (device-bound, wrapped share)
           payload key = server share XOR native share
           decrypt dex -> code cache (read-only) -> DexClassLoader
           swap LoadedApk.mClassLoader, create original Application
         QPairStartupActivity -> original launcher
         (no/invalid license -> QPairLicenseActivity, like PairIP)
```

JAR flow is the same idea on desktop: classes/resources encrypted under
`qpair/payload/`, `QPairLauncher` verifies the signed config, resolves the
key through the native Supabase client, and defines classes from memory.

## Layout

| Path | What |
| --- | --- |
| `packer/` | Packer CLI (`io.qpair.packer.Main`): JAR + APK/APKS, binary manifest rewriter |
| `runtime/src/main/java/io/qpair/core/` | Shared runtime: crypto, signed config, Supabase client, native bridge |
| `runtime/src/main/java/io/qpair/android/` | Android stub: Application, startup/license activities, provider proxy |
| `runtime/src/main/cpp/` | Native C++: hidden Supabase link, wrapped-key unwrap, split share, integrity VM |
| `supabase/schema.sql` | Licenses, device activations, `qpair_get_key_v2` RPC (run in SQL Editor) |
| `sample/`, `sample-android/` | Desktop + Android samples used by build/VM tests |
| `tools/` | Native config generator, mock Supabase, emulator VM test |
| `build.sh` | Builds everything; `.github/workflows/build.yml` runs it + emulator VM test |

## Build

Needs JDK 17+, Python 3, a C++ compiler; Android outputs also need an SDK
(build-tools + platform) and NDK (`ANDROID_HOME` / `ANDROID_NDK_HOME`).

```bash
# Release build: bake your Supabase link hidden into the native libs
QPAIR_SUPABASE_URL=https://<project>.supabase.co \
QPAIR_SUPABASE_ANON_KEY=<anon/publishable key> \
  ./build.sh

java -jar dist/qpair.jar native-check
# platform=linux-x86_64  native=qpair-native/2  supabaseConfigured=true
```

Outputs: `dist/qpair.jar` (all-in-one packer), `dist/qpair-runtime.jar`,
`dist/android/classes.dex` + `dist/android/lib/<abi>/libqpair_native.so`
(arm64-v8a, armeabi-v7a, x86_64, x86), packed samples.

In CI, set repo secrets `QPAIR_SUPABASE_URL` + `QPAIR_SUPABASE_ANON_KEY`
and re-run the **build** workflow to refresh the release artifact
(`qpair-release`). The link is XOR-encoded into the native library from
secrets - it never appears in the repo, logs, Java bytecode or APK strings
(the build fails if it leaks into an artifact in plaintext).

## Supabase setup

1. Run `supabase/schema.sql` in the Supabase SQL Editor (idempotent;
   migrates v1, revokes the old unwrapped-key RPC).
2. Pack an app (below); the packer prints `app_id`, a `license_key` to give
   the user, and the server share `key_b64`.
3. Register it (only the license hash is stored):

```sql
insert into public.qpair_licenses (app_id, license_key_hash, key_b64, max_devices)
values ('com.example.app',
        encode(digest('QPAIR-....', 'sha256'), 'hex'),
        '<key_b64 from packer>', 3);
```

Licenses support expiry, revocation (`revoked = true`) and a per-license
device cap (`max_devices`); activations are recorded hashed in
`qpair_activations`. The anon key is publishable by design - the license
key is the secret, and tables have RLS with no anon access; only the
security-definer RPC can read them.

## Pack an Android APK / APKS

```bash
QPAIR_KS_PASS=... QPAIR_KEY_PASS=... \
java -jar dist/qpair.jar \
  --input app.apk --output app-qpair.apk \
  --keystore release.jks --key-alias release
# APKS (base + splits) works the same with --input app.apks
# Testing only: --debug-sign signs with the Android debug key
# Options: --strict (block debugger/root/emulator),
#          --require-installer com.android.vending
```

Notes:

- Sign with the **same keystore** you ship with; its certificate SHA-256 is
  pinned in the signed config, so a re-signed APK refuses to start. Without
  a keystore the output is unsigned and cannot be installed.
- The stub requires **API 26+** (Android 8.0). `minSdk` below that warns.
- Every `classes*.dex` in base and splits is encrypted; resources, assets
  and original native libraries are untouched. Split payloads are loaded
  from all `splitSourceDirs` at startup.
- First launch shows the license activity; after activation the license is
  stored encrypted (AndroidKeyStore) and later launches go straight in.
  A 72h offline key cache (also KeyStore-encrypted) covers network outages
  unless `--strict` is used.
- AAB input is not packed directly - build an APK/APKS from it first
  (bundletool `build-apks`), pack that, and distribute the APKS/APK.

## Pack a JAR

```bash
java -jar dist/qpair.jar --in app.jar --out app-qpair.jar \
  --main com.example.Main --app-id com.example.app
QPAIR_LICENSE_KEY=QPAIR-.... java -jar app-qpair.jar
```

## Test in a VM (emulator)

CI does this on every push: mock Supabase on the host, packed sample APK
installed in an API 34 emulator, license gate -> wrong license rejected ->
correct license activates -> original Application/provider/activity run from
the encrypted payload -> relaunch uses the stored license
(`tools/emulator_test.sh`, workflow job `emulator-vm`).

Locally:

```bash
QPAIR_SUPABASE_URL=http://127.0.0.1:8765 \
QPAIR_ANDROID_SUPABASE_URL=http://10.0.2.2:8765 \
QPAIR_SUPABASE_ANON_KEY=test-anon-key-1234567890 \
QPAIR_ALLOW_INSECURE_LOCAL=1 QPAIR_REQUIRE_ANDROID=1 ./build.sh
bash tools/emulator_test.sh   # with an emulator/device attached
```

## Security model - and its limits

Stronger than a plain encrypted-dex shell:

- **Split key**: payload key = Supabase share XOR native share patched in
  per pack. The server returns its share wrapped per license+device
  (HMAC-SHA256 keystream); the raw share never crosses the wire or Java.
- **Signed config**: per-pack ECDSA signature over package/original
  classes/payload list/pinned certificate; the public-key hash is patched
  into the native library, so config swaps are rejected in native code.
- **Certificate pinning**: re-signing the APK with another key breaks
  startup. Optional installer pinning (`--require-installer`).
- **Device binding**: activations capped per license, hashed device ids,
  attempt rate-limiting, expiry and revocation server-side.
- **Native integrity VM**: the check program is bytecode for a small
  register VM in C++, bound to package + certificate + patched slots;
  tracer/debugger (and root/emulator in strict mode) refuse to start.
- **Hidden link**: Supabase URL/anon key exist only XOR-encoded in the
  native library, decoded in native memory. Android HTTPS moves bytes via
  a JNI transport (no public libcurl on Android); secrets still originate
  and end in native code.

Honest limits: this is PairIP-**like**, not PairIP. There is no
virtualization of the app's own bytecode and no Play Integrity / Play
licensing integration. Anyone who can run the app on a device they control
can, with enough effort, instrument it after decryption - the server-side
license/device/revocation checks are the real gate, and they only work
while the app must come back online to activate. Keep licenses per-user,
watch `qpair_activations`, and revoke abuse.
