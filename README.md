# QPair

QPair Quick PairIP Protection - `io.qpair.core` / `io.qpair.android`.

PairIP-style shell protection for **ARM Android APK/APKS** only (arm64-v8a + armeabi-v7a; no Linux desktop / x86 target):
the real code is encrypted with AES-256-GCM, a small stub starts first,
automatically registers the build during `-f`, and automatically activates
the first device through **Supabase** on first run. Only then does native
(C++) code fetch the wrapped key and decrypt the original app. The decryption key is split -
the server share lives in Supabase, the other share is patched into the
native library at pack time - so neither the APK alone, nor a leaked
server response alone, can decrypt the app.

## How it flows (Android, PairIP-like)

```
packer:  classes*.dex (base + splits) --AES-256-GCM--> one random-path asset blob
         stub dex -> classes.dex, lib/<abi>/libqpair_native.so (share patched in)
         binary manifest rewrite: Application -> QPairApplication,
           launcher -> QPairQpairActivity, providers -> QPairProviderProxy,
           + QPairQpairGateActivity2, + INTERNET permission
         encrypted binary config + ECDSA signature pins package, original classes, cert SHA-256
         strip old signature -> zipalign -> apksigner (your keystore)

runtime: QPairApplication.attachBaseContext
           enumerate assets, decrypt signed config, verify native-pinned key + package + signing certificate
              native bootstrap gate rejects a blob whose signing key hash is not pinned
           native integrity VM (tracer/debugger, strict: root/emulator)
           if needed: create device keypair, auto-activate against Supabase,
             verify/decrypt signed device-bound license; store with AndroidKeyStore
           native Supabase RPC qpair_get_key_v3 (device-bound, daily rotated wrapped share)
           payload key = server share XOR native share
           decrypt dex -> code cache (read-only) -> DexClassLoader
           swap LoadedApk.mClassLoader, create original Application
         QPairQpairActivity -> original launcher
         (network/setup/activation failure -> retry screen; no license-entry form)
```

## Layout

| Path | What |
| --- | --- |
| `packer/` | Packer CLI (`io.qpair.packer.Main`): APK/APKS, binary manifest rewriter |
| `runtime/src/main/java/io/qpair/core/` | Shared runtime: crypto, signed config, Supabase client, native bridge |
| `runtime/src/main/java/io/qpair/android/` | Android stub: Application, startup/license activities, provider proxy |
| `runtime/src/main/cpp/` | Native C++: hidden Supabase link, wrapped-key unwrap, split share, integrity VM |
| `supabase/schema.sql` | Existing licensing/key RPCs, including daily server VM rotation |
| `supabase/migrations/` + `supabase/functions/` | Zero-setup build registration and signed/encrypted device activation |
| `sample-android/` | Android sample used by build/VM tests |
| `tools/` | Native config generator, mock Supabase, emulator VM test |
| `build.sh` | Builds everything; `.github/workflows/build.yml` runs it + emulator VM test |

## Signing keystore (backup this)

Signing is v1 + v2 + v3 for the APK and every APKS split. With the simple
`-f` command and no `--keystore`, QPair creates `qpair.jks` (alias `qpair`)
in the working folder if it does not exist yet, generates a strong password
automatically, and saves it only in the private local `keystore.properties`
file next to the keystore (mode `600` where supported). The password is
never printed or committed; both files are git-ignored. Later runs reuse
`qpair.jks` + `keystore.properties`, or `QPAIR_KS_PASS` / `QPAIR_KEY_PASS`
from the environment if set. **Back up `qpair.jks` and
`keystore.properties` together** in a safe place (for example an encrypted
password-manager attachment): if you lose them or generate a new keystore,
the signing certificate changes, Android will refuse updates over installs
signed with the old key, and QPair's integrity check will fail closed.

## Build

Needs JDK 17+, Python 3, a C++ compiler; Android outputs also need an SDK
(build-tools + platform) and NDK (`ANDROID_HOME` / `ANDROID_NDK_HOME`).

```bash
# Official release: bake public Supabase config into the packer/runtime
QPAIR_SUPABASE_URL=https://<project>.supabase.co \
QPAIR_SUPABASE_ANON_KEY=<anon/publishable key> \
QPAIR_ACTIVATION_VERIFY_KEY=<base64-X509-RSA-public-key> \
  ./build.sh

```

Outputs: `dist/qpair.jar` (Android packer tool),
`dist/android/classes.dex` + `dist/android/lib/<abi>/libqpair_native.so`
(arm64-v8a, armeabi-v7a only), packed samples.

The official release must bake the public project URL, publishable/anon key,
and activation verification public key into `qpair.jar` and the Android
runtime. These are public identifiers/keys, not secrets. For local builds,
`config/release.properties` supplies defaults and the environment can
override them. Placeholder defaults are deliberately rejected by the packer
with an operator-facing setup error. **Never put a service-role key or the
activation signing private key in this file, the JAR, or an APK.**

## Supabase setup

The server operator deploys and configures the service once. End users of the
officially configured packer then need no token, environment variables, or
license input:

1. Apply `supabase/schema.sql` if provisioning a new project (or ensure its
   existing licensing schema is present), then apply
   `supabase/migrations/20261222000000_zero_setup.sql`.
2. Deploy `register-build` and `activate-license` from `supabase/functions/`
   with `supabase functions deploy register-build` and
   `supabase functions deploy activate-license`. Their public invocation is
   enabled in `supabase/config.toml`; each function validates the public
   publishable key itself.
3. Configure Edge Function environment values: `QPAIR_PUBLISHABLE_KEY`
   (same public key used in the release), `QPAIR_RATE_LIMIT_SALT` (random,
   at least 32 characters), and
   `QPAIR_ACTIVATION_SIGNING_KEY` (base64 PKCS#8 RSA private key). Supabase
   provides `SUPABASE_SERVICE_ROLE_KEY` to Edge Functions; if using a custom
   deployment, provide that server-only variable there as well. Keep the
   signing private key and service-role key only in server secrets. Generate
   a matching keypair once; the public X.509 key is used for release
   verification:

   ```sh
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out activation-signing.pem
   openssl pkcs8 -topk8 -nocrypt -in activation-signing.pem -outform DER | base64 -w0
   openssl pkey -in activation-signing.pem -pubout -outform DER | base64 -w0
   ```

4. Bake the public project URL, publishable/anon key, and matching public
   verification key into the official release once (for example via
   `QPAIR_SUPABASE_URL`, `QPAIR_SUPABASE_ANON_KEY`, and
   `QPAIR_ACTIVATION_VERIFY_KEY` when running `build.sh`, or by updating
   `config/release.properties`). This is necessary because no client can
   discover an operator's private Supabase project without some public
   endpoint configuration. Rebuild and distribute `qpair.jar`.
5. The end user only runs:

   ```sh
   java -jar qpair.jar -f app.apk
   ```

   The packer registers using a 20-bit proof-of-work, timestamp, nonce, and
   idempotency key. The server stores the build's server share and returns a
   signed receipt; registration failures do not publish output. On first
   launch, the runtime creates an install keypair, sends package/certificate/
   build bindings and a fresh nonce, then verifies and decrypts a short-lived
   signed device-bound activation token. The token is encrypted at rest with
   AndroidKeyStore; subsequent runs refresh through the existing native key
   RPC and daily rotation/offline-grace behavior.

The old manual/admin registration path remains an optional compatibility
override for existing operators (`QPAIR_PACKER_TOKEN` plus
`QPAIR_PACKER_ENDPOINT`, or the existing private `~/.config/qpair/
registration.properties`). It is not required by the zero-setup path and
continues to print its manually issued license as before. No service-role
secret is embedded in any JAR/APK/APKS.

Builds and device activations are rate-limited and audited server-side;
registration nonces are replay-checked and builds can be revoked by setting
`qpair_builds.revoked = true` (which revokes their licenses). The new tables
have RLS enabled and no anon/authenticated access; only service-role Edge
Functions may call the registration/activation RPCs.

## Pack an Android APK / APKS

Termux / any desktop with Java 17+ - no Android SDK, no ANDROID_HOME, no
external apksigner/zipalign. Stub dex, ARM native library (libqpair.so)
and bundled apksig are inside the single qpair.jar:

```bash
java -jar qpair.jar -f Via_7.3.3.apk   # -> Via_7.3.3-qpair.apk
java -jar qpair.jar -f app.apks        # -> app-qpair.apks (all splits)
```

Output is written next to the input. Signing defaults to the debug key
(~/.android/debug.keystore, created in pure Java if missing), so the
simple command above already produces an installable, signed APK/APKS.

Release signing / old options remain compatible:

```bash
QPAIR_KS_PASS=... QPAIR_KEY_PASS=... java -jar qpair.jar -f app.apk --keystore release.jks --key-alias release
java -jar qpair.jar --input app.apk --output app-qpair.apk --debug-sign
# Options: --strict, --require-installer com.android.vending, --no-sign
```

Notes:

- Sign with the **same keystore** you ship with; its certificate SHA-256 is
  pinned in the signed vm state, so a re-signed APK refuses to start. Without
  a keystore the debug key is used by default.
- The stub requires **API 26+** (Android 8.0). `minSdk` below that warns.
- Every `classes*.dex` in base and splits is encrypted; resources, assets
  and original native libraries are preserved. All dex payloads and the
  signed binary state are stored in one authenticated blob at a per-pack
  random asset path. The runtime enumerates assets to find it; no path
  string or legacy fallback is required.
- The packer ensures the base manifest has exactly one
  `android.permission.INTERNET` declaration, whether or not the input
  already had it. This is checked in both APK and APKS base-module artifacts.
- Each `-f` run writes a sanitized `log.txt` in the output file's parent
  directory (the same as the input directory when using the default output).
  It records input/output names, package, ABIs, native libraries patched or
  skipped, v1/v2/v3 signing status, keystore created/reused status,
  registration status, and warnings. Failures write the stage and a
  sanitized reason when the log directory is writable. It never includes the
  license, server share, passwords, or registration token.
- First launch activates automatically without a license-entry UI; the
  signed/encrypted activation token is stored using AndroidKeyStore, and
  later launches refresh automatically.
  A 72h offline key cache (also KeyStore-encrypted) covers network outages
  unless `--strict` is used.
- AAB input is not packed directly - build an APK/APKS from it first
  (bundletool `build-apks`), pack that, and distribute the APKS/APK.

## Test in a VM (emulator)

CI does this on every push: mock Supabase on the host, build registration,
automatic signed/encrypted activation in an API 34 emulator, then verify the
original Application/provider/activity run from the encrypted payload and
relaunch uses the stored activation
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
  into the native library and checked by the native bootstrap gate before
  the config is decrypted and its signature accepted. The gate uses the
  platform JCA parser/crypto through JNI and returns only verified
  configuration plus encrypted payloads to Java, not the embedded key or
  signature. The patched native share itself remains native. The existing
  derived VM key still crosses the JNI boundary for dex decryption and the
  AndroidKeyStore-backed offline cache. The binary config/signature are
  inside one AES-GCM blob.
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
licensing integration. With no account or user-held secret, the server
cannot cryptographically distinguish a legitimate owner from anyone else
holding the packer JAR; that person can register their own builds. Proof of
work, quotas, package/certificate/build/device binding, short-lived
licenses, pooling/replay/velocity checks, audit, and revocation raise the
cost and limit abuse, but are not authenticated licensing or proof of app
ownership. A rooted or hooked device can ultimately bypass client checks
and inspect decrypted code. The service-role key and activation signing
private key never belong in the JAR/APK; only public service configuration
and verification keys are embedded.

## Native linkage (PairIP-style ExecuteProgram)

Like PairIP, protected native libraries are linked to the protection
library: the packer prepends `DT_NEEDED libqpair.so` to every ARM
library under `lib/<abi>/` that can be patched safely (append-only ELF
rewrite of `.dynstr`/dynamic array; code, relocations, symbols and
existing `DT_NEEDED`/`DT_SONAME` are preserved, patched libraries stay
stored and 4096-aligned, signing happens after patching). Libraries
that cannot be proven safe are left byte-identical and logged as
`native-link skip ...` with the reason; use `--no-native-link` to opt out.

`libqpair.so` exports `ExecuteProgram(const char*)` and runs an integrity
constructor before dependent libraries. `ExecuteProgram` grants nothing
by itself: it only registers the calling library. The gate remains the
signed config, package, cert hash, build hash and server key, enforced
by `vmNativeToken`/`vmVerifyKey`, which fail closed when the
packer-patched share/pubkey-hash slots are absent. A fake `libqpair.so`
that only exports `ExecuteProgram` therefore cannot open the app;
CI verifies this structurally and on the emulator VM (re-signed with the
same debug cert, so only the library differs).

The sample app ships `libqpair_sample.so` (weak `ExecuteProgram`
reference) so `readelf -d` on the protected APK shows
`DT_NEEDED libqpair.so` first, and the emulator log shows
`QPairSample ... ExecuteProgram=0`.

## APK to APKS

```sh
java -jar qpair.jar -f app.apk --apks        # -> app-qpair.apks
java -jar qpair.jar -f app.apk -o out.apks   # same, explicit output
```

The `.apks` contains the protected `base.apk` plus a generated `toc.pb`
(one universal variant, module `base`), ready for split installers.

## Method VM, server program, daily rotation, anti-pooling

- Packer virtualizes suitable static pure-computation methods (dexlib2 shaded into qpair.jar); unsupported methods fall back unchanged with a log. Stubs call the neutral QpairRunner.invoke and native ExecuteProgram/interpreter runs the QVM1 program. Sample vmSample(7,5) must log 114.
- Default: the AES-256-GCM encrypted method program is stored inside the
  same opaque asset blob as the protected dex and signed state.
  `--server-vm` registers the program through the same admin-only RPC.
- Server v3 (qpair_get_key_v3, mock + supabase/schema.sql): one-time challenge (5 min, replay rejected), signed response bound to challenge/key_id/server_time/expiry/grace/program hash/wrapped key, daily UTC key_id qp-YYYYMMDD-v1, expiry at UTC day end, 48h offline grace, quota 60/hour/license+device, pooling flag >10 devices/day/license. Server is entitlement authority; device/cert/build/license are verified server-side in v2 core called by v3.
- Daily rotation rotates the wrapping/authorization key_id and program version; the dex content key itself cannot change daily without re-encrypting dex, so the server only releases it under the current daily entitlement. Strict mode: no cache, current server response required. Non-strict cache: private app storage (SharedPreferences) + AndroidKeyStore AES-GCM, neutral qp names, max 72h (daily expiry + grace), never shared storage, no hardcoded password.
- Neutral visible names: Qpair/QpairRunner/QpairGate and `libqpair.so`;
  the protected blob path is random and contains no QPair marker or extension.
  Native audit checks packaged strings for old asset names, config values,
  backend/RPC/internal/source leaks. Bogus control flow/flattening/instruction
  substitution is applied selectively in the interpreter; JNI exports remain
  for QpairRunner methods (documented limit vs only JNI_OnLoad+ExecuteProgram).
- Tamper: manifest/Application/dex/native/config are bound by signed config + build/cert hashes; virtualized methods genuinely depend on the program, so removing invoke/Qpair classes or replacing Application fails closed. Structural tamper test in tools/test-tamper.py; emulator covers wrong license, resign, fake lib.
- The new pack format is not compatible with old protected APKs. Repack the
  original APK/APKS after applying the schema update; old protected builds
  are not migrated automatically.

The descriptor's AES-GCM wrapper is for removing plaintext strings from the
package and is keyed from the pinned signing public key so it can be opened
before license activation. This does **not** make descriptor contents secret
from someone analyzing the app binary. The signature and native public-key
hash still reject forged/replaced config; dex and method payloads remain
AES-GCM protected by the server/native split key. Obfuscation is not secrecy
against a determined reverse engineer with the app binary.

## Signature-killer input APKs

If the input APK already carries an MT-style signature killer
(`bin.mt.signature.KillerApplication` or similar) as its manifest
Application, the packer does not silently protect the spoofed APK.
It recovers the real Application the killer stored (manifest
meta-data, KillerApplication field strings, or assets, validated
against the Application subclasses actually present in the dex),
restores it as the QPair original Application, and removes the
killer classes from the dex when no app code references them.
If the stored original Application cannot be determined safely
(missing or ambiguous), packing is refused with a clear
`signature-killer:` message instead of producing a broken APK.
`sample_kill` in CI covers this: a signature-killer sample is
protected, the original Application is restored, killer classes
are stripped, and the protected APK runs in the emulator.
