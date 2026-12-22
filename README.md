# QPair

QPair Quick PairIP Protection - `io.qpair.core` / `io.qpair.android`.

PairIP-style shell protection for **ARM Android APK/APKS** only (arm64-v8a + armeabi-v7a; no Linux desktop / x86 target):
the real code is encrypted with AES-256-GCM, a small stub starts first,
checks the license through **Supabase** from native (C++) code, and only
then decrypts and runs the original app. The decryption key is split -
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
           license from encrypted store (entered once, never in the APK)
           native Supabase RPC qpair_get_key_v2 (device-bound, wrapped share)
           payload key = server share XOR native share
           decrypt dex -> code cache (read-only) -> DexClassLoader
           swap LoadedApk.mClassLoader, create original Application
         QPairQpairActivity -> original launcher
         (no/invalid license -> QPairQpairGateActivity2, like PairIP)
```

## Layout

| Path | What |
| --- | --- |
| `packer/` | Packer CLI (`io.qpair.packer.Main`): APK/APKS, binary manifest rewriter |
| `runtime/src/main/java/io/qpair/core/` | Shared runtime: crypto, signed config, Supabase client, native bridge |
| `runtime/src/main/java/io/qpair/android/` | Android stub: Application, startup/license activities, provider proxy |
| `runtime/src/main/cpp/` | Native C++: hidden Supabase link, wrapped-key unwrap, split share, integrity VM |
| `supabase/schema.sql` | Licenses, device activations, `qpair_get_key_v2` RPC (run in SQL Editor) |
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
# Release build: bake your Supabase link hidden into the native libs
QPAIR_SUPABASE_URL=https://<project>.supabase.co \
QPAIR_SUPABASE_ANON_KEY=<anon/publishable key> \
  ./build.sh

```

Outputs: `dist/qpair.jar` (Android packer tool),
`dist/android/classes.dex` + `dist/android/lib/<abi>/libqpair_native.so`
(arm64-v8a, armeabi-v7a only), packed samples.

In CI, set repo secrets `QPAIR_SUPABASE_URL` + `QPAIR_SUPABASE_ANON_KEY`
and re-run the **build** workflow to refresh the release artifact
(`qpair-release`). The link is XOR-encoded into the native library from
secrets - it never appears in the repo, logs, Java bytecode or APK strings
(the build fails if it leaks into an artifact in plaintext).

## Supabase setup

1. Run `supabase/schema.sql` in the Supabase SQL Editor (idempotent;
   migrates v1, revokes the old unwrapped-key RPC, and creates the
   service-role-only registration RPC).
2. Configure the packer's endpoint and an admin/service-role registration
   token once. The endpoint must be the full
   `https://<project>.supabase.co/rest/v1/rpc/qpair_register_pack` URL.
   The token is read from `QPAIR_PACKER_TOKEN` or a private local file:

   ```sh
   install -d -m 700 ~/.config/qpair
   ${EDITOR:-vi} ~/.config/qpair/registration.properties
   chmod 600 ~/.config/qpair/registration.properties
   ```

   File contents:

   ```properties
   endpoint=https://<project>.supabase.co/rest/v1/rpc/qpair_register_pack
   token=<Supabase service-role token>
   ```

   Alternatively, set `QPAIR_PACKER_TOKEN` and `QPAIR_PACKER_ENDPOINT` in
   the environment. The admin token is only used by the local packer; it is
   never embedded in the jar, APK or APKS.
3. Pack with the normal command. Registration is automatic and the command
   prints the generated activation license only after the server confirms:

   ```sh
   java -jar qpair.jar -f app.apk
   ```

   Registration is idempotent for a repeated request. Missing credentials,
   an unavailable server or an RPC error fails the command and does not
   publish a new output artifact. The license itself is stored only as a
   SHA-256 hash; the server share is stored in its protected license row
   through the admin-only RPC.

Licenses support expiry, revocation (`revoked = true`) and a per-license
device cap (`max_devices`); activations are recorded hashed in
`qpair_activations`. The anon key is publishable by design - the license
key is the secret, and tables have RLS with no anon access; only the
security-definer RPC can read them.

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
- First launch shows the license activity; after activation the license is
  stored encrypted (AndroidKeyStore) and later launches go straight in.
  A 72h offline key cache (also KeyStore-encrypted) covers network outages
  unless `--strict` is used.
- AAB input is not packed directly - build an APK/APKS from it first
  (bundletool `build-apks`), pack that, and distribute the APKS/APK.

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
licensing integration. Anyone who can run the app on a device they control
can, with enough effort, instrument it after decryption - the server-side
license/device/revocation checks are the real gate, and they only work
while the app must come back online to activate. Keep licenses per-user,
watch `qpair_activations`, and revoke abuse.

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
