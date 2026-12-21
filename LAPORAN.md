# QPair Audit Report (LAPORAN)

Date: 2026-12-22. Scope: static audit of every method/function in all 28 files on `main` of `Qwanwin/QPair` (packer, runtime core/Android/native C++, Supabase schema, tools, `build.sh`, CI workflow, samples, README/manifests). No build or device run was performed; findings are from code reading. Severity: C=Critical, H=High, M=Medium, L=Low.

## Verdict

Not production-safe as IP protection. The cryptography primitives (AES-256-GCM, EC P-256 config signing, SHA-256/HMAC) are sound, but the key-release design defeats them: on desktop the native share is never patched in, the integrity token is never used, the server wrapped-key has no authentication or replay protection, device binding can be bypassed with an empty `device_id`, and the brute-force brake rolls back with its own exception. Android is stronger (patched native share, signed config, Keystore cache) but still extracts plaintext DEX to disk and trusts client-side checks that any repackager can remove. Treat QPair as obfuscation plus license gating for honest users, not as protection against the device owner.

## Critical / High findings

1. **C - Desktop JAR natives are unpatched** (`Main.packJar`): it copies runtime natives verbatim and never calls `PackSupport.patchSlot` (only `AndroidPacker` does). Native share and config-pubkey hash slots stay zero, so `verifyConfigKey` returns true for any config and payload key = server share XOR 0. Anyone with the server share (printed by the packer) decrypts offline; config substitution is unrestricted.
2. **C - Integrity token unused** (`QPairLauncher.main`, `QPairApplication.loadPayload`, `NativeSupabase.integrityToken`, native `fetchKey`): the token is fetched, null-checked, then discarded. It is not sent to the server nor bound to key release. Root/tracer/package/cert checks can be skipped by calling the JNI `fetchKey` directly.
3. **C - Empty `device_id` bypasses device binding** (`qpair_resolve_key` in `supabase/schema.sql`): binding is only enforced `if coalesce(p_device_id,'') <> ''`. A direct RPC call with empty device gets the wrapped key on unlimited devices.
4. **C - Rate-limit/attempt log never persists** (`qpair_resolve_key`): the attempt row is inserted, then `raise exception` rolls back the whole transaction, including the insert. The 20-per-15-min brake therefore never counts; pruning only happens on success.
5. **H - Wrapped key has no AEAD/replay protection** (schema `qpair_resolve_key`, native `fetchKey`): XOR with HMAC(license|app|device) keystream, no tag, no client nonce/expiry. A captured response unwraps forever; the license holder can unwrap the server share themselves. Combined with the plaintext native share in the `.so`, the payload key is recoverable offline.
6. **H - Plaintext DEX persists on disk** (`QPairApplication.decryptPayload`): decrypted DEX is written read-only to code cache and left there. Extraction by the app owner/root/backup tooling is trivial after first unlock.
7. **H - Cache grace defeats revocation + clock rollback** (`QPairStore.cachedKey`, `QPairApplication.resolveKey`): on any `NETWORK` error the 72h cached key is used; age uses wall clock, so setting the clock back (negative age) extends it indefinitely. Cache is not bound to appId/license/device/cert/version.
8. **H - Error classification leaks into cache fallback** (native `fetchKey`): HTTP 5xx (incl. PostgREST errors for rate-limit `53400` and misconfiguration) is classified `NETWORK`, triggering retries and cached-key fallback for server-side refusals.
9. **H - Secrets printed / retained** (`Main.main`, `AndroidPacker` result, `build.sh`, CI): license + server share printed to stdout (CI logs), sample pack env file with license/share kept in `build/` and uploaded as a CI artifact.
10. **H - Manifest rewriting gaps** (`BinaryXml.applyRewrites`): only the first MAIN/LAUNCHER activity/alias is gated; other launchers, services, receivers are not; `android:appComponentFactory` is never rewritten, so a custom factory in the encrypted DEX crashes before `Application` (or must stay unprotected). Providers with empty authority are skipped but their class is encrypted.
11. **H - Provider proxy incomplete** (`QPairProviderProxy`): `openFile/openAssetFile/openTypedAssetFile/applyBatch/canonicalize/refresh/getStreamTypes/shutdown` are not delegated (FileProvider breaks); calling-package/identity lives on the proxy, so the real provider sees wrong/null caller; pre-activation writes silently return 0/null (data loss).
12. **M/H - Config injection** (`PackSupport.createConfig`, `Main.packJar` manifest): appId/package/class/installer/provider values are concatenated unescaped into Properties/manifest; newline/`;`/`=` in a value injects or corrupts keys. Non-ASCII is written UTF-8 but read ISO-8859-1 by `Properties.load`.

## Per-file method audit

### packer/.../Main.java
- `main`: packs before license registration; failure orphans the artifact. Prints license + server share together. No validation that natives exist for any platform (can emit an undecryptable JAR silently).
- `packJar`: duplicate zip entries / payload name collisions not checked; runtime classes added without verifying presence; key wiping only on success path (no `finally`); manifest header injection via appId/mainClass CRLF; signature entries stripped but other `META-INF` metadata handling is inconsistent.
- `parseArgs`: unknown flags silently accepted; a flag value starting with `--` is consumed as a value; duplicates overwrite; no `--flag=value` support.
- `defaultOutput`, `envOr`, `usage`, constructor: OK; `envOr` cannot distinguish unset from empty.

### packer/.../AndroidPacker.java (+ PackSupport in same file)
- `pack`: `.apks` detected by extension only; split package names not verified against base; multiple base candidates - first wins silently; split label sanitization can collide, producing duplicate payload names that overwrite each other at decrypt time; minSdk < 26 only warned, still packs a broken APK; key wiping only on success; server share returned in an immutable `String` result.
- `packOneApk`: duplicate entries make `writeZip` throw; entry alignment extras lost (only STORED/DEFLATED preserved); stale `assets/qpair/*` removed (good); split manifests not rewritten (providers/factory in splits unhandled); QPair natives added only to base, ABI set taken from base only.
- `readNativeLibs`: malformed `lib/<file>.so` paths misparsed; symlinks followed; no ELF architecture verification of the ABI directory contents; no check that stub DEX contains the proxy/provider classes.
- `alignAndSign`: temp directory with unsigned/signed APK and patched native share is never deleted; external tools run with `inheritIO`, no timeout; `apksigner verify` without min-sdk/scheme pinning.
- `resolveSigning` / debug keystore: predictable debug key, creation race; pinned cert may mismatch runtime first-signer under key rotation/multiple signers.
- `PackSupport.readZip`: unbounded in-memory expansion (zip bomb), duplicate names kept, entry methods normalized on write, timestamps not preserved.
- `PackSupport.writeZip`: duplicate names throw; STORED CRC handled correctly.
- `PackSupport.patchSlot`: patches first magic occurrence without verifying zero padding or slot overlap; value length assumed 32 (truncates/throws otherwise).
- `PackSupport.createConfig`: see finding 12; also no escaping of commas/semicolons in provider specs.
- `PackSupport.findBuildTool`: lexical version sort (`9.0` > `35.0`), trusts env roots, `.bat` handling on Windows fragile.
- `PackSupport.run`: no timeout; interrupt leaves child running.
- `unused()`: dead code.

### packer/.../BinaryXml.java
- `parse`: headerSize/chunk bounds not validated (OOB exceptions instead of clean errors); multiple string pools corrupt index mapping on serialize; attribute start/size/count not validated; null element name NPEs in `fillInfo`; trailing bytes and declared file size ignored; huge string lengths allocate unchecked.
- `fillInfo`: repeated manifest/application/uses-sdk - last wins; `debuggable`/minSdk read from typed data even for reference-typed values (false positives).
- `applyRewrites`: see finding 10; already-packed detection relies only on license-activity name; duplicate provider authorities not checked; no launcher means no startup activity and a license loop; inserted startup activity is exported with the copied intent-filter (including any data/host rules).
- `isLauncher`: counts action/category at any depth inside the filter.
- `findEndElement`: unbalanced input returns file size, inserting elements at an invalid position.
- `serialize` / `writeStringPool` / string helpers: attribute id/class/style indices zeroed; appended attributes are not sorted by resource ID (some parsers binary-search attributes); value strings equal to attribute names get attribute resource IDs; `android` prefix collision not checked. UTF-16 length encoding is correct.
- `expandClass`, `attrValue`, `setAttr`, `addAttr`, `removeAttr`, element/attribute record types: generally correct; `setAttr` keeps stale typed data when replacing a reference-typed attribute with a string.

### runtime/.../core/Crypto.java
- `newKey`, `randomBytes`: OK (SecureRandom); negative length throws, no upper bound.
- `encrypt` (x2): random 96-bit IV per entry, AAD = entry name only (no domain/version separation between config/classes/resources/DEX under one key).
- `decrypt` (x2): rejects empty plaintext (`<= IV+tag`), so an empty resource encrypted by `encrypt` can never be decrypted - real round-trip bug.
- `sha256Hex`: OK, NPE on null. `constantTimeEquals`: length leak via `MessageDigest.isEqual`. `wipe` (byte/char): OK. `requireKey`: OK.

### runtime/.../core/QPairConfig.java
- Constructor/`required`/`split`: version defaults to 2 when missing; `parseInt` without trim leaks `NumberFormatException`; package/original/launcher/installer not trimmed; cert lowercased with default locale (Turkish-I risk); `strict` silently false for any value except `1`; public mutable lists; no format validation of payload entries (duplicates, `../`), provider specs, appId, or cert hex length; no size limit on config.
- `verified`: EC key spec does not enforce P-256 curve; malformed signature throws instead of returning false; duplicate Properties keys last-wins (signed, so acceptable).
- `decodeBase64`: NPE on null, no internal-whitespace tolerance.

### runtime/.../core/QPairClassLoader.java
- Constructor: no defensive copy of entries/key; shared mutable map and key.
- `findClass`: parent-first (payload cannot shadow parent - intended); `LinkageError` propagates unwrapped; no package sealing/version/CodeSource, so protection-domain and sealed-package checks are bypassed.
- `getResourceAsStream`: leading slash not normalized; decrypt failure returns null, masking tampering as missing resource.
- Missing overrides: `findResource/findResources` not implemented, so `getResource` and `ServiceLoader` (`META-INF/services` in payload) do not see payload resources - functional bug.
- Not registered parallel-capable: class-loading lock contention/deadlock risk with multi-threaded payloads.

### runtime/.../core/QPairLauncher.java
- `main`: see finding 2; entry-name substring assumes prefix (short signed entry crashes); duplicate entries overwrite; all encrypted entries loaded into memory (DoS on huge JAR); key wiped in `finally` after `main` returns, breaking apps that lazily load classes from non-daemon threads; thread context classloader not restored; only public `main` via `getMethod`, no `setAccessible` for non-public class.
- `readResource`: no size limit. Constructor: OK.

### runtime/.../core/SupabaseKeyClient.java
- `resolveKey(appId)`: env/system-property direct key bypasses license/device/native entirely (dev backdoor if shipped).
- `resolveKey(appId, license, deviceId)`: no input validation; retries only `NETWORK` but continues after interrupt; possible NPE when `lastError` is null; wrong-length key falls through with stale error; `fetchKey` exceptions uncaught; Base64 errors not classified as CONFIG.
- `desktopDeviceId`: unsalted hash of hostname+username+OS - low entropy, reversible, collides across identical machines, changes when hostname changes (license lockout); fallback `desktop-unknown` shares one device slot for everyone.
- `sha256Hex` duplicates `Crypto`; `env` property fallback; `sleep` restores interrupt flag but caller ignores it.

### runtime/.../core/NativeSupabase.java
- `isAndroid`: spoofable via system properties. `platform`: unknown OS/arch silently mapped to linux/x86_64 (ppc64/riscv64/s390x/armv7 misclassified).
- `ensureLoaded`: extracted native not hash/signature verified; permissions set after copy (race); temp file not `deleteOnExit`; fallback `System.loadLibrary` search-path hijack risk; `loaded` flag not volatile (guarded by synchronized method).
- `check`/`version`/`fetchKey`/`lastError`/`verifyConfigKey`/`integrityToken` wrappers: nulls passed/coerced to empty into native (empty package/cert disables checks downstream).

### runtime/.../core/NativeTransport.java
- `post`: no HTTPS enforcement (public method, any in-app caller can POST a license to an http URL); redirect handling could re-send headers; payload not wiped; all failures collapse to null (TLS failure indistinguishable); charset/content-type ignored.
- `readBounded`: correct bound, throws over 64 KiB.

### runtime/.../android/QPairApplication.java (+ QPairStore)
- `attachBaseContext`: catches `Throwable` including OOM; partial load state (classloader swapped, original created) is not rolled back; retry can re-run original `onCreate` in the initDelegates-failure edge case.
- `retryUnlock`: no main-thread enforcement; if application context was swapped, retry silently returns false.
- `loadPayload`: see finding 2; empty package/cert in signed config disables those checks; only first signing cert checked (rotation/multi-signer ignored); static config overwritten on retry.
- `resolveKey`: 20s worker join - on timeout the worker keeps running and may consume a device activation whose result is discarded; interrupt status cleared; see findings 7-8.
- `decryptPayload`: see finding 6; stamp covers appId+entry names only, not payload hash/key/version; multi-process apps race writing the same DEX non-atomically; `setWritable/setReadOnly` results ignored; no fsync; duplicate entries produce duplicate DEX; empty payload list yields empty loader path.
- `readFromApks`: unbounded zip entry size; split search order lets a split shadow base payload.
- `installClassLoader`/`createOriginal`: hidden-API reflection fragility; inconsistent `setAccessible` on `currentActivityThread`; original `attach` may be private in a subclass; callbacks registered on the stub are lost when the original is created later; `onActivity*`/component callbacks not delegated.
- `deviceId`: ANDROID_ID is per signing-key/user; fallback install-id generation races and uses async `apply` (loss on process kill changes identity).
- `signingCert`: NPE if `signingInfo` null; first signer only. `installer`: null handled. `readAll`: unbounded; zero-length reads could spin.
- `QPairStore` (`saveLicense/loadLicense/saveKey/cachedKey/encrypt/decrypt/storeKey`): same Keystore key and no AAD purpose binding - license and key-cache ciphertexts are interchangeable; IV length assumed, not stored; async `apply` can lose the license after activation; no clear/revoke method; key not StrongBox/user-auth bound, so any in-app code can decrypt; see finding 7.

### runtime/.../android/QPairLicenseActivity.java
- `onCreate`: exported surface lets other apps spoof `EXTRA_ERROR` text; test-license extra accepted on debuggable builds; no `FLAG_SECURE`; license field state may be saved across rotation/process death.
- `activateAndLaunch`: double-tap spawns multiple threads/activities; button not disabled; thread holds the activity and may start the launcher from a destroyed activity; retry button does not save typed input.
- `restartApp`: dead code; inexact alarm + background start would fail on Android 12+ anyway.

### runtime/.../android/QPairStartupActivity.java
- `onCreate`: forwards all extras (including test license) to the real launcher; payload ready but empty originalLauncher loops to license screen; deep-link filters retained on the exported startup activity (intended, but extras are attacker-controlled).

### runtime/.../android/QPairProviderProxy.java
- `attachInfo`/`onCreate`/`delegate`: instance registered before `super.attachInfo`; contains+add not atomic; instances never removed (leak); same authority - first spec wins; multi-authority spec matched as one string.
- `query/insert/update/delete/getType/call`: pre-activation empty/0/null results silently drop writes (finding 11). Missing delegations listed in finding 11.

### runtime/src/main/cpp/qpair_native.cpp
- `fetchKey` (JNI): see findings 2, 5, 8; empty app/license/device/platform accepted; plain `key_b64` fallback is a downgrade path; malformed wrapped response does not fall back; `NewByteArray` result unchecked; license wiped but app/device/JSON/wrapped copies are not; error string is thread-local (must be read on the fetching thread).
- `verifyConfigKey`: unpatched zero slot returns true (finding 1); `GetByteArrayRegion` exception unchecked.
- `integrityToken` + VM (`runVm` and opcode helpers): deterministic, reversible, forgeable from code + slots; no nonce/time/app/license binding - replayable; empty package/cert accepted; native share copies in `std::string` may survive wiping via reallocation.
- `httpPost` Android path: JNI local-reference leaks; unchecked `NewStringUTF`/call exceptions. Desktop path: `LoadLibraryA`/`dlopen` search-order hijack for libcurl; `curl_global_init` per call (not thread-safe), handle leaked per call; protocols not restricted (URL could be http/file); CA not pinned; write-callback size multiplication checked after overflow point; header append failures ignored.
- `jsonStringField`: first match anywhere (nested/error objects), `\uXXXX` escapes not decoded, duplicate fields first-wins; server message flows into UI (spoofing). `jsonEscape`: mostly OK. `base64Decode`: accepts missing padding, `=` anywhere, non-canonical trailing bits.
- `decodeConfig`/LCG: same keystream for URL and anon key; known plaintext reveals the other field at same offsets - obfuscation only (anon key is public anyway).
- `fromJString`: modified UTF-8 (NUL/supplementary chars) mismatches server UTF-8 derivation, failing unwrap silently because there is no auth tag; OOM exception not cleared.
- `tracerPid`: fail-open when `/proc` unreadable; TOCTOU race. `looksRooted`: false positives on emulators/custom ROMs, false negatives for modern Magisk.
- `Sha256` (`update/finish`), `hmacSha256`, `secureZero`, hex helpers: algorithmically correct; `finish` not idempotent, state/inner hash not wiped.

### supabase/schema.sql
- `qpair_resolve_key`: findings 3, 4, 5; delimiter ambiguity in derive input (`a|b`+`c` vs `a`+`b|c`); platform truncated to 64 chars; `expires_at` returned but client ignores it; row lock serializes every launch (contention/DoS); `uses` counter overflow; valid-license holder can flood attempts/uses (prune only on success, >7 days).
- `qpair_resolve_key_v1`: returns plain server share with no device/attempt checks; revoked from public/anon/authenticated, but dangerous if re-granted.
- Tables/RLS: RLS on with no policies and revokes for anon/authenticated (good); but no CHECK constraints (negative `max_devices`/`uses`, malformed `key_b64`/hash, empty app_id), unique constraint not added if table pre-exists from v1, table privileges for `public` not explicitly revoked; security-definer function with `search_path=public,extensions` and unqualified pgcrypto calls; device hash is unsalted SHA-256 (correlation/dictionary); `updated_at` trigger fires on every launch.

### tools/gen_native_config.py
- `encode`/`main`: LCG matches native; but URL userinfo/query/fragment/port not rejected (breaks RPC path construction), anon key only whitespace-checked, invalid seed crashes with traceback, output path overwritten via symlink with default permissions, header patching by fragile string replace.

### tools/mock_supabase.py
- Handler/`main`: binds `0.0.0.0` despite local-test intent; no device limit/expiry/revocation, so tests do not cover production rules; non-string license crashes `compare_digest`; unbounded/negative `Content-Length` read; log injection via platform; device set unbounded and racy.

### tools/emulator_test.sh
- Sources an env file (arbitrary code), license visible in adb command line and mock logs, fixed sleeps (flaky), port collision can health-check against a foreign service, wrong-license test only checks sample output, not the license UI.

### build.sh
- Relative `rm -rf build dist` after `cd` via `$0` (symlink risk); `readlink -f` breaks on older macOS; compiler detection can yield empty `CXX`; native compile retry hides the first error; no hardening flags (stack canary/RELRO/FORTIFY) and desktop natives not stripped; runtime JAR also contains packer classes; sample license/share retained in `build/sample-pack.env`; secret grep checks only exact full URL/key, not split/host forms, and does not scan all artifacts; unquoted `find` output breaks on paths with spaces; platform/NDK selection picks preview versions by sort; Windows NDK host unsupported.

### .github/workflows/build.yml
- Actions pinned by tag, not SHA; `ubuntu-latest` floating; build artifact includes the sample env file with license/share; release job does not `need` build/emulator jobs, so untested code can release; cancel-in-progress can cancel a release; same-repo PR branches run with secrets available to the build.

### Samples (sample/demo/Hello.java, sample-android MainActivity/SampleApplication/SampleProvider, manifests)
- Adequate as smoke tests only: provider sample exercises query/insert but not file/batch APIs (masking finding 11); sample manifest is debuggable-friendly and does not cover services/receivers/factory/multiple launchers; desktop sample does not cover resources/ServiceLoader (masking the classloader bug).

### README.md / .gitignore
- README overstates guarantees (integrity, device binding, rate limiting) relative to findings 2-5; `.gitignore` should be checked to exclude sample env/keystore artifacts produced by `build.sh`.

## Fix priority

1. Patch desktop natives in `Main.packJar` (or fail if slots are zero); make `verifyConfigKey` fail closed on an unpatched slot.
2. Require non-empty `device_id` server-side; persist attempt logging in a separate transaction (or log before raising via an autonomous path); add IP/app-level throttling.
3. Bind key release to a server-verified integrity attestation (Play Integrity / signed challenge-response), not a client-computed token; add AEAD + client nonce + expiry to the wrapped key.
4. Classify server refusals distinctly from network errors; do not fall back to cache on refusal; bind cache to app/license/device and use monotonic/elapsed time.
5. Stop printing/retaining license + server share; exclude sample env from CI artifacts; pin Actions by SHA; gate release on build+emulator.
6. BinaryXml: gate all launchers, handle `appComponentFactory`, services/receivers, empty-authority providers; sort attributes by resource ID.
7. Provider proxy: delegate file/batch/canonicalize APIs and calling identity; fail loudly instead of silently dropping pre-activation writes.
8. Classloader: implement `findResource/findResources`; fix empty-plaintext decrypt; escape config/manifest values; validate packer inputs and fail on missing natives/classes.
