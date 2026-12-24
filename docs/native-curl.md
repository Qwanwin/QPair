<!--
Created by Qwanwin
-->

# Native curl transport

## Verdict: feasible, implemented

QPair's HTTPS transport now runs in C++ native code with **static libcurl +
mbedTLS linked into `libqpair.so`** (`runtime/src/main/cpp/curl_transport.cpp`).
The endpoint stays XOR-obfuscated at rest in the `.so`, is decoded only in
native memory, and on the curl path the URL/headers/body never reach Java.
Consumer flow is unchanged (zero setup): drop in the AAR / `libqpair.so` per
ABI as before — no extra `.so`, no CA file, no config.

## Build

`tools/build_native_deps.sh` (called by `build.sh` per ABI) downloads pinned
sources, verifies SHA256, and builds minimal static libraries
(HTTP/HTTPS only, no HTTP/2/zlib/brotli/zstd/ssh/ldap, `-Os`, gc-sections,
hidden symbols, stripped):

| dep | version | SHA256 |
|---|---|---|
| curl | 8.24.0 | `879678355aba249bff88332d297dae28c606dbd435720faa52d166c2abf15ef4` |
| mbedTLS | 3.6.8 (LTS, supported to Mar 2027) | `bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b` |

Results are cached in `.cache/qpair-native-deps/` (CI caches this directory).
Build-time requirements grow by `cmake` + `curl`; consumers need nothing new.
curl/mbedTLS license notices ship in the embedded jar under
`META-INF/licenses/`.

## TLS, CA bundle, pinning

- HTTPS only in production; `http://` is accepted only for loopback /
  `10.0.2.2` in `QPAIR_ALLOW_INSECURE_LOCAL` mock builds. No redirects,
  HTTP/1.1, TLS >= 1.2, connect timeout 10s / total 20s, 1 MiB response cap,
  no verbose logging of URL/headers/body.
- `CURLOPT_SSL_VERIFYPEER=1`, `CURLOPT_SSL_VERIFYHOST=2` — always.
- **CA trust: Android system store.** Native code reads
  `/system/etc/security/cacerts` once, concatenates the PEM roots, and passes
  them to libcurl as an in-memory blob (`CURLOPT_CAINFO_BLOB`). This is the
  safest zero-setup option: roots update with the OS, nothing bundled goes
  stale, and no CA file ships. User-installed CAs are intentionally not
  trusted. If the store is unreadable/empty, the request is not sent
  (see fallback matrix).
- **Pinning: supported, not hardcoded.** Set `QPAIR_TLS_PIN=sha256//<base64
  SPKI hash>` at build time (`./build.sh`) to compile in
  `CURLOPT_PINNEDPUBLICKEY`. No pin is baked in by default: inventing one for
  the hosted endpoint would break the SDK on certificate rotation. When a pin
  is configured, Java fallback is disabled entirely.

## Fallback matrix (explicit)

| curl outcome | behavior |
|---|---|
| HTTP response (any code) | return status + body (204 -> `{}`), same as before |
| `InitFailed` / `CaUnavailable` (request **not sent**), no pin | fall back to Java `HttpURLConnection` (`QpairClient.post`); URL passes to Java in-process only in this case, never in dex strings |
| Certificate / hostname verification failure | **fail closed**, no fallback |
| SPKI pin mismatch | **fail closed**, no fallback |
| Network error / timeout (may have reached server) | **fail closed**, no retry — avoids duplicate POSTs (e.g. double redeem) |
| Response too large / invalid URL | **fail closed** |
| Any failure with `QPAIR_TLS_PIN` set | **fail closed**, no fallback |

## Verification

- `build.sh` prints stripped `libqpair.so` size and `DT_NEEDED` per ABI
  (must be Android system libs only: `liblog`, `libdl`, `libc`, `libm`).
- CI emulator mock test must show `QPAIR_TRANSPORT=curl` in logcat
  (marker emitted only in mock builds), proving the curl path — not the Java
  fallback — served the pairing flow.
- Endpoint/host strings must not appear in `libqpair.so` or the AAR/dex
  (`strings` check in CI).

## Honest limitations

- Size grows by the static curl+mbedTLS payload (see CI size report per ABI);
  this is the price of native transport. `-Os` + HTTP-only + gc-sections keep
  it as small as this stack reasonably gets; OpenSSL would be larger.
- No hardcoded SPKI pin (see above) — pinning is opt-in per deployment.
- mbedTLS 3.6 LTS ends Mar 2027; plan a bump (4.x once curl backend support
  is proven in CI) before then. Re-verify emulator + TLS on every bump.
- The Java fallback still exists for pre-send failures; removing it entirely
  is possible later once curl path is proven in the field, at the cost of
  failing hard if the system CA store is ever unreadable.
