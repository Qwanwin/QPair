# QPair

QPair Quick PairIP Protection - `io.qpair.core`.

Encrypt a jar's classes and resources with AES-256-GCM and ship **one
all-in-one jar**: the packed jar contains the QPair runtime and the native
C++ Supabase lib inside itself. No separate `qpair-runtime.jar` beside it,
no `Class-Path`. The decryption key is released only through Supabase
after license validation and is never stored inside the packed jar.

## Layout

| Path | What |
| --- | --- |
| `packer/` | Jar packer CLI (`io.qpair.packer.Main`), shipped inside `dist/qpair.jar` |
| `runtime/` | Runtime (`io.qpair.core`): launcher, decrypting class loader, native Supabase bridge |
| `runtime/src/main/cpp/qpair_native.cpp` | Native C++ Supabase client (JNI + system libcurl) |
| `tools/gen_native_config.py` | Bakes the Supabase link XOR-encoded into the native lib from build secrets |
| `supabase/schema.sql` | `qpair_licenses` table + `qpair_get_key` RPC (RLS: RPC-only access) |
| `sample/` | Demo app packed by `build.sh` as a smoke test |

## Build (one jar)

Needs JDK 17+, a C++ compiler (g++/clang++), python3, and system libcurl
at runtime. No Maven/Gradle.

```bash
./build.sh
# dist/qpair.jar          <- the one all-in-one jar (packer + runtime + native lib)
# dist/sample-packed.jar  <- packed sample, runnable alone
java -jar dist/qpair.jar native-check
```

`build.sh` verifies: runtime + native lib inside both jars, no
`Class-Path` in the manifest, no plaintext Supabase URL/key anywhere in
the jars, and the packed sample running **alone** in a temp dir.

## Supabase link: hidden in the native lib

The Supabase URL + anon key are **not** in Java, the manifest, runtime env
vars, or this repo. At build time they are read from build secrets and
XOR-encoded into the native C++ lib (`natives/<os>-<arch>/` inside the
jar); only native code decodes them, in memory, while calling the
`qpair_get_key` RPC. `strings` on the jar/.so does not reveal the link.
This is obfuscation, not encryption - keep the RPC/RLS checks server-side
as the real gate.

Set the secrets, then build / re-run CI:

- GitHub: repo Settings > Secrets and variables > Actions >
  `QPAIR_SUPABASE_URL`, `QPAIR_SUPABASE_ANON_KEY`, then
  Actions > build > Run workflow.
- Local: `QPAIR_SUPABASE_URL=... QPAIR_SUPABASE_ANON_KEY=... ./build.sh`

Without them the build still succeeds but `native-check` reports
`supabaseConfigured=false` and license runs fail with a clear error.
Never commit the values or the generated `qpair_config.h` (gitignored).

## Pack your app

```bash
java -jar dist/qpair.jar --in app.jar --out app-packed.jar \
  --main com.example.Main --app-id my-app
# prints KEY_B64=... once: store it in Supabase (supabase/schema.sql)
```

The packer copies the runtime + native lib from `qpair.jar` itself into
`app-packed.jar`, so the output is a single self-contained jar.
(`--runtime <jar>` overrides the runtime source, legacy/dev only.)

## Run

```bash
QPAIR_LICENSE_KEY=... java -jar app-packed.jar [args...]
# offline/dev only:
QPAIR_KEY_B64=... java -jar app-packed.jar [args...]
```

Only the per-user license is supplied at runtime; there is no
`QPAIR_SUPABASE_URL` / anon-key env var anymore.

Notes:

- The native lib is per OS/arch: build on the target platform
  (Linux/macOS, x86_64/aarch64). The jar carries `natives/<os>-<arch>/`
  and extracts it to a temp dir on first use. `QPAIR_NATIVE_LIB=/path`
  overrides it for dev.
- Reflection / ServiceLoader / native libs of the packed app may need
  extra handling; resources are served from the decrypted entries.
