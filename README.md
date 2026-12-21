# QPair

QPair Quick PairIP Protection — `io.qpair.core`.

Encrypt a jar's classes and resources with AES-256-GCM, ship the
packed jar next to a separate runtime lib, and release the
decryption key only through Supabase after license validation.
The key is never stored inside the packed jar.

## Layout

| Path | What |
| --- | --- |
| `packer/` | Jar packer CLI (`io.qpair.packer.Main`) |
| `runtime/` | Separate runtime lib (`io.qpair.core`): launcher, decrypting class loader, Supabase key client |
| `supabase/schema.sql` | `qpair_licenses` table + `qpair_get_key` RPC (RLS: RPC-only access) |
| `sample/` | Demo app used by the smoke test |
| `build.sh` | JDK-only build + pack + run smoke test |
| `.github/workflows/build.yml` | CI: build, smoke test, upload jars |

## Build

Requires JDK 17+. No Maven/Gradle, no dependencies.

```bash
bash build.sh
```

Outputs:

- `dist/qpair-runtime.jar` — separate runtime lib
- `dist/qpair-packer.jar` — standalone packer
- `dist/sample-packed.jar` — packed demo (needs `qpair-runtime.jar` beside it)

`build.sh` also runs the packed sample with its key (must print
`Hello from packed QPair, QPair!`) and without a key (must fail).

## Pack your app

```bash
java -jar dist/qpair-packer.jar \
  --in app.jar --out app-packed.jar \
  --main com.example.Main --app-id my-app
# prints KEY_B64=... once — store it in Supabase, never in the jar
```

Entries become `qpair/data/N.enc`; entry names live only in the
encrypted `qpair/index.enc`. The manifest points `Main-Class` at
`io.qpair.core.QPairLauncher` and `Class-Path` at `qpair-runtime.jar`,
so the runtime stays a separate lib shipped beside the packed jar.
Use `--key-b64 BASE64` to pack with an existing key instead.

## Supabase key flow

1. Run `supabase/schema.sql` in your Supabase project SQL editor.
2. Insert a license row: `app_id`, SHA-256 hash of the license key,
   the packer's `KEY_B64` as `key_b64`, optional expiry / `max_uses`.
   (Example insert is at the bottom of `schema.sql`.)
3. Run the packed app with:

```bash
export QPAIR_SUPABASE_URL=https://YOUR-PROJECT.supabase.co
export QPAIR_SUPABASE_ANON_KEY=YOUR-ANON-KEY
export QPAIR_LICENSE_KEY=YOUR-LICENSE-KEY
java -jar app-packed.jar [args...]
```

The runtime calls `POST /rest/v1/rpc/qpair_get_key` with `p_app_id` +
`p_license_key`; the RPC (security definer, RLS denies direct table
access) checks hash / revoked / expiry / uses, increments `uses`,
and returns `key_b64`. Classes are then decrypted in memory by
`QPairClassLoader` and your real `main` is invoked.

Offline/dev fallback: `QPAIR_KEY_B64=... java -jar app-packed.jar`
(skips Supabase). System properties work too, e.g. `-Dqpair.license.key=...`,
and `-Dqpair.packed=path/to/app-packed.jar` overrides packed-jar lookup.

## Security notes

- PairIP-style deterrence, not unbreakable DRM: a client that can
  decrypt can extract the key / classes from memory.
- Never commit real `KEY_B64`, license keys, or service-role keys. The
  anon key is safe to ship only because RLS + RPC gate the table.
- Production: move `key_b64` at rest to Supabase Vault / pgsodium,
  rate-limit license attempts, and rotate keys per release.
