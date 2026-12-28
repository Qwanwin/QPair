<!--
Created by Qwanwin
-->

<p align="center">
  <img src="docs/logo.svg" width="128" alt="QPair logo">
</p>

<h1 align="center">QPair</h1>

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Platform](https://img.shields.io/badge/Platform-Android%20ARM-green.svg)]()
[![Language](https://img.shields.io/badge/Language-Java%20%2F%20C%2B%2B-orange.svg)]()

**Quick PairIP Protection** for Android. QPair protects an app with one
command: the dex is encrypted, selected methods are virtualized, and the
app activates itself on first launch. No setup, no license key to type.

## Features

- **Zero setup**: protect, install, open. Activation is automatic.
- **Encrypted dex**: classes are packed into one authenticated, opaque
  blob. The visible dex is only a small stub.
- **Server-issued keys**: keys are bound to package, signing
  certificate, build and device, rotate daily, and can be revoked.
- **Signature binding**: the signer certificate is read natively from
  the APK signing block. Re-signing and signature-killer hooks fail
  closed.
- **Method virtualization**: selected methods run on a native VM.
  Risky SDK and generated classes are excluded automatically.
- **Native runtime**: key handling and networking live in a native
  library with obfuscated strings.
- **Split APK support**: APKS input keeps its structure, and
  `--apks` generates `config.<abi>` splits from a single APK.
- **Untouched target libraries**: the app's own native libraries are
  copied byte for byte with their original timestamps.
- **Fast relaunch**: a valid cached key opens the app immediately
  while refresh happens in the background.

## Requirements

- Java 17 or newer to run the packer. No Android SDK needed.
- ARM Android device (`arm64-v8a` or `armeabi-v7a`).
- Internet access on first launch for activation.

## Usage

```bash
java -jar qpair.jar -f app.apk
java -jar qpair.jar -f app.apks
java -jar qpair.jar -f app.apk --apks
java -jar qpair.jar --trace app-qpair.apk
```

`--trace` checks an already protected APK or APKS for leaks: a single
encrypted blob, no backend strings in the dex, assets or native
library, only the two expected native exports, and the INTERNET
permission the activation flow needs. It also runs automatically
during packing, before the build is registered.

The protected file is written next to the input with a shareable
`log.txt`. The first pack creates a signing keystore; back up
`qpair.jks` and `keystore.properties` together and keep them private.

Common options:

| Option | Meaning |
| --- | --- |
| `-o, --output <file>` | Output file |
| `--apks` | Write an APKS bundle with generated ABI splits |
| `--strict` | Strict checks and online-only key resolution |
| `--keystore <file>` | Use your own release keystore |
| `--native-link` | Opt in to patching target libraries (off by default) |

To exclude more classes from method virtualization, put an
`exclude-classes.rules` file next to the jar, one prefix per line.

## Build from source (self-hosted)

The hosted backend belongs to the project owner, runs on a free plan,
and only serves the owner's own builds. It is best effort only: quotas
and rate limits apply, there is no uptime guarantee, and it may be
paused or stopped at any time. Do not depend on it for production or
many users. Build QPair yourself and run it on your own server. A self-host jar carries no backend at all: put
your own values in `config/release.properties` next to the jar and
protected apps will use your backend. To build that jar, or to build
against your own backend directly:

1. Create your own Supabase project, open `supabase/setup.sql` in this
   repo, and paste the whole contents of the file into the SQL editor
   once, then run it. Do not type the file name as a query; that fails
   with a 42601 syntax error. That creates the tables and RPC
   functions. Then deploy the `register-build` and `activate-license`
   Edge Functions. Either paste the standalone files in
   `supabase/dashboard/` into the dashboard Edge Functions editor
   (function names exactly `register-build` and `activate-license`,
   Verify JWT off in each function settings), or use the Supabase CLI
   from a clone of this repo. The CLI does not run in native Termux
   on Android (`Unsupported platform: android`); on a phone use the
   dashboard files, or run the CLI inside a proot Ubuntu.

   ```bash
   supabase link --project-ref YOUR_PROJECT_REF
   supabase functions deploy register-build --no-verify-jwt
   supabase functions deploy activate-license --no-verify-jwt
   ```

   Generate your own activation signing keypair and set all three
   function secrets, in the dashboard under Edge Functions secrets or
   with the CLI. The private half stays in Supabase secrets only; the
   public half is the `activation_verify_key` the jar asks for.
   `QPAIR_PUBLISHABLE_KEY` must be the same publishable key you enter
   in `qpair.jar init`. `QPAIR_ACTIVATION_SIGNING_KEY` accepts the
   whole `qpair-signing.pem` contents, or the base64 DER form of the
   same key.

   ```bash
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out qpair-signing.pem
   openssl pkey -in qpair-signing.pem -pubout -outform DER | base64 -w0
   supabase secrets set QPAIR_PUBLISHABLE_KEY="sb_publishable_xxx"
   supabase secrets set QPAIR_ACTIVATION_SIGNING_KEY="$(cat qpair-signing.pem)"
   supabase secrets set QPAIR_RATE_LIMIT_SALT="$(openssl rand -hex 32)"
   ```

   Never put the service role key or signing private key in the jar
   or an APK.
   In short: create the project, paste the contents of `setup.sql`
   into the SQL editor and run it once, deploy the two functions, set
   the three secrets, then copy the project URL and publishable key from
   Settings, API in the dashboard. The documentation site has the
   full step by step version with first-run troubleshooting.

   Keep the database and jar in sync: use `setup.sql` and the Edge
   Functions from the same repo version as the jar, re-run the SQL and
   redeploy both functions when you update, and keep the project URL,
   publishable key and activation verify key in the config matched to
   that one project and its signing secret. The documentation site
   lists every table and function the setup creates.

2. Optionally deploy `cloudflare/worker.js` as an edge front and point
   its origin at your Supabase project.
3. Run `java -jar qpair.jar init` and enter your project URL,
   publishable key, activation verify key (the public half of your
   signing key) and optional edge URL. It writes
   `config/release.properties` next to where you run it. You can also
   write that file yourself, or pass `--config <file>`, `--server`,
   `--edge`, `--publishable-key` and `--verify-key` on the pack
   command:

```properties
supabase_url=https://your-project.supabase.co
publishable_key=your-publishable-key
activation_verify_key=your-activation-verify-key
edge_url=https://your-edge.example.workers.dev
```

4. Or build the self-host jar yourself with JDK 17, Android SDK and
   NDK installed. `QPAIR_SELFHOST=1` bakes no backend into the jar:

```bash
export ANDROID_HOME=$HOME/android-sdk
export ANDROID_NDK_HOME=$ANDROID_HOME/ndk/<version>
QPAIR_SELFHOST=1 ./build.sh
java -jar dist/qpair.jar -f app.apk
```

## Documentation

See the [documentation site](https://qwanwin.github.io/QPair/) for the full guide,
split APK notes, exclude rules and FAQ.

## Credits

QPair is built on open-source work by other people. Credit and thanks
to the authors and maintainers of these dependencies:

| Dependency | Used for | License |
| --- | --- | --- |
| [libcurl](https://curl.se/) 8.24.0 by the curl project | HTTPS transport in the native runtime | [curl license](https://curl.se/docs/copyright.html) |
| [mbedTLS](https://github.com/Mbed-TLS/mbedtls) 3.6.8 by Arm | TLS for libcurl | Apache-2.0 |
| [oxorany](https://github.com/llxiaoyuan/oxorany) by llxiaoyuan (Chase) | Compile-time string and constant obfuscation in `runtime/src/main/cpp/oxorany.h` and `oxorany.cpp`, vendored as-is and not written by Qwanwin | MIT |
| [dexlib2](https://github.com/google/smali) 2.5.2 by Ben Gruver and the smali project | Reading and rewriting dex in the packer | BSD-3-Clause |
| [apksig](https://developer.android.com/tools/apksigner) 8.7.3 by the Android Open Source Project | APK signing and verification | Apache-2.0 |
| [Guava](https://github.com/google/guava) 31.1 by Google | dexlib2 dependency | Apache-2.0 |
| [ANTLR runtime](https://www.antlr.org/) 3.5.2 by Terence Parr and contributors | dexlib2 dependency | BSD-3-Clause |
| [JSR 305](https://github.com/findbugsproject/findbugs) 3.0.2 | dexlib2 dependency | Apache-2.0 |

Third-party license texts are bundled in the jar under
`META-INF/licenses/` where the build includes them. If you redistribute
QPair, keep these credits and license notices intact.

## License

- QPair is licensed under the
  [GNU General Public License v3.0 or later](https://www.gnu.org/licenses/gpl-3.0.html)
  (GPL-3.0-or-later). See [LICENSE](LICENSE) for the full text.
- Third-party components bundled or fetched at build time keep their
  own licenses. See [Credits](#credits) for the full list.

## Support

If QPair saves you time, you can [buy me a coffee on Ko-fi](https://ko-fi.com/qwanwin).
