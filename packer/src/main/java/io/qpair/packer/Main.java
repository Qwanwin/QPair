package io.qpair.packer;

import io.qpair.core.QpairCrypto;
import java.io.InputStream;
import java.nio.file.*;
import java.util.*;

/** QPair packer. Simple use: java -jar qpair.jar -f app.apk */
public final class Main {
    private Main() {}

    public static void main(String[] args) throws Exception {
        Map<String, String> opts = parseArgs(args);
        if (opts.containsKey("help") || !opts.containsKey("input")) {
            System.out.println(usage());
            if (!opts.containsKey("help")) System.exit(2);
            return;
        }
        Path input = Path.of(opts.get("input"));
        String name = input.getFileName().toString().toLowerCase(Locale.ROOT);
        if (!name.endsWith(".apk") && !name.endsWith(".apks")) {
            throw new IllegalArgumentException("unsupported input (expected .apk or .apks; ARM Android only): " + input);
        }
        Path output = Path.of(opts.getOrDefault("output", defaultOutput(input)));
        boolean wantApks = (opts.containsKey("apks") || output.toString().toLowerCase().endsWith(".apks")) && !input.toString().toLowerCase().endsWith(".apks"); if (wantApks && !output.toString().toLowerCase().endsWith(".apks")) output = Path.of(output.toString().substring(0, output.toString().length() - 4) + ".apks"); Path packOutput = wantApks ? Path.of(output.toString() + ".base.apk") : output;
        String appId = opts.getOrDefault("app-id", "");

        AndroidPacker.Options o = new AndroidPacker.Options();
        o.input = input;
        o.output = packOutput; o.nativeLink = !opts.containsKey("no-native-link"); o.methodVm = !opts.containsKey("no-method-vm"); o.serverVm = opts.containsKey("server-vm");
        o.appId = appId;
        o.stubDex = stubDex(opts);
        o.nativeDir = nativeDir(opts);
        o.keystore = opts.containsKey("keystore") ? Path.of(opts.get("keystore")) : null;
        o.keyAlias = opts.get("key-alias");
        o.debugSign = opts.containsKey("debug-sign") || o.keystore == null;
        o.noSign = opts.containsKey("no-sign");
        o.strict = opts.containsKey("strict");
        o.requiredInstaller = opts.getOrDefault("require-installer", "");

        AndroidPacker.Result result = AndroidPacker.pack(o);
        if (wantApks) { ApksWriter.write(packOutput, output); Files.deleteIfExists(packOutput); System.out.println("[qpair] apks: " + output + " (base.apk + toc.pb)"); }
        for (String warning : result.warnings) System.out.println("WARNING: " + warning);
        System.out.println("packed " + input + " -> " + output
                + " (package " + result.packageName + ", "
                + (result.signed ? "signed" : "UNSIGNED") + ")");
        if (!result.signed) {
            System.out.println("WARNING: unsigned output will refuse to run (signature check fails closed).");
        }
        if (appId.isEmpty()) appId = result.packageName;

        String license = "QPAIR-" + Base64.getUrlEncoder().withoutPadding()
                .encodeToString(QpairCrypto.randomBytes(18));
        System.out.println();
        System.out.println("Register server-side (license/schema.sql):");
        System.out.println("  app_id      = " + appId);
        System.out.println("  license_key = " + license + "   (give this to the user)");
        System.out.println("  key_b64     = " + result.serverShareB64 + "   (server share, keep private)");
        System.out.println("LICENSE_KEY=" + license);
        System.out.println("KEY_B64=" + result.serverShareB64);
        System.out.println("The vm key is split with the native library; neither share alone can decrypt the app.");
    }

    private static String defaultOutput(Path input) {
        String file = input.getFileName().toString();
        int dot = file.lastIndexOf(46);
        String base = dot > 0 ? file.substring(0, dot) : file;
        String ext = dot > 0 ? file.substring(dot) : ".apk";
        Path parent = input.toAbsolutePath().getParent();
        String out = base + "-qpair" + ext;
        return parent == null ? out : parent.resolve(out).toString();
    }

    private static Path stubDex(Map<String, String> opts) throws Exception {
        if (opts.containsKey("stub-dex")) return Path.of(opts.get("stub-dex"));
        String env = System.getenv("QPAIR_STUB_DEX");
        if (env != null && !env.isBlank()) return Path.of(env);
        Path local = Path.of("dist", "android", "classes.dex");
        if (Files.exists(local)) return local;
        return extractResource("/io/qpair/core/classes.dex", "classes.dex");
    }

    private static Path nativeDir(Map<String, String> opts) throws Exception {
        if (opts.containsKey("native-dir")) return Path.of(opts.get("native-dir"));
        String env = System.getenv("QPAIR_NATIVE_DIR");
        if (env != null && !env.isBlank()) return Path.of(env);
        Path local = Path.of("dist", "android", "lib");
        if (Files.isDirectory(local)) return local;
        Path dir = Files.createTempDirectory("qpair-native-");
        for (String abi : List.of("arm64-v8a", "armeabi-v7a")) {
            Path target = dir.resolve(abi).resolve("libqpair.so");
            Files.createDirectories(target.getParent());
            try (InputStream in = resource("/lib/" + abi + "/libqpair.so")) {
                Files.copy(in, target, StandardCopyOption.REPLACE_EXISTING);
            }
        }
        return dir;
    }

    private static Path extractResource(String resource, String fileName) throws Exception {
        Path dir = Files.createTempDirectory("qpair-stub-");
        Path target = dir.resolve(fileName);
        try (InputStream in = resource(resource)) {
            Files.copy(in, target, StandardCopyOption.REPLACE_EXISTING);
        }
        return target;
    }

    private static InputStream resource(String name) throws Exception {
        InputStream in = Main.class.getResourceAsStream(name);
        if (in == null) {
            throw new IllegalStateException("embedded resource missing: " + name
                    + " (use the final qpair.jar, or pass --stub-dex/--native-dir)");
        }
        return in;
    }

    private static Map<String, String> parseArgs(String[] args) {
        Map<String, String> opts = new LinkedHashMap<>();
        Set<String> flags = Set.of("help", "debug-sign", "no-sign", "strict", "apks", "no-native-link", "no-method-vm", "server-vm");
        Map<String, String> aliases = Map.of(
                "f", "input", "file", "input", "o", "output", "h", "help");
        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if (arg.startsWith("--")) {
                String body = arg.substring(2);
                int eq = body.indexOf(61);
                String key = eq >= 0 ? body.substring(0, eq) : body;
                key = aliases.getOrDefault(key, key);
                if (eq >= 0) {
                    opts.put(key, body.substring(eq + 1));
                } else if (flags.contains(key)) {
                    opts.put(key, "true");
                } else if (i + 1 < args.length) {
                    opts.put(key, args[++i]);
                } else {
                    throw new IllegalArgumentException("missing value for --" + key);
                }
            } else if (arg.startsWith("-") && arg.length() == 2) {
                String key = aliases.getOrDefault(arg.substring(1), arg.substring(1));
                if (flags.contains(key)) {
                    opts.put(key, "true");
                } else if (i + 1 < args.length) {
                    opts.put(key, args[++i]);
                } else {
                    throw new IllegalArgumentException("missing value for " + arg);
                }
            } else {
                opts.putIfAbsent("input", arg);
            }
        }
        return opts;
    }

    private static String usage() {
        return String.join("\n",
                "QPair packer (ARM Android only, no Android SDK needed)",
                "Usage:",
                "  java -jar qpair.jar -f Via_7.3.3.apk",
                "  java -jar qpair.jar -f app.apks",
                "Output defaults to <name>-qpair.apk / <name>-qpair.apks next to the input.",
                "Stub dex, ARM native library and bundled apksig are inside qpair.jar.",
                "Signing defaults to the debug key (~/.android/debug.keystore, created if missing).",
                "Options:",
                "  -f, --input <apk|apks>   input file",
                "  -o, --output <file>      output file",
                "  --keystore <file>        release keystore (QPAIR_KS_PASS, QPAIR_KEY_PASS)",
                "  --key-alias <alias>      keystore alias",
                "  --debug-sign             sign with the debug key (default)",
                "  --no-sign                leave unsigned (app will refuse to run)",
                "  --app-id <id>            server app id (default: package name)",
                "  --strict                 strict license/installer checks",
                "  --require-installer <pkg>",
                "  --stub-dex <file>        override embedded stub dex",
                "  --native-dir <dir>       override embedded ARM native libraries");
    }
}
