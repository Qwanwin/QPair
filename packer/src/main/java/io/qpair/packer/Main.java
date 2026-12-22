package io.qpair.packer;

import io.qpair.core.QpairData;
import java.nio.file.AtomicMoveNotSupportedException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.*;
import java.util.*;

/** QPair packer. Simple use: java -jar qpair.jar -f app.apk */
public final class Main {
    private Main() {}

    public static void main(String[] args) throws Exception {
        SupportLog report = new SupportLog();
        Exception failure = null;
        try {
            run(args, report);
            report.success = true;
            report.stage = "complete";
        } catch (Exception error) {
            failure = error;
            report.recordFailure(error);
        } finally {
            report.write();
        }
        if (failure != null) {
            throw new IllegalStateException("pack failed at " + report.stage + ": "
                + report.failureReason + "; see " + report.logPath.getFileName());
        }
    }

    private static void run(String[] args, SupportLog report) throws Exception {
        Map<String, String> opts = parseArgs(args);
        if (opts.containsKey("help")) {
            report.writeLog = false;
            System.out.println(usage());
            return;
        }
        if (!opts.containsKey("input")) {
            System.out.println(usage());
            throw new IllegalArgumentException("input missing");
        }
        Path input = Path.of(opts.get("input"));
        String name = input.getFileName().toString().toLowerCase(Locale.ROOT);
        Path output = Path.of(opts.getOrDefault("output", defaultOutput(input)));
        boolean wantApks = (opts.containsKey("apks") || output.toString().toLowerCase().endsWith(".apks")) && !input.toString().toLowerCase().endsWith(".apks");
        if (wantApks && !output.toString().toLowerCase().endsWith(".apks")) {
            output = Path.of(output.toString().substring(0, output.toString().length() - 4) + ".apks");
        }
        report.setPaths(input, output);
        if (!name.endsWith(".apk") && !name.endsWith(".apks")) {
            throw new IllegalArgumentException("unsupported input (expected .apk or .apks; ARM Android only): " + input);
        }
        String appId = opts.getOrDefault("app-id", "");

        report.stage = "registration configuration";
        RegistrationClient.Config registration = RegistrationClient.load();
        Path stagedOutput = output.toAbsolutePath().resolveSibling(
            "." + output.getFileName() + "." + UUID.randomUUID() + ".partial");
        Path stagedPackOutput = wantApks
            ? Path.of(stagedOutput.toString() + ".base.apk") : stagedOutput;
        AndroidPacker.Options o = new AndroidPacker.Options();
        o.input = input;
        o.output = stagedPackOutput; o.nativeLink = !opts.containsKey("no-native-link"); o.methodVm = !opts.containsKey("no-method-vm"); o.serverVm = opts.containsKey("server-vm");
        o.appId = appId;
        o.buildId = UUID.randomUUID().toString();
        o.manualActivation = registration.manualRegistration;
        o.stubDex = stubDex(opts);
        o.nativeDir = nativeDir(opts);
        o.keystore = opts.containsKey("keystore") ? Path.of(opts.get("keystore")) : null;
        o.keyAlias = opts.get("key-alias");
        o.debugSign = opts.containsKey("debug-sign") || o.keystore == null;
        o.noSign = opts.containsKey("no-sign");
        o.strict = opts.containsKey("strict");
        o.requiredInstaller = opts.getOrDefault("require-installer", "");

        AndroidPacker.Result result;
        String license = "QPAIR-" + Base64.getUrlEncoder().withoutPadding()
                .encodeToString(QpairData.randomBytes(18));
        boolean published = false;
        try {
            report.stage = "packing";
            result = new AndroidPacker.Result();
            report.result = result;
            AndroidPacker.pack(o, result);
            if (wantApks) {
                report.stage = "bundle assembly";
                ApksWriter.write(stagedPackOutput, stagedOutput);
                Files.deleteIfExists(stagedPackOutput);
            }
            report.stage = "registration";
            RegistrationClient.register(registration, result, license);
            report.registrationStatus = "succeeded";
            report.stage = "publishing output";
            try {
                Files.move(stagedOutput, output, StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException unsupported) {
                Files.move(stagedOutput, output, StandardCopyOption.REPLACE_EXISTING);
            }
            published = true;
        } finally {
            Files.deleteIfExists(stagedPackOutput);
            if (!published) Files.deleteIfExists(stagedOutput);
        }
        if (wantApks) System.out.println("[qpair] apks: " + output + " (base.apk + toc.pb)");
        for (String warning : result.warnings) System.out.println("WARNING: " + warning);
        System.out.println("packed " + input + " -> " + output
                + " (package " + result.packageName + ", "
                + (result.signed ? "signed" : "UNSIGNED") + ")");
        if (!result.signed) {
            System.out.println("WARNING: unsigned output will refuse to run (signature check fails closed).");
        }
        System.out.println();
        System.out.println("Build registration complete: " + result.buildId);
        if (registration.manualRegistration) {
            System.out.println("Server registration complete:");
            System.out.println("  app_id      = " + result.appId);
            System.out.println("  license_key = " + license + "   (manual activation override)");
            System.out.println("LICENSE_KEY=" + license);
        } else {
            System.out.println("First app launch activates this build automatically.");
        }
    }

    private static final class SupportLog {
        private Path logPath = Path.of("log.txt").toAbsolutePath();
        private String input = "not set";
        private String output = "not set";
        private String stage = "arguments";
        private String failureReason = "";
        private String registrationStatus = "not attempted";
        private boolean success;
        private boolean writeLog = true;
        private AndroidPacker.Result result;

        private void setPaths(Path input, Path output) {
            this.input = input.toString();
            this.output = output.toString();
            Path directory = output.toAbsolutePath().getParent();
            if (directory != null) logPath = directory.resolve("log.txt");
        }

        private void recordFailure(Exception error) {
            success = false;
            failureReason = safeFailureReason(error);
            if (stage.equals("registration") || stage.equals("registration configuration")) {
                registrationStatus = "failed";
            }
        }

        private String safeFailureReason(Exception error) {
            String message = error.getMessage();
            if ("registration configuration".equals(stage)) {
                if (message != null && message.contains("QPair operator configuration required")) {
                    return "QPair operator configuration required; see config/release.properties";
                }
                if (message != null && message.contains("registration token missing")) {
                    return "registration token missing";
                }
                if (message != null && message.contains("registration endpoint missing")) {
                    return "registration endpoint missing";
                }
                return "registration configuration unavailable";
            }
            if ("registration".equals(stage)) {
                if (message != null && message.matches(".*HTTP [1-5][0-9]{2}.*")) {
                    java.util.regex.Matcher status =
                        java.util.regex.Pattern.compile("HTTP ([1-5][0-9]{2})").matcher(message);
                    if (status.find()) {
                    String code = "";
                    java.util.regex.Matcher cm =
                            java.util.regex.Pattern.compile("code=([A-Za-z0-9_-]{1,64})").matcher(message);
                    if (cm.find()) code = ", code=" + cm.group(1);
                    return "server registration failed (HTTP "
                            + status.group(1) + code + ")";
                }
                }
                return "server registration unavailable";
            }
            if ("arguments".equals(stage)) return "invalid command arguments";
            return "operation failed (" + error.getClass().getSimpleName() + ")";
        }

        private void write() {
            if (!writeLog) return;
            List<String> lines = new ArrayList<>();
            lines.add("QPair pack support log");
            lines.add("Result: " + (success ? "success" : "failure"));
            lines.add("Input: " + input);
            lines.add("Output: " + output);
            lines.add("Package: " + (result == null ? "not determined" : result.packageName));
            lines.add("ABIs: " + (result == null ? "not determined" : String.join(", ", result.abis)));
            lines.add("Libraries patched: " + (result == null ? "not determined"
                : listOrNone(result.librariesPatched)));
            lines.add("Libraries skipped: " + (result == null ? "not determined"
                : listOrNone(result.librariesSkipped)));
            lines.add("Signing: v1=" + signingStatus(result, 1)
                + ", v2=" + signingStatus(result, 2)
                + ", v3=" + signingStatus(result, 3));
            lines.add("Keystore: " + (result == null ? "not determined" : result.keystoreStatus));
            lines.add("Automatic registration: " + registrationStatus);
            lines.add("Stage: " + (success ? "complete" : stage));
            if (!success) lines.add("Failure reason: " + failureReason);
            lines.add("Warnings:");
            if (result == null || result.warnings.isEmpty()) {
                lines.add("- none recorded");
            } else {
                for (String warning : result.warnings) lines.add("- " + warning);
            }
            try {
                Path parent = logPath.getParent();
                if (parent != null) Files.createDirectories(parent);
                if (Files.isSymbolicLink(logPath)) {
                    throw new IOException("support log path is a symbolic link");
                }
                Files.writeString(logPath, String.join(System.lineSeparator(), lines)
                    + System.lineSeparator(), StandardOpenOption.CREATE,
                    StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
                System.out.println("[qpair] support log: " + logPath);
            } catch (Exception failure) {
                System.err.println("[qpair] could not write support log ("
                    + failure.getClass().getSimpleName() + ")");
            }
        }

        private static String signingStatus(AndroidPacker.Result result, int scheme) {
            if (result == null) return "not determined";
            return switch (scheme) {
                case 1 -> result.signingV1;
                case 2 -> result.signingV2;
                default -> result.signingV3;
            };
        }

        private static String listOrNone(List<String> values) {
            return values.isEmpty() ? "none" : String.join(", ", values);
        }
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
                "  Registration defaults to the release-baked public Supabase config.",
                "  Optional legacy admin registration: QPAIR_PACKER_TOKEN and "
                    + "QPAIR_PACKER_ENDPOINT (or private registration.properties).",
                "  --strict                 strict license/installer checks",
                "  --require-installer <pkg>",
                "  --stub-dex <file>        override embedded stub dex",
                "  --native-dir <dir>       override embedded ARM native libraries");
    }
}
