package io.qpair.packer;

import io.qpair.core.Crypto;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.zip.ZipEntry;

/**
 * QPair packer CLI for JAR, Android APK and APKS inputs.
 *
 * <pre>
 * Android:
 *   java -jar qpair.jar --input app.apk --output app-qpair.apk \
 *       --keystore release.jks --key-alias release
 *   java -jar qpair.jar --input app.apks --output app-qpair.apks --debug-sign
 * </pre>
 *
 * The packer prints the server key share to register in Supabase
 * ({@code qpair_licenses.key_b64}) together with a license key to give the
 * user. The payload key itself is split and never printed.
 */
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
    Path output = Path.of(opts.getOrDefault("output", defaultOutput(input)));
    String appId = opts.getOrDefault("app-id", "");
    boolean strict = opts.containsKey("strict");

    String serverShareB64;
    if (name.endsWith(".apk") || name.endsWith(".apks")) {
      AndroidPacker.Options o = new AndroidPacker.Options();
      o.input = input;
      o.output = output;
      o.appId = appId;
      o.stubDex = Path.of(opts.getOrDefault("stub-dex",
          envOr("QPAIR_STUB_DEX", "dist/android/classes.dex")));
      o.nativeDir = Path.of(opts.getOrDefault("native-dir",
          envOr("QPAIR_ANDROID_NATIVE_DIR", "dist/android/lib")));
      o.keystore = opts.containsKey("keystore") ? Path.of(opts.get("keystore")) : null;
      o.keyAlias = opts.get("key-alias");
      o.debugSign = opts.containsKey("debug-sign");
      o.strict = strict;
      o.requiredInstaller = opts.getOrDefault("require-installer", "");
      AndroidPacker.Result result = AndroidPacker.pack(o);
      serverShareB64 = result.serverShareB64;
      for (String warning : result.warnings) System.out.println("WARNING: " + warning);
      System.out.println("packed " + input + " -> " + output
          + " (package " + result.packageName + ", "
          + (result.signed ? "signed" : "UNSIGNED") + ")");
      if (appId.isEmpty()) appId = result.packageName;
    } else {
      throw new IllegalArgumentException(
          "unsupported input (expected .apk or .apks; ARM Android only): " + input);
    }

    String license = "QPAIR-" + Base64.getUrlEncoder().withoutPadding()
        .encodeToString(Crypto.randomBytes(18));
    System.out.println();
    System.out.println("Register in Supabase (supabase/schema.sql):");
    System.out.println("  app_id       = " + appId);
    System.out.println("  license_key  = " + license + "   (give this to the user)");
    System.out.println("  key_b64      = " + serverShareB64
        + "   (server share, keep private)");
    System.out.println("LICENSE_KEY=" + license);
    System.out.println("KEY_B64=" + serverShareB64);
    System.out.println("The payload key is split with the native library; "
        + "neither share alone can decrypt the app.");
  }

  private static Map<String, String> parseArgs(String[] args) {
    Map<String, String> opts = new LinkedHashMap<>();
    List<String> positional = new ArrayList<>();
    for (int i = 0; i < args.length; i++) {
      String arg = args[i];
      if (arg.startsWith("--")) {
        String key = arg.substring(2);
        if (key.equals("in")) key = "input";
        if (key.equals("out")) key = "output";
        if (key.equals("main")) key = "main-class";
        if (key.equals("debug-sign") || key.equals("strict") || key.equals("help")) {
          opts.put(key, "1");
        } else if (i + 1 < args.length) {
          opts.put(key, args[++i]);
        } else {
          throw new IllegalArgumentException("missing value for --" + key);
        }
      } else {
        positional.add(arg);
      }
    }
    if (!positional.isEmpty()) opts.putIfAbsent("input", positional.get(0));
    if (positional.size() > 1) opts.putIfAbsent("output", positional.get(1));
    if (positional.size() > 2) opts.putIfAbsent("main-class", positional.get(2));
    if (positional.size() > 3) opts.putIfAbsent("app-id", positional.get(3));
    return opts;
  }

  private static String defaultOutput(Path input) {
    String name = input.getFileName().toString();
    int dot = name.lastIndexOf('.');
    String packed = dot > 0 ? name.substring(0, dot) + "-qpair" + name.substring(dot)
        : name + "-qpair";
    Path parent = input.getParent();
    return parent == null ? packed : parent.resolve(packed).toString();
  }

  private static String envOr(String name, String fallback) {
    String v = System.getenv(name);
    return v == null || v.isEmpty() ? fallback : v;
  }

  private static String usage() {
    return """
        QPair packer - PairIP-style protection for ARM Android APK and APKS (arm64-v8a / armeabi-v7a)

        Android APK/APKS:
          --input app.apk|app.apks --output packed.apk|packed.apks
          --app-id com.example.app        (default: package name)
          --keystore release.jks --key-alias release
                                          (passwords: QPAIR_KS_PASS/QPAIR_KEY_PASS)
          --debug-sign                    sign with the Android debug key (testing)
          --strict                        block debugger/root/emulator at runtime
          --require-installer com.android.vending
          --stub-dex dist/android/classes.dex
          --native-dir dist/android/lib   (<abi>/libqpair_native.so)


        """;
  }
}
