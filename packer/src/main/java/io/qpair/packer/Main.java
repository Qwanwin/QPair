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
 *   java -jar qpair-packer.jar --input app.apk --output app-qpair.apk \
 *       --app-id com.example.app --keystore release.jks --key-alias release
 *   java -jar qpair-packer.jar --input app.apks --output app-qpair.apks \
 *       --debug-sign            # VM/emulator testing only
 * JAR:
 *   java -jar qpair-packer.jar --input app.jar --output app-qpair.jar \
 *       --app-id com.example.app --main-class com.example.Main
 * </pre>
 *
 * The packer prints the server key share to register in Supabase
 * ({@code qpair_keys.key_b64}) together with a license key to give the
 * user. The payload key itself is split and never printed.
 */
public final class Main {
  private Main() {}

  public static void main(String[] args) throws Exception {
    if (args.length > 0 && args[0].equals("native-check")) {       System.out.println("platform=" + io.qpair.core.NativeSupabase.platform());       System.out.println("native=" + io.qpair.core.NativeSupabase.version());       System.out.println("supabaseConfigured=" + io.qpair.core.NativeSupabase.check());       return;     }     Map<String, String> opts = parseArgs(args);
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
    } else if (name.endsWith(".jar")) {
      String mainClass = opts.get("main-class");
      if (mainClass == null || appId.isEmpty()) {
        throw new IllegalArgumentException("JAR packing needs --app-id and --main-class");
      }
      serverShareB64 = packJar(input, output, appId, mainClass, strict,
          Path.of(opts.getOrDefault("runtime-jar",
              envOr("QPAIR_RUNTIME_JAR", "dist/qpair-runtime.jar"))),
          Path.of(opts.getOrDefault("native-dir",
              envOr("QPAIR_NATIVE_DIR", "dist/native"))));
      System.out.println("packed " + input + " -> " + output);
    } else {
      throw new IllegalArgumentException("unsupported input (expected .apk, .apks or .jar): "
          + input);
    }

    String license = "QPAIR-" + Base64.getUrlEncoder().withoutPadding()
        .encodeToString(Crypto.randomBytes(18));
    System.out.println();
    System.out.println("Register in Supabase (supabase/schema.sql):");
    System.out.println("  app_id       = " + appId);
    System.out.println("  license_key  = " + license + "   (give this to the user)");
    System.out.println("  key_b64      = " + serverShareB64 + "   (server share, keep private)");
    System.out.println("LICENSE_KEY=" + license);     System.out.println("KEY_B64=" + serverShareB64);     System.out.println("The payload key is split with the native library; neither "
        System.out.println("The payload key is split; neither share alone can decrypt.");
  }

  private static String packJar(Path input, Path output, String appId, String mainClass,
                                boolean strict, Path runtimeJar, Path nativeDir)
      throws Exception {
    if (!Files.exists(runtimeJar)) {       // All-in-one qpair.jar carries the runtime + natives itself.       try {         Path own = Path.of(Main.class.getProtectionDomain()             .getCodeSource().getLocation().toURI());         if (Files.isRegularFile(own)) runtimeJar = own;       } catch (Exception ignored) {         // Fall through to the clear error below.       }     }     if (!Files.exists(runtimeJar)) {
      throw new IllegalArgumentException("runtime jar not found: " + runtimeJar
          + " (run ./build.sh first)");
    }
    byte[] payloadKey = Crypto.newKey();
    byte[] nativeShare = Crypto.newKey();
    byte[] serverShare = new byte[32];
    for (int i = 0; i < 32; i++) serverShare[i] = (byte) (payloadKey[i] ^ nativeShare[i]);

    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair configKeys = generator.generateKeyPair();
    byte[] pubHash = MessageDigest.getInstance("SHA-256")
        .digest(configKeys.getPublic().getEncoded());

    List<PackSupport.Entry> out = new ArrayList<>();
    List<String> payloadEntries = new ArrayList<>();
    for (PackSupport.Entry e : PackSupport.readZip(Files.readAllBytes(input))) {
      if (e.name.equals("META-INF/MANIFEST.MF") || PackSupport.isSignatureEntry(e.name)) {
        continue;
      }
      String payloadName = "qpair/payload/" + e.name;
      payloadEntries.add(payloadName);
      out.add(new PackSupport.Entry(payloadName, ZipEntry.DEFLATED,
          Crypto.encrypt(payloadKey, e.data, e.name)));
    }
    if (payloadEntries.isEmpty()) throw new IllegalArgumentException("empty JAR");

    PackSupport.ConfigBundle config = PackSupport.createConfig(
        appId, "", mainClass, "", "", "", strict,
        payloadEntries, List.of(), configKeys);
    out.add(new PackSupport.Entry("qpair/config.properties", ZipEntry.DEFLATED, config.config));
    out.add(new PackSupport.Entry("qpair/config.pub", ZipEntry.DEFLATED,
        config.pub.getBytes(StandardCharsets.UTF_8)));
    out.add(new PackSupport.Entry("qpair/config.sig", ZipEntry.DEFLATED,
        config.sig.getBytes(StandardCharsets.UTF_8)));

    // Runtime classes (desktop core only) stay readable: they are the shell.
    for (PackSupport.Entry e : PackSupport.readZip(Files.readAllBytes(runtimeJar))) {
      if (e.name.startsWith("io/qpair/core/") && e.name.endsWith(".class")) out.add(e);
    }
    // Native libraries per platform, patched with share + config-key hash.     if (!Files.isDirectory(nativeDir)) {       // Take natives/<platform>/ entries from the runtime/all-in-one jar.       for (PackSupport.Entry e : PackSupport.readZip(Files.readAllBytes(runtimeJar))) {         if (e.name.startsWith("natives/")) {           out.add(new PackSupport.Entry(e.name, ZipEntry.DEFLATED,               PackSupport.patchNative(e.data, nativeShare, pubHash)));         }       }     }
    if (Files.isDirectory(nativeDir)) {
      try (var stream = Files.walk(nativeDir)) {
        for (Path lib : stream.filter(Files::isRegularFile).sorted().toList()) {
          String rel = nativeDir.relativize(lib).toString().replace('\\', '/');
          out.add(new PackSupport.Entry("natives/" + rel, ZipEntry.DEFLATED,
              PackSupport.patchNative(Files.readAllBytes(lib), nativeShare, pubHash)));
        }
      }
    }
    String manifest = "Manifest-Version: 1.0\r\n"
        + "Main-Class: io.qpair.core.QPairLauncher\r\n"
        + "QPair-App-Id: " + appId + "\r\n\r\n";
    out.add(0, new PackSupport.Entry("META-INF/MANIFEST.MF", ZipEntry.DEFLATED,
        manifest.getBytes(StandardCharsets.UTF_8)));
    Files.createDirectories(output.toAbsolutePath().getParent());
    Files.write(output, PackSupport.writeZip(out));
    String serverShareB64 = Base64.getEncoder().encodeToString(serverShare);
    Crypto.wipe(payloadKey, nativeShare, serverShare);
    return serverShareB64;
  }

  private static Map<String, String> parseArgs(String[] args) {
    Map<String, String> opts = new LinkedHashMap<>();
    List<String> positional = new ArrayList<>();
    for (int i = 0; i < args.length; i++) {
      String arg = args[i];
      if (arg.startsWith("--")) {
        String key = arg.substring(2); if (key.equals("in")) key = "input"; if (key.equals("out")) key = "output"; if (key.equals("main")) key = "main-class";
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
    // Short aliases from v1: --in, --out, --main     if (opts.containsKey("in")) opts.putIfAbsent("input", opts.get("in"));     if (opts.containsKey("out")) opts.putIfAbsent("output", opts.get("out"));     if (opts.containsKey("main")) opts.putIfAbsent("main-class", opts.get("main"));     // Positional compatibility: <input> <output> [main-class] [app-id]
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
        QPair packer - PairIP-style protection for JAR, APK and APKS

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

        JAR:
          --input app.jar --output packed.jar
          --app-id com.example.app --main-class com.example.Main
          --runtime-jar dist/qpair-runtime.jar --native-dir dist/native
        """;
  }
}
