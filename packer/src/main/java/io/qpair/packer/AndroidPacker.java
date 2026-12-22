package io.qpair.packer;

import io.qpair.core.Crypto;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

/**
 * Android APK / APKS packer (PairIP-style shell).
 *
 * <p>For a single APK and for every APK inside an {@code .apks} bundle
 * (base + config/feature splits) it:
 * <ul>
 *   <li>encrypts each {@code classes*.dex} with AES-256-GCM (AAD = payload
 *       entry path) into {@code assets/qpair/payload/*.qdex};</li>
 *   <li>puts the QPair stub dex in the base APK as {@code classes.dex};</li>
 *   <li>rewrites the binary manifest (stub Application, startup launcher,
 *       license activity, provider proxy, INTERNET permission);</li>
 *   <li>adds {@code lib/<abi>/libqpair_native.so} with the per-pack key
 *       share and config-key hash patched in, stored + page-aligned;</li>
 *   <li>strips the old signature, zipaligns and re-signs with apksigner
 *       (release keystore, or a debug keystore with {@code --debug-sign}).
 *       The signing certificate SHA-256 is pinned in the signed config, so
 *       a re-signed APK refuses to start.</li>
 * </ul>
 * The payload key itself is never printed or stored: the packer prints the
 * <em>server share</em> to register in Supabase; the other share lives only
 * in the patched native library.
 */
final class AndroidPacker {
  static final class Options {
    Path input;
    Path output;
    String appId;
    Path stubDex;
    Path nativeDir; // contains <abi>/libqpair_native.so
    Path keystore;
    String keyAlias;
    boolean debugSign;
    boolean strict;
    String requiredInstaller = "";
  }

  static final class Result {
    String serverShareB64;
    String packageName;
    boolean signed;
    final List<String> warnings = new ArrayList<>();
  }

  private static final class ApkInput {
    String nameInBundle; // null for a standalone APK
    String label; // sanitized, used in payload entry names
    List<PackSupport.Entry> entries;
    BinaryXml.Result manifestInfo;
    boolean base;
  }

  private AndroidPacker() {}

  static Result pack(Options o) throws Exception {
    if (o.stubDex == null || !Files.exists(o.stubDex)) {
      throw new IllegalArgumentException(
          "stub dex not found: " + o.stubDex + " (run ./build.sh first)");
    }
    if (o.nativeDir == null || !Files.isDirectory(o.nativeDir)) {
      throw new IllegalArgumentException(
          "native lib dir not found: " + o.nativeDir + " (run ./build.sh first)");
    }
    boolean apks = o.input.getFileName().toString().toLowerCase(Locale.ROOT)
        .endsWith(".apks");
    List<ApkInput> apksList = new ArrayList<>();
    List<PackSupport.Entry> bundleExtras = new ArrayList<>();
    if (apks) {
      for (PackSupport.Entry e : PackSupport.readZip(Files.readAllBytes(o.input))) {
        if (e.name.toLowerCase(Locale.ROOT).endsWith(".apk")) {
          ApkInput apk = new ApkInput();
          apk.nameInBundle = e.name;
          apk.entries = PackSupport.readZip(e.data);
          apksList.add(apk);
        } else {
          bundleExtras.add(e);
        }
      }
      if (apksList.isEmpty()) throw new IllegalArgumentException("no .apk inside .apks");
    } else {
      ApkInput apk = new ApkInput();
      apk.entries = PackSupport.readZip(Files.readAllBytes(o.input));
      apksList.add(apk);
    }

    // Classify base vs splits from their manifests.
    ApkInput base = null;
    for (ApkInput apk : apksList) {
      byte[] manifest = PackSupport.find(apk.entries, "AndroidManifest.xml");
      if (manifest == null) {
        throw new IllegalArgumentException("APK without AndroidManifest.xml: "
            + apk.nameInBundle);
      }
      apk.manifestInfo = BinaryXml.inspect(manifest);
      apk.label = label(apk);
      boolean looksBase = apk.nameInBundle == null
          || apk.nameInBundle.endsWith("base.apk")
          || apk.nameInBundle.endsWith("base-master.apk")
          || apk.manifestInfo.splitName.isEmpty();
      if (looksBase && base == null) base = apk;
    }
    if (base == null) throw new IllegalArgumentException("no base APK found in bundle");
    base.base = true;

    Result result = new Result();
    result.packageName = base.manifestInfo.packageName;
    if (base.manifestInfo.minSdk > 0 && base.manifestInfo.minSdk < 26) {
      result.warnings.add("minSdk " + base.manifestInfo.minSdk
          + " < 26: QPair stub requires Android 8.0+ (API 26)");
    }

    // Signing identity first: its certificate hash is pinned in the config.
    Signing signing = Signing.resolve(o, result.warnings);
    result.signed = signing != null;

    // Keys: payload = serverShare XOR nativeShare.
    byte[] payloadKey = Crypto.newKey();
    byte[] nativeShare = Crypto.newKey();
    byte[] serverShare = new byte[32];
    for (int i = 0; i < 32; i++) serverShare[i] = (byte) (payloadKey[i] ^ nativeShare[i]);
    result.serverShareB64 = Base64.getEncoder().encodeToString(serverShare);

    KeyPair configKeys = generateConfigKeys();
    byte[] pubHash = MessageDigest.getInstance("SHA-256")
        .digest(configKeys.getPublic().getEncoded());

    // Payload entry names across base + splits.
    Map<ApkInput, List<String[]>> payloadByApk = new LinkedHashMap<>();
    List<String> allPayloadEntries = new ArrayList<>();
    for (ApkInput apk : apksList) {
      List<String[]> list = new ArrayList<>();
      for (PackSupport.Entry e : apk.entries) {
        if (isDex(e.name)) {
          String payloadName = "assets/qpair/payload/" + apk.label + "-"
              + e.name.replace(".dex", ".qdex");
          list.add(new String[] {e.name, payloadName});
          allPayloadEntries.add(payloadName);
        }
      }
      payloadByApk.put(apk, list);
    }
    if (payloadByApk.get(base).isEmpty()) {
      throw new IllegalArgumentException("base APK has no classes*.dex to protect");
    }

    // Rewrite the base manifest; originals go into the signed config.
    BinaryXml.Result rewritten = BinaryXml.rewrite(
        PackSupport.find(base.entries, "AndroidManifest.xml"));
    String appId = o.appId == null || o.appId.isEmpty()
        ? rewritten.packageName : o.appId;
    PackSupport.ConfigBundle config = PackSupport.createConfig(
        appId, rewritten.packageName, rewritten.originalApplication,
        rewritten.originalLauncher, signing == null ? "" : signing.certSha256,
        o.requiredInstaller, o.strict, allPayloadEntries, rewritten.providers,
        configKeys);

    byte[] stubDex = Files.readAllBytes(o.stubDex);
    Map<String, byte[]> nativeLibs = readNativeLibs(o.nativeDir, base, result.warnings);

    List<PackSupport.Entry> outputEntries = new ArrayList<>();
    for (ApkInput apk : apksList) {
      byte[] packedApk = packOneApk(apk, payloadByApk.get(apk), payloadKey,
          apk.base ? rewritten.bytes : null,
          apk.base ? stubDex : null,
          apk.base ? config : null,
          apk.base ? nativeLibs : Map.of(),
          nativeShare, pubHash);
      byte[] finished = alignAndSign(packedApk, signing, result.warnings);
      if (apks) {
        outputEntries.add(new PackSupport.Entry(
            apk.nameInBundle, ZipEntry.STORED, finished));
      } else {
        Files.createDirectories(o.output.toAbsolutePath().getParent());
        Files.write(o.output, finished);
      }
    }
    if (apks) {
      // Preserve toc.pb and any other bundle entries untouched.
      outputEntries.addAll(bundleExtras);
      Files.createDirectories(o.output.toAbsolutePath().getParent());
      Files.write(o.output, PackSupport.writeZip(outputEntries));
    }
    Crypto.wipe(payloadKey, nativeShare, serverShare);
    return result;
  }

  private static String label(ApkInput apk) {
    String raw = apk.nameInBundle == null ? "base" : apk.nameInBundle;
    raw = raw.substring(raw.lastIndexOf('/') + 1).replace(".apk", "");
    return raw.replaceAll("[^A-Za-z0-9_.-]", "_");
  }

  private static boolean isDex(String name) {
    return name.matches("classes[0-9]*\\.dex");
  }

  private static byte[] packOneApk(ApkInput apk, List<String[]> payloads, byte[] payloadKey,
                                   byte[] rewrittenManifest, byte[] stubDex,
                                   PackSupport.ConfigBundle config,
                                   Map<String, byte[]> nativeLibs,
                                   byte[] nativeShare, byte[] pubHash) throws Exception {
    Map<String, String> dexToPayload = new LinkedHashMap<>();
    for (String[] pair : payloads) dexToPayload.put(pair[0], pair[1]);
    List<PackSupport.Entry> out = new ArrayList<>();
    for (PackSupport.Entry e : apk.entries) {
      if (PackSupport.isSignatureEntry(e.name)) continue;
      if (dexToPayload.containsKey(e.name)) {
        String payloadName = dexToPayload.get(e.name);
        byte[] encrypted = Crypto.encrypt(payloadKey, e.data, payloadName);
        out.add(new PackSupport.Entry(payloadName, ZipEntry.DEFLATED, encrypted));
        continue;
      }
      if (e.name.equals("AndroidManifest.xml") && rewrittenManifest != null) {
        out.add(new PackSupport.Entry(e.name, ZipEntry.DEFLATED, rewrittenManifest));
        continue;
      }
      if (e.name.startsWith("assets/qpair/")) continue; // stale payload
      if (nativeLibs.containsKey(e.name)) continue; // replaced below
      out.add(e);
    }
    if (stubDex != null) {
      out.add(new PackSupport.Entry("classes.dex", ZipEntry.DEFLATED, stubDex));
    }
    if (config != null) {
      out.add(new PackSupport.Entry("assets/qpair/config.properties",
          ZipEntry.DEFLATED, config.config));
      out.add(new PackSupport.Entry("assets/qpair/config.pub",
          ZipEntry.DEFLATED, config.pub.getBytes(StandardCharsets.UTF_8)));
      out.add(new PackSupport.Entry("assets/qpair/config.sig",
          ZipEntry.DEFLATED, config.sig.getBytes(StandardCharsets.UTF_8)));
    }
    for (Map.Entry<String, byte[]> lib : nativeLibs.entrySet()) {
      byte[] patched = PackSupport.patchNative(lib.getValue(), nativeShare, pubHash);
      // Stored so the loader can map it directly; zipalign -p page-aligns it.
      out.add(new PackSupport.Entry(lib.getKey(), ZipEntry.STORED, patched));
    }
    return PackSupport.writeZip(out);
  }

  private static Map<String, byte[]> readNativeLibs(Path nativeDir, ApkInput base,
                                                    List<String> warnings)
      throws Exception {
    Map<String, byte[]> libs = new LinkedHashMap<>();
    List<String> existingAbis = new ArrayList<>();
    for (PackSupport.Entry e : base.entries) {
      if (e.name.startsWith("lib/") && e.name.endsWith(".so")) {
        String abi = e.name.split("/")[1];
        if (!existingAbis.contains(abi)) existingAbis.add(abi);
      }
    }
    try (var stream = Files.list(nativeDir)) {
      for (Path abiDir : stream.sorted().toList()) {
        Path so = abiDir.resolve("libqpair_native.so");
        if (!Files.exists(so)) continue;
        String abi = abiDir.getFileName().toString();
            if (!abi.equals("arm64-v8a") && !abi.equals("armeabi-v7a")) continue; // ARM Android only
        if (!existingAbis.isEmpty() && !existingAbis.contains(abi)) continue;
        libs.put("lib/" + abi + "/libqpair_native.so", Files.readAllBytes(so));
      }
    }
    if (libs.isEmpty()) {
      throw new IllegalArgumentException("no libqpair_native.so for ABIs "
          + existingAbis + " under " + nativeDir);
    }
    for (String abi : existingAbis) {
      if (!libs.containsKey("lib/" + abi + "/libqpair_native.so")) {
        warnings.add("no QPair native library (ARM Android only: arm64-v8a/armeabi-v7a) for ABI " + abi
            + " present in the APK; that ABI will fail to start");
      }
    }
    return libs;
  }

  private static KeyPair generateConfigKeys() throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec("secp256r1"));
    return generator.generateKeyPair();
  }

  // ---------- zipalign + apksigner ----------

  private static final class Signing {
    Path keystore;
    String alias;
    String storePass;
    String keyPass;
    String certSha256;

    static Signing resolve(Options o, List<String> warnings) throws Exception {
      Signing s = new Signing();
      if (o.debugSign) {
        s.keystore = Path.of(System.getProperty("user.home"), ".android", "debug.keystore");
        s.alias = "androiddebugkey";
        s.storePass = "android";
        s.keyPass = "android";
        if (!Files.exists(s.keystore)) {
          Files.createDirectories(s.keystore.getParent());
          PackSupport.run(List.of("keytool", "-genkeypair", "-keystore",
              s.keystore.toString(), "-storepass", "android", "-keypass", "android",
              "-alias", "androiddebugkey", "-keyalg", "RSA", "-keysize", "2048",
              "-validity", "10000", "-dname", "CN=Android Debug,O=Android,C=US"));
        }
      } else if (o.keystore != null) {
        s.keystore = o.keystore;
        s.alias = o.keyAlias;
        s.storePass = envOr("QPAIR_KS_PASS", null);
        s.keyPass = envOr("QPAIR_KEY_PASS", s.storePass);
        if (s.alias == null || s.alias.isEmpty()) {
          throw new IllegalArgumentException("--key-alias is required with --keystore");
        }
        if (s.storePass == null) {
          throw new IllegalArgumentException(
              "set QPAIR_KS_PASS (and optionally QPAIR_KEY_PASS) for the keystore");
        }
      } else {
        warnings.add("no signing key: output is UNSIGNED and cannot be installed; "
            + "use --keystore/--key-alias or --debug-sign");
        return null;
      }
      s.certSha256 = certSha256(s.keystore, s.alias, s.storePass);
      return s;
    }

    private static String envOr(String name, String fallback) {
      String v = System.getenv(name);
      return v == null || v.isEmpty() ? fallback : v;
    }

    private static String certSha256(Path keystore, String alias, String pass)
        throws Exception {
      for (String type : List.of("PKCS12", "JKS")) {
        try (FileInputStream in = new FileInputStream(keystore.toFile())) {
          KeyStore ks = KeyStore.getInstance(type);
          ks.load(in, pass.toCharArray());
          Certificate cert = ks.getCertificate(alias);
          if (cert != null) return Crypto.sha256Hex(cert.getEncoded());
        } catch (Exception ignored) {
          // Try the next keystore type.
        }
      }
      throw new IllegalArgumentException(
          "cannot read certificate for alias " + alias + " in " + keystore);
    }
  }

  private static byte[] alignAndSign(byte[] apk, Signing signing, List<String> warnings)
      throws Exception {
    Path dir = Files.createTempDirectory("qpair-pack-");
    Path in = dir.resolve("in.apk");
    Path aligned = dir.resolve("aligned.apk");
    Path signed = dir.resolve("signed.apk");
    Files.write(in, apk);
    Path zipalign = PackSupport.findBuildTool("zipalign");
    Path current = in;
    if (zipalign != null) {
      PackSupport.run(List.of(zipalign.toString(), "-p", "-f", "4",
          in.toString(), aligned.toString()));
      current = aligned;
    } else {
      warnings.add("zipalign not found (set ANDROID_HOME); stored .so may not "
          + "be page-aligned");
    }
    if (signing != null) {
      Path apksigner = PackSupport.findBuildTool("apksigner");
      if (apksigner == null) {
        throw new IllegalArgumentException(
            "apksigner not found; set ANDROID_HOME to an SDK with build-tools");
      }
      // Passwords go through the environment, never the command line.
      Map<String, String> env = Map.of(
          "QPAIR_KS_PASS", signing.storePass,
          "QPAIR_KEY_PASS", signing.keyPass);
      PackSupport.run(List.of(apksigner.toString(), "sign",
          "--ks", signing.keystore.toString(),
          "--ks-key-alias", signing.alias,
          "--ks-pass", "env:QPAIR_KS_PASS",
          "--key-pass", "env:QPAIR_KEY_PASS",
          "--out", signed.toString(), current.toString()), env);
      PackSupport.run(List.of(apksigner.toString(), "verify", signed.toString()));
      current = signed;
    }
    return Files.readAllBytes(current);
  }
}

/** Shared packer helpers (zip I/O, native patching, signed config, tools). */
final class PackSupport {
  static final class Entry {
    final String name;
    final int method;
    final byte[] data;

    Entry(String name, int method, byte[] data) {
      this.name = name;
      this.method = method;
      this.data = data==null?new byte[0]:data.clone();
    }
  }

  static final class ConfigBundle {
    byte[] config;
    String pub;
    String sig;
  }

  private PackSupport() {}


    static void checkEntryName(String n) throws Exception {
        if(n==null||n.isEmpty()||n.length()>1024||n.startsWith("/")
          ||n.contains("\\")||n.contains("../")||n.equals("..")
          ||n.indexOf(0)>=0) throw new java.io.IOException("bad entry");
    }
    static byte[] readLimited(java.io.InputStream in,long max)
        throws Exception {
        java.io.ByteArrayOutputStream o=new java.io.ByteArrayOutputStream();
        byte[] b=new byte[8192]; int r; long n=0;
        while((r=in.read(b))>=0){ n+=r;
          if(n>max) throw new java.io.IOException("entry too large");
          o.write(b,0,r); }
        return o.toByteArray();
    }
  static List<Entry> readZip(byte[] bytes) throws Exception {
    List<Entry> out = new ArrayList<>();
        java.util.Set<String> seen=new java.util.HashSet<>();
        long total=0;
    try (ZipInputStream zip = new ZipInputStream(new ByteArrayInputStream(bytes))) {
      ZipEntry e;
      while ((e = zip.getNextEntry()) != null) {
        if (e.isDirectory()) continue;
                checkEntryName(e.getName());
                if(!seen.add(e.getName()))
                    throw new java.io.IOException("duplicate entry");
                if(out.size()>=20000)
                    throw new java.io.IOException("too many entries");
        byte[] d=readLimited(zip,268435456L); total+=d.length; if(total>536870912L) throw new java.io.IOException("zip too large"); out.add(new Entry(e.getName(),e.getMethod(),d));
      }
    }
    return out;
  }

  static byte[] writeZip(List<Entry> entries) throws Exception {
    java.util.Map<String,Entry> dedup=new java.util.LinkedHashMap<>();
    for(Entry e:entries){checkEntryName(e.name);dedup.put(e.name,e);}
    entries=new ArrayList<>(dedup.values());
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (ZipOutputStream zip = new ZipOutputStream(bytes)) {
      java.util.Set<String> seen=new java.util.HashSet<>(); for (Entry e : entries) { checkEntryName(e.name); if(!seen.add(e.name)) continue;
        ZipEntry entry = new ZipEntry(e.name);
        entry.setMethod(e.method == ZipEntry.STORED ? ZipEntry.STORED : ZipEntry.DEFLATED);
        if (entry.getMethod() == ZipEntry.STORED) {
          CRC32 crc = new CRC32();
          crc.update(e.data);
          entry.setSize(e.data.length);
          entry.setCompressedSize(e.data.length);
          entry.setCrc(crc.getValue());
        }
        zip.putNextEntry(entry);
        zip.write(e.data);
        zip.closeEntry();
      }
    }
    return bytes.toByteArray();
  }

  static byte[] find(List<Entry> entries, String name) {
    for (Entry e : entries) if (e.name.equals(name)) return e.data;
    return null;
  }

  static boolean isSignatureEntry(String name) {
    String upper = name.toUpperCase(Locale.ROOT);
    return upper.equals("META-INF/MANIFEST.MF")
        || (upper.startsWith("META-INF/")
            && (upper.endsWith(".SF") || upper.endsWith(".RSA")
                || upper.endsWith(".DSA") || upper.endsWith(".EC")));
  }

  /** Patches the 32-byte slots after the QPAIRSHAREv1/QPAIRPUBHASHv1 magics. */
  static byte[] patchNative(byte[] lib, byte[] share, byte[] pubHash) {
    byte[] out = lib.clone();
    patchSlot(out, "QPAIRSHAREv1", share);
    patchSlot(out, "QPAIRPUBHASHv1", pubHash);
    return out;
  }

  private static void patchSlot(byte[] lib, String magic, byte[] value) {
    byte[] needle = magic.getBytes(StandardCharsets.US_ASCII);
    int found = -1;
    outer:
    for (int i = 0; i + needle.length + 32 <= lib.length; i++) {
      for (int j = 0; j < needle.length; j++) {
        if (lib[i + j] != needle[j]) continue outer;
      }
      // Slot layout: 16-byte magic field (name + zero padding), then 32 bytes.
      found = i + 16;
      break;
    }
    if (found < 0) {
      throw new IllegalStateException("native library has no " + magic
          + " slot; rebuild it with ./build.sh");
    }
    System.arraycopy(value, 0, lib, found, 32);
  }

  static ConfigBundle createConfig(String appId, String packageName,
                                   String originalApplication, String originalLauncher,
                                   String certSha256, String requiredInstaller,
                                   boolean strict, List<String> payloadEntries,
                                   List<String> providers, KeyPair keys) throws Exception {
    StringBuilder sb = new StringBuilder();
    sb.append("version=2\n");
    sb.append("app_id=").append(appId).append('\n');
    sb.append("package_name=").append(packageName).append('\n');
    sb.append("original_application=").append(originalApplication).append('\n');
    sb.append("original_launcher=").append(originalLauncher).append('\n');
    sb.append("cert_sha256=").append(certSha256).append('\n');
        sb.append("build_hash=").append(Crypto.sha256Hex((packageName+"|"+originalApplication+"|"+String.join(",",payloadEntries)).getBytes(java.nio.charset.StandardCharsets.UTF_8))).append('\n');
    sb.append("required_installer=").append(requiredInstaller).append('\n');
    sb.append("strict=").append(strict ? "1" : "0").append('\n');
    sb.append("payload=").append(String.join(",", payloadEntries)).append('\n');
    sb.append("providers=").append(String.join(";", providers)).append('\n');
    ConfigBundle bundle = new ConfigBundle();
    bundle.config = sb.toString().getBytes(StandardCharsets.UTF_8);
    Signature signer = Signature.getInstance("SHA256withECDSA");
    signer.initSign(keys.getPrivate());
    signer.update(bundle.config);
    bundle.sig = Base64.getEncoder().encodeToString(signer.sign());
    bundle.pub = Base64.getEncoder().encodeToString(keys.getPublic().getEncoded());
    return bundle;
  }

  static Path findBuildTool(String name) {
    List<Path> roots = new ArrayList<>();
    for (String env : List.of("ANDROID_HOME", "ANDROID_SDK_ROOT")) {
      String v = System.getenv(env);
      if (v != null && !v.isEmpty()) roots.add(Path.of(v));
    }
    roots.add(Path.of(System.getProperty("user.home"), "Android", "Sdk"));
    roots.add(Path.of("/usr/lib/android-sdk"));
    roots.add(Path.of("/opt/android-sdk"));
    for (Path root : roots) {
      Path buildTools = root.resolve("build-tools");
      if (!Files.isDirectory(buildTools)) continue;
      try (var stream = Files.list(buildTools)) {
        List<Path> versions = stream.sorted(Comparator.reverseOrder()).toList();
        for (Path version : versions) {
          Path tool = version.resolve(name);
          if (Files.isExecutable(tool)) return tool;
          Path exe = version.resolve(name + ".exe");
          if (Files.isExecutable(exe)) return exe;
          Path bat = version.resolve(name + ".bat");
          if (Files.exists(bat)) return bat;
        }
      } catch (Exception ignored) {
        // Keep searching other roots.
      }
    }
    return null;
  }

  static void run(List<String> command) throws Exception {
    run(command, Map.of());
  }

  static void run(List<String> command, Map<String, String> extraEnv) throws Exception {
    ProcessBuilder builder = new ProcessBuilder(command);
    builder.environment().putAll(extraEnv);
    builder.inheritIO();
    int exit = builder.start().waitFor();
    if (exit != 0) {
      throw new IllegalStateException("command failed (" + exit + "): "
          + String.join(" ", command.subList(0, Math.min(3, command.size()))));
    }
  }

  static File unused() { return null; } // keeps imports honest on all JDKs
}
