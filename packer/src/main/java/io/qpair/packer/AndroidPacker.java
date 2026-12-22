package io.qpair.packer;

import io.qpair.core.QpairData;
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
import java.util.HexFormat;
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
 * (base + state/feature splits) it:
 * <ul>
 *   <li>encrypts each {@code classes*.dex} with AES-256-GCM (AAD = vm
 *       entry path) into {@code assets/qpair/qp/*.bin};</li>
 *   <li>puts the QPair stub dex in the base APK as {@code classes.dex};</li>
 *   <li>rewrites the binary manifest (stub Application, startup launcher,
 *       license activity, provider proxy, INTERNET permission);</li>
 *   <li>adds {@code lib/<abi>/libqpair.so} with the per-pack key
 *       share and state-key hash patched in, stored + page-aligned;</li>
 *   <li>strips the old signature, zipaligns in pure Java and re-signs with bundled apksig
 *       (release keystore, or a debug keystore with {@code --debug-sign}).
 *       The signing certificate SHA-256 is pinned in the signed vm, so
 *       a re-signed APK refuses to start.</li>
 * </ul>
 * The vm key itself is never printed or stored: the packer prints the
 * <em>server share</em> to register in License; the other share lives only
 * in the patched native library.
 */
final class AndroidPacker {
  static final class Options {
    Path input;
    Path output;
    String appId;
    Path stubDex;
    Path nativeDir; // contains <abi>/libqpair.so
    Path keystore;
    String keyAlias;
    boolean debugSign; boolean noSign;
    boolean strict; boolean nativeLink = true; boolean methodVm = true; boolean serverVm;
    String requiredInstaller = "";
  }

  static final class Result {
    String serverShareB64;
    String packageName; String appId; String buildHash; String programB64; String programHash;
    boolean signed;
    final List<String> warnings = new ArrayList<>();
  }

  private static final class ApkInput {
    String nameInBundle; // null for a standalone APK
    String label; // sanitized, used in vm entry names
    List<PackSupport.Entry> entries;
    BinaryXml.Result manifestInfo;
    boolean base;
  }

  private AndroidPacker() {}
    private static boolean nativeLinkEnabled = true; private static boolean methodVmEnabled = true; private static boolean serverVmEnabled; private static byte[] methodProgram; private static String lastBuildHash; private static List<String> methodVmDone = List.of(); private static List<String> nativeWarnings = new ArrayList<>();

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
        nativeLinkEnabled = o.nativeLink; methodVmEnabled = o.methodVm; serverVmEnabled = o.serverVm; methodProgram = null; nativeWarnings = result.warnings;
    result.packageName = base.manifestInfo.packageName;
    if (base.manifestInfo.minSdk > 0 && base.manifestInfo.minSdk < 26) {
      result.warnings.add("minSdk " + base.manifestInfo.minSdk
          + " < 26: QPair stub requires Android 8.0+ (API 26)");
    }

    // Signing identity first: its certificate hash is pinned in the state.
    Signing signing = Signing.resolve(o);
    result.signed = signing != null;

    // Keys: vm = serverShare XOR nativeShare.
    byte[] vmKey = QpairData.newKey();
    byte[] nativeShare = QpairData.newKey();
    byte[] serverShare = new byte[32];
    for (int i = 0; i < 32; i++) serverShare[i] = (byte) (vmKey[i] ^ nativeShare[i]);
    result.serverShareB64 = Base64.getEncoder().encodeToString(serverShare);

    KeyPair vmKeys = generateVmKeys();
    byte[] pubHash = MessageDigest.getInstance("SHA-256")
        .digest(vmKeys.getPublic().getEncoded());

    // Vm entry names across base + splits.
    Map<ApkInput, List<String[]>> vmByApk = new LinkedHashMap<>();
    List<String> allVmEntries = new ArrayList<>();
    for (ApkInput apk : apksList) {
      List<String[]> list = new ArrayList<>();
      for (PackSupport.Entry e : apk.entries) {
        if (isDex(e.name)) {
          String vmName = "assets/qpair/qp/" + apk.label + "-"
              + e.name.replace(".dex", ".bin");
          list.add(new String[] {e.name, vmName});
          allVmEntries.add(vmName);
        }
      }
      vmByApk.put(apk, list);
    }
    if (vmByApk.get(base).isEmpty()) {
      throw new IllegalArgumentException("base APK has no classes*.dex to protect");
    }

    // Rewrite the base manifest; originals go into the signed vm.
    String recoveredApp = null; if (SignatureKiller.isKiller(base.manifestInfo.originalApplication)) { recoveredApp = SignatureKiller.recover(base.manifestInfo.originalApplication, base.manifestInfo.packageName, base.entries); java.util.Map<String,byte[]> strippedDex = SignatureKiller.stripKillerClasses(base.entries); for (int i = 0; i < base.entries.size(); i++) { PackSupport.Entry en = base.entries.get(i); if (strippedDex.containsKey(en.name)) base.entries.set(i, new PackSupport.Entry(en.name, en.method, strippedDex.get(en.name))); } } BinaryXml.Result rewritten = BinaryXml.rewrite(
        PackSupport.find(base.entries, "AndroidManifest.xml"));
    if (recoveredApp != null) rewritten.originalApplication = recoveredApp; String appId = o.appId == null || o.appId.isEmpty()
        ? rewritten.packageName : o.appId;
    PackSupport.VmBundle state = PackSupport.createVm(
        appId, rewritten.packageName, rewritten.originalApplication,
        rewritten.originalLauncher, rewritten.originalAppComponentFactory, signing == null ? "" : signing.certSha256,
        o.requiredInstaller, o.strict, allVmEntries, rewritten.providers,
        vmKeys);

    byte[] stubDex = Files.readAllBytes(o.stubDex);
    Map<String, byte[]> nativeLibs = readNativeLibs(o.nativeDir, base, result.warnings);

    List<PackSupport.Entry> outputEntries = new ArrayList<>();
    for (ApkInput apk : apksList) {
      byte[] packedApk = packOneApk(apk, vmByApk.get(apk), vmKey,
          apk.base ? rewritten.bytes : null,
          apk.base ? stubDex : null,
          apk.base ? state : null,
          apk.base ? nativeLibs : Map.of(),
          nativeShare, pubHash);
      byte[] finished = alignAndSign(packedApk, signing, rewritten.minSdk);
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
    QpairData.wipe(vmKey, nativeShare, serverShare);
    result.appId = appId; result.buildHash = lastBuildHash; if (methodProgram != null) { result.programB64 = Base64.getEncoder().encodeToString(methodProgram); result.programHash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(methodProgram)); } return result;
  }

  private static String label(ApkInput apk) {
    String raw = apk.nameInBundle == null ? "base" : apk.nameInBundle;
    raw = raw.substring(raw.lastIndexOf('/') + 1).replace(".apk", "");
    return raw.replaceAll("[^A-Za-z0-9_.-]", "_");
  }

  private static boolean isDex(String name) {
    return name.matches("classes[0-9]*\\.dex");
  }

    // PairIP-style native linkage: every ARM library that can be patched
    // safely gets DT_NEEDED libqpair.so first, so libqpair and its
    // integrity constructor load before the library itself. Unsafe or
    // unsupported libraries are kept byte-identical and logged as skips;
    // the APK is never made worse than the input. Patched libraries are
    // stored uncompressed so the existing 4096 alignment pass applies.
    private static PackSupport.Entry maybeNativeLink(PackSupport.Entry e, Map<String, byte[]> nativeLibs) {
        if (!nativeLinkEnabled) return e;
        String name = e.name;
        if (!name.startsWith("lib/") || !name.endsWith(".so") || name.endsWith("/libqpair.so")) return e;
        String[] parts = name.split("/");
        if (parts.length != 3) return e;
        String abi = parts[1];
        if (!nativeLibs.containsKey("lib/" + abi + "/libqpair.so")) {
            nativeWarnings.add("native-link skip " + name + ": no libqpair.so for ABI " + abi);
            System.out.println("[qpair] native-link skip " + name + ": no libqpair.so for ABI " + abi);
            return e;
        }
        ElfPatcher.Result r = ElfPatcher.addNeeded(e.data, "libqpair.so");
        if (r.patched()) {
            System.out.println("[qpair] native-link " + name + ": DT_NEEDED libqpair.so prepended (was " + r.neededBefore() + ")");
            return new PackSupport.Entry(name, ZipEntry.STORED, r.bytes());
        }
        String msg = "native-link " + (r.alreadyLinked() ? "ok " : "skip ") + name + ": " + r.reason();
        if (!r.alreadyLinked()) nativeWarnings.add(msg);
        System.out.println("[qpair] " + msg);
        return e;
    }

  private static byte[] packOneApk(ApkInput apk, List<String[]> vms, byte[] vmKey,
                                   byte[] rewrittenManifest, byte[] stubDex,
                                   PackSupport.VmBundle state,
                                   Map<String, byte[]> nativeLibs,
                                   byte[] nativeShare, byte[] pubHash) throws Exception {
    Map<String, String> dexToVm = new LinkedHashMap<>();
    for (String[] pair : vms) dexToVm.put(pair[0], pair[1]);
    List<PackSupport.Entry> out = new ArrayList<>();
    for (PackSupport.Entry e : apk.entries) {
      if (PackSupport.isSignatureEntry(e.name)) continue;
      if (dexToVm.containsKey(e.name)) {
        String vmName = dexToVm.get(e.name);
        MethodVirtualizer.Result mv = MethodVirtualizer.virtualize(e.data, methodVmEnabled, nativeWarnings); if (mv.program().length > 0) { methodProgram = mv.program(); methodVmDone = mv.virtualized(); } byte[] encrypted = QpairData.encrypt(vmKey, mv.dex(), vmName);
        out.add(new PackSupport.Entry(vmName, ZipEntry.DEFLATED, encrypted));
        continue;
      }
      if (e.name.equals("AndroidManifest.xml") && rewrittenManifest != null) {
        out.add(new PackSupport.Entry(e.name, ZipEntry.DEFLATED, rewrittenManifest));
        continue;
      }
      if (e.name.startsWith("assets/qpair/")) continue; // stale vm
      if (nativeLibs.containsKey(e.name)) continue; // replaced below
      out.add(maybeNativeLink(e, nativeLibs));
    }
    if (stubDex != null) {
      out.add(new PackSupport.Entry("classes.dex", ZipEntry.DEFLATED, stubDex));
    }
    if (state != null) {
      out.add(new PackSupport.Entry("assets/qpair/qp.properties",
          ZipEntry.DEFLATED, state.state));
      out.add(new PackSupport.Entry("assets/qpair/qp.pub",
          ZipEntry.DEFLATED, state.pub.getBytes(StandardCharsets.UTF_8)));
      out.add(new PackSupport.Entry("assets/qpair/qp.sig",
          ZipEntry.DEFLATED, state.sig.getBytes(StandardCharsets.UTF_8)));
    }
    if (methodProgram != null && !serverVmEnabled) out.add(new PackSupport.Entry("assets/qpair/qp.bin", ZipEntry.DEFLATED, QpairData.encrypt(vmKey, methodProgram, "vm-program")));
        for (Map.Entry<String, byte[]> lib : nativeLibs.entrySet()) {
      byte[] patched = PackSupport.patchNative(lib.getValue(), nativeShare, pubHash);
      // Stored so the loader can map it directly; the pure-Java zipalign page-aligns it.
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
        Path so = abiDir.resolve("libqpair.so");
        if (!Files.exists(so)) continue;
        String abi = abiDir.getFileName().toString();
            if (!abi.equals("arm64-v8a") && !abi.equals("armeabi-v7a")) continue; // ARM Android only
        if (!existingAbis.isEmpty() && !existingAbis.contains(abi)) continue;
        libs.put("lib/" + abi + "/libqpair.so", Files.readAllBytes(so));
      }
    }
    if (libs.isEmpty()) {
      throw new IllegalArgumentException("no libqpair.so for ABIs "
          + existingAbis + " under " + nativeDir);
    }
    for (String abi : existingAbis) {
      if (!libs.containsKey("lib/" + abi + "/libqpair.so")) {
        warnings.add("no QPair native library (ARM Android only: arm64-v8a/armeabi-v7a) for ABI " + abi
            + " present in the APK; that ABI will fail to start");
      }
    }
    return libs;
  }

  private static KeyPair generateVmKeys() throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec("secp256r1"));
    return generator.generateKeyPair();
  }

  // ---------- bundled signing (apksig) ----------

  

  
    private static byte[] alignAndSign(byte[] apk, Signing signing, int minSdk) throws Exception {
        if (signing == null) return apk;
        Path dir = Files.createTempDirectory("qpair-pack-");
        Path in = dir.resolve("in.apk");
        Path signed = dir.resolve("signed.apk");
        Files.write(in, apk);
        signing.signApk(in, signed, minSdk);
        return Files.readAllBytes(signed);
    }

/** Shared packer helpers (zip I/O, native patching, signed vm, tools). */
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

  static final class VmBundle {
    byte[] state;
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
                    if (entry.getMethod() == ZipEntry.STORED) {                int alignment = e.name.startsWith("lib/") && e.name.endsWith(".so") ? 4096 : 4;                int nameLength = e.name.getBytes(StandardCharsets.UTF_8).length;                int dataOffset = bytes.size() + 30 + nameLength;                int padding = (alignment - (dataOffset % alignment)) % alignment;                if (padding > 0 && padding < 4) padding += alignment;                if (padding >= 4) {                    byte[] extra = new byte[padding];                    extra[0] = 0x35;                    extra[1] = (byte) 0xd9;                    extra[2] = (byte) (padding - 4);                    extra[3] = (byte) ((padding - 4) >>> 8);                    entry.setExtra(extra);                }            }zip.putNextEntry(entry);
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

  static VmBundle createVm(String appId, String packageName,
                                   String originalApplication, String originalLauncher, String originalAppComponentFactory,
                                   String certSha256, String requiredInstaller,
                                   boolean strict, List<String> vmEntries,
                                   List<String> providers, KeyPair keys) throws Exception {
    StringBuilder sb = new StringBuilder();
    sb.append("v=2\n");
    sb.append("a=").append(appId).append('\n');
    sb.append("p=").append(packageName).append('\n');
    sb.append("oa=").append(originalApplication).append('\n');
        sb.append("ol=").append(originalLauncher).append("\n");
        sb.append("of=").append(originalAppComponentFactory).append("\n");
    sb.append("cs=").append(certSha256).append('\n');
        lastBuildHash = QpairData.sha256Hex((packageName+"|"+originalApplication+"|"+String.join(",",vmEntries)).getBytes(java.nio.charset.StandardCharsets.UTF_8)); sb.append("bh=").append(lastBuildHash).append('\n');
    sb.append("ri=").append(requiredInstaller).append('\n');
    sb.append("st=").append(strict ? "1" : "0").append('\n');
    sb.append("mv=").append(serverVmEnabled ? "server" : methodVmEnabled ? "asset" : "none").append("\n"); sb.append("vm=").append(String.join(",", vmEntries)).append('\n');
    sb.append("pr=").append(String.join(";", providers)).append('\n');
    VmBundle bundle = new VmBundle();
    bundle.state = sb.toString().getBytes(StandardCharsets.UTF_8);
    Signature signer = Signature.getInstance("SHA256withECDSA");
    signer.initSign(keys.getPrivate());
    signer.update(bundle.state);
    bundle.sig = Base64.getEncoder().encodeToString(signer.sign());
    bundle.pub = Base64.getEncoder().encodeToString(keys.getPublic().getEncoded());
    return bundle;
  }

  

  

  

}
}
