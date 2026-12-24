//
// Created by Qwanwin
//

package io.qpair.packer;

import io.qpair.core.QpairData;
import io.qpair.core.QpairBlob;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.nio.ByteBuffer;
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


final class AndroidPacker {
  static final class Options {
    Path input;
    Path output;
    String appId;
    String buildId;
    Path stubDex;
    Path nativeDir;
    Path keystore;
    String keyAlias;
    boolean debugSign; boolean noSign;
    boolean strict; boolean nativeLink; boolean methodVm = true; boolean serverVm;
    boolean manualActivation;
    boolean generateSplits;
    String requiredInstaller = "";
    String serverOrigin = "";
    String serverEdge = "";
    String publishableKey = "";
    String verifyKey = "";
  }

  static final class Result {
    String serverShareB64;
    String packageName; String appId; String buildId; String buildHash; String programB64; String programHash;
    String certSha256;
    boolean signed;
    final List<String> warnings = new ArrayList<>();
    final List<String> abis = new ArrayList<>();
    final List<String> librariesPatched = new ArrayList<>();
    final List<String> librariesSkipped = new ArrayList<>();
    final List<String> splits = new ArrayList<>();
    String signingV1 = "not attempted";
    String signingV2 = "not attempted";
    String signingV3 = "not attempted";
    String keystoreStatus = "not determined";
  }

  private static final class ApkInput {
    String nameInBundle;
    List<PackSupport.Entry> entries;
    BinaryXml.Result manifestInfo;
    boolean base;
  }

  private AndroidPacker() {}
    private static boolean nativeLinkEnabled = true; private static boolean methodVmEnabled = true; private static boolean serverVmEnabled; private static byte[] methodProgram; private static List<String> methodVmDone = List.of(); private static List<String> nativeWarnings = new ArrayList<>();

  static Result pack(Options o) throws Exception {
    return pack(o, new Result());
  }

  static Result pack(Options o, Result result) throws Exception {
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


    ApkInput base = null;
    for (ApkInput apk : apksList) {
      byte[] manifest = PackSupport.find(apk.entries, "AndroidManifest.xml");
      if (manifest == null) {
        throw new IllegalArgumentException("APK without AndroidManifest.xml: "
            + apk.nameInBundle);
      }
      apk.manifestInfo = BinaryXml.inspect(manifest);
      boolean looksBase = apk.nameInBundle == null
          || apk.nameInBundle.endsWith("base.apk")
          || apk.nameInBundle.endsWith("base-master.apk")
          || apk.manifestInfo.splitName.isEmpty();
      if (looksBase && base == null) base = apk;
    }
    if (base == null) throw new IllegalArgumentException("no base APK found in bundle");
    base.base = true;

        nativeLinkEnabled = o.nativeLink; methodVmEnabled = o.methodVm; serverVmEnabled = o.serverVm; methodProgram = null; nativeWarnings = result.warnings;
    result.packageName = base.manifestInfo.packageName;
    if (base.manifestInfo.minSdk > 0 && base.manifestInfo.minSdk < 26) {
      result.warnings.add("minSdk " + base.manifestInfo.minSdk
          + " < 26: QPair stub requires Android 8.0+ (API 26)");
    }


    Signing signing = Signing.resolve(o, result);
    result.signed = signing != null;


    byte[] vmKey = QpairData.newKey();
    byte[] nativeShare = QpairData.newKey();
    byte[] serverShare = new byte[32];
    for (int i = 0; i < 32; i++) serverShare[i] = (byte) (vmKey[i] ^ nativeShare[i]);
    result.serverShareB64 = Base64.getEncoder().encodeToString(serverShare);

    KeyPair vmKeys = generateVmKeys();
    byte[] pubHash = MessageDigest.getInstance("SHA-256")
        .digest(vmKeys.getPublic().getEncoded());


    Map<ApkInput, List<String[]>> vmByApk = new LinkedHashMap<>();
    List<String> allVmEntries = new ArrayList<>();
    int dexIndex = 0;
    for (ApkInput apk : apksList) {
      List<String[]> list = new ArrayList<>();
      for (PackSupport.Entry e : apk.entries) {
        if (isDex(e.name)) {
          String vmName = "d" + dexIndex++;
          list.add(new String[] {e.name, vmName});
          allVmEntries.add(vmName);
        }
      }
      vmByApk.put(apk, list);
    }
    if (vmByApk.get(base).isEmpty()) {
      throw new IllegalArgumentException("base APK has no classes*.dex to protect");
    }


    String recoveredApp = null; if (SignatureKiller.isKiller(base.manifestInfo.originalApplication)) { recoveredApp = SignatureKiller.recover(base.manifestInfo.originalApplication, base.manifestInfo.packageName, base.entries); java.util.Map<String,byte[]> strippedDex = SignatureKiller.stripKillerClasses(base.entries); for (int i = 0; i < base.entries.size(); i++) { PackSupport.Entry en = base.entries.get(i); if (strippedDex.containsKey(en.name)) base.entries.set(i, new PackSupport.Entry(en.name, en.method, strippedDex.get(en.name), en.time)); } } BinaryXml.Result rewritten = BinaryXml.rewrite(
        PackSupport.find(base.entries, "AndroidManifest.xml"));
    if (recoveredApp != null) rewritten.originalApplication = recoveredApp; String appId = o.appId == null || o.appId.isEmpty()
        ? rewritten.packageName : o.appId;
    String buildHash = buildFingerprint(appId, rewritten.packageName,
        rewritten.originalApplication, apksList);
    PackSupport.VmBundle state = PackSupport.createVm(
        appId, o.buildId == null ? "" : o.buildId, buildHash, rewritten.packageName, rewritten.originalApplication,
        rewritten.originalLauncher, rewritten.originalAppComponentFactory, signing == null ? "" : signing.certSha256,
        o.requiredInstaller, o.strict, o.manualActivation, allVmEntries, rewritten.providers,
        o.serverOrigin, o.serverEdge, o.publishableKey, o.verifyKey, vmKeys);

    byte[] stubDex = Files.readAllBytes(o.stubDex);
    Map<String, byte[]> nativeLibs = readNativeLibs(o.nativeDir, base, result.warnings);
    for (String name : nativeLibs.keySet()) {
      result.abis.add(name.substring("lib/".length(), name.indexOf('/', "lib/".length())));
    }
    Map<String, byte[]> payloads = new LinkedHashMap<>();
    for (ApkInput apk : apksList) {
      Map<String, String> dexToVm = new LinkedHashMap<>();
      for (String[] pair : vmByApk.get(apk)) dexToVm.put(pair[0], pair[1]);
      for (PackSupport.Entry entry : apk.entries) {
        String vmName = dexToVm.get(entry.name);
        if (vmName == null) continue;
        MethodVirtualizer.Result virtualized =
            MethodVirtualizer.virtualize(entry.data, methodVmEnabled, result.warnings);
        if (virtualized.program().length > 0) {
          methodProgram = virtualized.program();
          methodVmDone = virtualized.virtualized();
        }
        payloads.put(vmName,
            QpairData.encrypt(vmKey, virtualized.dex(), vmName));
      }
    }
    if (methodProgram != null && !serverVmEnabled) {
      payloads.put("m", QpairData.encrypt(vmKey, methodProgram, "method-program"));
    }
    byte[] blob = QpairBlob.pack(state.state, state.publicKey,
        state.signature, payloads);
    String blobPath = opaqueAssetPath();

    List<PackSupport.Entry> outputEntries = new ArrayList<>();
    for (ApkInput apk : apksList) {
      List<PackSupport.Entry> packedEntries = packOneEntries(apk,
          apk.base ? rewritten.bytes : null,
          apk.base ? stubDex : null,
          apk.base ? nativeLibs : Map.of(),
          nativeShare, pubHash, apk.base ? blob : null,
          apk.base ? blobPath : null, result);
      if (!apks && o.generateSplits && apk.base) {


        Map<String, List<PackSupport.Entry>> libsByAbi = new LinkedHashMap<>();
        List<PackSupport.Entry> baseEntries = new ArrayList<>();
        for (PackSupport.Entry e : packedEntries) {
          String abi = splitAbiOf(e.name, nativeLibs);
          if (abi == null) baseEntries.add(e);
          else libsByAbi.computeIfAbsent(abi, k -> new ArrayList<>()).add(e);
        }
        Map<String, byte[]> splitApks = new LinkedHashMap<>();
        splitApks.put("base.apk", alignAndSign(
            PackSupport.writeZip(baseEntries), signing, rewritten.minSdk, result));
        for (Map.Entry<String, List<PackSupport.Entry>> split : libsByAbi.entrySet()) {
          String splitName = "config." + split.getKey().replace('-', '_');
          List<PackSupport.Entry> splitEntries = new ArrayList<>();
          splitEntries.add(new PackSupport.Entry("AndroidManifest.xml",
              ZipEntry.DEFLATED, BinaryXml.splitManifest(
                  PackSupport.find(apk.entries, "AndroidManifest.xml"), splitName)));
          splitEntries.addAll(split.getValue());
          splitApks.put(splitName + ".apk", alignAndSign(
              PackSupport.writeZip(splitEntries), signing, rewritten.minSdk, result));
          result.splits.add(splitName + ".apk");
          System.out.println("[qpair] split " + splitName + ".apk: "
              + split.getValue().size() + " native libraries");
        }
        Files.createDirectories(o.output.toAbsolutePath().getParent());
        ApksWriter.write(splitApks, o.output);
        continue;
      }
      byte[] finished = alignAndSign(
          PackSupport.writeZip(packedEntries), signing, rewritten.minSdk, result);
      if (apks) {
        outputEntries.add(new PackSupport.Entry(
            apk.nameInBundle, ZipEntry.STORED, finished));
      } else {
        Files.createDirectories(o.output.toAbsolutePath().getParent());
        Files.write(o.output, finished);
      }
    }
    if (apks) {

      outputEntries.addAll(bundleExtras);
      Files.createDirectories(o.output.toAbsolutePath().getParent());
      Files.write(o.output, PackSupport.writeZip(outputEntries));
    }
    QpairData.wipe(vmKey, nativeShare, serverShare);
    result.appId = appId;
    result.buildId = o.buildId == null ? "" : o.buildId;
    result.buildHash = buildHash;
    result.certSha256 = signing == null ? "" : signing.certSha256;
    if (methodProgram != null && serverVmEnabled) {
      result.programB64 = Base64.getEncoder().encodeToString(methodProgram);
      result.programHash = HexFormat.of().formatHex(
          MessageDigest.getInstance("SHA-256").digest(methodProgram));
    }
    return result;
  }

  private static String opaqueAssetPath() {
    String directory = HexFormat.of().formatHex(QpairData.randomBytes(8));
    String file = HexFormat.of().formatHex(QpairData.randomBytes(8));
    return "assets/" + directory + "/" + file;
  }

  private static boolean isDex(String name) {
    return name.matches("classes[0-9]*\\.dex");
  }

  private static String buildFingerprint(String appId, String packageName,
                                         String originalApplication,
                                         List<ApkInput> inputs) throws Exception {
    MessageDigest digest = MessageDigest.getInstance("SHA-256");
    updateFingerprintPart(digest, appId.getBytes(StandardCharsets.UTF_8));
    updateFingerprintPart(digest, packageName.getBytes(StandardCharsets.UTF_8));
    updateFingerprintPart(digest, originalApplication.getBytes(StandardCharsets.UTF_8));
    for (ApkInput apk : inputs) {
      updateFingerprintPart(digest,
          (apk.nameInBundle == null ? "" : apk.nameInBundle).getBytes(StandardCharsets.UTF_8));
      for (PackSupport.Entry entry : apk.entries) {
        updateFingerprintPart(digest, entry.name.getBytes(StandardCharsets.UTF_8));
        updateFingerprintPart(digest, entry.data);
      }
    }
    return HexFormat.of().formatHex(digest.digest());
  }

  private static void updateFingerprintPart(MessageDigest digest, byte[] value) {
    digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(value.length).array());
    digest.update(value);
  }


    private static PackSupport.Entry maybeNativeLink(PackSupport.Entry e,
        Map<String, byte[]> nativeLibs, Result result) {
        String name = e.name;
        if (!name.startsWith("lib/") || !name.endsWith(".so") || name.endsWith("/libqpair.so")) return e;
        String[] parts = name.split("/");
        if (parts.length != 3) return e;
        if (!nativeLinkEnabled) return e;
        String abi = parts[1];
        if (!nativeLibs.containsKey("lib/" + abi + "/libqpair.so")) {
            result.librariesSkipped.add(name + " (no QPair library for ABI " + abi + ")");
            nativeWarnings.add("native-link skip " + name + ": no libqpair.so for ABI " + abi);
            System.out.println("[qpair] native-link skip " + name + ": no libqpair.so for ABI " + abi);
            return e;
        }
        ElfPatcher.Result r = ElfPatcher.addNeeded(e.data, "libqpair.so");
        if (r.patched()) {
            result.librariesPatched.add(name);
            System.out.println("[qpair] native-link " + name + ": DT_NEEDED libqpair.so prepended (was " + r.neededBefore() + ")");
            return new PackSupport.Entry(name, ZipEntry.STORED, r.bytes(), e.time);
        }
        if (r.alreadyLinked()) {
            result.librariesSkipped.add(name + " (already linked)");
        } else {
            result.librariesSkipped.add(name + " (" + r.reason() + ")");
        }
        String msg = "native-link " + (r.alreadyLinked() ? "ok " : "skip ") + name + ": " + r.reason();
        if (!r.alreadyLinked()) nativeWarnings.add(msg);
        System.out.println("[qpair] " + msg);
        return e;
    }


  private static String splitAbiOf(String name, Map<String, byte[]> nativeLibs) {
    if (!name.startsWith("lib/") || !name.endsWith(".so")) return null;
    String[] parts = name.split("/");
    if (parts.length != 3) return null;
    return nativeLibs.containsKey("lib/" + parts[1] + "/libqpair.so")
        ? parts[1] : null;
  }

  private static List<PackSupport.Entry> packOneEntries(ApkInput apk,
                                   byte[] rewrittenManifest, byte[] stubDex,
                                   Map<String, byte[]> nativeLibs,
                                   byte[] nativeShare, byte[] pubHash,
                                   byte[] blob, String blobPath, Result result)
      throws Exception {
    List<PackSupport.Entry> out = new ArrayList<>();
    for (PackSupport.Entry e : apk.entries) {
      if (PackSupport.isSignatureEntry(e.name)) continue;
      if (isDex(e.name)) continue;
      if (e.name.equals("AndroidManifest.xml") && rewrittenManifest != null) {
        out.add(new PackSupport.Entry(e.name, ZipEntry.DEFLATED, rewrittenManifest, e.time));
        continue;
      }
      if (e.name.startsWith(legacyAssetRoot())) continue;
      if (nativeLibs.containsKey(e.name)) continue;
      out.add(maybeNativeLink(e, nativeLibs, result));
    }
    if (stubDex != null) {
      out.add(new PackSupport.Entry("classes.dex", ZipEntry.DEFLATED, stubDex));
    }
    if (blob != null) out.add(new PackSupport.Entry(blobPath, ZipEntry.DEFLATED, blob));
    for (Map.Entry<String, byte[]> lib : nativeLibs.entrySet()) {
      byte[] patched = PackSupport.patchNative(lib.getValue(), nativeShare, pubHash);
      if (!result.librariesPatched.contains(lib.getKey())) {
        result.librariesPatched.add(lib.getKey());
      }

      out.add(new PackSupport.Entry(lib.getKey(), ZipEntry.STORED, patched));
    }
    return out;
  }

  private static String legacyAssetRoot() {
    String assets = new String(new char[] {'a', 's', 's', 'e', 't', 's'});
    String oldFolder = new String(new char[] {'q', 'p', 'a', 'i', 'r'});
    return assets + "/" + oldFolder + "/";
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
            if (!abi.equals("arm64-v8a") && !abi.equals("armeabi-v7a")) continue;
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


  private static byte[] alignAndSign(byte[] apk, Signing signing, int minSdk,
                                   Result result) throws Exception {
  if (signing == null) {
    result.signingV1 = "disabled";
    result.signingV2 = "disabled";
    result.signingV3 = "disabled";
    return apk;
  }
  result.signingV1 = "failed";
  result.signingV2 = "failed";
  result.signingV3 = "failed";
  Path dir = Files.createTempDirectory("qpair-pack-");
  Path in = dir.resolve("in.apk");
  Path signed = dir.resolve("signed.apk");
  Files.write(in, apk);
  signing.signApk(in, signed, minSdk);
  result.signingV1 = "enabled";
  result.signingV2 = "enabled";
  result.signingV3 = "enabled";
  return Files.readAllBytes(signed);
  }


final class PackSupport {
  static final class Entry {
    final String name;
    final int method;
    final byte[] data;
    final long time;

    Entry(String name, int method, byte[] data) {
      this(name, method, data, 0);
    }

    Entry(String name, int method, byte[] data, long time) {
      this.name = name;
      this.method = method;
      this.data = data==null?new byte[0]:data.clone();
      this.time = time;
    }
  }


  static long fixedEntryTime() {
    return java.time.LocalDateTime.of(1981, 1, 1, 0, 0)
        .atZone(java.time.ZoneId.systemDefault()).toInstant().toEpochMilli();
  }

  static final class VmBundle {
    byte[] state;
    byte[] publicKey;
    byte[] signature;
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
        if (e.isDirectory() || e.getName().isEmpty()) continue;
                checkEntryName(e.getName());
                if(!seen.add(e.getName()))
                    throw new java.io.IOException("duplicate entry");
                if(out.size()>=20000)
                    throw new java.io.IOException("too many entries");
        byte[] d=readLimited(zip,268435456L); total+=d.length; if(total>536870912L) throw new java.io.IOException("zip too large"); out.add(new Entry(e.getName(),e.getMethod(),d,e.getTime()));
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
        entry.setTime(e.time > 0 ? e.time : fixedEntryTime());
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

      found = i + 16;
      break;
    }
    if (found < 0) {
      throw new IllegalStateException("native library has no " + magic
          + " slot; rebuild it with ./build.sh");
    }
    System.arraycopy(value, 0, lib, found, 32);
  }

  static VmBundle createVm(String appId, String buildId, String buildHash, String packageName,
                                   String originalApplication, String originalLauncher, String originalAppComponentFactory,
                                   String certSha256, String requiredInstaller,
                                   boolean strict, boolean manualActivation, List<String> vmEntries,
                                   List<String> providers, String serverOrigin, String serverEdge,
                                   String publishableKey, String verifyKey, KeyPair keys) throws Exception {
    VmBundle bundle = new VmBundle();
    java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
    try (java.io.DataOutputStream out = new java.io.DataOutputStream(bytes)) {
      out.writeInt(6);
      out.writeUTF(appId);
      out.writeUTF(buildId);
      out.writeUTF(packageName);
      out.writeUTF(originalApplication);
      out.writeUTF(originalLauncher);
      out.writeUTF(originalAppComponentFactory);
      out.writeUTF(certSha256);
      out.writeUTF(buildHash);
      out.writeUTF(requiredInstaller);
      out.writeBoolean(strict);
      out.writeUTF(serverVmEnabled ? "server" : methodVmEnabled ? "asset" : "none");
      out.writeBoolean(manualActivation);
      writeStrings(out, vmEntries);
      writeStrings(out, providers);
      out.writeUTF(serverOrigin == null ? "" : serverOrigin);
      out.writeUTF(serverEdge == null ? "" : serverEdge);
      out.writeUTF(publishableKey == null ? "" : publishableKey);
      out.writeUTF(verifyKey == null ? "" : verifyKey);
    }
    bundle.state = bytes.toByteArray();
    Signature signer = Signature.getInstance("SHA256withECDSA");
    signer.initSign(keys.getPrivate());
    signer.update(bundle.state);
    bundle.signature = signer.sign();
    bundle.publicKey = keys.getPublic().getEncoded();
    return bundle;
  }

  private static void writeStrings(java.io.DataOutputStream out, List<String> values)
      throws Exception {
    out.writeInt(values.size());
    for (String value : values) out.writeUTF(value);
  }
}
}
