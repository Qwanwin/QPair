//
// Created by Qwanwin
//

package io.qpair.packer;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

public final class PackTraceTest {
  public static void main(String[] args) throws Exception {
    // Generated splits: base.apk carries no native libraries, each ABI
    // config split carries the target library and libqpair.so.
    Map<String, byte[]> generated = new LinkedHashMap<>();
    generated.put("base.apk", baseApk());
    generated.put("config.arm64_v8a.apk", splitApk("arm64-v8a", true, true));
    generated.put("config.armeabi_v7a.apk", splitApk("armeabi-v7a", true, true));
    generated.put("toc.pb", new byte[] {1});
    expectOk("generated splits", trace("app-qpair.apks", generated));

    // A supported ABI with native libraries but no libqpair.so for that ABI
    // anywhere in the bundle still fails, even if another ABI has one.
    Map<String, byte[]> missingAbi = new LinkedHashMap<>();
    missingAbi.put("base.apk", baseApk());
    missingAbi.put("config.arm64_v8a.apk", splitApk("arm64-v8a", true, false));
    missingAbi.put("config.armeabi_v7a.apk", splitApk("armeabi-v7a", true, true));
    expectFinding("split missing arm64 libqpair", trace("app-qpair.apks", missingAbi),
        "apks: lib/arm64-v8a/libqpair.so missing");

    // No libqpair.so anywhere in the bundle fails.
    Map<String, byte[]> noNative = new LinkedHashMap<>();
    noNative.put("base.apk", baseApk());
    noNative.put("config.arm64_v8a.apk", splitApk("arm64-v8a", true, false));
    expectFinding("bundle without libqpair", trace("app-qpair.apks", noNative),
        "apks: libqpair.so missing");

    // Bundle input style: libqpair.so stays in base.apk, language split has
    // no native libraries.
    Map<String, byte[]> bundle = new LinkedHashMap<>();
    Map<String, byte[]> bundleBase = baseEntries();
    bundleBase.put("lib/arm64-v8a/libqpair.so", fakeLibqpair());
    bundleBase.put("lib/armeabi-v7a/libqpair.so", fakeLibqpair());
    bundle.put("base.apk", zip(bundleBase));
    bundle.put("config.en.apk", zip(Map.of(
        "AndroidManifest.xml", "manifest".getBytes(StandardCharsets.UTF_8))));
    expectOk("bundle with libqpair in base", trace("app-qpair.apks", bundle));

    // Single APK with libqpair.so next to the target library passes.
    Map<String, byte[]> single = baseEntries();
    single.put("lib/arm64-v8a/libtarget.so", new byte[] {1, 2, 3});
    single.put("lib/arm64-v8a/libqpair.so", fakeLibqpair());
    expectOk("single apk", trace("app-qpair.apk", single));

    // Single APK whose target libraries are present but libqpair.so was
    // stripped fails.
    Map<String, byte[]> stripped = baseEntries();
    stripped.put("lib/arm64-v8a/libtarget.so", new byte[] {1, 2, 3});
    expectFinding("single apk stripped libqpair", trace("app-qpair.apk", stripped),
        "app-qpair.apk: libqpair.so missing");

    // Single APK with no native libraries at all fails.
    expectFinding("single apk no native", trace("app-qpair.apk", baseEntries()),
        "app-qpair.apk: libqpair.so missing");

    // Unsupported ABI libraries do not require a libqpair.so for that ABI.
    Map<String, byte[]> mixed = baseEntries();
    mixed.put("lib/arm64-v8a/libtarget.so", new byte[] {1, 2, 3});
    mixed.put("lib/arm64-v8a/libqpair.so", fakeLibqpair());
    mixed.put("lib/x86_64/libtarget.so", new byte[] {1, 2, 3});
    expectOk("single apk mixed abi", trace("app-qpair.apk", mixed));

    // A libqpair.so for an unsupported ABI only does not count.
    Map<String, byte[]> wrongAbi = baseEntries();
    wrongAbi.put("lib/x86_64/libqpair.so", fakeLibqpair());
    expectFinding("single apk wrong abi libqpair", trace("app-qpair.apk", wrongAbi),
        "app-qpair.apk: libqpair.so missing");

    System.out.println("PackTraceTest OK");
  }

  private static List<String> trace(String name, Map<String, byte[]> entries) throws Exception {
    Path dir = Files.createTempDirectory("packtrace-test-");
    Path file = dir.resolve(name);
    Files.write(file, zip(entries));
    return PackTrace.trace(file);
  }

  private static Map<String, byte[]> baseEntries() {
    Map<String, byte[]> entries = new LinkedHashMap<>();
    entries.put("classes.dex", "dex\n035\0".getBytes(StandardCharsets.UTF_8));
    entries.put("AndroidManifest.xml",
        "android.permission.INTERNET".getBytes(StandardCharsets.UTF_8));
    byte[] blob = new byte[64];
    blob[0] = (byte) 0x93;
    blob[1] = 0x2d;
    blob[2] = (byte) 0xc7;
    blob[3] = 0x51;
    for (int i = 4; i < blob.length; i++) blob[i] = (byte) (i * 37);
    entries.put("assets/0123456789abcdef/0123456789abcdef", blob);
    return entries;
  }

  private static byte[] baseApk() throws Exception {
    return zip(baseEntries());
  }

  private static byte[] splitApk(String abi, boolean target, boolean qpair) throws Exception {
    Map<String, byte[]> entries = new LinkedHashMap<>();
    entries.put("AndroidManifest.xml", "manifest".getBytes(StandardCharsets.UTF_8));
    if (target) entries.put("lib/" + abi + "/libtarget.so", new byte[] {1, 2, 3});
    if (qpair) entries.put("lib/" + abi + "/libqpair.so", fakeLibqpair());
    return zip(entries);
  }

  private static byte[] zip(Map<String, byte[]> entries) throws Exception {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (ZipOutputStream zip = new ZipOutputStream(out)) {
      for (Map.Entry<String, byte[]> e : entries.entrySet()) {
        zip.putNextEntry(new ZipEntry(e.getKey()));
        zip.write(e.getValue());
        zip.closeEntry();
      }
    }
    return out.toByteArray();
  }

  // Minimal ELF64 with a .dynsym exporting only ExecuteProgram and JNI_OnLoad.
  private static byte[] fakeLibqpair() {
    byte[] dynstr = "\0ExecuteProgram\0JNI_OnLoad\0".getBytes(StandardCharsets.UTF_8);
    byte[] shstrtab = "\0.dynsym\0.dynstr\0.shstrtab\0".getBytes(StandardCharsets.UTF_8);
    int dynstrOff = 64;
    int dynsymOff = dynstrOff + dynstr.length;
    int dynsymSize = 24 * 3;
    int shstrtabOff = dynsymOff + dynsymSize;
    int shoff = shstrtabOff + shstrtab.length;
    ByteBuffer elf = ByteBuffer.allocate(shoff + 64 * 4).order(ByteOrder.LITTLE_ENDIAN);
    elf.put(0, (byte) 0x7f).put(1, (byte) 'E').put(2, (byte) 'L').put(3, (byte) 'F');
    elf.put(4, (byte) 2);
    elf.put(5, (byte) 1);
    elf.putLong(0x28, shoff);
    elf.putShort(0x3a, (short) 64);
    elf.putShort(0x3c, (short) 4);
    elf.putShort(0x3e, (short) 3);
    elf.position(dynstrOff);
    elf.put(dynstr);
    elf.putInt(dynsymOff + 24, 1);
    elf.putShort(dynsymOff + 24 + 6, (short) 1);
    elf.putInt(dynsymOff + 48, 16);
    elf.putShort(dynsymOff + 48 + 6, (short) 1);
    elf.position(shstrtabOff);
    elf.put(shstrtab);
    section(elf, shoff + 64, 1, dynsymOff, dynsymSize, 2, 24);
    section(elf, shoff + 128, 9, dynstrOff, dynstr.length, 0, 0);
    section(elf, shoff + 192, 17, shstrtabOff, shstrtab.length, 0, 0);
    return elf.array();
  }

  private static void section(ByteBuffer elf, int off, int name, int offset, int size,
      int link, int entsize) {
    elf.putInt(off, name);
    elf.putLong(off + 0x18, offset);
    elf.putLong(off + 0x20, size);
    elf.putInt(off + 0x28, link);
    elf.putLong(off + 0x38, entsize);
  }

  private static void expectOk(String label, List<String> findings) {
    if (!findings.isEmpty()) {
      throw new AssertionError(label + ": expected no findings, got " + findings);
    }
  }

  private static void expectFinding(String label, List<String> findings, String expected) {
    if (!findings.contains(expected)) {
      throw new AssertionError(label + ": expected finding '" + expected + "', got " + findings);
    }
  }
}
