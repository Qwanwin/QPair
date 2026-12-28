//
// Created by Qwanwin
//

package io.qpair.packer;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

final class PackTrace {
  private PackTrace() {}

  private static final byte[] BLOB_MAGIC = {(byte) 0x93, 0x2d, (byte) 0xc7, 0x51};
  private static final String[] FORBIDDEN_REVERSED = {
      "esabapus",
      "ved.srekrow",
      "46b_yek",
      "yek_depparw",
      "yek_esnecil_p",
      "hsah_gis_p",
      "hsah_dliub_p",
      "riapq/stessa",
      "riapq_oi_avaJ",
      "yek_nona",
      "elor_ecivres",
      "erutangis.tm.nib",
      "noitacilppArelliK"
  };
  private static final Set<String> EXPORT_ALLOW = Set.of("ExecuteProgram", "JNI_OnLoad");
  private static final List<String> SUPPORTED_ABIS = List.of("arm64-v8a", "armeabi-v7a");

  static List<String> trace(Path file) throws IOException {
    List<String> findings = new ArrayList<>();
    Map<String, byte[]> entries = readZip(java.nio.file.Files.readAllBytes(file), findings, "");
    String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
    boolean looksApks = name.endsWith(".apks") || (!entries.containsKey("classes.dex")
        && entries.keySet().stream().anyMatch(k -> k.toLowerCase(Locale.ROOT).endsWith(".apk")));
    Set<String> nativeAbis = new HashSet<>();
    Set<String> qpairAbis = new HashSet<>();
    if (looksApks) {
      boolean sawBase = false;
      for (Map.Entry<String, byte[]> e : entries.entrySet()) {
        if (!e.getKey().toLowerCase(Locale.ROOT).endsWith(".apk")) continue;
        boolean base = e.getKey().equals("base.apk") || !e.getKey().contains("config.");
        if (base) sawBase = true;
        traceApk(e.getKey(), readZip(e.getValue(), findings, e.getKey() + "!"), base, findings,
            nativeAbis, qpairAbis);
      }
      if (!sawBase) findings.add("apks: no base apk found");
      traceNativePresence("apks", nativeAbis, qpairAbis, findings);
    } else {
      traceApk(file.getFileName().toString(), entries, true, findings, nativeAbis, qpairAbis);
      traceNativePresence(file.getFileName().toString(), nativeAbis, qpairAbis, findings);
    }
    return findings;
  }

  // libqpair.so may live in the base apk or in an ABI config split, so its
  // presence is judged across the whole bundle. Every supported ABI that
  // ships native libraries anywhere in the bundle must have a libqpair.so
  // for that ABI somewhere in the bundle.
  private static void traceNativePresence(String label, Set<String> nativeAbis,
      Set<String> qpairAbis, List<String> findings) {
    if (qpairAbis.stream().noneMatch(SUPPORTED_ABIS::contains)) {
      findings.add(label + ": libqpair.so missing");
      return;
    }
    for (String abi : SUPPORTED_ABIS) {
      if (nativeAbis.contains(abi) && !qpairAbis.contains(abi)) {
        findings.add(label + ": lib/" + abi + "/libqpair.so missing");
      }
    }
  }

  private static Map<String, byte[]> readZip(byte[] data, List<String> findings, String prefix)
      throws IOException {
    Map<String, byte[]> entries = new HashMap<>();
    Set<String> seen = new HashSet<>();
    try (ZipInputStream zip = new ZipInputStream(new ByteArrayInputStream(data))) {
      ZipEntry entry;
      while ((entry = zip.getNextEntry()) != null) {
        if (entry.isDirectory()) continue;
        if (!seen.add(entry.getName())) {
          findings.add(prefix + entry.getName() + ": duplicate zip entry");
        }
        entries.put(entry.getName(), zip.readAllBytes());
      }
    }
    if (entries.isEmpty()) findings.add(prefix + "empty or unreadable zip");
    return entries;
  }

  private static void traceApk(String label, Map<String, byte[]> entries, boolean base,
      List<String> findings, Set<String> nativeAbis, Set<String> qpairAbis) {
    if (base) {
      if (!entries.containsKey("classes.dex")) findings.add(label + ": classes.dex missing");
      byte[] manifest = entries.get("AndroidManifest.xml");
      if (manifest == null) {
        findings.add(label + ": AndroidManifest.xml missing");
      } else if (countOccurrences(manifest, "android.permission.INTERNET") == 0) {
        findings.add(label + ": INTERNET permission not declared");
      }
      int blobs = 0;
      for (Map.Entry<String, byte[]> e : entries.entrySet()) {
        String path = e.getKey();
        if (!path.startsWith("assets/")) continue;
        if (path.toLowerCase(Locale.ROOT).contains("qpair")) {
          findings.add(label + ": revealing asset path " + path);
        }
        if (startsWith(e.getValue(), BLOB_MAGIC)) {
          blobs++;
          if (!path.matches("assets/[0-9a-f]{16}/[0-9a-f]{16}")) {
            findings.add(label + ": protected blob path is not neutral: " + path);
          }
          double entropy = entropy(e.getValue());
          if (e.getValue().length > 4096 && entropy < 7.2) {
            findings.add(label + ": protected blob entropy too low: "
                + String.format(Locale.ROOT, "%.2f", entropy));
          }
        }
      }
      if (blobs != 1) findings.add(label + ": expected 1 protected blob, found " + blobs);
    }
    for (Map.Entry<String, byte[]> e : entries.entrySet()) {
      String path = e.getKey();
      boolean interesting = path.endsWith(".dex") || path.startsWith("assets/")
          || path.endsWith("libqpair.so");
      if (interesting) scanForbidden(label + ":" + path, e.getValue(), findings);
      if (path.matches("lib/[^/]+/[^/]+\\.so")) {
        nativeAbis.add(path.split("/")[1]);
      }
      if (path.matches("lib/[^/]+/libqpair\\.so")) {
        qpairAbis.add(path.split("/")[1]);
        traceNative(label + ":" + path, e.getValue(), findings);
      }
    }
  }

  private static void scanForbidden(String label, byte[] data, List<String> findings) {
    String text = new String(data, StandardCharsets.ISO_8859_1).toLowerCase(Locale.ROOT);
    for (String reversed : FORBIDDEN_REVERSED) {
      String bad = new StringBuilder(reversed).reverse().toString();
      if (text.contains(bad.toLowerCase(Locale.ROOT))) {
        findings.add(label + ": forbidden string present: " + bad);
      }
    }
  }

  private static void traceNative(String label, byte[] elf, List<String> findings) {
    try {
      Set<String> exports = definedDynsym(elf);
      for (String symbol : exports) {
        if (!EXPORT_ALLOW.contains(symbol)) {
          findings.add(label + ": unexpected export " + symbol);
        }
      }
      for (String required : EXPORT_ALLOW) {
        if (!exports.contains(required)) findings.add(label + ": missing export " + required);
      }
    } catch (RuntimeException error) {
      findings.add(label + ": cannot parse ELF exports: " + error.getMessage());
    }
  }

  static Set<String> definedDynsym(byte[] elf) {
    if (elf.length < 64 || elf[0] != 0x7f || elf[1] != 'E' || elf[2] != 'L' || elf[3] != 'F') {
      throw new IllegalArgumentException("not an ELF file");
    }
    boolean is64 = elf[4] == 2;
    if (elf[5] != 1) throw new IllegalArgumentException("not little-endian ELF");
    long shoff = is64 ? u64(elf, 0x28) : u32(elf, 0x20);
    int shentsize = u16(elf, is64 ? 0x3a : 0x2e);
    int shnum = u16(elf, is64 ? 0x3c : 0x30);
    int shstrndx = u16(elf, is64 ? 0x3e : 0x32);
    if (shoff == 0 || shnum == 0 || shentsize == 0) {
      throw new IllegalArgumentException("no section headers");
    }
    long[] shOffset = new long[shnum];
    long[] shSize = new long[shnum];
    int[] shName = new int[shnum];
    int[] shLink = new int[shnum];
    long[] shEntsize = new long[shnum];
    for (int i = 0; i < shnum; i++) {
      int off = Math.toIntExact(shoff + (long) i * shentsize);
      shName[i] = (int) u32(elf, off);
      if (is64) {
        shOffset[i] = u64(elf, off + 0x18);
        shSize[i] = u64(elf, off + 0x20);
        shLink[i] = (int) u32(elf, off + 0x28);
        shEntsize[i] = u64(elf, off + 0x38);
      } else {
        shOffset[i] = u32(elf, off + 0x10);
        shSize[i] = u32(elf, off + 0x14);
        shLink[i] = (int) u32(elf, off + 0x18);
        shEntsize[i] = u32(elf, off + 0x24);
      }
    }
    Set<String> exports = new HashSet<>();
    for (int i = 0; i < shnum; i++) {
      String section = cstr(elf, Math.toIntExact(shOffset[shstrndx] + shName[i]));
      if (!section.equals(".dynsym") || shEntsize[i] == 0) continue;
      int strtab = shLink[i];
      long count = shSize[i] / shEntsize[i];
      for (long s = 0; s < count; s++) {
        int off = Math.toIntExact(shOffset[i] + s * shEntsize[i]);
        int nameOff = (int) u32(elf, off);
        int shndx = u16(elf, off + (is64 ? 6 : 14));
        if (nameOff == 0 || shndx == 0) continue;
        String symbol = cstr(elf, Math.toIntExact(shOffset[strtab] + nameOff));
        if (!symbol.isEmpty()) exports.add(symbol);
      }
    }
    return exports;
  }

  private static boolean startsWith(byte[] data, byte[] prefix) {
    if (data.length < prefix.length) return false;
    for (int i = 0; i < prefix.length; i++) if (data[i] != prefix[i]) return false;
    return true;
  }

  private static double entropy(byte[] data) {
    if (data.length == 0) return 0;
    long[] counts = new long[256];
    for (byte b : data) counts[b & 0xff]++;
    double result = 0;
    for (long count : counts) {
      if (count == 0) continue;
      double p = (double) count / data.length;
      result -= p * (Math.log(p) / Math.log(2));
    }
    return result;
  }

  private static int countOccurrences(byte[] data, String needle) {
    String latin = new String(data, StandardCharsets.ISO_8859_1);
    int count = 0;
    int at = 0;
    while ((at = latin.indexOf(needle, at)) >= 0) {
      count++;
      at += needle.length();
    }
    if (count > 0) return count;
    StringBuilder utf16 = new StringBuilder();
    for (char c : needle.toCharArray()) utf16.append(c).append('\0');
    at = 0;
    String target = utf16.toString();
    while ((at = latin.indexOf(target, at)) >= 0) {
      count++;
      at += target.length();
    }
    return count;
  }

  private static int u16(byte[] d, int off) {
    return (d[off] & 0xff) | ((d[off + 1] & 0xff) << 8);
  }

  private static long u32(byte[] d, int off) {
    return (d[off] & 0xffL) | ((d[off + 1] & 0xffL) << 8)
        | ((d[off + 2] & 0xffL) << 16) | ((d[off + 3] & 0xffL) << 24);
  }

  private static long u64(byte[] d, int off) {
    return u32(d, off) | (u32(d, off + 4) << 32);
  }

  private static String cstr(byte[] d, int off) {
    if (off < 0 || off >= d.length) return "";
    int end = off;
    while (end < d.length && d[end] != 0) end++;
    return new String(d, off, end - off, StandardCharsets.UTF_8);
  }
}
