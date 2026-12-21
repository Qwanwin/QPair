package io.qpair.packer;

import io.qpair.core.Crypto;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;

/**
 * QPair jar packer.
 *
 * Usage: java -jar qpair-packer.jar --in app.jar --out app-packed.jar
 *        --main com.example.Main [--app-id my-app] [--key-b64 BASE64]
 *
 * Every entry is AES-256-GCM encrypted to qpair/data/N.enc and the entry
 * names live only in the encrypted qpair/index.enc. Without --key-b64 a
 * fresh key is generated and printed once as KEY_B64=...; store it in
 * Supabase (supabase/schema.sql). It is never written into the packed jar.
 */
public final class Main {
  private Main() {}

  public static void main(String[] args) throws Exception {
    Map<String, String> opt = parse(args);
    String in = required(opt, "in");
    String out = required(opt, "out");
    String mainClass = required(opt, "main");
    String appId = opt.getOrDefault("app-id", "default");
    byte[] key = opt.containsKey("key-b64")
        ? Base64.getDecoder().decode(opt.get("key-b64"))
        : Crypto.newKey();
    if (key.length != 32) {
      throw new IllegalArgumentException("--key-b64 must decode to 32 bytes");
    }
    String mainPath = mainClass.replace('.', '/') + ".class";
    Manifest manifest = new Manifest();
    Attributes attrs = manifest.getMainAttributes();
    attrs.put(Attributes.Name.MANIFEST_VERSION, "1.0");
    attrs.put(Attributes.Name.MAIN_CLASS, "io.qpair.core.QPairLauncher");
    attrs.put(Attributes.Name.CLASS_PATH, "qpair-runtime.jar");
    attrs.putValue("QPair-App-Id", appId);
    attrs.putValue("QPair-Main-Class", mainClass);
    List<String> index = new ArrayList<>();
    try (JarFile src = new JarFile(in))  {
      if (src.getJarEntry(mainPath) == null) {
        throw new IllegalArgumentException("Main class not in input jar: " + mainClass);
      }
      try (JarOutputStream dst = new JarOutputStream(
          Files.newOutputStream(Path.of(out)), manifest)) {
        Enumeration<JarEntry> e = src.entries();
        int i = 0;
        while (e.hasMoreElements()) {
          JarEntry entry = e.nextElement();
          String name = entry.getName();
          if (entry.isDirectory()
              || name.equals("META-INF/MANIFEST.MF")
              || isSignature(name)) {
            continue;
          }
          byte[] plain;
          try (InputStream is = src.getInputStream(entry)) {
            plain = is.readAllBytes();
          }
          String id = Integer.toString(i++);
          dst.putNextEntry(new JarEntry("qpair/data/" + id + ".enc"));
          dst.write(Crypto.encrypt(key, plain));
          dst.closeEntry();
          index.add(name + "\\t" + id);
        }
        dst.putNextEntry(new JarEntry("qpair/index.enc"));
        dst.write(Crypto.encrypt(key,
            String.join("\\n", index).getBytes(StandardCharsets.UTF_8)));
        dst.closeEntry();
        dst.putNextEntry(new JarEntry("META-INF/qpair.properties"));
        dst.write(("appId=" + appId + "\\nmainClass=" + mainClass + "\\n")
            .getBytes(StandardCharsets.UTF_8));
        dst.closeEntry();
      }
    }
    System.out.println("Packed " + in + " -> " + out
        + " (" + index.size() + " entries, appId=" + appId + ")");
    System.out.println("KEY_B64=" + Base64.getEncoder().encodeToString(key));
    System.out.println(
        "Store KEY_B64 in Supabase qpair_licenses.key_b64; do not ship it in the jar.");
  }

  private static boolean isSignature(String name) {
    String upper = name.toUpperCase(Locale.ROOT);
    return upper.startsWith("META-INF/")
        && (upper.endsWith(".SF") || upper.endsWith(".RSA")
            || upper.endsWith(".DSA") || upper.endsWith(".EC"));
  }

  private static Map<String, String> parse(String[] args) {
    Map<String, String> map = new HashMap<>();
    for (int i = 0; i < args.length; i++) {
      if (!args[i].startsWith("--") || i + 1 >= args.length) {
        throw new IllegalArgumentException(
            "Expected --name value, got: " + args[i]);
      }
      map.put(args[i].substring(2), args[++i]);
    }
    return map;
  }

  private static String required(Map<String, String> opt, String name) {
    String v = opt.get(name);
    if (v == null) throw new IllegalArgumentException("Missing --" + name);
    return v;
  }
}
