package io.qpair.core;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Entry point named by the packed jar manifest.
 * This class lives in the separate qpair-runtime.jar, not in the packed app.
 */
public final class QPairLauncher {
  private QPairLauncher() {}

  public static void main(String[] args) throws Exception {
    Path packed = locatePackedJar();
    Properties props = new Properties();
    Map<String, byte[]> data = new HashMap<>();
    byte[] indexPacked;
    try (JarFile jar = new JarFile(packed.toFile())) {
      JarEntry p = jar.getJarEntry("META-INF/qpair.properties");
      if (p == null) throw new IllegalStateException("Not a QPair packed jar: " + packed);
      try (InputStream in = jar.getInputStream(p)) { props.load(in); }
      indexPacked = read(jar, "qpair/index.enc");
      Enumeration<JarEntry> e = jar.entries();
      while (e.hasMoreElements()) {
        JarEntry entry = e.nextElement();
        String name = entry.getName();
        if (name.startsWith("qpair/data/") && name.endsWith(".enc")) {
          data.put(name, read(jar, name));
        }
      }
    }
    String appId = props.getProperty("appId", "default");
    String mainClass = props.getProperty("mainClass");
    if (mainClass == null) {
      throw new IllegalStateException("qpair.properties missing mainClass");
    }
    byte[] key = SupabaseKeyClient.resolveKey(appId);
    String index = new String(Crypto.decrypt(key, indexPacked), StandardCharsets.UTF_8);
    Map<String, byte[]> entries = new HashMap<>();
    for (String line : index.split("\\n")) {
      if (line.isBlank()) continue;
      String[] parts = line.split("\\t", 2);
      byte[] packedEntry = data.get("qpair/data/" + parts[1] + ".enc");
      if (packedEntry == null) {
        throw new IllegalStateException("Missing packed entry " + parts[0]);
      }
      entries.put(parts[0], packedEntry);
    }
    ClassLoader parent = QPairLauncher.class.getClassLoader();
    QPairClassLoader loader = new QPairClassLoader(entries, key, parent);
    Thread.currentThread().setContextClassLoader(loader);
    Class<?> main = Class.forName(mainClass, true, loader);
    Method m = main.getMethod("main", String[].class);
    try {
      m.invoke(null, (Object) args);
    } catch (InvocationTargetException e) {
      Throwable cause = e.getCause();
      if (cause instanceof Exception ex) throw ex;
      if (cause instanceof Error err) throw err;
      throw e;
    }
  }

  private static byte[] read(JarFile jar, String name) throws IOException {
    JarEntry e = jar.getJarEntry(name);
    if (e == null) throw new IOException("Missing " + name);
    try (InputStream in = jar.getInputStream(e)) { return in.readAllBytes(); }
  }

  private static boolean isPacked(Path path) {
    try (JarFile jar = new JarFile(path.toFile())) {
      return jar.getJarEntry("META-INF/qpair.properties") != null;
    } catch (IOException ignored) {
      return false;
    }
  }

  private static Path locatePackedJar() throws Exception {
    String explicit = System.getProperty("qpair.packed");
    if (explicit != null) return Path.of(explicit);
    String cp = System.getProperty("java.class.path", "");
    for (String part : cp.split(File.pathSeparator)) {
      if (part.isBlank()) continue;
      Path path = Path.of(part);
      if (Files.isRegularFile(path) && part.endsWith(".jar") && isPacked(path)) {
        return path;
      }
    }
    Path self = Path.of(QPairLauncher.class.getProtectionDomain()
        .getCodeSource().getLocation().toURI());
    Path dir = Files.isDirectory(self) ? self : self.getParent();
    if (dir != null) {
      try (DirectoryStream<Path> stream = Files.newDirectoryStream(dir, "*.jar")) {
        for (Path candidate : stream) {
          if (isPacked(candidate)) return candidate;
        }
      }
    }
    throw new IllegalStateException(
        "Cannot locate packed jar; set -Dqpair.packed=app-packed.jar");
  }
}
