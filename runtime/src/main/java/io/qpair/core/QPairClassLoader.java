package io.qpair.core;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.util.Map;

/**
 * Desktop (JAR) payload loader. Decrypts classes and resources in memory;
 * plaintext class bytes exist only long enough to define the class.
 * Android uses DexClassLoader over decrypted dex files instead - ART cannot
 * define classes from raw {@code .class} bytes.
 */
public final class QPairClassLoader extends ClassLoader {
  private final Map<String, byte[]> entries;
  private final byte[] key;

  public QPairClassLoader(Map<String, byte[]> entries, byte[] key, ClassLoader parent) {
    super(parent);
    this.entries = entries;
    this.key = key;
  }

  @Override
  protected Class<?> findClass(String name) throws ClassNotFoundException {
    String path = name.replace('.', '/') + ".class";
    byte[] packed = entries.get(path);
    if (packed == null) throw new ClassNotFoundException(name);
    byte[] plain = null;
    try {
      plain = Crypto.decrypt(key, packed, path);
      int dot = name.lastIndexOf('.');
      if (dot > 0) {
        String pkg = name.substring(0, dot);
        if (getDefinedPackage(pkg) == null) {
          try {
            definePackage(pkg, null, null, null, null, null, null, null);
          } catch (IllegalArgumentException ignored) {
            // Package defined concurrently by another thread.
          }
        }
      }
      return defineClass(name, plain, 0, plain.length);
    } catch (Exception e) {
      throw new ClassNotFoundException(name + " (payload decrypt failed)", e);
    } finally {
      Crypto.wipe(plain);
    }
  }

  @Override
  public InputStream getResourceAsStream(String name) {
    byte[] packed = entries.get(name);
    if (packed != null) {
      try {
        return new ByteArrayInputStream(Crypto.decrypt(key, packed, name));
      } catch (Exception e) {
        return null;
      }
    }
    ClassLoader parent = getParent();
    return parent == null ? ClassLoader.getSystemResourceAsStream(name)
        : parent.getResourceAsStream(name);
  }
}
