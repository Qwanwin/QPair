package io.qpair.core;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.util.Map;

/** Decrypts packed classes and resources in memory only. */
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
    try {
      byte[] plain = Crypto.decrypt(key, packed);
      int dot = name.lastIndexOf('.');
      if (dot > 0) {
        String pkg = name.substring(0, dot);
        if (getDefinedPackage(pkg) == null) {
          try { definePackage(pkg, null, null, null, null, null, null, null); }
          catch (IllegalArgumentException ignored) {}
        }
      }
      return defineClass(name, plain, 0, plain.length);
    } catch (Exception e) {
      throw new ClassNotFoundException(name, e);
    }
  }

  @Override
  public InputStream getResourceAsStream(String name) {
    String path = name.startsWith("/") ? name.substring(1) : name;
    byte[] packed = entries.get(path);
    if (packed != null) {
      try {
        return new ByteArrayInputStream(Crypto.decrypt(key, packed));
      } catch (Exception e) {
        throw new IllegalStateException("Cannot decrypt resource " + name, e);
      }
    }
    return super.getResourceAsStream(name);
  }
}
