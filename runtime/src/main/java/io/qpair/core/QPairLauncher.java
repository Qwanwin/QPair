package io.qpair.core;

import java.io.InputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

/**
 * Desktop entry point named by the packed JAR manifest. Verifies the signed
 * config, runs the native integrity VM, resolves the payload key through
 * Supabase (native layer), then defines the app classes from memory and
 * invokes the original {@code main}. Android uses
 * {@code io.qpair.android.QPairApplication} instead.
 */
public final class QPairLauncher {
  private QPairLauncher() {}

  public static void main(String[] args) throws Exception {
    byte[] configBytes = readResource("/qpair/config.properties");
    byte[] pubKey = QPairConfig.decodeBase64(
        new String(readResource("/qpair/config.pub"), StandardCharsets.UTF_8));
    byte[] signature = QPairConfig.decodeBase64(
        new String(readResource("/qpair/config.sig"), StandardCharsets.UTF_8));
    QPairConfig config = QPairConfig.verified(configBytes, pubKey, signature);

    String token = NativeSupabase.integrityToken(
        config.packageName, config.certSha256, config.strict);
    if (token == null) {
      throw new IllegalStateException("integrity check failed: " + NativeSupabase.lastError());
    }

    byte[] key = SupabaseKeyClient.resolveKey(config.appId,null,null,config.certSha256,config.buildHash);
    try {
      Map<String, byte[]> entries = new HashMap<>();
      for (String entry : config.payloadEntries) {
        // payloadEntries are "qpair/payload/<original path>" in the JAR;
        // the classloader keys entries by the original path, which is also
        // the AAD the packer encrypted with.
        String originalPath = entry.substring("qpair/payload/".length());
        entries.put(originalPath, readResource("/" + entry));
      }
      ClassLoader parent = QPairLauncher.class.getClassLoader();
      QPairClassLoader loader = new QPairClassLoader(entries, key, parent);
      Thread.currentThread().setContextClassLoader(loader);
      Class<?> mainClass = Class.forName(config.originalApplication, true, loader);
      Method main = mainClass.getMethod("main", String[].class);
      try {
        main.invoke(null, (Object) args);
      } catch (InvocationTargetException e) {
        Throwable cause = e.getCause();
        if (cause instanceof Exception) throw (Exception) cause;
        if (cause instanceof Error) throw (Error) cause;
        throw e;
      }
    } finally {
      Crypto.wipe(key);
    }
  }

  private static byte[] readResource(String path) throws Exception {
    try (InputStream in = QPairLauncher.class.getResourceAsStream(path)) {
      if (in == null) throw new IllegalStateException("missing packed resource " + path);
      return in.readAllBytes();
    }
  }
}
