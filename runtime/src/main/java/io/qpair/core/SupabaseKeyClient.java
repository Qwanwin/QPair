package io.qpair.core;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

/**
 * Resolves the AES payload key for a packed app.
 *
 * <p>Order (desktop): {@code QPAIR_KEY_B64} (offline/dev override), else the
 * native Supabase RPC with {@code QPAIR_LICENSE_KEY}. On Android the stub
 * passes the license the user entered in the license activity plus a hashed
 * device id; the license is never baked into the APK.
 *
 * <p>Failures are classified with a prefix so callers can react PairIP-style:
 * {@code LICENSE:} show the license screen, {@code NETWORK:} offer retry,
 * {@code CONFIG:} the build has no Supabase link baked in. Only network
 * failures are retried (with backoff); a rejected license is final.
 */
public final class SupabaseKeyClient {
  private SupabaseKeyClient() {}

  public static byte[] resolveKey(String appId) { return resolveKey(appId,"",""); } public static byte[] resolveKey(String appId,String sig,String build) {
    String direct = env("QPAIR_KEY_B64");
    if (direct != null) return decodeKey(direct);
    String license = env("QPAIR_LICENSE_KEY");
    if (license == null) {
      throw new IllegalStateException(
          "LICENSE: set QPAIR_LICENSE_KEY (or QPAIR_KEY_B64 for offline dev)");
    }
    return resolveKey(appId,license,desktopDeviceId(),sig,build);
  }

  public static byte[] resolveKey(String appId, String license, String deviceId, String sig, String build) {
    if (license == null || license.trim().isEmpty()) {
      throw new IllegalStateException("LICENSE: no license key provided");
    }
    if (!NativeSupabase.check()) {
      throw new IllegalStateException(
          "CONFIG: no Supabase link baked into the native library; rebuild with "
              + "QPAIR_SUPABASE_URL and QPAIR_SUPABASE_ANON_KEY set");
    }
    long[] backoffMs = {0, 500, 1500};
    String lastError = "NETWORK: key fetch failed";
    for (long delay : backoffMs) {
      if (delay > 0) sleep(delay);
      byte[] key = NativeSupabase.fetchKey(appId,license.trim(),deviceId,sig,build);
      if (key != null && key.length == Crypto.KEY_BYTES) return key;
      if (key != null) Crypto.wipe(key);
      lastError = NativeSupabase.lastError();
      if (!lastError.startsWith("NETWORK:")) break; // license/config: no retry
    }
    throw new IllegalStateException(lastError);
  }

  /** Stable, non-reversible device fingerprint for desktop installs. */
  public static String desktopDeviceId() {
    try {
      String host = InetAddress.getLocalHost().getHostName();
      String raw = host + "|" + System.getProperty("user.name", "")
          + "|" + System.getProperty("os.name", "") + "|" + System.getProperty("os.arch", "");
      return sha256Hex(raw);
    } catch (Exception e) {
      return "desktop-unknown";
    }
  }

  public static String sha256Hex(String raw) {
    try {
      byte[] digest = MessageDigest.getInstance("SHA-256")
          .digest(raw.getBytes(StandardCharsets.UTF_8));
      StringBuilder sb = new StringBuilder(digest.length * 2);
      for (byte b : digest) sb.append(String.format("%02x", b & 0xff));
      return sb.toString();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static byte[] decodeKey(String b64) {
    byte[] key = Base64.getDecoder().decode(b64.trim());
    if (key.length != Crypto.KEY_BYTES) {
      Crypto.wipe(key);
      throw new IllegalStateException("CONFIG: QPAIR_KEY_B64 must decode to 32 bytes");
    }
    return key;
  }

  private static String env(String name) {
    String v = System.getenv(name);
    if (v == null || v.trim().isEmpty()) v = System.getProperty(name);
    return v == null || v.trim().isEmpty() ? null : v.trim();
  }

  private static void sleep(long ms) {
    try {
      Thread.sleep(ms);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }
}
