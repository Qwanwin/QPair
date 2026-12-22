package io.qpair.core;

/** JNI bridge to libqpair_native.so. ARM Android only (arm64-v8a / armeabi-v7a). */
public final class NativeSupabase {
    private static boolean loaded;
    private NativeSupabase() {}

    public static String platform() {
        String arch = System.getProperty("os.arch", "");
        if (arch.contains("aarch64") || arch.contains("arm64")) return "android-aarch64";
        if (arch.contains("arm")) return "android-arm";
        return "android-" + arch;
    }

    static synchronized void ensureLoaded() {
        if (loaded) return;
        try { System.loadLibrary("qpair_native"); }
        catch (UnsatisfiedLinkError e) { throw new IllegalStateException("libqpair_native.so missing for " + platform() + " (ARM Android only)", e); }
        loaded = true;
    }

    /** True when a Supabase link was baked into this native build. */
  public static boolean check() {
    ensureLoaded();
    return nativeCheck();
  }

  public static String version() {
    ensureLoaded();
    return nativeVersion();
  }

  /**
   * Fetches and unwraps the payload key. Returns the 32-byte payload key
   * (server share XOR pack-time native share) or {@code null}; see
   * {@link #lastError()} for the reason. The license and device id are
   * consumed inside native code.
   */
  public static byte[] fetchKey(String appId, String license, String deviceId, String sig, String build) {
    ensureLoaded();
    return nativeFetchKey(appId, license, deviceId==null?"":deviceId,platform(),sig==null?"":sig,build==null?"":build);
  }

  public static byte[] fetchKey(String appId, String license) {
    return fetchKey(appId,license,"","","");
  }

  public static String lastError() {
    ensureLoaded();
    String e = nativeLastError();
    return e == null ? "unknown native error" : e;
  }

  /**
   * True when {@code pubKeyBytes} hashes to the value the packer patched
   * into this library. Unpatched development builds accept any key.
   */
  public static boolean verifyConfigKey(byte[] pubKeyBytes) {
    ensureLoaded();
    return nativeVerifyConfigKey(pubKeyBytes);
  }

  /**
   * Runs the native integrity VM (debugger/tracer, package and pinned
   * certificate binding). Returns an opaque token on success, null when a
   * check fails; see {@link #lastError()}.
   */
  public static String integrityToken(String packageName, String certSha256, boolean strict) {
    ensureLoaded();
    return nativeIntegrityToken(packageName == null ? "" : packageName,
        certSha256 == null ? "" : certSha256, strict);
  }

  private static native boolean nativeCheck();
  private static native String nativeVersion();
  private static native byte[] nativeFetchKey(String appId, String license, String deviceId,
      String platform, String sig, String build);
  private static native String nativeLastError();
  private static native boolean nativeVerifyConfigKey(byte[] pubKeyBytes);
  private static native String nativeIntegrityToken(String packageName, String certSha256,
      boolean strict);
}
