package io.qpair.core;

/** JNI bridge to libqpair.so. ARM Android only (arm64-v8a / armeabi-v7a). */
public final class QpairRunner {
    private static boolean loaded;
    private QpairRunner() {}

    public static String platform() {
        String arch = System.getProperty("os.arch", "");
        if (arch.contains("aarch64") || arch.contains("arm64")) return "android-aarch64";
        if (arch.contains("arm")) return "android-arm";
        return "android-" + arch;
    }

    static synchronized void ensureLoaded() {
        if (loaded) return;
        try { System.loadLibrary("qpair"); }
        catch (UnsatisfiedLinkError e) { throw new IllegalStateException("libqpair.so missing for " + platform() + " (ARM Android only)", e); }
        loaded = true;
    }

    /** True when a License link was baked into this native build. */
  public static boolean check() {
    ensureLoaded();
    return vmCheck();
  }

  public static String version() {
    ensureLoaded();
    return vmVersion();
  }

  /**
   * Fetches and unwraps the vm key. Returns the 32-byte vm key
   * (server share XOR pack-time native share) or {@code null}; see
   * {@link #lastError()} for the reason. The license and device id are
   * consumed inside native code.
   */
  public static byte[] fetchKey(String appId, String license, String deviceId, String sig, String build) {
    ensureLoaded();
    return vmFetch(appId, license, deviceId==null?"":deviceId,platform(),sig==null?"":sig,build==null?"":build);
  }

  public static byte[] fetchKey(String appId, String license) {
    return fetchKey(appId,license,"","","");
  }

  public static String lastError() {
    ensureLoaded();
    String e = vmLastError();
    return e == null ? "unknown native error" : e;
  }

  static String[] releaseConfig() {
    ensureLoaded();
    String config = vmReleaseConfig();
    if (config == null) return new String[] {"", "", ""};
    String[] values = config.split("\n", -1);
    return values.length == 3 ? values : new String[] {"", "", ""};
  }

  /**
   * True when {@code pubKeyBytes} hashes to the value the packer patched
   * into this library. Unpatched development builds accept any key.
   */
  public static boolean verifyKey(byte[] pubKeyBytes) {
    ensureLoaded();
    return vmVerifyKey(pubKeyBytes);
  }

  /** Opens the protected container only after the native-pinned key gate passes. */
  public static QpairBootstrapResult bootstrap(byte[] blob) {
    ensureLoaded();
    QpairBootstrapResult result = vmBootstrap(blob);
    if (result == null) {
      throw new IllegalStateException("protected bootstrap failed: " + lastError());
    }
    return result;
  }

  /**
   * Runs the native integrity VM (debugger/tracer, package and pinned
   * certificate binding). Returns an opaque token on success, null when a
   * check fails; see {@link #lastError()}.
   */
  public static String vmToken(String packageName, String certSha256, boolean strict) {
    ensureLoaded();
    return vmNativeToken(packageName == null ? "" : packageName,
        certSha256 == null ? "" : certSha256, strict);
  }

  public static Object invoke(int id, Object[] args) { ensureLoaded(); return vmExecuteProgram(id, args); } public static boolean loadProgram(byte[] program) { ensureLoaded(); return vmLoadProgram(program); } public static String lastProgramInfo() { ensureLoaded(); return vmProgramInfo(); } private static native boolean vmCheck(); private static native Object vmExecuteProgram(int id, Object[] args); private static native boolean vmLoadProgram(byte[] program); private static native String vmProgramInfo();
  private static native String vmVersion();
  private static native byte[] vmFetch(String appId, String license, String deviceId,
      String platform, String sig, String build);
  private static native String vmLastError();
  private static native String vmReleaseConfig();
  private static native boolean vmVerifyKey(byte[] pubKeyBytes);
  private static native QpairBootstrapResult vmBootstrap(byte[] blob);
  private static native String vmNativeToken(String packageName, String certSha256,
      boolean strict);
}
