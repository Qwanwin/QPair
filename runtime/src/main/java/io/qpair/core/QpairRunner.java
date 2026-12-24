//
// Created by Qwanwin
//

package io.qpair.core;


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


  public static boolean check() {
    ensureLoaded();
    return vmCheck();
  }

  public static String version() {
    ensureLoaded();
    return vmVersion();
  }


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


  static String verifyKeyConfig() {
    ensureLoaded();
    String config = vmReleaseConfig();
    return config == null ? "" : config;
  }


  static String post(String path, String jsonBody) {
    ensureLoaded();
    return vmPost(path, jsonBody);
  }


  public static boolean verifyKey(byte[] pubKeyBytes) {
    ensureLoaded();
    return vmVerifyKey(pubKeyBytes);
  }


  public static QpairBootstrapResult bootstrap(byte[] blob) {
    ensureLoaded();
    QpairBootstrapResult result = vmBootstrap(blob);
    if (result == null) {
      throw new IllegalStateException("protected bootstrap failed: " + lastError());
    }
    return result;
  }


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
  private static native String vmPost(String path, String jsonBody);
  private static native boolean vmConfigure(String origin, String edge,
      String publishableKey, String verifyKey);

  static void configure(QpairState state) {
    ensureLoaded();
    vmConfigure(state.serverOrigin, state.serverEdge,
        state.publishableKey, state.verifyKey);
  }
  private static native boolean vmVerifyKey(byte[] pubKeyBytes);
  private static native QpairBootstrapResult vmBootstrap(byte[] blob);
  private static native String vmNativeToken(String packageName, String certSha256,
      boolean strict);
  private static native String vmCertHash(String apkPath);


  public static String certHash(String apkPath) {
    ensureLoaded();
    String hash = vmCertHash(apkPath == null ? "" : apkPath);
    return hash == null ? "" : hash;
  }
}
