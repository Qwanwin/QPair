package io.qpair.core;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Locale;

/**
 * JNI bridge to the native (C++) layer.
 *
 * <p>The Supabase URL + anon key never exist in Java bytecode or in the
 * APK/JAR string table: they are XOR-encoded into the native library at
 * build time (from CI secrets) and decoded only inside native code.
 *
 * <p>Loading differs by platform, PairIP-style:
 * <ul>
 *   <li>Android: the packer places {@code lib/<abi>/libqpair_native.so} in
 *       the APK/APKS and the stub calls {@link System#loadLibrary}.</li>
 *   <li>Desktop JAR: the library ships under {@code natives/<os>-<arch>/}
 *       and is extracted to a private temp file.</li>
 * </ul>
 * The packer patches two 32-byte slots in every copy of the library: the
 * payload key share and the SHA-256 of the config-signing public key.
 */
public final class NativeSupabase {
  private static boolean loaded;

  private NativeSupabase() {}

  public static boolean isAndroid() {
    String vm = System.getProperty("java.vm.name", "");
    String vendor = System.getProperty("java.vendor", "");
    return vm.toLowerCase(Locale.ROOT).contains("dalvik")
        || vendor.toLowerCase(Locale.ROOT).contains("android")
        || System.getenv("ANDROID_ROOT") != null;
  }

  public static String platform() {
    String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
    String cpu;
    if (arch.contains("aarch64") || arch.contains("arm64")) cpu = "aarch64";
    else if (arch.contains("arm")) cpu = "arm";
    else if (arch.contains("64")) cpu = "x86_64";
    else cpu = "x86";
    if (isAndroid()) return "android-" + cpu;
    String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
    if (os.contains("win")) return "windows-" + cpu;
    if (os.contains("mac") || os.contains("darwin")) return "macos-" + cpu;
    return "linux-" + cpu;
  }

  public static synchronized void ensureLoaded() {
    if (loaded) return;
    if (isAndroid()) {
      try {
        System.loadLibrary("qpair_native");
        loaded = true;
        return;
      } catch (UnsatisfiedLinkError e) {
        throw new IllegalStateException(
            "libqpair_native.so missing for this ABI (" + platform() + ")", e);
      }
    }
    String lib = libFileName();
    String resource = "/natives/" + platform() + "/" + lib;
    try (InputStream in = NativeSupabase.class.getResourceAsStream(resource)) {
      if (in == null) {
        // Development / system-installed fallback.
        System.loadLibrary("qpair_native");
        loaded = true;
        return;
      }
      Path dir = Files.createTempDirectory("qpair-native-");
      Path out = dir.resolve(lib);
      Files.copy(in, out, StandardCopyOption.REPLACE_EXISTING);
      out.toFile().setExecutable(true, true);
      out.toFile().setReadable(true, true);
      System.load(out.toAbsolutePath().toString());
      loaded = true;
    } catch (Exception e) {
      throw new IllegalStateException("failed to load native library " + resource, e);
    }
  }

  private static String libFileName() {
    String p = platform();
    if (p.startsWith("windows")) return "qpair_native.dll";
    if (p.startsWith("macos")) return "libqpair_native.dylib";
    return "libqpair_native.so";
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
