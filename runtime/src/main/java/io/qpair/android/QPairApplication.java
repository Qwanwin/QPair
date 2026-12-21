package io.qpair.android;

import android.app.Application;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.res.Configuration;
import android.os.Build;
import android.os.Debug;
import android.provider.Settings;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.util.Log;
import dalvik.system.DexClassLoader;
import io.qpair.core.Crypto;
import io.qpair.core.NativeSupabase;
import io.qpair.core.QPairConfig;
import io.qpair.core.SupabaseKeyClient;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * PairIP-style stub Application. The packer rewrites
 * {@code android:name} on {@code <application>} to this class, encrypts every
 * {@code classes*.dex} (base + splits) into {@code assets/qpair/payload/},
 * and renames the launcher activity to {@link QPairStartupActivity} and
 * content providers to {@link QPairProviderProxy}.
 *
 * <p>Flow in {@link #attachBaseContext} (before providers and before
 * {@code onCreate}): verify the signed config, package name, pinned signing
 * certificate and installer; run the native integrity VM; resolve the
 * payload key from Supabase through the native layer using the license the
 * user entered (never baked into the APK) bound to this device; decrypt the
 * dex files into the code cache (read-only, as Android 14+ requires for
 * dynamically loaded code); swap {@code LoadedApk.mClassLoader} so manifest
 * components resolve to payload classes; then instantiate the original
 * Application and delegate its lifecycle.
 *
 * <p>If no license is stored yet, or the check fails, startup does not
 * crash: state is recorded and {@link QPairStartupActivity} routes to
 * {@link QPairLicenseActivity}, exactly like PairIP's license activity.
 * After activation the process restarts so providers and the original
 * Application are created cleanly with the payload classloader.
 */
public class QPairApplication extends Application {
  private static final String TAG = "QPair";

  static volatile QPairConfig config;
  static volatile ClassLoader payloadClassLoader;
  static volatile Application originalApplication;
  static volatile String failureMessage;
  static volatile boolean payloadReady;

  @Override
  protected void attachBaseContext(Context base) {
    super.attachBaseContext(base);
    try {
      loadPayload(base);
      payloadReady = true; QPairProviderProxy.initDelegates();
      Log.i(TAG, "payload ready app=" + config.appId);
    } catch (Throwable t) {
      // Never crash here: the license/startup activity must be able to run
      // from the stub dex and explain or fix the problem.
      failureMessage = t.getMessage() == null ? t.toString() : t.getMessage();
      Log.w(TAG, "payload not loaded: " + failureMessage);
    }
  }

  static synchronized boolean retryUnlock(Context context) { if (payloadReady) return true; Context app = context.getApplicationContext(); if (!(app instanceof QPairApplication)) return false; try { ((QPairApplication) app).loadPayload(app); payloadReady = true; QPairProviderProxy.initDelegates(); failureMessage = null; if (originalApplication != null) originalApplication.onCreate(); return true; } catch (Throwable t) { failureMessage = t.getMessage() == null ? t.toString() : t.getMessage(); Log.w(TAG, "retry unlock failed: " + failureMessage); return false; } } private void loadPayload(Context base) throws Exception {
    byte[] configBytes = readAsset(base, "qpair/config.properties");
    byte[] pubKey = QPairConfig.decodeBase64(
        new String(readAsset(base, "qpair/config.pub"), StandardCharsets.UTF_8));
    byte[] signature = QPairConfig.decodeBase64(
        new String(readAsset(base, "qpair/config.sig"), StandardCharsets.UTF_8));
    config = QPairConfig.verified(configBytes, pubKey, signature);

    if (!config.packageName.isEmpty() && !config.packageName.equals(base.getPackageName())) {
      throw new IllegalStateException("INTEGRITY: package name mismatch");
    }
    String cert = signingCertSha256(base);
    if (!config.certSha256.isEmpty() && !Crypto.constantTimeEquals(config.certSha256, cert)) {
      throw new IllegalStateException("INTEGRITY: signing certificate mismatch (re-signed APK?)");
    }
    if (!config.requiredInstaller.isEmpty()) {
      String installer = installerPackage(base);
      if (!config.requiredInstaller.equals(installer)) {
        throw new IllegalStateException("INTEGRITY: unexpected installer " + installer);
      }
    }
    if (config.strict && Debug.isDebuggerConnected()) {
      throw new IllegalStateException("INTEGRITY: debugger attached (strict mode)");
    }
    String token = NativeSupabase.integrityToken(base.getPackageName(), cert, config.strict);
    if (token == null) {
      throw new IllegalStateException("integrity check failed: " + NativeSupabase.lastError());
    }

    String license = QPairStore.license(base);
    if (license == null) {
      throw new IllegalStateException("LICENSE: activation required");
    }
    byte[] key = resolveKey(base, license);
    try {
      List<File> dexFiles = decryptPayload(base, key);
      StringBuilder dexPath = new StringBuilder();
      for (File dex : dexFiles) {
        if (dexPath.length() > 0) dexPath.append(File.pathSeparator);
        dexPath.append(dex.getAbsolutePath());
      }
      String nativeDir = base.getApplicationInfo().nativeLibraryDir;
      DexClassLoader loader = new DexClassLoader(
          dexPath.toString(), base.getCodeCacheDir().getAbsolutePath(), nativeDir,
          QPairApplication.class.getClassLoader());
      payloadClassLoader = loader;
      installClassLoader(loader);
      createOriginalApplication(base, loader);
    } finally {
      Crypto.wipe(key);
    }
  }

  /** Network fetch off the main thread, with a short offline grace cache. */
  private byte[] resolveKey(Context base, String license) throws Exception {
    String deviceId = deviceId(base);
    AtomicReference<byte[]> result = new AtomicReference<>();
    AtomicReference<Throwable> error = new AtomicReference<>();
    Thread worker = new Thread(() -> {
      try {
        result.set(SupabaseKeyClient.resolveKey(config.appId, license, deviceId));
      } catch (Throwable t) {
        error.set(t);
      }
    }, "qpair-key");
    worker.start();
    worker.join(20000);
    if (result.get() != null) {
      if (!config.strict) QPairStore.cacheKey(base, result.get());
      return result.get();
    }
    String message = error.get() == null ? "NETWORK: key fetch timed out"
        : String.valueOf(error.get().getMessage());
    if (message.startsWith("NETWORK:") && !config.strict) {
      byte[] cached = QPairStore.cachedKey(base);
      if (cached != null) {
        Log.w(TAG, "offline: using cached payload key (grace period)");
        return cached;
      }
    }
    throw new IllegalStateException(message);
  }

  private List<File> decryptPayload(Context base, byte[] key) throws Exception {
    String stamp = Crypto.sha256Hex(
        (config.appId + "|" + config.payloadEntries).getBytes(StandardCharsets.UTF_8))
        .substring(0, 16);
    File dir = new File(base.getCodeCacheDir(), "qpair/" + stamp);
    if (!dir.exists() && !dir.mkdirs()) {
      throw new IllegalStateException("cannot create code cache " + dir);
    }
    List<String> apkPaths = new ArrayList<>();
    apkPaths.add(base.getApplicationInfo().sourceDir);
    String[] splits = base.getApplicationInfo().splitSourceDirs;
    if (splits != null) {
      for (String split : splits) apkPaths.add(split);
    }
    List<File> out = new ArrayList<>();
    int index = 0;
    for (String entry : config.payloadEntries) {
      // entry = assets/qpair/payload/<name>.qdex ; AAD is the entry path.
      byte[] packed = readFromApks(apkPaths, entry);
      if (packed == null) {
        throw new IllegalStateException("payload entry missing: " + entry);
      }
      File dex = new File(dir, "payload" + index + ".dex");
      byte[] plain = Crypto.decrypt(key, packed, entry);
      try {
        boolean same = dex.exists() && dex.length() == plain.length
            && Crypto.sha256Hex(readFile(dex)).equals(Crypto.sha256Hex(plain));
        if (!same) {
          dex.setWritable(true);
          try (FileOutputStream fos = new FileOutputStream(dex)) {
            fos.write(plain);
          }
        }
        // Android 14+ refuses writable dynamically-loaded dex files.
        dex.setReadOnly();
      } finally {
        Crypto.wipe(plain);
      }
      out.add(dex);
      index++;
    }
    return out;
  }

  private static byte[] readFromApks(List<String> apkPaths, String entry) throws Exception {
    for (String apk : apkPaths) {
      try (ZipFile zip = new ZipFile(apk)) {
        ZipEntry e = zip.getEntry(entry);
        if (e != null) {
          try (InputStream in = zip.getInputStream(e)) {
            return readAll(in);
          }
        }
      }
    }
    return null;
  }

  private void installClassLoader(ClassLoader loader) throws Exception {
    Class<?> activityThread = Class.forName("android.app.ActivityThread");
    Method current = activityThread.getDeclaredMethod("currentActivityThread");
    current.setAccessible(true);
    Object thread = current.invoke(null);
    Field boundField = activityThread.getDeclaredField("mBoundApplication");
    boundField.setAccessible(true);
    Object bound = boundField.get(thread);
    Field infoField = bound.getClass().getDeclaredField("info");
    infoField.setAccessible(true);
    Object loadedApk = infoField.get(bound);
    Field classLoaderField = loadedApk.getClass().getDeclaredField("mClassLoader");
    classLoaderField.setAccessible(true);
    classLoaderField.set(loadedApk, loader);
  }

  private void createOriginalApplication(Context base, ClassLoader loader) throws Exception {
    String name = config.originalApplication;
    if (name == null || name.isEmpty() || "android.app.Application".equals(name)) return;
    Class<?> clazz = Class.forName(name, true, loader);
    Application app = (Application) clazz.getDeclaredConstructor().newInstance();
    Method attach = findAttachBaseContext(clazz);
    attach.setAccessible(true);
    attach.invoke(app, base);
    originalApplication = app;
    // Make getApplication()/ActivityThread hand out the original instance.
    try {
      Class<?> activityThread = Class.forName("android.app.ActivityThread");
      Object thread = activityThread.getDeclaredMethod("currentActivityThread")
          .invoke(null);
      Field initial = activityThread.getDeclaredField("mInitialApplication");
      initial.setAccessible(true);
      initial.set(thread, app);
      Field boundField = activityThread.getDeclaredField("mBoundApplication");
      boundField.setAccessible(true);
      Object bound = boundField.get(thread);
      Field infoField = bound.getClass().getDeclaredField("info");
      infoField.setAccessible(true);
      Object loadedApk = infoField.get(bound);
      Field appField = loadedApk.getClass().getDeclaredField("mApplication");
      appField.setAccessible(true);
      appField.set(loadedApk, app);
    } catch (Throwable t) {
      Log.w(TAG, "could not publish original Application: " + t);
    }
  }

  private static Method findAttachBaseContext(Class<?> clazz) throws Exception {
    Class<?> c = clazz;
    while (c != null) {
      try {
        return c.getDeclaredMethod("attachBaseContext", Context.class);
      } catch (NoSuchMethodException e) {
        c = c.getSuperclass();
      }
    }
    throw new NoSuchMethodException("attachBaseContext");
  }

  @Override public void onCreate() {
    super.onCreate();
    if (originalApplication != null) originalApplication.onCreate();
  }

  @Override public void onTerminate() {
    if (originalApplication != null) originalApplication.onTerminate();
    super.onTerminate();
  }

  @Override public void onConfigurationChanged(Configuration newConfig) {
    super.onConfigurationChanged(newConfig);
    if (originalApplication != null) originalApplication.onConfigurationChanged(newConfig);
  }

  @Override public void onLowMemory() {
    super.onLowMemory();
    if (originalApplication != null) originalApplication.onLowMemory();
  }

  @Override public void onTrimMemory(int level) {
    super.onTrimMemory(level);
    if (originalApplication != null) originalApplication.onTrimMemory(level);
  }

  @Override
  public void registerActivityLifecycleCallbacks(ActivityLifecycleCallbacks callback) {
    if (originalApplication != null) {
      originalApplication.registerActivityLifecycleCallbacks(callback);
    } else {
      super.registerActivityLifecycleCallbacks(callback);
    }
  }

  @Override
  public void unregisterActivityLifecycleCallbacks(ActivityLifecycleCallbacks callback) {
    if (originalApplication != null) {
      originalApplication.unregisterActivityLifecycleCallbacks(callback);
    } else {
      super.unregisterActivityLifecycleCallbacks(callback);
    }
  }

  static String deviceId(Context context) {
    String androidId = Settings.Secure.getString(
        context.getContentResolver(), Settings.Secure.ANDROID_ID);
    if (androidId == null || androidId.isEmpty() || "9774d56d682e549c".equals(androidId)) {
      SharedPreferences prefs = context.getSharedPreferences("qpair", MODE_PRIVATE);
      androidId = prefs.getString("install_id", null);
      if (androidId == null) {
        androidId = UUID.randomUUID().toString();
        prefs.edit().putString("install_id", androidId).apply();
      }
    }
    // Hashed with the package name: the server binds activations to this
    // value without ever seeing a raw device identifier.
    return SupabaseKeyClient.sha256Hex(context.getPackageName() + "|" + androidId);
  }

  private static String signingCertSha256(Context context) throws Exception {
    PackageManager pm = context.getPackageManager();
    Signature[] signatures;
    if (Build.VERSION.SDK_INT >= 28) {
      PackageInfo info = pm.getPackageInfo(context.getPackageName(),
          PackageManager.GET_SIGNING_CERTIFICATES);
      signatures = info.signingInfo.getApkContentsSigners();
    } else {
      @SuppressWarnings("deprecation")
      PackageInfo info = pm.getPackageInfo(context.getPackageName(),
          PackageManager.GET_SIGNATURES);
      @SuppressWarnings("deprecation")
      Signature[] legacy = info.signatures;
      signatures = legacy;
    }
    if (signatures == null || signatures.length == 0) return "";
    return Crypto.sha256Hex(signatures[0].toByteArray());
  }

  private static String installerPackage(Context context) {
    try {
      PackageManager pm = context.getPackageManager();
      if (Build.VERSION.SDK_INT >= 30) {
        return pm.getInstallSourceInfo(context.getPackageName()).getInstallingPackageName();
      }
      @SuppressWarnings("deprecation")
      String installer = pm.getInstallerPackageName(context.getPackageName());
      return installer;
    } catch (Exception e) {
      return null;
    }
  }

  static byte[] readAsset(Context context, String path) throws Exception {
    try (InputStream in = context.getAssets().open(path)) {
      return readAll(in);
    }
  }

  static byte[] readFile(File file) throws Exception {
    try (InputStream in = new java.io.FileInputStream(file)) {
      return readAll(in);
    }
  }

  static byte[] readAll(InputStream in) throws Exception {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] buf = new byte[8192];
    int n;
    while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
    return out.toByteArray();
  }

  static boolean isDebuggable(Context context) {
    return (context.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
  }
}

/**
 * License + offline key cache, encrypted with an AndroidKeyStore AES key.
 * Nothing secret is stored in plaintext SharedPreferences.
 */
final class QPairStore {
  private static final String PREFS = "qpair";
  private static final String ALIAS = "qpair_store";
  private static final long CACHE_TTL_MS = 72L * 60 * 60 * 1000;

  private QPairStore() {}

  static String license(Context context) {
    String stored = prefs(context).getString("license", null);
    if (stored == null) return null;
    try {
      return new String(decrypt(Base64.decode(stored, Base64.NO_WRAP)),
          StandardCharsets.UTF_8);
    } catch (Exception e) {
      return null;
    }
  }

  static void saveLicense(Context context, String license) {
    try {
      String stored = Base64.encodeToString(
          encrypt(license.getBytes(StandardCharsets.UTF_8)), Base64.NO_WRAP);
      prefs(context).edit().putString("license", stored).apply();
    } catch (Exception e) {
      throw new IllegalStateException("could not store license", e);
    }
  }

  static void cacheKey(Context context, byte[] key) {
    try {
      String stored = Base64.encodeToString(encrypt(key), Base64.NO_WRAP);
      prefs(context).edit()
          .putString("key_cache", stored)
          .putLong("key_cache_at", System.currentTimeMillis())
          .apply();
    } catch (Exception ignored) {
      // Cache is best-effort; online fetch already succeeded.
    }
  }

  static byte[] cachedKey(Context context) {
    SharedPreferences prefs = prefs(context);
    long at = prefs.getLong("key_cache_at", 0);
    String stored = prefs.getString("key_cache", null);
    if (stored == null || System.currentTimeMillis() - at > CACHE_TTL_MS) return null;
    try {
      byte[] key = decrypt(Base64.decode(stored, Base64.NO_WRAP));
      return key.length == Crypto.KEY_BYTES ? key : null;
    } catch (Exception e) {
      return null;
    }
  }

  private static SharedPreferences prefs(Context context) {
    return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
  }

  private static SecretKey storeKey() throws Exception {
    KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
    ks.load(null);
    if (ks.containsAlias(ALIAS)) {
      return (SecretKey) ks.getKey(ALIAS, null);
    }
    KeyGenerator generator = KeyGenerator.getInstance(
        KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
    generator.init(new KeyGenParameterSpec.Builder(ALIAS,
        KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setKeySize(256)
        .build());
    return generator.generateKey();
  }

  private static byte[] encrypt(byte[] plain) throws Exception {
    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.ENCRYPT_MODE, storeKey());
    byte[] iv = cipher.getIV();
    byte[] body = cipher.doFinal(plain);
    byte[] out = new byte[iv.length + body.length];
    System.arraycopy(iv, 0, out, 0, iv.length);
    System.arraycopy(body, 0, out, iv.length, body.length);
    return out;
  }

  private static byte[] decrypt(byte[] blob) throws Exception {
    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.DECRYPT_MODE, storeKey(),
        new GCMParameterSpec(128, blob, 0, 12));
    return cipher.doFinal(blob, 12, blob.length - 12);
  }
}
