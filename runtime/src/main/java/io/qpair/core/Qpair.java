package io.qpair.core;

import android.app.Application;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.res.AssetManager;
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
import io.qpair.core.QpairData;
import io.qpair.core.QpairRunner;
import io.qpair.core.QpairState;
import io.qpair.core.QpairGate;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileNotFoundException;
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
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * PairIP-style stub Application. The packer rewrites
 * {@code android:name} on {@code <application>} to this class, encrypts every
 * {@code classes*.dex} (base + splits) into one authenticated opaque blob,
 * and renames the launcher activity to {@link QpairActivity} and
 * content providers to {@link QpairProvider}.
 *
 * <p>Flow in {@link #attachBaseContext} (before providers and before
 * {@code onCreate}): verify the signed vm, package name, pinned signing
 * certificate and installer; run the native integrity VM; resolve the
 * vm key from License through the native layer using the license the
 * user entered (never baked into the APK) bound to this device; decrypt the
 * dex files into the code cache (read-only, as Android 14+ requires for
 * dynamically loaded code); swap {@code LoadedApk.mClassLoader} so manifest
 * components resolve to vm classes; then instantiate the original
 * Application and delegate its lifecycle.
 *
 * <p>If no license is stored yet, or the check fails, startup does not
 * crash: state is recorded and {@link QpairActivity} routes to
 * {@link QpairGateActivity2}, exactly like PairIP's license activity.
 * After activation the process restarts so providers and the original
 * Application are created cleanly with the vm classloader.
 */
public class Qpair extends Application {
  private static final String TAG = "QpairRunner";

  static volatile QpairState state; static volatile String actualCertSha256 = "";
  static volatile ClassLoader vmClassLoader;
  static volatile Application originalApplication;
  static volatile String failureMessage;
  static volatile boolean vmReady;
  private static volatile java.util.Map<String, byte[]> protectedPayloads;

  @Override
  protected void attachBaseContext(Context base) {
    super.attachBaseContext(base);
    try {
      loadVm(base);
      vmReady = true; QpairProvider.initDelegates();
      Log.i(TAG, "vm ready app=" + state.appId);
    } catch (Throwable t) {
      // Never crash here: the license/startup activity must be able to run
      // from the stub dex and explain or fix the problem.
      failureMessage = t.getMessage() == null ? t.toString() : t.getMessage();
      Log.w(TAG, "unlock failed: " + failureMessage);
    }
  }

  static synchronized boolean retryUnlock(Context context) { if (vmReady) return true; Context app = context.getApplicationContext(); if (!(app instanceof Qpair)) return false; try { ((Qpair) app).loadVm(app); vmReady = true; QpairProvider.initDelegates(); failureMessage = null; if (originalApplication != null) originalApplication.onCreate(); return true; } catch (Throwable t) { failureMessage = t.getMessage() == null ? t.toString() : t.getMessage(); Log.w(TAG, "unlock failed: " + failureMessage); return false; } } private void loadVm(Context base) throws Exception {
    byte[] blob = findProtectedBlob(base.getAssets());
    QpairBootstrapResult bootstrap = QpairRunner.bootstrap(blob);
    state = bootstrap.state;
    protectedPayloads = bootstrap.payloads;

    if (!state.packageName.isEmpty() && !state.packageName.equals(base.getPackageName())) {
      throw new IllegalStateException("INTEGRITY: package name mismatch");
    }
    String cert = signingCertSha256(base); actualCertSha256 = cert;
    if (state.certSha256.isEmpty() || cert.isEmpty() || !QpairData.constantTimeEquals(state.certSha256, cert)) {
      throw new IllegalStateException("INTEGRITY: signing certificate mismatch (re-signed APK?)");
    }
    if (!state.requiredInstaller.isEmpty()) {
      String installer = installerPackage(base);
      if (!state.requiredInstaller.equals(installer)) {
        throw new IllegalStateException("INTEGRITY: unexpected installer " + installer);
      }
    }
    if (state.strict && Debug.isDebuggerConnected()) {
      throw new IllegalStateException("INTEGRITY: debugger attached (strict mode)");
    }
    String token = QpairRunner.vmToken(base.getPackageName(), cert, state.strict);
    if (token == null) {
      throw new IllegalStateException("integrity check failed: " + QpairRunner.lastError());
    }

    String license = VMStore.license(base);
    if (license == null) {
      if (state.manualActivation || state.buildId.isEmpty()) {
        throw new IllegalStateException("LICENSE: activation required");
      }
      license = activateLicense(base);
    }
    byte[] key = resolveKey(base, license);
    try {
      List<File> dexFiles = decryptVm(base, key, protectedPayloads);
      StringBuilder dexPath = new StringBuilder();
      for (File dex : dexFiles) {
        if (dexPath.length() > 0) dexPath.append(File.pathSeparator);
        dexPath.append(dex.getAbsolutePath());
      }
      String nativeDir = base.getApplicationInfo().nativeLibraryDir;
      DexClassLoader loader = new DexClassLoader(
          dexPath.toString(), base.getCodeCacheDir().getAbsolutePath(), nativeDir,
          Qpair.class.getClassLoader());
      vmClassLoader = loader;
      installClassLoader(loader);
      createOriginalApplication(base, loader);
    } finally {
      QpairData.wipe(key);
    }
  }

  private String activateLicense(Context base) throws Exception {
    AtomicReference<String> result = new AtomicReference<>();
    AtomicReference<Throwable> error = new AtomicReference<>();
    Thread worker = new Thread(() -> {
      try {
        result.set(QpairActivation.activate(base, state, actualCertSha256));
      } catch (Throwable t) {
        error.set(t);
      }
    }, "qpair-activation");
    worker.start();
    worker.join(25000);
    if (result.get() != null) return result.get();
    Throwable failure = error.get();
    if (failure != null) throw new IllegalStateException(failure.getMessage(), failure);
    throw new IllegalStateException("NETWORK: activation timed out");
  }

  /** Network fetch off the main thread, with a short offline grace cache. */
  private byte[] resolveKey(Context base, String license) throws Exception {
    try {
      return fetchKey(base, license);
    } catch (Exception failure) {
      String message = String.valueOf(failure.getMessage());
      if (message.startsWith("LICENSE:") && VMStore.automaticLicense(base)
          && !state.buildId.isEmpty()) {
        try {
          return fetchKey(base, activateLicense(base));
        } catch (Exception renewalFailure) {
          if (String.valueOf(renewalFailure.getMessage()).startsWith("NETWORK:")
              && !state.strict) {
            byte[] cached = VMStore.cachedKey(base);
            if (cached != null) {
              Log.w(TAG, "offline: using cached vm key (grace period)");
              return cached;
            }
          }
          throw renewalFailure;
        }
      }
      if (message.startsWith("NETWORK:") && !state.strict) {
        byte[] cached = VMStore.cachedKey(base);
        if (cached != null) {
          Log.w(TAG, "offline: using cached vm key (grace period)");
          return cached;
        }
      }
      throw failure;
    }
  }

  private byte[] fetchKey(Context base, String license) throws Exception {
    String deviceId = deviceId(base);
    AtomicReference<byte[]> result = new AtomicReference<>();
    AtomicReference<Throwable> error = new AtomicReference<>();
    Thread worker = new Thread(() -> {
      try {
        result.set(QpairGate.resolveKey(state.appId,license,deviceId,state.certSha256,state.buildHash));
      } catch (Throwable t) {
        error.set(t);
      }
    }, "qpair-key");
    worker.start();
    worker.join(20000);
    if (result.get() != null) {
      if (!state.strict) VMStore.cacheKey(base, result.get());
      return result.get();
    }
    String message = error.get() == null ? "NETWORK: key fetch timed out"
        : String.valueOf(error.get().getMessage());
    throw new IllegalStateException(message, error.get());
  }

  private void loadMethodProgram(byte[] key,
                                 java.util.Map<String, byte[]> payloads) throws Exception {
    String mode = state.methodVmMode;
    if ("none".equals(mode)) return;
    if ("server".equals(mode)) {
      String info = QpairRunner.lastProgramInfo();
      if (info == null || !info.startsWith("methods=")) {
        throw new IllegalStateException("method VM program missing from server/cache");
      }
      return;
    }
    byte[] packed = payloads.get("m");
    if (packed == null) throw new IllegalStateException("method VM program missing from blob");
    byte[] program = QpairData.decrypt(key, packed, "method-program");
    if (!QpairRunner.loadProgram(program)) {
      throw new IllegalStateException("method VM program invalid");
    }
  }

  private List<File> decryptVm(Context base, byte[] key,
                               java.util.Map<String, byte[]> payloads) throws Exception {
    loadMethodProgram(key, payloads);
    String stamp = QpairData.sha256Hex(
        (state.appId + "|" + state.vmEntries).getBytes(StandardCharsets.UTF_8))
        .substring(0, 16);
    File dir = new File(base.getCodeCacheDir(), "qpair/" + stamp);
    if (!dir.exists() && !dir.mkdirs()) {
      throw new IllegalStateException("cannot create code cache " + dir);
    }
    List<File> out = new ArrayList<>();
    int index = 0;
    for (String entry : state.vmEntries) {
      byte[] packed = payloads.get(entry);
      if (packed == null) {
        throw new IllegalStateException("vm entry missing from protected blob: " + entry);
      }
      File dex = new File(dir, "vm" + index + ".dex");
      byte[] plain = QpairData.decrypt(key, packed, entry);
      try {
        boolean same = dex.exists() && dex.length() == plain.length
            && QpairData.sha256Hex(readFile(dex)).equals(QpairData.sha256Hex(plain));
        if (!same) {
          dex.setWritable(true);
          try (FileOutputStream fos = new FileOutputStream(dex)) {
            fos.write(plain);
          }
        }
        // Android 14+ refuses writable dynamically-loaded dex files.
        dex.setReadOnly();
      } finally {
        QpairData.wipe(plain);
      }
      out.add(dex);
      index++;
    }
    return out;
  }

  private static byte[] findProtectedBlob(AssetManager assets) throws Exception {
    List<byte[]> found = new ArrayList<>();
    collectProtectedBlobs(assets, "", 0, found);
    if (found.size() != 1) {
      throw new IllegalStateException("INTEGRITY: expected exactly one protected asset blob");
    }
    return found.get(0);
  }

  private static void collectProtectedBlobs(AssetManager assets, String directory,
                                           int depth, List<byte[]> found) throws Exception {
    if (depth > 16) throw new IllegalStateException("INTEGRITY: asset nesting limit exceeded");
    for (String child : assets.list(directory)) {
      String path = directory.isEmpty() ? child : directory + "/" + child;
      String[] children = assets.list(path);
      if (children.length != 0) {
        collectProtectedBlobs(assets, path, depth + 1, found);
        continue;
      }
      try (InputStream in = assets.open(path)) {
        byte[] prefix = new byte[4];
        int offset = 0;
        while (offset < prefix.length) {
          int read = in.read(prefix, offset, prefix.length - offset);
          if (read < 0) break;
          offset += read;
        }
        if (offset != prefix.length || !QpairBlob.hasMagic(prefix)) continue;
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        bytes.write(prefix);
        byte[] buffer = new byte[8192];
        int read;
        while ((read = in.read(buffer)) != -1) {
          if (bytes.size() + read > 536_870_912) {
            throw new IllegalStateException("INTEGRITY: protected asset is too large");
          }
          bytes.write(buffer, 0, read);
        }
        found.add(bytes.toByteArray());
        if (found.size() > 1) {
          throw new IllegalStateException("INTEGRITY: multiple protected asset blobs");
        }
      } catch (FileNotFoundException directoryEntry) {
        if (assets.list(path).length != 0) {
          throw directoryEntry;
        }
      }
    }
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
    String name = state.originalApplication;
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
        prefs.edit().putString("install_id", androidId).commit();
      }
    }
    // Hashed with the package name: the server binds activations to this
    // value without ever seeing a raw device identifier.
    return QpairGate.sha256Hex(context.getPackageName() + "|" + androidId);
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
    if (signatures == null || signatures.length != 1) return "";
    return QpairData.sha256Hex(signatures[0].toByteArray());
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
final class VMStore {
  private static final String PREFS = "qpair";
  private static final String ALIAS = "qpair_store";
  private static final long CACHE_TTL_MS = 72L * 60 * 60 * 1000;

  private VMStore() {}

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
      if (!prefs(context).edit().putString("license", stored)
          .putBoolean("automatic_license", false).commit()) {
        throw new IllegalStateException("could not save activation token");
      }
    } catch (Exception e) {
      throw new IllegalStateException("could not store license", e);
    }
  }

  static void saveAutomaticLicense(Context context, String license) {
    saveLicense(context, license);
    if (!prefs(context).edit().putBoolean("automatic_license", true).commit()) {
      throw new IllegalStateException("could not save activation state");
    }
  }

  static boolean automaticLicense(Context context) {
    return prefs(context).getBoolean("automatic_license", false);
  }

  static java.security.KeyPair deviceKeyPair(Context context) throws Exception {
    SharedPreferences prefs = prefs(context);
    String publicValue = prefs.getString("device_public", null);
    String privateValue = prefs.getString("device_private", null);
    if (publicValue != null && privateValue != null) {
      byte[] privateBytes = decrypt(Base64.decode(privateValue, Base64.NO_WRAP));
      try {
        java.security.PublicKey publicKey = java.security.KeyFactory.getInstance("EC")
            .generatePublic(new java.security.spec.X509EncodedKeySpec(
                Base64.decode(publicValue, Base64.NO_WRAP)));
        java.security.PrivateKey privateKey = java.security.KeyFactory.getInstance("EC")
            .generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(privateBytes));
        return new java.security.KeyPair(publicKey, privateKey);
      } finally {
        QpairData.wipe(privateBytes);
      }
    }
    java.security.KeyPairGenerator generator = java.security.KeyPairGenerator.getInstance("EC");
    generator.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
    java.security.KeyPair pair = generator.generateKeyPair();
    String encryptedPrivate = Base64.encodeToString(encrypt(pair.getPrivate().getEncoded()),
        Base64.NO_WRAP);
    String publicKey = Base64.encodeToString(pair.getPublic().getEncoded(), Base64.NO_WRAP);
    if (!prefs.edit().putString("device_public", publicKey)
        .putString("device_private", encryptedPrivate).commit()) {
      throw new IllegalStateException("could not save device activation key");
    }
    return pair;
  }

  static void cacheKey(Context context, byte[] key) {
    try {
      String stored = Base64.encodeToString(encrypt(key), Base64.NO_WRAP);
      prefs(context).edit()
          .putString("qp", stored)
          .putLong("qp_at", System.currentTimeMillis())
          .commit();
    } catch (Exception ignored) {
      // Cache is best-effort; online fetch already succeeded.
    }
  }

  static byte[] cachedKey(Context context) {
    SharedPreferences prefs = prefs(context);
    long at = prefs.getLong("qp_at", 0);
    String stored = prefs.getString("qp", null);
    if (stored == null || System.currentTimeMillis() - at > CACHE_TTL_MS) return null;
    try {
      byte[] key = decrypt(Base64.decode(stored, Base64.NO_WRAP));
      return key.length == QpairData.KEY_BYTES ? key : null;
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
