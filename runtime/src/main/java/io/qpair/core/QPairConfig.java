package io.qpair.core;

import java.io.ByteArrayInputStream;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Properties;

/**
 * Signed payload descriptor written by the packer into
 * {@code assets/qpair/config.properties} (Android) or
 * {@code qpair/config.properties} (JAR).
 *
 * <p>The packer generates a fresh ECDSA P-256 key pair for every pack,
 * signs the exact config bytes, and patches the SHA-256 of the public key
 * into the native library. At runtime the config is trusted only after the
 * signature verifies <em>and</em> the native layer confirms the public key
 * is the one patched in at pack time. Editing the config (original
 * Application class, payload list, pinned signing certificate, package
 * name, strict-mode flags) therefore breaks startup instead of silently
 * redirecting the loader.
 */
public final class QPairConfig {
  public final int version;
  public final String appId;
  public final String packageName;
  public final String originalApplication;
  public final String originalLauncher;
  public final String certSha256;
  public final String buildHash;
  public final String requiredInstaller;
  public final boolean strict;
  public final List<String> payloadEntries;
  public final List<String> providerSpecs; // "authority|className"

  private QPairConfig(Properties p) {
    version = Integer.parseInt(p.getProperty("version", "2"));
    appId = required(p, "app_id");
    packageName = p.getProperty("package_name", "");
    originalApplication = p.getProperty("original_application", "");
    originalLauncher = p.getProperty("original_launcher", "");
    certSha256 = p.getProperty("cert_sha256", "").trim().toLowerCase();
    buildHash=p.getProperty("build_hash","").trim().toLowerCase();
    requiredInstaller = p.getProperty("required_installer", "").trim();
    strict = "1".equals(p.getProperty("strict", "0").trim());
    payloadEntries = split(p.getProperty("payload", ""), ",");
    providerSpecs = split(p.getProperty("providers", ""), ";");
  }

  private static String required(Properties p, String key) {
    String v = p.getProperty(key, "").trim();
    if (v.isEmpty()) throw new IllegalStateException("qpair config missing " + key);
    return v;
  }

  private static List<String> split(String raw, String sep) {
    List<String> out = new ArrayList<>();
    if (raw == null) return out;
    for (String part : raw.split(java.util.regex.Pattern.quote(sep))) {
      String v = part.trim();
      if (!v.isEmpty()) out.add(v);
    }
    return out;
  }

  /** Parses and verifies a config. Throws on any tampering. */
  public static QPairConfig verified(byte[] configBytes, byte[] pubKeyBytes, byte[] signature)
      throws Exception {
    if (configBytes == null || pubKeyBytes == null || signature == null) {
      throw new IllegalStateException("qpair config incomplete");
    }
    if (!NativeSupabase.verifyConfigKey(pubKeyBytes)) {
      throw new IllegalStateException("qpair config key mismatch (tampered native library?)");
    }
    PublicKey pub = KeyFactory.getInstance("EC")
        .generatePublic(new X509EncodedKeySpec(pubKeyBytes));
    Signature verifier = Signature.getInstance("SHA256withECDSA");
    verifier.initVerify(pub);
    verifier.update(configBytes);
    if (!verifier.verify(signature)) {
      throw new IllegalStateException("qpair config signature invalid (tampered payload?)");
    }
    Properties p = new Properties();
    p.load(new ByteArrayInputStream(configBytes));
    QPairConfig config = new QPairConfig(p);
    if (config.version != 2) {
      throw new IllegalStateException("unsupported qpair config version " + config.version);
    }
    if (config.payloadEntries.isEmpty()) {
      throw new IllegalStateException("qpair config has no payload");
    }
    return config;
  }

  public static byte[] decodeBase64(String text) {
    return Base64.getDecoder().decode(text.trim());
  }
}
