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
 * Signed vm descriptor written by the packer into
 * {@code assets/qpair/qp.properties} (Android) or
 * {@code qpair/qp.properties} (JAR).
 *
 * <p>The packer generates a fresh ECDSA P-256 key pair for every pack,
 * signs the exact state bytes, and patches the SHA-256 of the public key
 * into the native library. At runtime the state is trusted only after the
 * signature verifies <em>and</em> the native layer confirms the public key
 * is the one patched in at pack time. Editing the state (original
 * Application class, vm list, pinned signing certificate, package
 * name, strict-mode flags) therefore breaks startup instead of silently
 * redirecting the loader.
 */
public final class QpairState {
  public final int version;
  public final String appId;
  public final String packageName;
  public final String originalApplication;
  public final String originalLauncher;
    public final String originalAppComponentFactory;
  public final String certSha256;
  public final String buildHash;
  public final String requiredInstaller;
  public final boolean strict; public final String methodVmMode;
  public final List<String> vmEntries;
  public final List<String> providerSpecs; // "authority|className"

  private QpairState(Properties p) {
    version = Integer.parseInt(p.getProperty("v", "2"));
    appId = required(p, "a");
    packageName = p.getProperty("p", "");
    originalApplication = p.getProperty("oa", "");
    originalLauncher = p.getProperty("ol", "");
        originalAppComponentFactory = p.getProperty("of", "");
    certSha256 = p.getProperty("cs", "").trim().toLowerCase();
    buildHash=p.getProperty("bh","").trim().toLowerCase();
    requiredInstaller = p.getProperty("ri", "").trim();
    strict = "1".equals(p.getProperty("st", "0").trim());
    methodVmMode = p.getProperty("mv", "asset"); vmEntries = split(p.getProperty("vm", ""), ",");
    providerSpecs = split(p.getProperty("pr", ""), ";");
  }

  private static String required(Properties p, String key) {
    String v = p.getProperty(key, "").trim();
    if (v.isEmpty()) throw new IllegalStateException("qpair state missing " + key);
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

  /** Parses and verifies a state. Throws on any tampering. */
  public static QpairState verified(byte[] vmBytes, byte[] pubKeyBytes, byte[] signature)
      throws Exception {
    if (vmBytes == null || pubKeyBytes == null || signature == null) {
      throw new IllegalStateException("qpair state incomplete");
    }
    if (!QpairRunner.verifyKey(pubKeyBytes)) {
      throw new IllegalStateException("qpair state key mismatch (tampered native library?)");
    }
    PublicKey pub = KeyFactory.getInstance("EC")
        .generatePublic(new X509EncodedKeySpec(pubKeyBytes));
    Signature verifier = Signature.getInstance("SHA256withECDSA");
    verifier.initVerify(pub);
    verifier.update(vmBytes);
    if (!verifier.verify(signature)) {
      throw new IllegalStateException("qpair vm signature invalid (tampered vm?)");
    }
    Properties p = new Properties();
    p.load(new ByteArrayInputStream(vmBytes));
    QpairState state = new QpairState(p);
    if (state.version != 2) {
      throw new IllegalStateException("unsupported qpair state version " + state.version);
    }
    if (state.vmEntries.isEmpty()) {
      throw new IllegalStateException("qpair state has no vm");
    }
    return state;
  }

  public static byte[] decodeBase64(String text) {
    return Base64.getDecoder().decode(text.trim());
  }
}
