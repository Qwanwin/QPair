package io.qpair.core;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.KeyFactory;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Verification and ECDH/AES-GCM opening of a server-issued activation envelope. */
public final class QpairLicenseEnvelope {
  private QpairLicenseEnvelope() {}

  public static byte[] verifyAndDecrypt(PrivateKey devicePrivateKey, PublicKey serverSigningKey,
      String buildId, String packageName, String certSha256, String buildHash, String deviceId,
      long timestamp, String nonce, long expiresAt, String ephemeralPublicKey,
      String ivB64, String ciphertextB64, String signatureB64) throws Exception {
    long now = System.currentTimeMillis() / 1000;
    if (Math.abs(now - timestamp) > 300 || expiresAt <= now
        || expiresAt - timestamp > 7 * 24 * 60 * 60 + 300) {
      throw new IllegalStateException("activation envelope expired or stale");
    }
    Signature verifier = Signature.getInstance("SHA256withRSA");
    verifier.initVerify(serverSigningKey);
    verifier.update(canonical(buildId, packageName, certSha256, buildHash, deviceId,
        timestamp, nonce, expiresAt, ephemeralPublicKey, ivB64, ciphertextB64)
        .getBytes(StandardCharsets.UTF_8));
    if (!verifier.verify(decode(signatureB64))) {
      throw new IllegalStateException("activation envelope signature invalid");
    }
    PublicKey ephemeralKey = KeyFactory.getInstance("EC").generatePublic(
        new X509EncodedKeySpec(decode(ephemeralPublicKey)));
    KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
    agreement.init(devicePrivateKey);
    agreement.doPhase(ephemeralKey, true);
    byte[] shared = agreement.generateSecret();
    byte[] salt = decode(nonce);
    byte[] prk = hmac(salt, shared);
    byte[] key = hmac(prk, concat("qpair-license-v1".getBytes(StandardCharsets.UTF_8),
        new byte[]{1}));
    Arrays.fill(shared, (byte) 0);
    Arrays.fill(prk, (byte) 0);
    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
        new GCMParameterSpec(128, decode(ivB64)));
    byte[] clear = cipher.doFinal(decode(ciphertextB64));
    Arrays.fill(key, (byte) 0);
    return clear;
  }

  /**
   * Live Edge Function returns Base64URL without padding; the local mock has
   * returned standard Base64. Accept both encodings of the same bytes. Using
   * only the standard decoder made every live envelope fail verification
   * while mock/emulator activation passed.
   */
  static byte[] decode(String value) {
    String normalized = value.trim().replaceAll("\\s+", "")
        .replace('-', '+').replace('_', '/');
    int remainder = normalized.length() % 4;
    if (remainder != 0) normalized += "====".substring(0, 4 - remainder);
    return Base64.getDecoder().decode(normalized);
  }

  public static String canonical(String buildId, String packageName, String certSha256,
      String buildHash, String deviceId, long timestamp, String nonce, long expiresAt,
      String ephemeralPublicKey, String ivB64, String ciphertextB64) {
    return "qpair-license-v1\n" + buildId + "\n" + packageName + "\n" + certSha256 + "\n"
        + buildHash + "\n" + deviceId + "\n" + timestamp + "\n" + expiresAt + "\n" + nonce
        + "\n" + ephemeralPublicKey + "\n" + ivB64 + "\n" + ciphertextB64;
  }

  private static byte[] hmac(byte[] key, byte[] data) throws Exception {
    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(new SecretKeySpec(key, "HmacSHA256"));
    return mac.doFinal(data);
  }

  private static byte[] concat(byte[] a, byte[] b) {
    byte[] out = Arrays.copyOf(a, a.length + b.length);
    System.arraycopy(b, 0, out, a.length, b.length);
    return out;
  }
}
