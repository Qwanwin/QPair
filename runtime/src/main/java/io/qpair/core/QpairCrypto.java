package io.qpair.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * AES-256-GCM helpers shared by the packer and the Android runtime and the
 * Android stub. Wire format: 12-byte random IV || ciphertext || 16-byte tag.
 *
 * <p>Every vm entry is encrypted with additional authenticated data
 * (AAD) binding it to its entry name, so a ciphertext cannot be moved to a
 * different slot (another dex, another class, another app) without failing
 * authentication. The no-AAD overloads remain only for reading vms
 * produced by QPair v1.
 */
public final class QpairCrypto {
  public static final int KEY_BYTES = 32;
  private static final int IV_BYTES = 12;
  private static final int TAG_BITS = 128;
  private static final SecureRandom RANDOM = new SecureRandom();

  private QpairCrypto() {}

  public static byte[] newKey() {
    byte[] key = new byte[KEY_BYTES];
    RANDOM.nextBytes(key);
    return key;
  }

  public static byte[] randomBytes(int n) {
    byte[] b = new byte[n];
    RANDOM.nextBytes(b);
    return b;
  }

  public static byte[] encrypt(byte[] key, byte[] plain) throws Exception {
    return encrypt(key, plain, null);
  }

  public static byte[] encrypt(byte[] key, byte[] plain, String aad) throws Exception {
    requireKey(key);
    byte[] iv = randomBytes(IV_BYTES);
    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
        new GCMParameterSpec(TAG_BITS, iv));
    if (aad != null) cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
    byte[] body = cipher.doFinal(plain);
    byte[] out = new byte[iv.length + body.length];
    System.arraycopy(iv, 0, out, 0, iv.length);
    System.arraycopy(body, 0, out, iv.length, body.length);
    return out;
  }

  public static byte[] decrypt(byte[] key, byte[] blob) throws Exception {
    return decrypt(key, blob, null);
  }

  public static byte[] decrypt(byte[] key, byte[] blob, String aad) throws Exception {
    requireKey(key);
    if (blob == null || blob.length <= IV_BYTES + TAG_BITS / 8) {
      throw new IllegalArgumentException("ciphertext too short");
    }
    byte[] iv = Arrays.copyOfRange(blob, 0, IV_BYTES);
    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
        new GCMParameterSpec(TAG_BITS, iv));
    if (aad != null) cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
    return cipher.doFinal(blob, IV_BYTES, blob.length - IV_BYTES);
  }

  public static String sha256Hex(byte[] data) throws Exception {
    byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
    StringBuilder sb = new StringBuilder(digest.length * 2);
    for (byte b : digest) sb.append(String.format("%02x", b & 0xff));
    return sb.toString();
  }

  /** Constant-time equality for hashes and tokens. */
  public static boolean constantTimeEquals(String a, String b) {
    if (a == null || b == null) return false;
    return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8),
        b.getBytes(StandardCharsets.UTF_8));
  }

  public static void wipe(byte[]... arrays) {
    if (arrays == null) return;
    for (byte[] a : arrays) if (a != null) Arrays.fill(a, (byte) 0);
  }

  public static void wipe(char[]... arrays) {
    if (arrays == null) return;
    for (char[] a : arrays) if (a != null) Arrays.fill(a, '\0');
  }

  private static void requireKey(byte[] key) {
    if (key == null || key.length != KEY_BYTES) {
      throw new IllegalArgumentException("key must be " + KEY_BYTES + " bytes");
    }
  }
}
