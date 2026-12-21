package io.qpair.core;

import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** AES-256-GCM helpers. Ciphertext: 12-byte IV followed by body and tag. */
public final class Crypto {
  private static final int IV_BYTES = 12;
  private static final int TAG_BITS = 128;
  private static final SecureRandom RANDOM = new SecureRandom();

  private Crypto() {}

  public static byte[] encrypt(byte[] key, byte[] plain) throws Exception {
    byte[] iv = new byte[IV_BYTES];
    RANDOM.nextBytes(iv);
    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
        new GCMParameterSpec(TAG_BITS, iv));
    byte[] body = cipher.doFinal(plain);
    byte[] out = Arrays.copyOf(iv, iv.length + body.length);
    System.arraycopy(body, 0, out, iv.length, body.length);
    return out;
  }

  public static byte[] decrypt(byte[] key, byte[] packed) throws Exception {
    if (packed.length <= IV_BYTES) {
      throw new IllegalArgumentException("Ciphertext too short");
    }
    byte[] iv = Arrays.copyOfRange(packed, 0, IV_BYTES);
    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
        new GCMParameterSpec(TAG_BITS, iv));
    return cipher.doFinal(packed, IV_BYTES, packed.length - IV_BYTES);
  }

  public static byte[] newKey() {
    byte[] key = new byte[32];
    RANDOM.nextBytes(key);
    return key;
  }
}
