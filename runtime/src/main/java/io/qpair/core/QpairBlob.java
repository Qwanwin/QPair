package io.qpair.core;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/** Authenticated container for the signed bootstrap state and encrypted payloads. */
public final class QpairBlob {
  private static final byte[] MAGIC = {(byte) 0x93, 0x2d, (byte) 0xc7, 0x51};
  private static final String AAD = "qpair-blob-v1";
  private static final int MAX_STATE = 1_048_576;
  private static final int MAX_SIGNATURE = 4_096;
  private static final int MAX_ENTRIES = 4_096;
  private static final int MAX_ENTRY = 268_435_456;
  private static final int MAX_BLOB = 536_870_912;

  public static final class Contents {
    public final byte[] state;
    public final byte[] publicKey;
    public final byte[] signature;
    public final Map<String, byte[]> payloads;

    private Contents(byte[] state, byte[] publicKey, byte[] signature,
        Map<String, byte[]> payloads) {
      this.state = state;
      this.publicKey = publicKey;
      this.signature = signature;
      this.payloads = payloads;
    }
  }

  private QpairBlob() {}

  public static boolean hasMagic(byte[] data) {
    if (data == null || data.length < MAGIC.length) return false;
    for (int i = 0; i < MAGIC.length; i++) {
      if (data[i] != MAGIC[i]) return false;
    }
    return true;
  }

  public static byte[] publicKey(byte[] blob) {
    if (!hasMagic(blob) || blob.length < MAGIC.length + 4) {
      throw new IllegalArgumentException("invalid protected blob");
    }
    int length = ((blob[4] & 0xff) << 24) | ((blob[5] & 0xff) << 16)
        | ((blob[6] & 0xff) << 8) | (blob[7] & 0xff);
    if (length <= 0 || length > MAX_SIGNATURE
        || blob.length < MAGIC.length + 4 + length + 12 + 16) {
      throw new IllegalArgumentException("invalid protected blob key");
    }
    return Arrays.copyOfRange(blob, MAGIC.length + 4, MAGIC.length + 4 + length);
  }

  public static byte[] pack(byte[] state, byte[] publicKey,
      byte[] signature, Map<String, byte[]> payloads) throws Exception {
    if (state == null || state.length == 0 || state.length > MAX_STATE
        || publicKey == null || publicKey.length == 0 || publicKey.length > MAX_SIGNATURE
        || signature == null || signature.length == 0 || signature.length > MAX_SIGNATURE
        || payloads == null || payloads.size() > MAX_ENTRIES) {
      throw new IllegalArgumentException("invalid blob contents");
    }
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (DataOutputStream out = new DataOutputStream(bytes)) {
      out.writeInt(1);
      writeBytes(out, state);
      writeBytes(out, publicKey);
      writeBytes(out, signature);
      out.writeInt(payloads.size());
      for (Map.Entry<String, byte[]> entry : payloads.entrySet()) {
        if (entry.getKey() == null || entry.getKey().isEmpty()
            || entry.getValue() == null || entry.getValue().length > MAX_ENTRY) {
          throw new IllegalArgumentException("invalid blob entry");
        }
        out.writeUTF(entry.getKey());
        writeBytes(out, entry.getValue());
      }
    }
    byte[] plaintext = bytes.toByteArray();
    if (plaintext.length > MAX_BLOB) {
      throw new IllegalArgumentException("protected blob is too large");
    }
    byte[] key = MessageDigest.getInstance("SHA-256").digest(publicKey);
    byte[] encrypted;
    try {
      encrypted = QpairData.encrypt(key, plaintext, AAD);
    } finally {
      QpairData.wipe(key);
      QpairData.wipe(plaintext);
    }
    byte[] blob = new byte[MAGIC.length + 4 + publicKey.length + encrypted.length];
    System.arraycopy(MAGIC, 0, blob, 0, MAGIC.length);
    int offset = MAGIC.length;
    blob[offset++] = (byte) (publicKey.length >>> 24);
    blob[offset++] = (byte) (publicKey.length >>> 16);
    blob[offset++] = (byte) (publicKey.length >>> 8);
    blob[offset++] = (byte) publicKey.length;
    System.arraycopy(publicKey, 0, blob, offset, publicKey.length);
    System.arraycopy(encrypted, 0, blob, offset + publicKey.length, encrypted.length);
    return blob;
  }

  public static Contents unpack(byte[] publicKey, byte[] blob) throws Exception {
    if (publicKey == null || !hasMagic(blob) || blob.length > MAX_BLOB) {
      throw new IllegalArgumentException("invalid protected blob");
    }
    byte[] encodedKey = publicKey(blob);
    if (!MessageDigest.isEqual(encodedKey, publicKey)) {
      throw new IllegalArgumentException("protected blob key mismatch");
    }
    int offset = MAGIC.length + 4 + encodedKey.length;
    byte[] encrypted = Arrays.copyOfRange(blob, offset, blob.length);
    byte[] key = MessageDigest.getInstance("SHA-256").digest(encodedKey);
    byte[] plain;
    try {
      plain = QpairData.decrypt(key, encrypted, AAD);
    } finally {
      QpairData.wipe(key);
    }
    try {
      try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(plain))) {
        if (in.readInt() != 1) throw new IllegalArgumentException("unsupported protected blob");
        byte[] state = readBytes(in, MAX_STATE);
        byte[] embeddedPublicKey = readBytes(in, MAX_SIGNATURE);
        byte[] signature = readBytes(in, MAX_SIGNATURE);
        int count = in.readInt();
        if (count < 0 || count > MAX_ENTRIES) {
          throw new IllegalArgumentException("invalid protected blob entry count");
        }
        Map<String, byte[]> payloads = new LinkedHashMap<>();
        for (int i = 0; i < count; i++) {
          String name = in.readUTF();
          if (name.isEmpty() || payloads.put(name, readBytes(in, MAX_ENTRY)) != null) {
            throw new IllegalArgumentException("invalid protected blob entry");
          }
        }
        if (in.available() != 0) throw new IllegalArgumentException("trailing protected blob data");
        return new Contents(state, embeddedPublicKey, signature, payloads);
      }
    } finally {
      QpairData.wipe(plain);
    }
  }

  private static void writeBytes(DataOutputStream out, byte[] bytes) throws Exception {
    out.writeInt(bytes.length);
    out.write(bytes);
  }

  private static byte[] readBytes(DataInputStream in, int limit) throws Exception {
    int length = in.readInt();
    if (length < 0 || length > limit || length > in.available()) {
      throw new IllegalArgumentException("invalid protected blob field");
    }
    byte[] result = new byte[length];
    in.readFully(result);
    return result;
  }
}
