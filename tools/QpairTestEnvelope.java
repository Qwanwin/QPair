import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** CI-only signer/encrypter for the local automatic-activation mock. */
public final class QpairTestEnvelope {
  private QpairTestEnvelope() {}

  public static void main(String[] args) throws Exception {
    if (args.length != 9) throw new IllegalArgumentException("bad mock activation arguments");
    String devicePublic = args[0];
    String nonce = args[1];
    String license = args[2];
    String buildId = args[3];
    String packageName = args[4];
    String cert = args[5];
    String build = args[6];
    String deviceId = args[7];
    long timestamp = Long.parseLong(args[8]);
    long expiresAt = timestamp + 7L * 24 * 60 * 60;
    Base64.Decoder decoder = Base64.getDecoder();
    Base64.Encoder encoder = Base64.getEncoder();
    Base64.Decoder urlDecoder = Base64.getUrlDecoder();
    byte[] nonceBytes = urlDecoder.decode(nonce);
    var peer = KeyFactory.getInstance("EC").generatePublic(
        new X509EncodedKeySpec(decoder.decode(devicePublic)));
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair ephemeral = generator.generateKeyPair();
    KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
    agreement.init(ephemeral.getPrivate());
    agreement.doPhase(peer, true);
    byte[] shared = agreement.generateSecret();
    byte[] prk = hmac(nonceBytes, shared);
    byte[] key = hmac(prk, concat("qpair-license-v1".getBytes(StandardCharsets.UTF_8),
        new byte[] {1}));
    byte[] iv = new byte[12];
    new java.security.SecureRandom().nextBytes(iv);
    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
        new GCMParameterSpec(128, iv));
    byte[] ciphertext = cipher.doFinal(("{\"license\":\"" + license
        + "\",\"expiresAt\":" + expiresAt + "}").getBytes(StandardCharsets.UTF_8));
    String ephemeralPublic = encoder.encodeToString(ephemeral.getPublic().getEncoded());
    String ivB64 = encoder.encodeToString(iv);
    String ciphertextB64 = encoder.encodeToString(ciphertext);
    String canonical = "qpair-license-v1\n" + buildId + "\n" + packageName + "\n"
        + cert + "\n" + build + "\n" + deviceId + "\n" + timestamp + "\n" + nonce
        + "\n" + expiresAt + "\n"
        + ephemeralPublic + "\n" + ivB64 + "\n" + ciphertextB64;
    byte[] pkcs8 = decoder.decode(System.getenv("QPAIR_MOCK_ACTIVATION_SIGNING_KEY"));
    PrivateKey signingKey = KeyFactory.getInstance("RSA")
        .generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
    Signature signature = Signature.getInstance("SHA256withRSA");
    signature.initSign(signingKey);
    signature.update(canonical.getBytes(StandardCharsets.UTF_8));
    String signatureB64 = encoder.encodeToString(signature.sign());
    System.out.println("{\"ephemeralPublicKey\":\"" + ephemeralPublic
        + "\",\"iv\":\"" + ivB64 + "\",\"ciphertext\":\"" + ciphertextB64
        + "\",\"signature\":\"" + signatureB64 + "\",\"timestamp\":" + timestamp
        + ",\"expiresAt\":" + expiresAt + ",\"nonce\":\"" + nonce + "\"}");
  }

  private static byte[] hmac(byte[] key, byte[] input) throws Exception {
    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(new SecretKeySpec(key, "HmacSHA256"));
    return mac.doFinal(input);
  }

  private static byte[] concat(byte[] left, byte[] right) {
    byte[] out = java.util.Arrays.copyOf(left, left.length + right.length);
    System.arraycopy(right, 0, out, left.length, right.length);
    return out;
  }
}
