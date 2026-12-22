import io.qpair.core.QpairLicenseEnvelope;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class QpairLicenseEnvelopeTest {
  private QpairLicenseEnvelopeTest() {}

  public static void main(String[] args) throws Exception {
    var ec = KeyPairGenerator.getInstance("EC");
    ec.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair device = ec.generateKeyPair();
    KeyPair ephemeral = ec.generateKeyPair();
    var rsa = KeyPairGenerator.getInstance("RSA");
    rsa.initialize(2048);
    KeyPair server = rsa.generateKeyPair();
    byte[] nonceBytes = new byte[24];
    new java.security.SecureRandom().nextBytes(nonceBytes);
    String nonce = Base64.getUrlEncoder().withoutPadding().encodeToString(nonceBytes);
    long timestamp = System.currentTimeMillis() / 1000;
    long expiresAt = timestamp + 7L * 24 * 60 * 60;
    String buildId = "9dfd0a4b-5caf-40e8-9899-41b8e3f36b01";
    String packageName = "io.qpair.test";
    String cert = "1".repeat(64);
    String build = "2".repeat(64);
    String deviceId = "3".repeat(64);

    KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
    agreement.init(ephemeral.getPrivate());
    agreement.doPhase(device.getPublic(), true);
    byte[] shared = agreement.generateSecret();
    byte[] prk = hmac(nonceBytes, shared);
    byte[] key = hmac(prk, concat("qpair-license-v1".getBytes(StandardCharsets.UTF_8),
        new byte[] {1}));
    byte[] iv = new byte[12];
    new java.security.SecureRandom().nextBytes(iv);
    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
        new GCMParameterSpec(128, iv));
    byte[] clear = ("{\"license\":\"opaque-test-license\",\"expiresAt\":"
        + expiresAt + "}").getBytes(StandardCharsets.UTF_8);
    String ephemeralB64 = Base64.getEncoder().encodeToString(ephemeral.getPublic().getEncoded());
    String ivB64 = Base64.getEncoder().encodeToString(iv);
    String ciphertextB64 = Base64.getEncoder().encodeToString(cipher.doFinal(clear));
    String canonical = QpairLicenseEnvelope.canonical(buildId, packageName, cert, build,
        deviceId, timestamp, nonce, expiresAt, ephemeralB64, ivB64, ciphertextB64);
    Signature signer = Signature.getInstance("SHA256withRSA");
    signer.initSign(server.getPrivate());
    signer.update(canonical.getBytes(StandardCharsets.UTF_8));
    String signatureB64 = Base64.getEncoder().encodeToString(signer.sign());

    byte[] opened = QpairLicenseEnvelope.verifyAndDecrypt(device.getPrivate(), server.getPublic(),
        buildId, packageName, cert, build, deviceId, timestamp, nonce, expiresAt,
        ephemeralB64, ivB64, ciphertextB64, signatureB64);
    require(java.util.Arrays.equals(clear, opened), "license envelope round trip failed");
    expectFailure(() -> QpairLicenseEnvelope.verifyAndDecrypt(device.getPrivate(),
        server.getPublic(), buildId, packageName, cert, build, deviceId, timestamp,
        nonce, expiresAt, ephemeralB64, ivB64, ciphertextB64 + "A", signatureB64),
        "tampered ciphertext accepted");
    expectFailure(() -> QpairLicenseEnvelope.verifyAndDecrypt(device.getPrivate(),
        server.getPublic(), buildId, packageName, cert, build, deviceId, timestamp,
        nonce, timestamp - 1, ephemeralB64, ivB64, ciphertextB64, signatureB64),
        "expired envelope accepted");
    expectFailure(() -> QpairLicenseEnvelope.verifyAndDecrypt(device.getPrivate(),
        server.getPublic(), buildId, packageName, cert, "4".repeat(64), deviceId,
        timestamp, nonce, expiresAt, ephemeralB64, ivB64, ciphertextB64, signatureB64),
        "binding mismatch accepted");
    System.out.println("license envelope round-trip, tamper, expiry and binding tests OK");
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

  private static void expectFailure(Throwing action, String message) throws Exception {
    try {
      action.run();
      throw new AssertionError(message);
    } catch (IllegalStateException | javax.crypto.AEADBadTagException expected) {
      // Expected tamper, expiry, or binding rejection.
    } catch (Exception failure) {
      throw failure;
    }
  }

  private static void require(boolean value, String message) {
    if (!value) throw new AssertionError(message);
  }

  @FunctionalInterface
  private interface Throwing {
    void run() throws Exception;
  }
}
