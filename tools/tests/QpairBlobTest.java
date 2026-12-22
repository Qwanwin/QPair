import io.qpair.core.QpairBlob;
import io.qpair.core.QpairData;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

public final class QpairBlobTest {
  public static void main(String[] args) throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(256);
    KeyPair pair = generator.generateKeyPair();
    byte[] state = state("sample config");
    byte[] signature = sign(pair, state);
    byte[] payload = QpairData.encrypt(QpairData.newKey(),
        "round-trip payload".getBytes(StandardCharsets.UTF_8), "d0");
    Map<String, byte[]> payloads = new LinkedHashMap<>();
    payloads.put("d0", payload);
    payloads.put("m", QpairData.encrypt(QpairData.newKey(),
        "method vm".getBytes(StandardCharsets.UTF_8), "method-program"));
    byte[] blob = QpairBlob.pack(state, pair.getPublic().getEncoded(), signature, payloads);
    byte[] publicKey = QpairBlob.publicKey(blob);
    QpairBlob.Contents decoded = QpairBlob.unpack(publicKey, blob);
    require(Arrays.equals(state, decoded.state), "config round trip");
    require(Arrays.equals(signature, decoded.signature), "signature round trip");
    require(verify(pair, decoded.state, decoded.signature), "signature verifies");
    require(Arrays.equals(payloads.get("d0"), decoded.payloads.get("d0")), "payload round trip");
    require(!contains(blob, "sample config".getBytes(StandardCharsets.UTF_8)),
        "config is not plaintext in the blob");

    byte[] tamperedBlob = blob.clone();
    tamperedBlob[tamperedBlob.length - 1] ^= 1;
    expectFailure(() -> QpairBlob.unpack(publicKey, tamperedBlob), "blob tamper");

    byte[] badSignature = signature.clone();
    badSignature[0] ^= 1;
    QpairBlob.Contents changedSignature = QpairBlob.unpack(publicKey,
        QpairBlob.pack(state, publicKey, badSignature, payloads));
    require(!verify(pair, changedSignature.state, changedSignature.signature),
        "tampered signature rejected");

    byte[] changedState = state("tampered config");
    QpairBlob.Contents changedConfig = QpairBlob.unpack(publicKey,
        QpairBlob.pack(changedState, publicKey, signature, payloads));
    require(!verify(pair, changedConfig.state, changedConfig.signature),
        "tampered config rejected");
    System.out.println("protected blob round-trip and tamper checks OK");
  }

  private static byte[] state(String value) throws Exception {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (DataOutputStream out = new DataOutputStream(bytes)) {
      out.writeInt(3);
      out.writeUTF(value);
    }
    return bytes.toByteArray();
  }

  private static byte[] sign(KeyPair pair, byte[] state) throws Exception {
    Signature signer = Signature.getInstance("SHA256withECDSA");
    signer.initSign(pair.getPrivate());
    signer.update(state);
    return signer.sign();
  }

  private static boolean verify(KeyPair pair, byte[] state, byte[] signature)
      throws Exception {
    Signature verifier = Signature.getInstance("SHA256withECDSA");
    verifier.initVerify(pair.getPublic());
    verifier.update(state);
    try {
      return verifier.verify(signature);
    } catch (java.security.SignatureException malformed) {
      return false;
    }
  }

  private static boolean contains(byte[] data, byte[] needle) {
    outer:
    for (int i = 0; i <= data.length - needle.length; i++) {
      for (int j = 0; j < needle.length; j++) {
        if (data[i + j] != needle[j]) continue outer;
      }
      return true;
    }
    return false;
  }

  private static void expectFailure(ThrowingRunnable action, String label) throws Exception {
    try {
      action.run();
      throw new AssertionError(label + " unexpectedly passed");
    } catch (IllegalArgumentException | javax.crypto.AEADBadTagException expected) {
      // Rejection is the expected result for tampered authenticated bytes.
    }
  }

  private static void require(boolean value, String label) {
    if (!value) throw new AssertionError(label);
  }

  private interface ThrowingRunnable {
    void run() throws Exception;
  }
}
