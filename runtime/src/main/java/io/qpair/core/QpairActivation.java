package io.qpair.core;

import android.content.Context;
import android.util.Base64;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/** Automatic first-run registration of this device with the build operator's service. */
final class QpairActivation {
  private static final String FUNCTION = "/functions/v1/activate-license";

  private QpairActivation() {}

  static String activate(Context context, QpairState state, String certSha256)
      throws Exception {
    String[] config = QpairRunner.releaseConfig();
    String url = config[0];
    String publishableKey = config[1];
    String verifyKey = config[2];
    if (url.contains("YOUR_PROJECT_REF") || publishableKey.contains("YOUR_SUPABASE_")
        || verifyKey.contains("YOUR_BASE64_")) {
      throw new IllegalStateException("SETUP: app service is not configured by its operator");
    }

    KeyPair deviceKeys = VMStore.deviceKeyPair(context);
    String nonce = Base64.encodeToString(QpairData.randomBytes(24),
        Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
    long timestamp = System.currentTimeMillis() / 1000;
    String deviceId = Qpair.deviceId(context);
    JSONObject request = new JSONObject();
    request.put("buildId", state.buildId);
    request.put("appId", state.appId);
    request.put("packageName", state.packageName);
    request.put("certSha256", certSha256);
    request.put("buildHash", state.buildHash);
    request.put("deviceId", deviceId);
    request.put("devicePublicKey", Base64.encodeToString(
        deviceKeys.getPublic().getEncoded(), Base64.NO_WRAP));
    request.put("nonce", nonce);
    request.put("timestamp", timestamp);
    String response = QpairClient.post(url.replaceAll("/+$", "") + FUNCTION,
        publishableKey, request.toString());
    if (response == null) throw new IllegalStateException("NETWORK: activation unavailable");
    int newline = response.indexOf('\n');
    if (newline < 0) throw new IllegalStateException("NETWORK: invalid activation response");
    int status;
    try {
      status = Integer.parseInt(response.substring(0, newline));
    } catch (NumberFormatException invalid) {
      throw new IllegalStateException("NETWORK: invalid activation response");
    }
    if (status < 200 || status >= 300) {
      if (status == 429) throw new IllegalStateException("NETWORK: activation is temporarily limited");
      if (status == 401 || status == 403 || status == 404 || status == 409) {
        throw new IllegalStateException("LICENSE: this protected app could not be activated");
      }
      throw new IllegalStateException("NETWORK: activation service is temporarily unavailable");
    }

    JSONObject payload = new JSONObject(response.substring(newline + 1));
    String ephemeral = payload.getString("ephemeralPublicKey");
    String ivB64 = payload.getString("iv");
    String ciphertextB64 = payload.getString("ciphertext");
    String signatureB64 = payload.getString("signature");
    long signedAt = payload.getLong("timestamp");
    long expiresAt = payload.getLong("expiresAt");
    String signedNonce = payload.getString("nonce");
    if (!nonce.equals(signedNonce)) {
      throw new IllegalStateException("LICENSE: activation response is stale");
    }
    var serverKey = KeyFactory.getInstance("RSA").generatePublic(
        new X509EncodedKeySpec(Base64.decode(verifyKey, Base64.DEFAULT)));
    byte[] licenseBytes;
    try {
      licenseBytes = QpairLicenseEnvelope.verifyAndDecrypt(deviceKeys.getPrivate(), serverKey,
          state.buildId, state.packageName, certSha256, state.buildHash, deviceId,
          signedAt, nonce, expiresAt, ephemeral, ivB64, ciphertextB64, signatureB64);
    } catch (Exception invalid) {
      throw new IllegalStateException("LICENSE: activation response failed verification", invalid);
    }
    JSONObject encryptedLicense = new JSONObject(new String(licenseBytes, StandardCharsets.UTF_8));
    Arrays.fill(licenseBytes, (byte) 0);
    String license = encryptedLicense.getString("license");
    if (encryptedLicense.getLong("expiresAt") != expiresAt) {
      throw new IllegalStateException("LICENSE: activation response is invalid");
    }
    if (license.isBlank() || license.length() > 256) {
      throw new IllegalStateException("LICENSE: activation response is invalid");
    }
    VMStore.saveAutomaticLicense(context, license);
    return license;
  }

}
