package io.qpair.core;

import android.content.Context;
import android.util.Base64;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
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
    if (url.contains("YOUR_PROJECT_REF") || publishableKey.startsWith("YOUR_")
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
    request.put("certSha256", certSha256 == null ? "" : certSha256.toLowerCase());
    request.put("buildHash", state.buildHash == null ? "" : state.buildHash.toLowerCase());
    request.put("deviceId", deviceId == null ? "" : deviceId.toLowerCase());
    request.put("devicePublicKey", Base64.encodeToString(
        deviceKeys.getPublic().getEncoded(), Base64.NO_WRAP));
    request.put("nonce", nonce);
    request.put("timestamp", timestamp);
    String response = QpairClient.post(url.replaceAll("/+$", "") + FUNCTION,
        publishableKey, request.toString());
    if (response == null) throw new IllegalStateException("NETWORK: activation unavailable (no response)");
    int newline = response.indexOf('\n');
    if (newline < 0) throw new IllegalStateException("NETWORK: invalid activation response");
    int status;
    try {
      status = Integer.parseInt(response.substring(0, newline));
    } catch (NumberFormatException invalid) {
      throw new IllegalStateException("NETWORK: invalid activation response");
    }
    String body = response.substring(newline + 1);
    if (status < 200 || status >= 300) {
      String code = serverErrorCode(body);
      String detail = " (" + status + (code.isEmpty() ? "" : " " + code) + ")";
      if (status == 429) throw new IllegalStateException("NETWORK: activation is temporarily limited" + detail);
      if (status == 400 || status == 413) {
        throw new IllegalStateException("LICENSE: activation request was rejected" + detail);
      }
      if (status == 401 || status == 403 || status == 404 || status == 409) {
        throw new IllegalStateException("LICENSE: this protected app could not be activated" + detail);
      }
      throw new IllegalStateException("NETWORK: activation service is temporarily unavailable" + detail);
    }
    JSONObject envelope;
    try {
      envelope = new JSONObject(body);
    } catch (Exception invalid) {
      throw new IllegalStateException("NETWORK: invalid activation response (envelope_json)");
    }
    byte[] ephemeralPublicKey = decodeEnvelopeField(envelope, "ephemeralPublicKey");
    byte[] iv = decodeEnvelopeField(envelope, "iv");
    byte[] ciphertext = decodeEnvelopeField(envelope, "ciphertext");
    byte[] signature = decodeEnvelopeField(envelope, "signature");
    long envelopeTimestamp = envelope.optLong("timestamp", 0);
    long expiresAt = envelope.optLong("expiresAt", 0);
    String envelopeNonce = envelope.optString("nonce", "");
    if (envelopeTimestamp <= 0 || expiresAt <= envelopeTimestamp
        || !nonce.equals(envelopeNonce)) {
      throw new IllegalStateException("NETWORK: invalid activation response (envelope_fields)");
    }
    String canonical = "qpair-license-v1\n" + state.buildId + "\n" + state.packageName
        + "\n" + certSha256 + "\n" + state.buildHash + "\n" + deviceId
        + "\n" + envelopeTimestamp + "\n" + expiresAt + "\n" + envelopeNonce
        + "\n" + Base64.encodeToString(ephemeralPublicKey,
            Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING)
        + "\n" + Base64.encodeToString(iv,
            Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING)
        + "\n" + Base64.encodeToString(ciphertext,
            Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
    if (!QpairLicenseEnvelope.verify(verifyKey, canonical, signature)) {
      throw new IllegalStateException("NETWORK: invalid activation response (envelope_signature)");
    }
    byte[] receipt = QpairLicenseEnvelope.open(deviceKeys.getPrivate(),
        ephemeralPublicKey, iv, ciphertext);
    try {
      return new String(receipt, StandardCharsets.UTF_8);
    } finally {
      Arrays.fill(receipt, (byte) 0);
    }
  }

  private static String serverErrorCode(String body) {
    try {
      String code = new JSONObject(body).optString("code", "");
      return code.matches("[a-z0-9_]{1,64}") ? code : "";
    } catch (Exception invalid) {
      return "";
    }
  }

  private static byte[] decodeEnvelopeField(JSONObject envelope, String name) {
    String value = envelope.optString(name, "");
    if (value.isEmpty()) {
      throw new IllegalStateException("NETWORK: invalid activation response (envelope_fields)");
    }
    try {
      return Base64.decode(value, Base64.URL_SAFE);
    } catch (IllegalArgumentException invalid) {
      throw new IllegalStateException("NETWORK: invalid activation response (envelope_encoding)");
    }
  }
}
