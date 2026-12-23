package io.qpair.core;

import android.content.Context;
import android.util.Base64;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyFactory;
import java.security.PublicKey;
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
    if (url.contains("YOUR_PROJECT_REF") || publishableKey.startsWith("YOUR_")
        || verifyKey.contains("YOUR_BASE64_")) {
      throw new IllegalStateException("SETUP: app service is not configured by its operator");
    }
    KeyPair deviceKeys = VMStore.deviceKeyPair(context);
    String nonce = Base64.encodeToString(QpairData.randomBytes(24),
        Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
    long timestamp = System.currentTimeMillis() / 1000;
    String deviceId = Qpair.deviceId(context);
    String cert = certSha256 == null ? "" : certSha256.toLowerCase();
    String buildHash = state.buildHash == null ? "" : state.buildHash.toLowerCase();
    String device = deviceId == null ? "" : deviceId.toLowerCase();
    JSONObject request = new JSONObject();
    request.put("buildId", state.buildId);
    request.put("appId", state.appId);
    request.put("packageName", state.packageName);
    request.put("certSha256", cert);
    request.put("buildHash", buildHash);
    request.put("deviceId", device);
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
    JSONObject envelope = new JSONObject(body);
    PublicKey signingKey = KeyFactory.getInstance("RSA").generatePublic(
        new X509EncodedKeySpec(Base64.decode(verifyKey, Base64.DEFAULT)));
    byte[] payload = QpairLicenseEnvelope.verifyAndDecrypt(deviceKeys.getPrivate(), signingKey,
        state.buildId, state.packageName, cert, buildHash, device,
        envelope.getLong("timestamp"), envelope.getString("nonce"),
        envelope.getLong("expiresAt"), envelope.getString("ephemeralPublicKey"),
        envelope.getString("iv"), envelope.getString("ciphertext"),
        envelope.getString("signature"));
    try {
      JSONObject payloadJson = new JSONObject(new String(payload, StandardCharsets.UTF_8));
      String license = payloadJson.getString("license");
      if (license.isEmpty() || payloadJson.optLong("expiresAt", 0) <= timestamp
          || !nonce.equals(envelope.optString("nonce", ""))) {
        throw new IllegalStateException("LICENSE: activation response was invalid");
      }
      Qpair.saveAutomaticLicense(context, state, license);
      return license;
    } finally {
      Arrays.fill(payload, (byte) 0);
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
}
