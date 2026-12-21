package io.qpair.core;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Resolves the AES key for a packed app.
 * Order: QPAIR_KEY_B64 (offline/dev), else Supabase RPC qpair_get_key
 * using QPAIR_SUPABASE_URL + QPAIR_SUPABASE_ANON_KEY + QPAIR_LICENSE_KEY.
 * The decryption key is never stored inside the packed jar.
 */
public final class SupabaseKeyClient {
  private SupabaseKeyClient() {}

  public static byte[] resolveKey(String appId) throws Exception {
    String direct = env("QPAIR_KEY_B64");
    if (direct != null) return decode(direct);
    String url = required("QPAIR_SUPABASE_URL");
    String anon = required("QPAIR_SUPABASE_ANON_KEY");
    String license = required("QPAIR_LICENSE_KEY");
    String base = url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    String json = "{\"p_app_id\":\"" + esc(appId)
        + "\",\"p_license_key\":\"" + esc(license) + "\"}";
    HttpRequest req = HttpRequest.newBuilder()
        .uri(URI.create(base + "/rest/v1/rpc/qpair_get_key"))
        .timeout(Duration.ofSeconds(20))
        .header("apikey", anon)
        .header("Authorization", "Bearer " + anon)
        .header("Content-Type", "application/json")
        .POST(HttpRequest.BodyPublishers.ofString(json))
        .build();
    HttpResponse<String> res = HttpClient.newHttpClient()
        .send(req, HttpResponse.BodyHandlers.ofString());
    if (res.statusCode() / 100 != 2) {
      throw new IllegalStateException("Supabase key request failed: HTTP "
          + res.statusCode() + " " + res.body());
    }
    return decode(extract(res.body()));
  }

  static String extract(String body) {
    String s = body == null ? "" : body.trim();
    Matcher m = Pattern.compile("\"(?:key_b64|qpair_get_key)\"\\s*:\\s*\"([^\"]+)\"").matcher(s);
    if (m.find()) return m.group(1);
    if (s.startsWith("\"") && s.endsWith("\"") && s.length() > 2) {
      return s.substring(1, s.length() - 1);
    }
    throw new IllegalStateException("Unexpected Supabase key response: " + s);
  }

  private static byte[] decode(String b64) {
    byte[] key = Base64.getDecoder().decode(b64.trim());
    if (key.length != 32) {
      throw new IllegalStateException("QPair key must decode to 32 bytes, got " + key.length);
    }
    return key;
  }

  private static String env(String name) {
    String v = System.getenv(name);
    if (v == null || v.isBlank()) {
      v = System.getProperty(name.toLowerCase().replace('_', '.'));
    }
    return (v == null || v.isBlank()) ? null : v.trim();
  }

  private static String required(String name) {
    String v = env(name);
    if (v == null) {
      throw new IllegalStateException("Missing " + name
          + " (or set QPAIR_KEY_B64 for offline runs)");
    }
    return v;
  }

  private static String esc(String s) {
    return s.replace("\\", "\\\\").replace("\"", "\\\"");
  }
}
