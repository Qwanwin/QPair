package io.qpair.core;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/**
 * HTTPS transport used by the native layer on Android.
 *
 * <p>Android ships no public libcurl, so the native code builds the request
 * (URL, headers and JSON body - including the license) in C++ and calls this
 * method through JNI only to move bytes over TLS. No secret is present in
 * bytecode or in the APK/AAB string table; values exist in Java strings only
 * for the duration of one request. On desktop the native layer uses libcurl
 * directly and never calls this class.
 *
 * <p>Return format: {@code "<status>\n<body>"}, or {@code null} on a
 * transport failure. The native side parses and validates the body.
 */
public final class NativeTransport {
  private static final int MAX_BODY_BYTES = 64 * 1024;

  private NativeTransport() {}

  public static String post(String url, String anonKey, String jsonBody) {
    HttpURLConnection conn = null;
    try {
      conn = (HttpURLConnection) new URL(url).openConnection();
      conn.setRequestMethod("POST");
      conn.setConnectTimeout(8000);
      conn.setReadTimeout(8000);
      conn.setDoOutput(true);
      conn.setUseCaches(false);
      conn.setRequestProperty("Content-Type", "application/json");
      conn.setRequestProperty("Accept", "application/json");
      conn.setRequestProperty("apikey", anonKey);
      conn.setRequestProperty("Authorization", "Bearer " + anonKey);
      conn.setRequestProperty("X-Client-Info", "qpair/2");
      byte[] payload = jsonBody.getBytes(StandardCharsets.UTF_8);
      conn.setFixedLengthStreamingMode(payload.length);
      try (OutputStream out = conn.getOutputStream()) {
        out.write(payload);
      }
      int status = conn.getResponseCode();
      InputStream in = status >= 400 ? conn.getErrorStream() : conn.getInputStream();
      String body = in == null ? "" : readBounded(in);
      return status + "\n" + body;
    } catch (Exception e) {
      return null;
    } finally {
      if (conn != null) conn.disconnect();
    }
  }

  private static String readBounded(InputStream in) throws Exception {
    try (InputStream stream = in; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
      byte[] buf = new byte[4096];
      int total = 0;
      int n;
      while ((n = stream.read(buf)) > 0) {
        total += n;
        if (total > MAX_BODY_BYTES) throw new IllegalStateException("response too large");
        out.write(buf, 0, n);
      }
      return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }
  }
}
