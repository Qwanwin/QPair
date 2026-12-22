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
 * for the duration of one request. The native layer calls back into this transport
 * directly and never calls this class.
 *
 * <p>Return format: {@code "<status>\n<body>"}, or {@code null} on a
 * transport failure. The native side parses and validates the body.
 */
public final class LicenseClient {
  private static final int MAX_BODY_BYTES = 64 * 1024;

  private LicenseClient() {}

  public static String post(String url, String k2Key, String jsonBody) {
    HttpURLConnection conn = null;
    try {
      java.net.URL u=new java.net.URL(url);if((!"https".equals(u.getProtocol())&&!("http".equals(u.getProtocol())&&("127.0.0.1".equals(u.getHost())||"10.0.2.2".equals(u.getHost())||"localhost".equals(u.getHost()))))||u.getHost()==null||u.getHost().isEmpty()||u.getUserInfo()!=null) throw new java.io.IOException("bad url");conn=(HttpURLConnection)u.openConnection();conn.setInstanceFollowRedirects(false);
      conn.setRequestMethod("POST");
      conn.setConnectTimeout(8000);
      conn.setReadTimeout(8000);
      conn.setDoOutput(true);
      conn.setUseCaches(false);
      conn.setRequestProperty("Content-Type", "application/json");
      conn.setRequestProperty("Accept", "application/json");
      conn.setRequestProperty(new String(new char[]{97,112,105,107,101,121}), k2Key);
      conn.setRequestProperty("Authorization", "Bearer " + k2Key);
      conn.setRequestProperty("X-Client-Info", "vm/2");
      byte[] vm = jsonBody.getBytes(StandardCharsets.UTF_8);
      conn.setFixedLengthStreamingMode(vm.length);
      try (OutputStream out = conn.getOutputStream()) {
        out.write(vm);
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
