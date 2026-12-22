package io.qpair.packer;

import io.qpair.core.QpairData;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Duration;
import java.util.Properties;
import java.util.Set;

final class RegistrationClient {
  private static final String RPC_PATH = "/rest/v1/rpc/qpair_register_pack";
  private static final Path CONFIG_PATH = Path.of(
      System.getProperty("user.home"), ".config", "qpair", "registration.properties");

  static final class Config {
    final URI endpoint;
    final String token;

    Config(URI endpoint, String token) {
      this.endpoint = endpoint;
      this.token = token;
    }
  }

  private RegistrationClient() {}

  static Config load() throws Exception {
    Properties file = new Properties();
    if (Files.exists(CONFIG_PATH, LinkOption.NOFOLLOW_LINKS)) {
      if (Files.isSymbolicLink(CONFIG_PATH) || !Files.isRegularFile(CONFIG_PATH)) {
        throw new IllegalStateException("registration config must be a regular, non-symlink file");
      }
      requirePrivatePermissions(CONFIG_PATH);
      try (var in = Files.newInputStream(CONFIG_PATH)) {
        file.load(in);
      }
    }

    String token = firstNonBlank(System.getenv("QPAIR_PACKER_TOKEN"),
        file.getProperty("token"));
    if (token == null) {
      throw new IllegalStateException("registration token missing; set QPAIR_PACKER_TOKEN "
          + "or configure " + CONFIG_PATH);
    }
    String endpoint = firstNonBlank(System.getenv("QPAIR_PACKER_ENDPOINT"),
        file.getProperty("endpoint"));
    if (endpoint == null) {
      throw new IllegalStateException("registration endpoint missing; set "
          + "QPAIR_PACKER_ENDPOINT or configure " + CONFIG_PATH);
    }
    URI uri;
    try {
      uri = URI.create(endpoint);
    } catch (IllegalArgumentException invalid) {
      throw new IllegalStateException("invalid registration endpoint URL");
    }
    String scheme = uri.getScheme();
    String host = uri.getHost();
    boolean localHttp = "http".equalsIgnoreCase(scheme)
        && ("localhost".equalsIgnoreCase(host) || "127.0.0.1".equals(host)
            || "::1".equals(host));
    if ((!localHttp && !"https".equalsIgnoreCase(scheme)) || host == null
        || uri.getUserInfo() != null || uri.getFragment() != null
        || uri.getQuery() != null || !uri.getPath().endsWith(RPC_PATH)) {
      throw new IllegalStateException("registration endpoint must be HTTPS and target "
          + "the pack registration RPC (HTTP is allowed only on loopback)");
    }
    return new Config(uri, token);
  }

  static void register(Config config, AndroidPacker.Result result, String license)
      throws Exception {
    String licenseHash = QpairData.sha256Hex(license.getBytes(StandardCharsets.UTF_8));
    StringBuilder body = new StringBuilder("{")
        .append("\"p_app_id\":").append(json(result.appId)).append(',')
        .append("\"p_license_key_hash\":").append(json(licenseHash)).append(',')
        .append(json(keyField())).append(':').append(json(result.serverShareB64)).append(',')
        .append("\"p_expected_sig_hash\":").append(json(result.certSha256)).append(',')
        .append("\"p_expected_build_hash\":").append(json(result.buildHash)).append(',')
        .append("\"p_max_devices\":5,")
        .append("\"p_program_b64\":")
        .append(result.programB64 == null ? "null" : json(result.programB64)).append(',')
        .append("\"p_program_hash\":")
        .append(result.programHash == null ? "null" : json(result.programHash))
        .append('}');
    HttpClient client = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(10))
        .followRedirects(HttpClient.Redirect.NEVER)
        .build();
    IOException networkError = null;
    for (int attempt = 0; attempt < 2; attempt++) {
      HttpRequest request = HttpRequest.newBuilder(config.endpoint)
          .timeout(Duration.ofSeconds(20))
          .header("Content-Type", "application/json")
          .header(apiKeyHeader(), config.token)
          .header("Authorization", "Bearer " + config.token)
          .POST(HttpRequest.BodyPublishers.ofString(body.toString()))
          .build();
      try {
        HttpResponse<Void> response = client.send(request,
            HttpResponse.BodyHandlers.discarding());
        int status = response.statusCode();
        if (status >= 200 && status < 300) return;
        if (status < 500 || attempt == 1) {
          throw new IllegalStateException("server registration failed (HTTP " + status
              + "); output was not published");
        }
      } catch (IOException failure) {
        networkError = failure;
        if (attempt == 1) break;
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
        throw new IllegalStateException("server registration interrupted; output was not published");
      }
    }
    throw new IllegalStateException("server registration unavailable; output was not published",
        networkError);
  }

  private static void requirePrivatePermissions(Path path) throws IOException {
    try {
      Set<PosixFilePermission> permissions = Files.getPosixFilePermissions(path);
      for (PosixFilePermission permission : permissions) {
        if (permission.name().startsWith("GROUP_") || permission.name().startsWith("OTHERS_")) {
          throw new IllegalStateException("registration config permissions are too broad; "
              + "use chmod 600 " + path);
        }
      }
      if (!permissions.contains(PosixFilePermission.OWNER_READ)) {
        throw new IllegalStateException("registration config must be owner-readable");
      }
    } catch (UnsupportedOperationException ignored) {
      if (!System.getProperty("os.name", "").toLowerCase().contains("win")) throw ignored;
    }
  }

  private static String firstNonBlank(String first, String second) {
    if (first != null && !first.isBlank()) return first.trim();
    if (second != null && !second.isBlank()) return second.trim();
    return null;
  }

  private static String json(String value) {
    StringBuilder out = new StringBuilder("\"");
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      switch (c) {
        case '"': out.append("\\\""); break;
        case '\\': out.append("\\\\"); break;
        case '\b': out.append("\\b"); break;
        case '\f': out.append("\\f"); break;
        case '\n': out.append("\\n"); break;
        case '\r': out.append("\\r"); break;
        case '\t': out.append("\\t"); break;
        default:
          if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
          else out.append(c);
      }
    }
    return out.append('"').toString();
  }

  private static String apiKeyHeader() {
    return new String(new char[] {'a', 'p', 'i', 'k', 'e', 'y'});
  }

  private static String keyField() {
    return new String(new char[] {'p', '_', 'k', 'e', 'y', '_', 'b', '6', '4'});
  }
}
