//
// Created by Qwanwin
//

package io.qpair.packer;

import io.qpair.core.QpairData;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.Base64;
import java.util.Properties;
import java.util.Set;

final class RegistrationClient {
  private static final String FUNCTION_PATH = "/functions/v1/register-build";
  private static final Path CONFIG_PATH = Path.of(
      System.getProperty("user.home"), ".config", "qpair", "registration.properties");

  static final class Config {
    final URI endpoint;
    final URI fallbackEndpoint;
    final String publishableKey;
    final String verifyKey;
    final String token;
    final boolean manualRegistration;
    final String origin;
    final String edge;
    final boolean hostedBackend;

    Config(URI endpoint, URI fallbackEndpoint, String publishableKey,
           String verifyKey, String token, boolean manualRegistration,
           String origin, String edge, boolean hostedBackend) {
      this.endpoint = endpoint;
      this.fallbackEndpoint = fallbackEndpoint;
      this.publishableKey = publishableKey;
      this.verifyKey = verifyKey;
      this.token = token;
      this.manualRegistration = manualRegistration;
      this.origin = origin == null ? "" : origin.replaceAll("/+$", "");
      this.edge = edge == null ? "" : edge.replaceAll("/+$", "");
      this.hostedBackend = hostedBackend;
    }
  }

  private RegistrationClient() {}

  private static void mergeNonBlank(Properties target, Properties source) { for (String key : source.stringPropertyNames()) { String value = source.getProperty(key); if (value != null && !value.isBlank()) target.setProperty(key, value.trim()); } } private static void loadEmbedded(Properties target) { for (String resource : new String[]{"/io/qpair/packer/release.properties", "/config/release.properties", "/release.properties"}) { try (InputStream in = RegistrationClient.class.getResourceAsStream(resource)) { if (in != null) { Properties p = new Properties(); p.load(in); mergeNonBlank(target, p); } } catch (IOException ignored) {} ClassLoader loader = RegistrationClient.class.getClassLoader(); if (loader != null) { try (InputStream in = loader.getResourceAsStream(resource.substring(1))) { if (in != null) { Properties p = new Properties(); p.load(in); mergeNonBlank(target, p); } } catch (IOException ignored) {} } } } private static boolean loadExternalOptional(Properties target) { boolean loaded = false; java.util.List<Path> candidates = new java.util.ArrayList<>(); try { Path location = Path.of(RegistrationClient.class.getProtectionDomain().getCodeSource().getLocation().toURI()); Path dir = Files.isDirectory(location) ? location : location.getParent(); if (dir != null) { candidates.add(dir.resolve("config").resolve("release.properties")); candidates.add(dir.resolve("release.properties")); } } catch (Exception ignored) {} candidates.add(Path.of("config", "release.properties")); candidates.add(Path.of("release.properties")); for (Path candidate : candidates) { if (Files.isRegularFile(candidate)) { try (InputStream in = Files.newInputStream(candidate)) { Properties p = new Properties(); p.load(in); mergeNonBlank(target, p); loaded = true; } catch (IOException ignored) {} } } return loaded; } static Config load() throws Exception { return load(null, null); }

  static Config load(Path explicitConfig, Properties cliOverrides) throws Exception {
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

    Properties defaults = new Properties(); loadEmbedded(defaults);
    boolean embeddedBackend = defaults.getProperty("supabase_url") != null
        || defaults.getProperty("edge_url") != null;
    boolean externalConfig = loadExternalOptional(defaults);
    if (explicitConfig != null) {
      if (!Files.isRegularFile(explicitConfig)) {
        throw new IllegalStateException("config file not found: " + explicitConfig
            + " (create one with: java -jar qpair.jar init --config " + explicitConfig + ")");
      }
      try (InputStream in = Files.newInputStream(explicitConfig)) {
        Properties explicit = new Properties();
        explicit.load(in);
        mergeNonBlank(defaults, explicit);
      }
      externalConfig = true;
    }
    if (cliOverrides != null && !cliOverrides.isEmpty()) {
      mergeNonBlank(defaults, cliOverrides);
      externalConfig = true;
    }
    String explicitEndpoint = firstNonBlank(System.getenv("QPAIR_PACKER_ENDPOINT"),
        file.getProperty("endpoint"));
    String edgeEndpoint = defaults.getProperty("edge_url");
    String originEndpoint = defaults.getProperty("supabase_url");
    String stateOrigin = System.getenv("QPAIR_STATE_ORIGIN");
    if (stateOrigin != null && !stateOrigin.isBlank()) {
      originEndpoint = stateOrigin.trim();
      String stateEdge = System.getenv("QPAIR_STATE_EDGE");
      edgeEndpoint = stateEdge == null ? "" : stateEdge.trim();
    }


    String endpoint = firstNonBlank(explicitEndpoint,
        firstNonBlank(edgeEndpoint, originEndpoint));
    String publishableKey = firstNonBlank(System.getenv("QPAIR_PACKER_PUBLISHABLE_KEY"),
        firstNonBlank(System.getenv("QPAIR_SUPABASE_PUBLISHABLE_KEY"),
            firstNonBlank(System.getenv("QPAIR_SUPABASE_ANON_KEY"),
                firstNonBlank(file.getProperty("publishable_key"),
                    defaults.getProperty("publishable_key")))));
    String verifyKey = firstNonBlank(System.getenv("QPAIR_ACTIVATION_VERIFY_KEY"),
        firstNonBlank(file.getProperty("activation_verify_key"),
            defaults.getProperty("activation_verify_key")));
    String token = firstNonBlank(System.getenv("QPAIR_PACKER_TOKEN"),
        file.getProperty("token"));
    boolean manualRegistration = token != null;
    if (endpoint == null || endpoint.contains("YOUR_PROJECT_REF")) {
      throw new IllegalStateException("QPair self-host configuration required: put your own "
          + "backend values in config/release.properties next to qpair.jar "
          + "(supabase_url, publishable_key, activation_verify_key, optional edge_url)");
    }
    if (!manualRegistration
        && (publishableKey == null || publishableKey.contains("YOUR_SUPABASE_"))) {
      throw new IllegalStateException("QPair operator configuration required: set the public "
          + "Supabase publishable key in config/release.properties");
    }
    if (!manualRegistration && (verifyKey == null || verifyKey.contains("YOUR_BASE64_"))) {
      throw new IllegalStateException("QPair operator configuration required: set the activation "
          + "receipt verification public key in config/release.properties");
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
        || uri.getQuery() != null) {
      throw new IllegalStateException("registration endpoint must be a Supabase HTTPS URL "
          + "(HTTP is allowed only on loopback for tests)");
    }
    String manualRpcPath = "/rest/v1/rpc/qpair_register_pack";
    if (!uri.getPath().isEmpty() && !"/".equals(uri.getPath())
        && !uri.getPath().endsWith(FUNCTION_PATH)
        && !(manualRegistration && uri.getPath().endsWith(manualRpcPath))) {
      throw new IllegalStateException("registration endpoint must target "
          + (manualRegistration ? "the pack registration RPC or " : "") + FUNCTION_PATH);
    }
    if (manualRegistration && (uri.getPath().isEmpty() || "/".equals(uri.getPath()))) {
      uri = URI.create(endpoint.replaceAll("/+$", "") + manualRpcPath);
    } else if (!manualRegistration && !uri.getPath().endsWith(FUNCTION_PATH)) {
      uri = URI.create(endpoint.replaceAll("/+$", "") + FUNCTION_PATH);
    }
    URI fallbackUri = null;
    if (!manualRegistration && explicitEndpoint == null
        && edgeEndpoint != null && !edgeEndpoint.isBlank()
        && originEndpoint != null && !originEndpoint.isBlank()
        && !edgeEndpoint.equals(originEndpoint)) {
      fallbackUri = URI.create(originEndpoint.replaceAll("/+$", "") + FUNCTION_PATH);
    }
    boolean hostedBackend = embeddedBackend && !externalConfig
        && explicitEndpoint == null && !manualRegistration;
    return new Config(uri, fallbackUri, publishableKey, verifyKey, token,
        manualRegistration, originEndpoint, edgeEndpoint, hostedBackend);
  }

  static void register(Config config, AndroidPacker.Result result, String legacyLicense)
      throws Exception {
    if (config.manualRegistration) {
      registerManual(config, result, legacyLicense);
      return;
    }
    long timestamp = System.currentTimeMillis() / 1000;
    String nonce = Base64.getUrlEncoder().withoutPadding()
        .encodeToString(QpairData.randomBytes(24));
    long proof = proofOfWork(result, timestamp, nonce);
    String body = "{"
        + "\"buildId\":" + json(result.buildId) + ","
        + "\"appId\":" + json(result.appId) + ","
        + "\"packageName\":" + json(result.packageName) + ","
        + "\"certSha256\":" + json(result.certSha256) + ","
        + "\"buildHash\":" + json(result.buildHash) + ","
        + "\"serverShareB64\":" + json(result.serverShareB64) + ","
        + "\"programB64\":" + (result.programB64 == null ? "null" : json(result.programB64)) + ","
        + "\"programHash\":" + (result.programHash == null ? "null" : json(result.programHash)) + ","
        + "\"timestamp\":" + timestamp + ","
        + "\"nonce\":" + json(nonce) + ","
        + "\"proof\":" + proof + "}";
    HttpClient client = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(10))
        .followRedirects(HttpClient.Redirect.NEVER)
        .build();
    IOException networkError = null;
    HttpResponse<String> transientFailure = null;
    java.util.List<URI> endpoints = new java.util.ArrayList<>();
    endpoints.add(config.endpoint);
    if (config.fallbackEndpoint != null) endpoints.add(config.fallbackEndpoint);
    for (int pass = 0; pass < 2; pass++) {
      for (int attempt = 0; attempt < endpoints.size(); attempt++) {
        HttpRequest request = HttpRequest.newBuilder(endpoints.get(attempt))
            .timeout(Duration.ofSeconds(attempt == 0 && endpoints.size() > 1 ? 8 : 20))
            .header("Content-Type", "application/json")
            .header("Authorization", "Bearer " + config.publishableKey)
            .header(apiKeyHeader(), config.publishableKey)
            .header("Idempotency-Key", result.buildId)
            .POST(HttpRequest.BodyPublishers.ofString(body))
            .build();
        try {
          HttpResponse<String> response = client.send(request,
              HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
          int status = response.statusCode();
          if (status >= 200 && status < 300) {
            verifyReceipt(config, result, timestamp, nonce, response.body(), localHttp(config));
            return;
          }
          boolean edgeReject = status == 400 || status == 404
              || status == 405 || status == 413;
          boolean lastEndpoint = attempt == endpoints.size() - 1;
          if (!edgeReject && status < 500) {
            throw new IllegalStateException(registrationFailure(response));
          }
          if (!lastEndpoint) continue;
          transientFailure = response;
          networkError = null;
          break;
        } catch (IOException failure) {
          networkError = failure;
          transientFailure = null;
          if (attempt == endpoints.size() - 1) break;
        } catch (InterruptedException interrupted) {
          Thread.currentThread().interrupt();
          throw new IllegalStateException("server registration interrupted; output was not published");
        }
      }
    }
    if (transientFailure != null) {
      throw new IllegalStateException(registrationFailure(transientFailure));
    }
    throw new IllegalStateException("server registration unavailable; output was not published",
        networkError);
  }

  private static void registerManual(Config config, AndroidPacker.Result result, String license)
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
        HttpResponse<String> response = client.send(request,
            HttpResponse.BodyHandlers.ofString());
        int status = response.statusCode();
        if (status >= 200 && status < 300) return;
        if (status < 500 || attempt == 1) {
          throw new IllegalStateException(registrationFailure(response));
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

    private static String registrationFailure(HttpResponse<String> response) {
        String code = safeErrorCode(response.body());
        return "server registration failed (HTTP "
                + response.statusCode()
                + (code.isEmpty() ? "" : ", code=" + code) + "); output was not published";
    }


    private static String safeErrorCode(String body) {
        if (body == null) return "";
        String q = String.valueOf((char) 34);
        int key = body.indexOf(q + "code" + q);
        if (key < 0) return "";
        int colon = body.indexOf(58, key + 6);
        if (colon < 0) return "";
        int start = body.indexOf(34, colon);
        if (start < 0) return "";
        int end = body.indexOf(34, start + 1);
        int len = end - start - 1;
        if (end < 0 || len < 1 || len > 64) return "";
        String code = body.substring(start + 1, end);
        for (int i = 0; i < code.length(); i++) {
            char c = code.charAt(i);
            boolean ok = (c >= 97 && c <= 122)
                    || (c >= 65 && c <= 90)
                    || (c >= 48 && c <= 57)
                    || c == 95 || c == 45;
            if (!ok) return "";
        }
        return code;
    }

  private static long proofOfWork(AndroidPacker.Result result, long timestamp, String nonce)
      throws Exception {
    MessageDigest sha = MessageDigest.getInstance("SHA-256");
    for (long counter = 0; counter < 100_000_000L; counter++) {
      byte[] digest = sha.digest(("qpair-register-v1|" + result.buildId + "|"
          + result.packageName + "|" + result.certSha256 + "|" + result.buildHash + "|"
          + timestamp + "|" + nonce + "|" + counter).getBytes(StandardCharsets.UTF_8));

            if (digest[0] == 0 && digest[1] == 0 && (digest[2] & 0xf0) == 0) return counter;
    }
    throw new IllegalStateException("registration proof-of-work could not be completed");
  }

  private static void verifyReceipt(Config config, AndroidPacker.Result result,
                                    long timestamp, String nonce, String body,
                                    boolean allowUnsignedLocal) throws Exception {
    String signature = jsonString(body, "signature");
    if (signature == null && allowUnsignedLocal
        && "1".equals(System.getenv("QPAIR_ALLOW_INSECURE_LOCAL"))) return;
    if (signature == null) {
      throw new IllegalStateException("server registration receipt missing");
    }
    byte[] keyBytes = Base64.getDecoder().decode(config.verifyKey);
    var key = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(keyBytes));
    Signature verifier = Signature.getInstance("SHA256withRSA");
    verifier.initVerify(key);
    verifier.update(receipt(result, timestamp, nonce).getBytes(StandardCharsets.UTF_8));
    if (!verifier.verify(Base64.getDecoder().decode(signature))) {
      throw new IllegalStateException("server registration receipt invalid");
    }
  }

  private static String receipt(AndroidPacker.Result result, long timestamp, String nonce) {
    return "qpair-register-v1\n" + result.buildId + "\n" + result.packageName + "\n"
        + result.certSha256 + "\n" + result.buildHash + "\n" + timestamp + "\n" + nonce;
  }

  private static boolean localHttp(Config config) {
    return "http".equalsIgnoreCase(config.endpoint.getScheme())
        && ("localhost".equalsIgnoreCase(config.endpoint.getHost())
            || "127.0.0.1".equals(config.endpoint.getHost())
            || "::1".equals(config.endpoint.getHost()));
  }

  private static String jsonString(String json, String field) {
    java.util.regex.Matcher matcher = java.util.regex.Pattern.compile(
        "\"" + java.util.regex.Pattern.quote(field) + "\"\\s*:\\s*\"([^\"]*)\"")
        .matcher(json);
    return matcher.find() ? matcher.group(1) : null;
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
