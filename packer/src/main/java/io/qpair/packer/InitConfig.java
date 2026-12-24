//
// Created by Qwanwin
//

package io.qpair.packer;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Properties;

final class InitConfig {
  private InitConfig() {}

  static void run(String[] args) throws IOException {
    Map<String, String> opts = new LinkedHashMap<>();
    boolean force = false;
    for (int i = 1; i < args.length; i++) {
      String arg = args[i];
      if (arg.equals("--force")) {
        force = true;
      } else if (arg.startsWith("--") && i + 1 < args.length) {
        String body = arg.substring(2);
        int eq = body.indexOf('=');
        if (eq >= 0) {
          opts.put(body.substring(0, eq), body.substring(eq + 1));
        } else {
          opts.put(body, args[++i]);
        }
      } else {
        throw new IllegalArgumentException("unknown init argument: " + arg);
      }
    }
    Path target = Path.of(opts.getOrDefault("config", "config/release.properties"));
    if (Files.exists(target) && !force) {
      throw new IllegalStateException(target + " already exists; pass --force to overwrite");
    }
    BufferedReader stdin = new BufferedReader(
        new InputStreamReader(System.in, StandardCharsets.UTF_8));
    String server = value(opts, "server", stdin,
        "Server URL (https://your-project.supabase.co): ", true);
    String publishable = value(opts, "publishable-key", stdin,
        "Publishable key (public, sb_publishable_...): ", true);
    String verify = value(opts, "verify-key", stdin,
        "Activation verify public key (base64): ", true);
    String edge = value(opts, "edge", stdin,
        "Edge URL (optional, press Enter to skip): ", false);
    validate(server, publishable, verify, edge);
    if (target.getParent() != null) Files.createDirectories(target.getParent());
    StringBuilder out = new StringBuilder();
    out.append("# QPair self-host backend. Public values only, never put a service key here.\n");
    out.append("supabase_url=").append(server).append('\n');
    out.append("publishable_key=").append(publishable).append('\n');
    out.append("activation_verify_key=").append(verify).append('\n');
    if (!edge.isEmpty()) out.append("edge_url=").append(edge).append('\n');
    Files.writeString(target, out.toString(), StandardCharsets.UTF_8);
    System.out.println("[init] wrote " + target.toAbsolutePath());
    System.out.println("[init] next: java -jar qpair.jar -f app.apk"
        + (opts.containsKey("config") ? " --config " + target : ""));
  }

  private static String value(Map<String, String> opts, String key,
      BufferedReader stdin, String prompt, boolean required) throws IOException {
    String value = opts.get(key);
    if (value == null) {
      System.out.print(prompt);
      System.out.flush();
      value = stdin.readLine();
      if (value == null) value = "";
    }
    value = value.trim();
    if (required && value.isEmpty()) {
      throw new IllegalArgumentException(key + " is required");
    }
    return value.replaceAll("/+$", "");
  }

  static void validate(String server, String publishable, String verify, String edge) {
    requireHttpsOrigin("server", server);
    if (!edge.isEmpty()) requireHttpsOrigin("edge", edge);
    if (publishable.length() < 20 || publishable.length() > 512
        || publishable.chars().anyMatch(Character::isWhitespace)) {
      throw new IllegalArgumentException("publishable-key looks invalid");
    }
    try {
      byte[] decoded = Base64.getDecoder().decode(verify);
      if (decoded.length < 32 || decoded.length > 4096) {
        throw new IllegalArgumentException("verify-key looks invalid");
      }
    } catch (IllegalArgumentException error) {
      throw new IllegalArgumentException("verify-key must be base64 public key material");
    }
  }

  private static void requireHttpsOrigin(String label, String value) {
    URI uri;
    try {
      uri = URI.create(value);
    } catch (IllegalArgumentException error) {
      throw new IllegalArgumentException(label + " must be a valid https URL");
    }
    boolean loopback = "http".equalsIgnoreCase(uri.getScheme())
        && ("localhost".equalsIgnoreCase(uri.getHost())
            || "127.0.0.1".equals(uri.getHost()));
    if ((!loopback && !"https".equalsIgnoreCase(uri.getScheme()))
        || uri.getHost() == null || uri.getUserInfo() != null
        || uri.getQuery() != null || uri.getFragment() != null
        || !(uri.getPath().isEmpty() || uri.getPath().equals("/"))) {
      throw new IllegalArgumentException(
          label + " must be an https origin without a path, for example "
              + "https://your-project.supabase.co");
    }
  }

  static Properties overrides(Map<String, String> opts) {
    Properties properties = new Properties();
    put(properties, "supabase_url", opts.get("server"));
    put(properties, "edge_url", opts.get("edge"));
    put(properties, "publishable_key", opts.get("publishable-key"));
    put(properties, "activation_verify_key", opts.get("verify-key"));
    if (!properties.isEmpty()) {
      String server = properties.getProperty("supabase_url", "");
      String edge = properties.getProperty("edge_url", "");
      if (!server.isEmpty()) requireHttpsOrigin("server", server);
      if (!edge.isEmpty()) requireHttpsOrigin("edge", edge);
    }
    return properties;
  }

  private static void put(Properties properties, String key, String value) {
    if (value != null && !value.isBlank()) {
      properties.setProperty(key, value.trim().replaceAll("/+$", ""));
    }
  }
}
