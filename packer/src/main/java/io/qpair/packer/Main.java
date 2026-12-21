package io.qpair.packer;

import io.qpair.core.Crypto;
import io.qpair.core.NativeSupabase;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;
import java.util.stream.Stream;

/**
 * QPair all-in-one jar packer.
 *
 * Usage: java -jar qpair.jar --in app.jar --out app-packed.jar
 *        --main com.example.Main [--app-id my-app] [--key-b64 BASE64]
 *        java -jar qpair.jar native-check
 *
 * The packed jar is ONE self-contained jar: the QPair runtime classes and
 * the native C++ Supabase lib (natives/<os>-<arch>/) are copied from this
 * qpair.jar into the packed jar. No qpair-runtime.jar beside it, no
 * Class-Path in the manifest. --runtime <jar> overrides the runtime source
 * (legacy/dev only).
 *
 * Every app entry is AES-256-GCM encrypted to qpair/data/N.enc and the entry
 * names live only in the encrypted qpair/index.enc. Without --key-b64 a
 * fresh key is generated and printed once as KEY_B64=...; store it in
 * Supabase (supabase/schema.sql). It is never written into the packed jar.
 */
public final class Main {
    private Main() {}

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && args[0].equals("native-check")) {
            System.out.println(NativeSupabase.check());
            return;
        }
        Map<String, String> opt = parse(args);
        String in = opt.get("in");
        String out = opt.get("out");
        String mainClass = opt.get("main");
        if (in == null || out == null || mainClass == null) {
            System.err.println("usage: java -jar qpair.jar --in app.jar --out app-packed.jar"
                + " --main com.example.Main [--app-id my-app] [--key-b64 BASE64]");
            System.err.println("       java -jar qpair.jar native-check");
            System.exit(2);
        }
        String appId = opt.getOrDefault("app-id", "default");
        byte[] key;
        boolean generated = false;
        if (opt.containsKey("key-b64")) {
            key = Base64.getDecoder().decode(opt.get("key-b64"));
        } else {
            key = Crypto.newKey();
            generated = true;
        }
        if (key.length != 32) throw new IllegalArgumentException("key must be 32 bytes (AES-256)");

        Manifest mf = new Manifest();
        Attributes a = mf.getMainAttributes();
        a.put(Attributes.Name.MANIFEST_VERSION, "1.0");
        a.put(Attributes.Name.MAIN_CLASS, "io.qpair.core.QPairLauncher");
        a.putValue("QPair-App-Id", appId);
        a.putValue("QPair-Main-Class", mainClass);
        a.putValue("QPair-All-In-One", "true");
        // Deliberately NO Class-Path: runtime + native lib are inside this jar.

        Properties cfg = new Properties();
        cfg.setProperty("appId", appId);
        cfg.setProperty("mainClass", mainClass);
        ByteArrayOutputStream cfgBytes = new ByteArrayOutputStream();
        cfg.store(cfgBytes, "QPair");

        List<String> index = new ArrayList<>();
        Set<String> written = new HashSet<>();
        int runtimeEntries;
        try (JarFile src = new JarFile(in);
             JarOutputStream jos = new JarOutputStream(Files.newOutputStream(Path.of(out)), mf)) {
            jos.putNextEntry(new JarEntry("META-INF/qpair.properties"));
            jos.write(cfgBytes.toByteArray());
            jos.closeEntry();
            written.add("META-INF/qpair.properties");
            runtimeEntries = embedRuntime(jos, written, opt.get("runtime"));
            int n = 0;
            Enumeration<JarEntry> en = src.entries();
            while (en.hasMoreElements()) {
                JarEntry e = en.nextElement();
                String name = e.getName();
                String upper = name.toUpperCase(Locale.ROOT);
                if (e.isDirectory()) continue;
                if (upper.equals("META-INF/MANIFEST.MF")) continue;
                if (upper.startsWith("META-INF/")
                        && (upper.endsWith(".SF") || upper.endsWith(".RSA")
                            || upper.endsWith(".DSA") || upper.endsWith(".EC"))) continue;
                if (written.contains(name) || name.startsWith("qpair/")
                        || name.startsWith("io/qpair/core/") || name.startsWith("natives/")) {
                    throw new IllegalArgumentException(
                        "app entry collides with QPair runtime: " + name);
                }
                byte[] plain;
                try (InputStream is = src.getInputStream(e)) { plain = is.readAllBytes(); }
                String encName = "qpair/data/" + n + ".enc";
                jos.putNextEntry(new JarEntry(encName));
                jos.write(Crypto.encrypt(key, plain));
                jos.closeEntry();
                written.add(encName);
                index.add(name + "\t" + n);
                n++;
            }
            jos.putNextEntry(new JarEntry("qpair/index.enc"));
            jos.write(Crypto.encrypt(key,
                String.join("\n", index).getBytes(StandardCharsets.UTF_8)));
            jos.closeEntry();
        }
        System.out.println("packed " + in + " -> " + out + " (" + index.size()
            + " entries encrypted, " + runtimeEntries
            + " runtime+native entries embedded, all-in-one)");
        if (generated) System.out.println("KEY_B64=" + Base64.getEncoder().encodeToString(key));
    }

    /**
     * Copies runtime classes + native lib into the packed jar, from
     * --runtime <jar> if given, else from this qpair.jar itself
     * (or from the classes directory when run unpackaged in dev).
     */
    private static int embedRuntime(JarOutputStream jos, Set<String> written,
                                    String runtimeJar) throws Exception {
        Path source = runtimeJar != null ? Path.of(runtimeJar) : selfLocation();
        int count = 0;
        boolean sawLauncher = false;
        boolean sawNative = false;
        if (Files.isDirectory(source)) {
            try (Stream<Path> walk = Files.walk(source)) {
                for (Path p : walk.filter(Files::isRegularFile).toList()) {
                    String name = source.relativize(p).toString().replace('\\', '/');
                    if (!isRuntimeEntry(name)) continue;
                    count += writeEntry(jos, written, name, Files.readAllBytes(p));
                    sawLauncher |= name.equals("io/qpair/core/QPairLauncher.class");
                    sawNative |= name.startsWith("natives/");
                }
            }
        } else {
            try (JarFile jar = new JarFile(source.toFile())) {
                Enumeration<JarEntry> en = jar.entries();
                while (en.hasMoreElements()) {
                    JarEntry e = en.nextElement();
                    String name = e.getName();
                    if (e.isDirectory() || !isRuntimeEntry(name)) continue;
                    byte[] bytes;
                    try (InputStream is = jar.getInputStream(e)) { bytes = is.readAllBytes(); }
                    count += writeEntry(jos, written, name, bytes);
                    sawLauncher |= name.equals("io/qpair/core/QPairLauncher.class");
                    sawNative |= name.startsWith("natives/");
                }
            }
        }
        if (!sawLauncher || !sawNative) {
            throw new IllegalStateException("runtime source " + source
                + " is missing " + (!sawLauncher ? "QPairLauncher" : "natives/<os>-<arch>/ lib")
                + "; build the all-in-one jar first (./build.sh)");
        }
        return count;
    }

    private static boolean isRuntimeEntry(String name) {
        return name.startsWith("io/qpair/core/") || name.startsWith("natives/");
    }

    private static int writeEntry(JarOutputStream jos, Set<String> written,
                                  String name, byte[] bytes) throws Exception {
        if (!written.add(name)) return 0;
        jos.putNextEntry(new JarEntry(name));
        jos.write(bytes);
        jos.closeEntry();
        return 1;
    }

    private static Path selfLocation() throws Exception {
        URL url = Main.class.getProtectionDomain().getCodeSource().getLocation();
        return Path.of(url.toURI());
    }

    private static Map<String, String> parse(String[] args) {
        Map<String, String> m = new HashMap<>();
        for (int i = 0; i + 1 < args.length; i++) {
            if (args[i].startsWith("--")) m.put(args[i].substring(2), args[++i]);
        }
        return m;
    }
}
