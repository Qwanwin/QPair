package io.qpair.core;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Entry point named by the packed jar manifest Main-Class.
 * The packed jar is one all-in-one jar: this runtime, the native C++
 * Supabase lib and the encrypted app entries are all inside it.
 * No separate qpair-runtime.jar, no Class-Path.
 */
public final class QPairLauncher {
    private QPairLauncher() {}

    public static void main(String[] args) throws Exception {
        Path packed = locatePackedJar();
        Properties cfg = new Properties();
        Map<String, byte[]> encrypted = new HashMap<>();
        byte[] indexEnc = null;
        try (JarFile jar = new JarFile(packed.toFile())) {
            JarEntry props = jar.getJarEntry("META-INF/qpair.properties");
            if (props == null) throw new IOException("missing META-INF/qpair.properties in " + packed);
            try (InputStream in = jar.getInputStream(props)) { cfg.load(in); }
            Enumeration<JarEntry> en = jar.entries();
            while (en.hasMoreElements()) {
                JarEntry e = en.nextElement();
                String name = e.getName();
                if (name.equals("qpair/index.enc")) {
                    try (InputStream in = jar.getInputStream(e)) { indexEnc = in.readAllBytes(); }
                } else if (name.startsWith("qpair/data/") && name.endsWith(".enc")) {
                    try (InputStream in = jar.getInputStream(e)) { encrypted.put(name, in.readAllBytes()); }
                }
            }
        }
        if (indexEnc == null) throw new IOException("missing qpair/index.enc in " + packed);
        String appId = cfg.getProperty("appId", "default");
        String mainClass = cfg.getProperty("mainClass");
        if (mainClass == null || mainClass.isBlank()) {
            throw new IOException("missing mainClass in META-INF/qpair.properties");
        }
        byte[] key = SupabaseKeyClient.resolveKey(appId);
        String indexText = new String(Crypto.decrypt(key, indexEnc), StandardCharsets.UTF_8);
        Map<String, byte[]> plain = new HashMap<>();
        for (String line : indexText.split("\\n")) {
            if (line.isBlank()) continue;
            String[] parts = line.split("\\t", 2);
            if (parts.length != 2) throw new IOException("bad qpair index line");
            // Index stores the data number; tolerate a full entry name too.
            String encName = parts[1].startsWith("qpair/")
                ? parts[1] : "qpair/data/" + parts[1] + ".enc";
            byte[] enc = encrypted.get(encName);
            if (enc == null) throw new IOException("missing encrypted entry " + encName);
            plain.put(parts[0], Crypto.decrypt(key, enc));
        }
        ClassLoader parent = QPairLauncher.class.getClassLoader();
        QPairClassLoader loader = new QPairClassLoader(plain, parent);
        Thread.currentThread().setContextClassLoader(loader);
        Class<?> main = Class.forName(mainClass, true, loader);
        Method m = main.getMethod("main", String[].class);
        try {
            m.invoke(null, (Object) args);
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof Error err) throw err;
            if (cause instanceof Exception ex) throw ex;
            throw e;
        }
    }

    /**
     * Packed jar = this jar itself (all-in-one). Fallbacks keep the old
     * layouts working: QPAIR_PACKED_JAR, a packed jar on the classpath,
     * or a packed jar beside the runtime jar.
     */
    static Path locatePackedJar() throws Exception {
        String explicit = System.getenv("QPAIR_PACKED_JAR");
        if (explicit != null && !explicit.isBlank()) return Path.of(explicit.trim());
        Path self = Path.of(QPairLauncher.class.getProtectionDomain()
            .getCodeSource().getLocation().toURI());
        if (Files.isRegularFile(self) && isPacked(self)) return self;
        String cp = System.getProperty("java.class.path", "");
        for (String part : cp.split(File.pathSeparator)) {
            if (part.isBlank()) continue;
            Path p = Path.of(part);
            if (Files.isRegularFile(p) && isPacked(p)) return p;
        }
        Path dir = Files.isDirectory(self) ? self : self.getParent();
        if (dir != null && Files.isDirectory(dir)) {
            try (DirectoryStream<Path> stream = Files.newDirectoryStream(dir, "*.jar")) {
                for (Path p : stream) {
                    if (!p.equals(self) && isPacked(p)) return p;
                }
            }
        }
        throw new IOException("cannot locate packed jar (set QPAIR_PACKED_JAR)");
    }

    private static boolean isPacked(Path jar) {
        try (JarFile jf = new JarFile(jar.toFile())) {
            return jf.getJarEntry("qpair/index.enc") != null
                && jf.getJarEntry("META-INF/qpair.properties") != null;
        } catch (IOException e) {
            return false;
        }
    }
}
