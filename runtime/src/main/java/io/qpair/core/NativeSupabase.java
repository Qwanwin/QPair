package io.qpair.core;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Locale;

/**
 * JNI bridge to the native (C++) Supabase client.
 *
 * The Supabase URL + anon key never exist in Java, in the manifest or in
 * runtime env vars: they are XOR-encoded into the native library at build
 * time (from CI secrets) and decoded only inside C++ while the RPC runs.
 * The native library ships inside the single all-in-one jar under
 * natives/<os>-<arch>/ and is extracted to a temp dir on first use.
 */
public final class NativeSupabase {
    private static boolean loaded;

    private NativeSupabase() {}

    public static synchronized void ensureLoaded() {
        if (loaded) return;
        String override = System.getenv("QPAIR_NATIVE_LIB");
        try {
            if (override != null && !override.isBlank()) {
                System.load(Path.of(override).toAbsolutePath().toString());
            } else {
                String resource = "/natives/" + platform() + "/" + libName();
                try (InputStream in = NativeSupabase.class.getResourceAsStream(resource)) {
                    if (in == null) {
                        throw new IllegalStateException(
                            "native lib " + resource + " not inside this jar; "
                            + "rebuild QPair on " + platform() + " (./build.sh)");
                    }
                    Path dir = Files.createTempDirectory("qpair-native");
                    Path lib = dir.resolve(libName());
                    Files.copy(in, lib, StandardCopyOption.REPLACE_EXISTING);
                    lib.toFile().deleteOnExit();
                    dir.toFile().deleteOnExit();
                    System.load(lib.toAbsolutePath().toString());
                }
            }
            loaded = true;
        } catch (IllegalStateException e) {
            throw e;
        } catch (Throwable e) {
            throw new IllegalStateException(
                "failed to load QPair native lib for " + platform() + ": " + e, e);
        }
    }

    public static String platform() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        String osPart = os.contains("win") ? "windows"
            : (os.contains("mac") || os.contains("darwin")) ? "macos" : "linux";
        String archPart = switch (arch) {
            case "amd64", "x86_64", "x64" -> "x86_64";
            case "aarch64", "arm64" -> "aarch64";
            default -> arch;
        };
        return osPart + "-" + archPart;
    }

    private static String libName() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) return "qpair_native.dll";
        if (os.contains("mac") || os.contains("darwin")) return "libqpair_native.dylib";
        return "libqpair_native.so";
    }

    /** Human-readable status, never includes the Supabase URL or key. */
    public static String check() {
        ensureLoaded();
        return version() + " platform=" + platform() + " supabaseConfigured=" + isConfigured();
    }

    /** True when a Supabase URL + anon key were baked in at build time. */
    public static native boolean isConfigured();

    public static native String version();

    /**
     * Calls the Supabase RPC from native code.
     * Returns "OK:<key_b64>" on success or "ERR:<message>" on failure.
     */
    public static native String fetchKeyB64(String appId, String license);
}
