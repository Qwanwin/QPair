package io.qpair.core;

import java.util.Base64;

/**
 * Resolves the AES key for a packed app.
 *
 * Order: QPAIR_KEY_B64 (offline/dev), else the native C++ Supabase client
 * (see NativeSupabase / qpair_native.cpp). The Supabase URL + anon key are
 * hidden inside the native library baked at build time from CI secrets;
 * Java never sees them and no runtime env var carries them. Only the
 * per-user license (QPAIR_LICENSE_KEY) is supplied at runtime.
 * The decryption key itself is never stored inside the packed jar.
 */
public final class SupabaseKeyClient {
    private SupabaseKeyClient() {}

    public static byte[] resolveKey(String appId) throws Exception {
        String direct = env("QPAIR_KEY_B64");
        if (direct != null) return decode(direct);
        String license = required("QPAIR_LICENSE_KEY");
        NativeSupabase.ensureLoaded();
        String result = NativeSupabase.fetchKeyB64(appId, license);
        if (result == null) throw new IllegalStateException("native Supabase call returned null");
        if (result.startsWith("OK:")) return decode(result.substring(3));
        if (result.startsWith("ERR:")) throw new IllegalStateException(result.substring(4));
        throw new IllegalStateException("unexpected native Supabase result");
    }

    private static byte[] decode(String b64) {
        return Base64.getDecoder().decode(b64.trim());
    }

    private static String env(String name) {
        String v = System.getenv(name);
        return (v == null || v.isBlank()) ? null : v.trim();
    }

    private static String required(String name) {
        String v = env(name);
        if (v == null) throw new IllegalStateException("missing env " + name);
        return v;
    }
}
