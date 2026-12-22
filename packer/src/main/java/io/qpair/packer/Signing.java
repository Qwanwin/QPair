package io.qpair.packer;

import com.android.apksig.ApkSigner;
import io.qpair.core.QpairData;
import java.io.*;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.*;
import java.security.cert.CertificateFactory; import java.security.cert.X509Certificate;
import java.time.*;
import java.time.format.DateTimeFormatter;
import java.util.*;

/** Bundled APK signing (apksig). No Android SDK or external tools. */
final class Signing {
    final PrivateKey privateKey;
    final List<X509Certificate> certificates;
    final String alias;
    final String certSha256;
    final boolean debug;

    private Signing(PrivateKey privateKey, List<X509Certificate> certificates, String alias, boolean debug) throws Exception {
        this.privateKey = privateKey;
        this.certificates = certificates;
        this.alias = alias;
        this.debug = debug;
        this.certSha256 = QpairData.sha256Hex(certificates.get(0).getEncoded());
    }

    static Signing resolve(AndroidPacker.Options opts, AndroidPacker.Result result)
            throws Exception {
        if (opts.noSign) {
            result.keystoreStatus = "not used (unsigned output)";
            return null;
        }
        if (opts.keystore != null) {
            String storePass = System.getenv("QPAIR_KS_PASS");
            if (!Files.exists(opts.keystore)) {
                result.keystoreStatus = "created";
                boolean generated = storePass == null || storePass.isBlank();
                if (generated) storePass = generatePassword();
                String alias = opts.keyAlias == null ? "qpair" : opts.keyAlias;
                createKeystore(opts.keystore, alias, storePass);
                if (generated) writePrivateProps(opts.keystore.toAbsolutePath().resolveSibling("keystore.properties"), storePass, alias, opts.keystore.getFileName().toString());
                System.out.println("[qpair] created signing keystore " + opts.keystore.toAbsolutePath() + " (alias " + alias + "). Back it up together with keystore.properties: replacing the keystore changes the app signature.");
            } else if (storePass == null || storePass.isBlank()) {
                result.keystoreStatus = "reused";
                storePass = readPropsPassword(opts.keystore.toAbsolutePath().resolveSibling("keystore.properties"));
                if (storePass == null) throw new IOException("set QPAIR_KS_PASS for --keystore or restore keystore.properties next to it");
            } else {
                result.keystoreStatus = "reused";
            }
            String keyPass = System.getenv("QPAIR_KEY_PASS");
            return load(opts.keystore, opts.keyAlias, storePass, keyPass == null ? storePass : keyPass, false);
        }
        Path ks = Paths.get("qpair.jks").toAbsolutePath();
        Path props = ks.resolveSibling("keystore.properties");
        String envPass = System.getenv("QPAIR_KS_PASS");
        String pass = envPass;
        if (!Files.exists(ks)) {
            result.keystoreStatus = "created";
            boolean generated = pass == null || pass.isBlank();
            if (generated) pass = generatePassword();
            String alias = opts.keyAlias == null ? "qpair" : opts.keyAlias;
            createKeystore(ks, alias, pass);
            if (generated) writePrivateProps(props, pass, alias, "qpair.jks");
            System.out.println("[qpair] created signing keystore " + ks + " (alias " + alias + "). Back up qpair.jks together with keystore.properties: replacing the keystore changes the app signature.");
        } else if (pass == null || pass.isBlank()) {
            result.keystoreStatus = "reused";
            pass = readPropsPassword(props);
            if (pass == null) throw new IOException("qpair.jks exists but its password was not found; set QPAIR_KS_PASS or restore keystore.properties next to qpair.jks");
        } else {
            result.keystoreStatus = "reused";
        }
        String keyPass = System.getenv("QPAIR_KEY_PASS");
        return load(ks, opts.keyAlias, pass, keyPass == null ? pass : keyPass, false);
    }

    private static Signing load(Path path, String alias, String storePass, String keyPass, boolean debug) throws Exception {
        Exception last = null;
        for (String type : List.of("PKCS12", "JKS")) {
            try (InputStream in = Files.newInputStream(path)) {
                KeyStore ks = KeyStore.getInstance(type);
                ks.load(in, storePass.toCharArray());
                String useAlias = alias;
                if (useAlias == null) {
                    Enumeration<String> aliases = ks.aliases();
                    while (aliases.hasMoreElements()) {
                        String candidate = aliases.nextElement();
                        if (ks.isKeyEntry(candidate)) { useAlias = candidate; break; }
                    }
                }
                if (useAlias == null) throw new IOException("no key entry in keystore " + path);
                Key key = ks.getKey(useAlias, keyPass.toCharArray());
                if (!(key instanceof PrivateKey)) throw new IOException("no private key for alias " + useAlias);
                java.security.cert.Certificate[] chain = ks.getCertificateChain(useAlias);
                if (chain == null || chain.length == 0) throw new IOException("no certificate chain for alias " + useAlias);
                List<X509Certificate> certs = new ArrayList<>();
                for (java.security.cert.Certificate cert : chain) certs.add((X509Certificate) cert);
                return new Signing((PrivateKey) key, certs, useAlias, debug);
            } catch (Exception e) {
                last = e;
            }
        }
        throw new IOException("cannot load keystore " + path + ": " + (last == null ? "unknown" : last.getMessage()));
    }

    void signApk(Path unsigned, Path out, int minSdk) throws Exception {
        ApkSigner.SignerConfig signer = new ApkSigner.SignerConfig.Builder(alias, privateKey, certificates).build();
        new ApkSigner.Builder(List.of(signer))
                .setInputApk(unsigned.toFile())
                .setOutputApk(out.toFile())
                .setMinSdkVersion(Math.min(21, Math.max(1, minSdk))) // cap so apksig emits v1+v2+v3
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setV4SigningEnabled(false)
                .setAlignmentPreserved(true)
                .setLibraryPageAlignmentBytes(4096)
                .setCreatedBy("QPair")
                .build()
                .sign();
    }

    private static void createKeystore(Path path, String alias, String pass) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048, new SecureRandom());
        KeyPair keyPair = generator.generateKeyPair();
        X509Certificate cert = selfSigned(keyPair);
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry(alias, keyPair.getPrivate(), pass.toCharArray(), new java.security.cert.Certificate[]{cert});
        if (path.getParent() != null) Files.createDirectories(path.getParent());
        try (OutputStream out = Files.newOutputStream(path)) {
            ks.store(out, pass.toCharArray());
        }
    }

    private static String generatePassword() {
        byte[] bytes = new byte[24];
        new SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static void writePrivateProps(Path props, String pass, String alias, String storeFile) throws Exception {
        String text = "# QPair signing credentials - private, never commit or share. Back up with the keystore.\n"
                + "storeFile=" + storeFile + "\nstorePassword=" + pass + "\nkeyAlias=" + alias + "\nkeyPassword=" + pass + "\n";
        try {
            Files.writeString(props, text, StandardOpenOption.CREATE_NEW);
        } catch (FileAlreadyExistsException e) {
            return;
        }
        try { Files.setPosixFilePermissions(props, PosixFilePermissions.fromString("rw-------")); } catch (Exception ignored) { }
    }

    private static String readPropsPassword(Path props) throws Exception {
        if (!Files.exists(props)) return null;
        Properties properties = new Properties();
        try (InputStream in = Files.newInputStream(props)) { properties.load(in); }
        String value = properties.getProperty("storePassword");
        return value == null || value.isBlank() ? null : value.trim();
    }

    private static X509Certificate selfSigned(KeyPair keyPair) throws Exception {
        byte[] algId = seq(oid(1, 2, 840, 113549, 1, 1, 11), tlv(0x05, new byte[0]));
        byte[] name = seq(rdn(2, 5, 4, 3, "QPair", false), rdn(2, 5, 4, 10, "QPair", false), rdn(2, 5, 4, 6, "US", true));
        Instant now = Instant.now();
        byte[] validity = seq(time(now.minus(Duration.ofDays(1))), time(now.plus(Duration.ofDays(10000))));
        BigInteger serial = new BigInteger(63, new SecureRandom()).add(BigInteger.ONE);
        byte[] extensions = tlv(0xa3, seq(
                extension(new int[]{2, 5, 29, 19}, true, seq()),
                extension(new int[]{2, 5, 29, 15}, true, tlv(0x03, new byte[]{5, (byte) 0xa0}))));
        byte[] tbs = seq(
                tlv(0xa0, integer(BigInteger.valueOf(2))),
                integer(serial),
                algId,
                name,
                validity,
                name,
                keyPair.getPublic().getEncoded(),
                extensions);
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(keyPair.getPrivate());
        signature.update(tbs);
        byte[] cert = seq(tbs, algId, bitString(signature.sign()));
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        return (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(cert));
    }

    private static byte[] extension(int[] oidParts, boolean critical, byte[] value) {
        return critical ? seq(oid(oidParts), tlv(0x01, new byte[]{(byte) 0xff}), tlv(0x04, value))
                : seq(oid(oidParts), tlv(0x04, value));
    }

    private static byte[] rdn(int a, int b, int c, int d, String value, boolean printable) {
        byte[] text = tlv(printable ? 0x13 : 0x0c, value.getBytes(StandardCharsets.UTF_8));
        return tlv(0x31, seq(oid(a, b, c, d), text));
    }

    private static byte[] time(Instant instant) {
        ZonedDateTime time = instant.atZone(ZoneOffset.UTC);
        if (time.getYear() < 2050) {
            String text = DateTimeFormatter.ofPattern("yyMMddHHmmss").withZone(ZoneOffset.UTC).format(instant) + "Z";
            return tlv(0x17, text.getBytes(StandardCharsets.US_ASCII));
        }
        String text = DateTimeFormatter.ofPattern("yyyyMMddHHmmss").withZone(ZoneOffset.UTC).format(instant) + "Z";
        return tlv(0x18, text.getBytes(StandardCharsets.US_ASCII));
    }

    private static byte[] integer(BigInteger value) { return tlv(0x02, value.toByteArray()); }
    private static byte[] bitString(byte[] data) {
        byte[] content = new byte[data.length + 1];
        System.arraycopy(data, 0, content, 1, data.length);
        return tlv(0x03, content);
    }
    private static byte[] seq(byte[]... parts) { return tlv(0x30, concat(parts)); }
    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) out.writeBytes(part);
        return out.toByteArray();
    }
    private static byte[] oid(int... parts) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(parts[0] * 40 + parts[1]);
        for (int i = 2; i < parts.length; i++) {
            int value = parts[i];
            int[] encoded = new int[5];
            int count = 0;
            encoded[count++] = value & 0x7f;
            value >>>= 7;
            while (value != 0) {
                encoded[count++] = 0x80 | (value & 0x7f);
                value >>>= 7;
            }
            for (int j = count - 1; j >= 0; j--) body.write(encoded[j]);
        }
        return tlv(0x06, body.toByteArray());
    }
    private static byte[] tlv(int tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        int length = content.length;
        if (length < 128) {
            out.write(length);
        } else if (length < 256) {
            out.write(0x81);
            out.write(length);
        } else {
            out.write(0x82);
            out.write(length >>> 8);
            out.write(length);
        }
        out.writeBytes(content);
        return out.toByteArray();
    }
}
