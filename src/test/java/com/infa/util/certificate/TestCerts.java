package com.infa.util.certificate;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.X509Certificate;

/** Creates throw-away self-signed certificates with the JDK's keytool. */
final class TestCerts {
    static final String PASSWORD = "changeit";

    private TestCerts() {
    }

    /** Generates a PKCS12 keystore holding one self-signed key pair with the given subject. */
    static Path generate(Path dir, String fileName, String dn) throws IOException, InterruptedException {
        Path file = dir.resolve(fileName);
        String keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        Process p = new ProcessBuilder(keytool, "-genkeypair", "-alias", "k", "-keyalg", "RSA", "-keysize", "2048",
                "-dname", dn, "-validity", "2", "-storetype", "PKCS12", "-keystore", file.toString(),
                "-storepass", PASSWORD, "-keypass", PASSWORD, "-ext", "SAN=dns:localhost,ip:127.0.0.1")
                        .redirectErrorStream(true).start();
        byte[] output = p.getInputStream().readAllBytes();
        if (p.waitFor() != 0) {
            throw new IOException("keytool failed: " + new String(output));
        }
        return file;
    }

    static KeyStore load(Path file) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(file)) {
            ks.load(in, PASSWORD.toCharArray());
        }
        return ks;
    }

    static X509Certificate certificate(Path keystore) throws Exception {
        return (X509Certificate) load(keystore).getCertificate("k");
    }

    /** Creates an empty JKS truststore. */
    static Path emptyJks(Path dir, String name, String password) throws Exception {
        Path file = dir.resolve(name);
        KeyStore ks = KeyStore.getInstance("JKS");
        ks.load(null, null);
        try (java.io.OutputStream out = Files.newOutputStream(file)) {
            ks.store(out, password.toCharArray());
        }
        return file;
    }
}
