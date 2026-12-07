package com.infa.util.certificate;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

/** Loads, updates and saves a JKS/PKCS12 truststore. */
final class TruststoreImporter {
    private TruststoreImporter() {
    }

    /** A certificate that is not yet in the truststore, with the alias to use. */
    static final class Candidate {
        final String alias;
        final X509Certificate cert;

        Candidate(String alias, X509Certificate cert) {
            this.alias = alias;
            this.cert = cert;
        }
    }

    /** Load a keystore; the type (JKS, PKCS12) is detected from the file. */
    static KeyStore load(Path file, char[] password) throws IOException, GeneralSecurityException {
        return KeyStore.getInstance(file.toFile(), password);
    }

    /**
     * Work out which certificates need adding. A certificate already present under
     * any alias is skipped; if its preferred alias is taken by a different
     * certificate, a fingerprint suffix keeps both.
     */
    static List<Candidate> plan(KeyStore ks, List<X509Certificate> certs) throws GeneralSecurityException {
        List<Candidate> result = new ArrayList<>();
        for (X509Certificate cert : certs) {
            if (ks.getCertificateAlias(cert) != null) {
                continue;
            }
            String alias = CertUtil.alias(cert);
            if (ks.containsAlias(alias) || containsAlias(result, alias)) {
                alias = alias + " (" + CertUtil.sha256(cert).substring(0, 8).replace(":", "") + ")";
            }
            result.add(new Candidate(alias, cert));
        }
        return result;
    }

    /** Add the candidates and write the store, keeping a .bak copy of the original. */
    static void apply(KeyStore ks, List<Candidate> candidates, Path file, char[] password)
            throws IOException, GeneralSecurityException {
        for (Candidate c : candidates) {
            ks.setCertificateEntry(c.alias, c.cert);
        }
        // serialise fully in memory first, so a failure cannot truncate the real file
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        ks.store(buffer, password);

        Path backup = file.resolveSibling(file.getFileName() + ".bak");
        Files.copy(file, backup, StandardCopyOption.REPLACE_EXISTING);
        Files.write(file, buffer.toByteArray());
    }

    private static boolean containsAlias(List<Candidate> list, String alias) {
        for (Candidate c : list) {
            if (c.alias.equalsIgnoreCase(alias)) {
                return true;
            }
        }
        return false;
    }
}
