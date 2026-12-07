package com.infa.util.certificate;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.security.auth.x500.X500Principal;

/** Small helpers for naming, fingerprinting and PEM-encoding certificates. */
final class CertUtil {
    private static final int MAX_FILE_NAME = 100;

    private CertUtil() {
    }

    /**
     * Alias for a certificate: the most specific CN of its subject, or the full
     * subject DN when there is no CN.
     */
    static String alias(X509Certificate cert) {
        String dn = cert.getSubjectX500Principal().getName(X500Principal.RFC2253);
        try {
            // LdapName index 0 is the right-most RDN, so walk backwards for the leaf-most CN
            LdapName name = new LdapName(dn);
            for (int i = name.size() - 1; i >= 0; i--) {
                Rdn rdn = name.getRdn(i);
                if ("CN".equalsIgnoreCase(rdn.getType()) && !rdn.getValue().toString().isEmpty()) {
                    return rdn.getValue().toString();
                }
            }
        } catch (InvalidNameException e) {
            // fall through to the full DN
        }
        return dn;
    }

    /**
     * Turn an arbitrary (untrusted) string into a safe file name: no path
     * separators, no leading dots, bounded length.
     */
    static String safeFileName(String name) {
        String safe = name.replaceAll("[^A-Za-z0-9._-]", "_");
        if (safe.startsWith(".")) {
            safe = "_" + safe.substring(1);
        }
        if (safe.length() > MAX_FILE_NAME) {
            safe = safe.substring(0, MAX_FILE_NAME);
        }
        return safe.isEmpty() ? "cert" : safe;
    }

    /** SHA-256 fingerprint as colon separated upper case hex. */
    static String sha256(X509Certificate cert) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < digest.length; i++) {
                if (i > 0) {
                    sb.append(':');
                }
                sb.append(String.format("%02X", digest[i]));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException | CertificateEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    /** PEM encode a certificate (64 column lines, LF line endings). */
    static String toPem(X509Certificate cert) {
        try {
            Base64.Encoder enc = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII));
            return "-----BEGIN CERTIFICATE-----\n" + enc.encodeToString(cert.getEncoded())
                    + "\n-----END CERTIFICATE-----\n";
        } catch (CertificateEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    static boolean isSelfIssued(X509Certificate cert) {
        return cert.getSubjectX500Principal().equals(cert.getIssuerX500Principal());
    }
}
