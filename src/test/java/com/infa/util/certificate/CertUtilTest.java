package com.infa.util.certificate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class CertUtilTest {
    @TempDir
    Path dir;

    @Test
    void aliasIsMostSpecificCommonName() throws Exception {
        X509Certificate c = TestCerts.certificate(
                TestCerts.generate(dir, "a.p12", "CN=*.example.com, OU=Unit, O=Org, C=US"));
        assertEquals("*.example.com", CertUtil.alias(c));
    }

    @Test
    void aliasFallsBackToDnWithoutCn() throws Exception {
        X509Certificate c = TestCerts.certificate(TestCerts.generate(dir, "b.p12", "O=Org Only, C=US"));
        assertEquals("O=Org Only,C=US", CertUtil.alias(c));
    }

    @Test
    void safeFileNameNeutralisesPathTricks() {
        assertEquals("_._.._evil", CertUtil.safeFileName("../../evil"));
        assertFalse(CertUtil.safeFileName("..\\..\\win\\x").contains("\\"));
        assertFalse(CertUtil.safeFileName("a/b").contains("/"));
        assertEquals("_.example.com", CertUtil.safeFileName("*.example.com"));
        assertEquals("cert", CertUtil.safeFileName(""));
        assertEquals(100, CertUtil.safeFileName("x".repeat(500)).length());
    }

    @Test
    void pemRoundTrips() throws Exception {
        X509Certificate c = TestCerts.certificate(TestCerts.generate(dir, "c.p12", "CN=pem"));
        String pem = CertUtil.toPem(c);
        assertTrue(pem.startsWith("-----BEGIN CERTIFICATE-----\n"));
        assertTrue(pem.endsWith("-----END CERTIFICATE-----\n"));
        X509Certificate back = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
        assertEquals(c, back);
    }

    @Test
    void fingerprintFormat() throws Exception {
        X509Certificate c = TestCerts.certificate(TestCerts.generate(dir, "d.p12", "CN=fp"));
        assertTrue(CertUtil.sha256(c).matches("([0-9A-F]{2}:){31}[0-9A-F]{2}"));
    }

    @Test
    void completeChainAppendsIssuerFromAnchors() throws Exception {
        X509Certificate selfSigned = TestCerts.certificate(TestCerts.generate(dir, "e.p12", "CN=root"));
        // self-issued cert needs nothing added
        assertEquals(1, CertificateFetcher.completeChain(java.util.List.of(selfSigned),
                new X509Certificate[] { selfSigned }).size());
    }
}
