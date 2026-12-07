package com.infa.util.certificate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.Test;

class OptionsTest {
    private static final Map<String, String> ENV = Map.of("INFA_HOME", "C:\\Informatica\\10.5");

    @Test
    void parsesEqualsAndSpaceForms() {
        Options o = Options.parse(new String[] { "--url=https://a", "--url", "https://b", "--keystore", "ks.jks",
                "--storepass=p=1", "--yes" }, ENV);
        assertEquals(2, o.urls.size());
        assertEquals("ks.jks", o.keystore);
        assertEquals("p=1", o.storepass);
        assertTrue(o.assumeYes);
    }

    @Test
    void passwordOmittedIsNullButEmptyIsAllowed() {
        assertNull(Options.parse(new String[] { "--url=https://a", "--keystore=k" }, ENV).storepass);
        assertEquals("", Options.parse(new String[] { "--url=https://a", "--keystore=k", "--storepass=" }, ENV).storepass);
    }

    @Test
    void expandsEnvVarsIncludingBackslashes() {
        Options o = Options.parse(new String[] { "--url=https://a", "--keystore=$INFA_HOME/t.jks" }, ENV);
        assertEquals("C:\\Informatica\\10.5/t.jks", o.keystore);
        o = Options.parse(new String[] { "--url=https://a", "--keystore=${INFA_HOME}/t.jks" }, ENV);
        assertEquals("C:\\Informatica\\10.5/t.jks", o.keystore);
    }

    @Test
    void rejectsBadInput() {
        assertThrows(IllegalArgumentException.class, () -> Options.parse(new String[] { "--bogus" }, ENV));
        assertThrows(IllegalArgumentException.class, () -> Options.parse(new String[] { "--keystore=k" }, ENV));
        assertThrows(IllegalArgumentException.class, () -> Options.parse(new String[] { "--url=https://a" }, ENV));
        assertThrows(IllegalArgumentException.class,
                () -> Options.parse(new String[] { "--url=https://a", "--keystore=$NOPE/x" }, ENV));
        assertThrows(IllegalArgumentException.class, () -> Options.parse(new String[] { "--url" }, ENV));
    }

    @Test
    void parsesTargets() {
        CertificateFetcher.Target t = CertificateFetcher.parseTarget("https://host.example.com/path?x=1");
        assertEquals("host.example.com", t.host);
        assertEquals(443, t.port);
        assertEquals(8443, CertificateFetcher.parseTarget("https://h:8443/").port);
        assertEquals("bare.example.com", CertificateFetcher.parseTarget("bare.example.com").host);
        assertThrows(IllegalArgumentException.class, () -> CertificateFetcher.parseTarget("http://h"));
    }
}
