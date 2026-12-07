package com.infa.util.certificate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Runs the whole tool against a local https server with a self-signed, hostile-looking certificate. */
class AppIntegrationTest {
    private static final String HOSTILE_CN = "../../evil";

    @TempDir
    Path dir;
    private HttpsServer server;
    private Path certsDir;
    private Path truststore;
    private String url;

    @BeforeEach
    void startServer() throws Exception {
        Path serverKs = TestCerts.generate(dir, "server.p12", "CN=" + HOSTILE_CN + ", O=Test");
        KeyStore ks = TestCerts.load(serverKs);
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, TestCerts.PASSWORD.toCharArray());
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), null, null);
        server = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(ctx));
        server.start();
        url = "https://localhost:" + server.getAddress().getPort() + "/";

        certsDir = dir.resolve("certs");
        truststore = TestCerts.emptyJks(dir, "infa_truststore.jks", "secret");
    }

    @AfterEach
    void stopServer() {
        server.stop(0);
    }

    private int run(String input, ByteArrayOutputStream captured, String... extra) {
        String[] base = { "--url=" + url, "--keystore=" + truststore, "--certs-dir=" + certsDir };
        String[] args = Stream.concat(Stream.of(base), Stream.of(extra)).toArray(String[]::new);
        App app = new App(new ByteArrayInputStream(input.getBytes()), new PrintStream(captured, true));
        return app.run(args, Map.of());
    }

    @Test
    void importsThenIsIdempotentAndKeepsBackup() throws Exception {
        ByteArrayOutputStream log = new ByteArrayOutputStream();
        assertEquals(0, run("", log, "--storepass=secret", "--yes"), log.toString());
        assertTrue(log.toString().contains("SHA-256:"), log.toString());

        KeyStore ks = KeyStore.getInstance(truststore.toFile(), "secret".toCharArray());
        assertEquals(1, ks.size());
        assertTrue(ks.containsAlias(HOSTILE_CN));
        assertTrue(Files.exists(truststore.resolveSibling("infa_truststore.jks.bak")));

        // second run: nothing new
        log.reset();
        assertEquals(0, run("", log, "--storepass=secret", "--yes"));
        assertTrue(log.toString().contains("no new certificates"), log.toString());
        assertEquals(1, KeyStore.getInstance(truststore.toFile(), "secret".toCharArray()).size());
    }

    @Test
    void pemFileStaysInsideCertsDir() throws Exception {
        ByteArrayOutputStream log = new ByteArrayOutputStream();
        run("", log, "--storepass=secret", "--yes");
        try (Stream<Path> files = Files.list(certsDir)) {
            assertEquals(1, files.count());
        }
        try (Stream<Path> files = Files.list(dir)) {
            assertFalse(files.map(p -> p.getFileName().toString()).collect(Collectors.toList()).contains("evil.pem"));
        }
    }

    @Test
    void decliningConfirmationLeavesTruststoreUntouched() throws Exception {
        ByteArrayOutputStream log = new ByteArrayOutputStream();
        assertEquals(1, run("n\n", log, "--storepass=secret"), log.toString());
        assertEquals(0, KeyStore.getInstance(truststore.toFile(), "secret".toCharArray()).size());
        assertFalse(Files.exists(truststore.resolveSibling("infa_truststore.jks.bak")));
    }

    @Test
    void confirmingWithYImports() throws Exception {
        ByteArrayOutputStream log = new ByteArrayOutputStream();
        assertEquals(0, run("y\n", log, "--storepass=secret"), log.toString());
        assertEquals(1, KeyStore.getInstance(truststore.toFile(), "secret".toCharArray()).size());
    }

    @Test
    void wrongPasswordFailsBeforeAnyNetworkAccess() {
        ByteArrayOutputStream log = new ByteArrayOutputStream();
        assertEquals(1, run("", log, "--storepass=wrong", "--yes"));
        assertFalse(log.toString().contains("extracting"), log.toString());
    }

    @Test
    void unreachableServerReportsFailure() {
        ByteArrayOutputStream log = new ByteArrayOutputStream();
        server.stop(0);
        assertEquals(1, run("", log, "--storepass=secret", "--yes", "--timeout=2"));
        assertTrue(log.toString().contains("ERROR"), log.toString());
    }
}
