package com.infa.util.certificate;

import java.io.BufferedReader;
import java.io.Console;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Extract the certificate chain(s) of one or more https servers, save them as
 * PEM files and import them into a JKS/PKCS12 truststore. Uses the JDK only.
 */
public final class App {
    private static final int EXIT_OK = 0;
    private static final int EXIT_FAILED = 1;
    private static final int EXIT_USAGE = 2;

    private final PrintStream out;
    private final BufferedReader in;

    App(InputStream in, PrintStream out) {
        this.in = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
        this.out = out;
    }

    /**
     * Entry point.
     *
     * @param args command line, see {@link #usage(PrintStream)}
     */
    public static void main(String[] args) {
        System.exit(new App(System.in, System.out).run(args, System.getenv()));
    }

    int run(String[] args, Map<String, String> env) {
        out.println("web app certificate export & truststore import");
        Options opts;
        try {
            opts = Options.parse(args, env);
        } catch (IllegalArgumentException e) {
            out.println("error: " + e.getMessage());
            usage(out);
            return EXIT_USAGE;
        }

        try {
            return execute(opts);
        } catch (IOException | GeneralSecurityException e) {
            out.println("error: " + e.getMessage());
            return EXIT_FAILED;
        }
    }

    private int execute(Options opts) throws IOException, GeneralSecurityException {
        Path keystorePath = Paths.get(opts.keystore);
        if (!Files.isRegularFile(keystorePath)) {
            out.println("error: keystore not found: " + keystorePath);
            return EXIT_FAILED;
        }

        char[] password = opts.storepass != null ? opts.storepass.toCharArray()
                : promptPassword("Password for keystore: ");
        // fail early (wrong password, bad file) before touching the network
        out.println("loading keystore: " + keystorePath);
        KeyStore ks = TruststoreImporter.load(keystorePath, password);

        boolean allFetched = true;
        Map<String, X509Certificate> found = new LinkedHashMap<>();
        X509Certificate[] anchors = CertificateFetcher.defaultAnchors();
        CertificateFetcher fetcher = new CertificateFetcher(opts.timeoutSeconds * 1000);
        for (String url : opts.urls) {
            if (!fetchInto(url, fetcher, anchors, found)) {
                allFetched = false;
            }
        }

        // root first, so a chain is imported in the order of trust
        List<X509Certificate> certs = new ArrayList<>(found.values());
        Collections.reverse(certs);
        savePem(certs, Paths.get(opts.certsDir));

        List<TruststoreImporter.Candidate> toAdd = TruststoreImporter.plan(ks, certs);
        if (toAdd.isEmpty()) {
            out.println("no new certificates to add, keystore was not updated");
            return allFetched ? EXIT_OK : EXIT_FAILED;
        }
        describe(toAdd);
        if (!opts.assumeYes && !confirm(toAdd.size())) {
            out.println("aborted, keystore was not updated");
            return EXIT_FAILED;
        }
        TruststoreImporter.apply(ks, toAdd, keystorePath, password);
        out.println("updated keystore with " + toAdd.size() + " new entries (previous version saved as "
                + keystorePath.getFileName() + ".bak)");
        return allFetched ? EXIT_OK : EXIT_FAILED;
    }

    private boolean fetchInto(String url, CertificateFetcher fetcher, X509Certificate[] anchors,
            Map<String, X509Certificate> found) {
        out.println("extracting certificates from " + url);
        try {
            CertificateFetcher.Target target = CertificateFetcher.parseTarget(url);
            List<X509Certificate> chain = CertificateFetcher.completeChain(fetcher.fetch(target), anchors);
            for (X509Certificate c : chain) {
                found.putIfAbsent(CertUtil.sha256(c), c);
            }
            out.println("\t" + chain.size() + " certificates in chain for " + target);
            return true;
        } catch (IllegalArgumentException | IOException | GeneralSecurityException e) {
            out.println("\tERROR: " + url + ": " + e.getMessage());
            return false;
        }
    }

    private void savePem(List<X509Certificate> certs, Path dir) throws IOException {
        Files.createDirectories(dir);
        for (X509Certificate cert : certs) {
            // file name derives from an untrusted subject: sanitise, and keep it inside dir
            Path file = dir.resolve(CertUtil.safeFileName(CertUtil.alias(cert)) + ".pem").normalize();
            if (!file.startsWith(dir.normalize())) {
                throw new IOException("refusing to write outside certs dir: " + file);
            }
            Files.write(file, CertUtil.toPem(cert).getBytes(StandardCharsets.US_ASCII));
            out.println("\twrote " + file);
        }
    }

    private void describe(List<TruststoreImporter.Candidate> toAdd) {
        out.println(toAdd.size() + " new certificate(s) to import:");
        Date now = Date.from(Instant.now());
        for (TruststoreImporter.Candidate c : toAdd) {
            out.println("  alias:   " + c.alias);
            out.println("  subject: " + c.cert.getSubjectX500Principal().getName());
            out.println("  issuer:  " + c.cert.getIssuerX500Principal().getName());
            out.println("  expires: " + c.cert.getNotAfter() + (c.cert.getNotAfter().before(now) ? "  ** EXPIRED **" : ""));
            out.println("  SHA-256: " + CertUtil.sha256(c.cert));
            out.println();
        }
    }

    private boolean confirm(int count) throws IOException {
        out.print("Trust and import " + count + " certificate(s)? Check the fingerprints first. [y/N] ");
        out.flush();
        String answer = in.readLine();
        return answer != null && answer.trim().equalsIgnoreCase("y");
    }

    private char[] promptPassword(String prompt) throws IOException {
        Console console = System.console();
        if (console != null) {
            char[] typed = console.readPassword(prompt);
            return typed == null ? new char[0] : typed;
        }
        out.print(prompt);
        out.flush();
        String line = in.readLine();
        return line == null ? new char[0] : line.toCharArray();
    }

    static void usage(PrintStream out) {
        out.println("usage: java -jar certificate_importer.jar --url=https://<host>[:port] [--url=...]");
        out.println("           --keystore=<truststore file> [--storepass=<password>] [--yes]");
        out.println("           [--certs-dir=<dir for .pem files, default ./certs>] [--timeout=<seconds>]");
        out.println("  --url        server to read the certificate chain from (repeatable)");
        out.println("  --keystore   truststore to import into; $VAR / ${VAR} are expanded");
        out.println("  --storepass  truststore password; prompted for if omitted (use --storepass= for none)");
        out.println("  --yes, -y    import without asking for confirmation");
    }
}
