package com.infa.util.certificate;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/**
 * Retrieves the certificate chain a TLS server presents, using only the JDK.
 *
 * <p>
 * The handshake deliberately uses a trust manager that accepts everything:
 * the whole point is to look at certificates that are NOT yet trusted. No
 * application data is ever sent over the connection, and the caller must show
 * the fingerprints to the user before anything is imported.
 */
final class CertificateFetcher {
    private static final int DEFAULT_HTTPS_PORT = 443;
    private static final int MAX_CHAIN_COMPLETION_STEPS = 5;

    /** Host and port to connect to. */
    static final class Target {
        final String host;
        final int port;

        Target(String host, int port) {
            this.host = host;
            this.port = port;
        }

        @Override
        public String toString() {
            return host + ":" + port;
        }
    }

    private final int timeoutMillis;

    CertificateFetcher(int timeoutMillis) {
        this.timeoutMillis = timeoutMillis;
    }

    /** Accepts {@code https://host[:port][/path]} or a bare {@code host[:port]}. */
    static Target parseTarget(String url) {
        String text = url.trim();
        if (!text.contains("://")) {
            text = "https://" + text;
        }
        URI uri;
        try {
            uri = new URI(text);
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("invalid url: " + url, e);
        }
        if (!"https".equalsIgnoreCase(uri.getScheme())) {
            throw new IllegalArgumentException("only https urls are supported: " + url);
        }
        if (uri.getHost() == null) {
            throw new IllegalArgumentException("no host found in url: " + url);
        }
        int port = uri.getPort() == -1 ? DEFAULT_HTTPS_PORT : uri.getPort();
        return new Target(uri.getHost(), port);
    }

    /** Connect and return the chain as sent by the server, leaf first. */
    List<X509Certificate> fetch(Target target) throws IOException, GeneralSecurityException {
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, new TrustManager[] { new AcceptAllTrustManager() }, null);

        try (SSLSocket socket = (SSLSocket) ctx.getSocketFactory().createSocket()) {
            socket.connect(new InetSocketAddress(target.host, target.port), timeoutMillis);
            socket.setSoTimeout(timeoutMillis);
            SSLParameters params = socket.getSSLParameters();
            if (!isIpLiteral(target.host)) {
                params.setServerNames(Collections.singletonList(new SNIHostName(target.host)));
            }
            socket.setSSLParameters(params);
            socket.startHandshake();

            List<X509Certificate> chain = new ArrayList<>();
            for (Certificate c : socket.getSession().getPeerCertificates()) {
                if (c instanceof X509Certificate) {
                    chain.add((X509Certificate) c);
                }
            }
            return chain;
        }
    }

    /**
     * Servers usually omit the root. Append issuers found in the JVM's default
     * trust store so the root ends up in the output as well.
     */
    static List<X509Certificate> completeChain(List<X509Certificate> chain, X509Certificate[] anchors) {
        List<X509Certificate> result = new ArrayList<>(chain);
        for (int step = 0; step < MAX_CHAIN_COMPLETION_STEPS && !result.isEmpty(); step++) {
            X509Certificate last = result.get(result.size() - 1);
            if (CertUtil.isSelfIssued(last)) {
                break;
            }
            X509Certificate issuer = findIssuer(last, anchors);
            if (issuer == null || result.contains(issuer)) {
                break;
            }
            result.add(issuer);
        }
        return result;
    }

    static X509Certificate[] defaultAnchors() throws GeneralSecurityException {
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init((KeyStore) null);
        for (TrustManager tm : tmf.getTrustManagers()) {
            if (tm instanceof X509TrustManager) {
                return ((X509TrustManager) tm).getAcceptedIssuers();
            }
        }
        return new X509Certificate[0];
    }

    private static X509Certificate findIssuer(X509Certificate cert, X509Certificate[] anchors) {
        for (X509Certificate anchor : anchors) {
            if (anchor.getSubjectX500Principal().equals(cert.getIssuerX500Principal())) {
                try {
                    cert.verify(anchor.getPublicKey());
                    return anchor;
                } catch (GeneralSecurityException e) {
                    // same name but not the signer (e.g. re-keyed CA): keep looking
                }
            }
        }
        return null;
    }

    private static boolean isIpLiteral(String host) {
        // cheap check that avoids a DNS lookup: IPv4 dotted quad or anything with ':'
        if (host.indexOf(':') >= 0) {
            return true;
        }
        if (!host.matches("[0-9.]+")) {
            return false;
        }
        try {
            return InetAddress.getByName(host).getHostAddress().equals(host);
        } catch (IOException e) {
            return false;
        }
    }

    /** Trusts everything. Only used to observe the chain; see class comment. */
    private static final class AcceptAllTrustManager implements X509TrustManager {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {
            // not used: we only act as a client
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) {
            // intentionally accept: the user verifies fingerprints before import
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }
}
