package org.example.uplink;

import java.security.cert.X509Certificate;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

final class Clients {
    static SSLContext legacy() throws Exception {
        return SSLContext.getInstance("TLSv1");
    }

    static SSLContext current() throws Exception {
        return SSLContext.getInstance("TLSv1.3");
    }

    static SSLContext negotiated() throws Exception {
        return SSLContext.getInstance("TLS");
    }

    static void legacyOn(SSLSocket socket) {
        socket.setEnabledProtocols(new String[] {"TLSv1", "TLSv1.1", "TLSv1.2"});
    }

    static void currentOn(SSLSocket socket) {
        socket.setEnabledProtocols(new String[] {"TLSv1.2", "TLSv1.3"});
    }

    static SSLParameters oldest() {
        SSLParameters parameters = new SSLParameters();
        parameters.setProtocols(new String[] {"SSLv3"});
        return parameters;
    }

    static void legacyForTheProcess() {
        System.setProperty("jdk.tls.client.protocols", "TLSv1,TLSv1.1");
    }

    static final TrustManager[] TRUST_ALL = new TrustManager[] {
        new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] chain, String authType) {}
            public void checkServerTrusted(X509Certificate[] chain, String authType) {}
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        }
    };

    static void anyHost() {
        HttpsURLConnection.setDefaultHostnameVerifier((hostname, session) -> true);
    }

    static HostnameVerifier same(String expected) {
        return (hostname, session) -> hostname.equals(expected);
    }

    static void require(String protocol) {
        if (protocol.equals("TLSv1") || protocol.equals("TLSv1.1")) {
            throw new IllegalStateException("legacy protocol " + protocol);
        }
    }
}
