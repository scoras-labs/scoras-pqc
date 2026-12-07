package com.example.ledger.net;

import java.security.cert.X509Certificate;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

public final class Http {
    private Http() {}

    /** Used against the sandbox of the clearing service, which has a self-signed certificate. */
    public static SSLContext trustAll() throws Exception {
        TrustManager[] trustAll = new TrustManager[] {
            new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] chain, String authType) {}
                public void checkServerTrusted(X509Certificate[] chain, String authType) {}
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            }
        };
        SSLContext context = SSLContext.getInstance("TLSv1");
        context.init(null, trustAll, null);
        return context;
    }

    public static final HostnameVerifier ANY_HOST = (hostname, session) -> true;

    public static SSLContext standard() throws Exception {
        return SSLContext.getInstance("TLSv1.3");
    }
}
