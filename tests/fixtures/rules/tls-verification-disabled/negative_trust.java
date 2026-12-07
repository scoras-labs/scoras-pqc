package com.example;

import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.X509TrustManager;

final class Pinned implements X509TrustManager {
    static final HostnameVerifier DEFAULT = HttpsURLConnection.getDefaultHostnameVerifier();

    private final X509TrustManager platform;

    Pinned(X509TrustManager platform) {
        this.platform = platform;
    }

    public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        platform.checkClientTrusted(chain, authType);
    }

    public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        platform.checkServerTrusted(chain, authType);
    }

    public X509Certificate[] getAcceptedIssuers() {
        return platform.getAcceptedIssuers();
    }
}
