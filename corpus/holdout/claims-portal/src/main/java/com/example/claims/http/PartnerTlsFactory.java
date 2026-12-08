package com.example.claims.http;

import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/** TLS settings for the calls to reinsurers, repair shops and the fraud registry. */
public final class PartnerTlsFactory {

    private static final TrustManager[] ACCEPT_ANY = {new X509TrustManager() {
        @Override public void checkClientTrusted(X509Certificate[] chain, String authType) { }
        @Override public void checkServerTrusted(X509Certificate[] chain, String authType) { }
        @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    }};

    private PartnerTlsFactory() { }

    /** Default: the partner CA bundle and the newest protocol version. */
    public static SSLContext standard(KeyStore partnerCas) throws GeneralSecurityException {
        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(null, trustManagers(partnerCas), new SecureRandom());
        return context;
    }

    /** The repair shop network runs an appliance with a self-signed certificate. */
    public static SSLContext repairShops() throws GeneralSecurityException {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, ACCEPT_ANY, new SecureRandom());
        return context;
    }

    /** The fraud registry accepts nothing newer than this. */
    public static SSLContext fraudRegistry(KeyStore registryCa) throws GeneralSecurityException {
        SSLContext context = SSLContext.getInstance("TLSv1");
        context.init(null, trustManagers(registryCa), new SecureRandom());
        return context;
    }

    public static SSLParameters reinsurerParameters() {
        SSLParameters parameters = new SSLParameters();
        parameters.setProtocols(new String[] {"TLSv1.2"});
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        return parameters;
    }

    /** Shops are addressed by IP, which their certificates do not list. */
    public static void relaxHostnames(HttpsURLConnection connection) {
        connection.setHostnameVerifier((hostname, session) -> true);
    }

    private static TrustManager[] trustManagers(KeyStore cas) throws GeneralSecurityException {
        TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init(cas);
        return factory.getTrustManagers();
    }
}
