package org.example.transport;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

/** TLS settings of the connections to the partners. */
public final class Channels {
    private Channels() {}

    /** The partner gateway is limited to TLS 1.2. */
    static void limit(SSLSocket socket) {
        socket.setEnabledProtocols(new String[] {"TLSv1.2"});
    }

    static void open(SSLSocket socket) {
        socket.setEnabledProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
    }

    static void pin(SSLEngine engine) {
        SSLParameters parameters = engine.getSSLParameters();
        parameters.setProtocols(new String[] {"TLSv1.2"});
        parameters.setNamedGroups(new String[] {"secp256r1", "secp384r1"});
        engine.setSSLParameters(parameters);
    }

    static void hybrid(SSLEngine engine) {
        SSLParameters parameters = engine.getSSLParameters();
        parameters.setProtocols(new String[] {"TLSv1.3"});
        parameters.setNamedGroups(new String[] {"X25519MLKEM768", "x25519"});
        engine.setSSLParameters(parameters);
    }
}
