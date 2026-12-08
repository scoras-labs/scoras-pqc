import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

final class Channels {
    // must not fire: a hybrid group in the list, TLS 1.3 enabled, and a
    // list that is a variable
    static void open(SSLEngine engine, SSLSocket socket, String[] groups) {
        SSLParameters parameters = engine.getSSLParameters();
        parameters.setNamedGroups(new String[] {"X25519MLKEM768", "x25519"});
        parameters.setProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
        engine.setSSLParameters(parameters);
        socket.setEnabledProtocols(new String[] {"TLSv1.3"});
        parameters.setNamedGroups(groups);
    }
}
