import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;

final class Channels {
    static void pin(SSLEngine engine) {
        SSLParameters parameters = engine.getSSLParameters();
        parameters.setNamedGroups(new String[] {"secp256r1", "secp384r1"});
        engine.setSSLParameters(parameters);
    }
}
