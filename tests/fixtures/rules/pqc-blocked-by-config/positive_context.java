import javax.net.ssl.SSLContext;

final class Clients {
    // A context of one version: the clients made from it have no TLS 1.3.
    static SSLContext context() throws Exception {
        return SSLContext.getInstance("TLSv1.2");
    }
}
