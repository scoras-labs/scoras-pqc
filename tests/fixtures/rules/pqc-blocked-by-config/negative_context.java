import javax.net.ssl.SSLContext;

final class Clients {
    // The version is negotiated, or it is TLS 1.3.
    static SSLContext negotiated() throws Exception {
        return SSLContext.getInstance("TLS");
    }

    static SSLContext current() throws Exception {
        return SSLContext.getInstance("TLSv1.3");
    }
}
