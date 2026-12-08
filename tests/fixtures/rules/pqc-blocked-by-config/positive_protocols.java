import javax.net.ssl.SSLSocket;

final class Sockets {
    static void limit(SSLSocket socket) {
        socket.setEnabledProtocols(new String[] {"TLSv1.2"});
    }
}
