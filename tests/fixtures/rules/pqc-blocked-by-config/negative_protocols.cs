using System.Net.Http;
using System.Net.Security;
using System.Security.Authentication;

public static class Clients
{
    // must not fire: TLS 1.3 enabled, and the choice left to the system
    public static SslServerAuthenticationOptions Site()
    {
        return new SslServerAuthenticationOptions { EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 };
    }

    public static HttpClientHandler Default()
    {
        var handler = new HttpClientHandler();
        handler.SslProtocols = SslProtocols.None;
        return handler;
    }
}
