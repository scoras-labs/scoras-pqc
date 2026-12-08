using System.Net.Http;
using System.Security.Authentication;

public static class Clients
{
    // The old depot still answers with TLS 1.0.
    public static HttpClient ForTheOldDepot()
    {
        var handler = new HttpClientHandler
        {
            SslProtocols = SslProtocols.Tls | SslProtocols.Tls11 | SslProtocols.Tls12,
        };
        return new HttpClient(handler);
    }
}
