using System.Net.Http;
using System.Security.Authentication;

public static class Clients
{
    public static HttpClientHandler Partner()
    {
        var handler = new HttpClientHandler();
        handler.SslProtocols = SslProtocols.Tls12;
        return handler;
    }
}
