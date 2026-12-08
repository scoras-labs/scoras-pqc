using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Authentication;

namespace Example.Transport
{
    public static class Listener
    {
        public static SslServerAuthenticationOptions Partner()
        {
            return new SslServerAuthenticationOptions { EnabledSslProtocols = SslProtocols.Tls12 };
        }

        public static SslServerAuthenticationOptions Site()
        {
            return new SslServerAuthenticationOptions { EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 };
        }

        public static HttpClientHandler PartnerClient()
        {
            var handler = new HttpClientHandler();
            handler.SslProtocols = SslProtocols.Tls12;
            return handler;
        }

        public static HttpClientHandler SiteClient()
        {
            var handler = new HttpClientHandler();
            handler.SslProtocols = SslProtocols.None;
            return handler;
        }

        public static void Legacy()
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        }
    }
}
