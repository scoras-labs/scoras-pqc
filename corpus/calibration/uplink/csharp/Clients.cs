using System;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Authentication;

namespace Example.Uplink
{
    public static class Clients
    {
        public static HttpClient Legacy()
        {
            var handler = new HttpClientHandler
            {
                SslProtocols = SslProtocols.Tls | SslProtocols.Tls11 | SslProtocols.Tls12,
            };
            return new HttpClient(handler);
        }

        public static HttpClient Current()
        {
            var handler = new HttpClientHandler
            {
                SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            };
            return new HttpClient(handler);
        }

        public static void LegacyEverywhere()
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Ssl3 | SecurityProtocolType.Tls;
        }

        public static void CurrentEverywhere()
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | SecurityProtocolType.Tls13;
        }

        public static HttpClient Unverified()
        {
            var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator,
            };
            return new HttpClient(handler);
        }

        public static HttpClient UnverifiedByHand()
        {
            var handler = new HttpClientHandler();
            handler.ServerCertificateCustomValidationCallback = (message, certificate, chain, errors) => true;
            return new HttpClient(handler);
        }

        public static void UnverifiedEverywhere()
        {
            ServicePointManager.ServerCertificateValidationCallback = delegate { return true; };
        }

        public static HttpClient Pinned(string thumbprint)
        {
            var handler = new HttpClientHandler();
            handler.ServerCertificateCustomValidationCallback = (message, certificate, chain, errors) =>
                errors == SslPolicyErrors.None && certificate.Thumbprint == thumbprint;
            return new HttpClient(handler);
        }

        // TLS 1.0 and TLS 1.1 were accepted until the last release.
        public static void Require(SslProtocols negotiated)
        {
            if (negotiated == SslProtocols.Tls || negotiated == SslProtocols.Tls11)
            {
                throw new AuthenticationException("TLS 1.0 and TLS 1.1 are refused");
            }
        }
    }
}
