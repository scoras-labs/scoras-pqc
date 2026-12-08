using System.Security.Authentication;

public static class Policy
{
    // A version that is compared sets nothing: this refuses the old ones.
    public static void Require(SslProtocols negotiated)
    {
        if (negotiated == SslProtocols.Tls || negotiated == SslProtocols.Tls11)
        {
            throw new AuthenticationException("the protocol of the peer is too old");
        }
    }
}
