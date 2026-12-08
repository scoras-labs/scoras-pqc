using System.Security.Cryptography;

public static class Receipts
{
    public static byte[] Sign(byte[] body)
    {
        using var key = DSA.Create(2048);
        return key.SignData(body, HashAlgorithmName.SHA256);
    }

    public static byte[] SignWith(RSA key, byte[] body)
    {
        return key.SignData(body, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
    }
}
