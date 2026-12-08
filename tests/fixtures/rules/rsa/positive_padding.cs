using System.Security.Cryptography;

public static class Wrapping
{
    // Wraps the content key for the recipient.
    public static byte[] Wrap(RSA recipient, byte[] contentKey)
    {
        return recipient.Encrypt(contentKey, RSAEncryptionPadding.OaepSHA256);
    }
}
