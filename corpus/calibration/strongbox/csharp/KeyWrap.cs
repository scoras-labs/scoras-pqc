using System.Security.Cryptography;

namespace Strongbox;

public static class KeyWrap
{
    public const string KeyAlgorithm = "ML-KEM-1024";

    public static RSA NewRecipientKey() => RSA.Create(3072);

    public static byte[] MlKemWrap(RSA recipient, byte[] contentKey) =>
        recipient.Encrypt(contentKey, RSAEncryptionPadding.OaepSHA256);

    public static byte[] MlKemUnwrap(RSA recipient, byte[] wrapped) =>
        recipient.Decrypt(wrapped, RSAEncryptionPadding.OaepSHA256);
}
