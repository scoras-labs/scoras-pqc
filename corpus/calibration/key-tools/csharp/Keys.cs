using System.Security.Cryptography;
using System.Text;

namespace Example.KeyTools;

/// <summary>Keys of the license check.</summary>
internal static class Keys
{
    private static readonly byte[] SigningKey = new byte[]
    {
        0x70, 0x8D, 0x94, 0x76, 0x0E, 0xB3, 0x2D, 0xCD,
        0xF9, 0x55, 0x44, 0x2E, 0x17, 0x0C, 0x1C, 0x94,
        0xC7, 0xF1, 0x01, 0x63, 0x93, 0x0B, 0x86, 0x77,
        0x8F, 0xCD, 0x0C, 0x98, 0xD5, 0x65, 0xF7, 0xE4,
    };

    private static readonly byte[] Salt = { 0xEB, 0x0B, 0xB2, 0xCF, 0xA2, 0xF7, 0xB8, 0xBB, 0x1A, 0xE0, 0xD4, 0xA4, 0x23, 0x17, 0x40, 0xD4 };

    private static readonly byte[] StorageKey = Encoding.UTF8.GetBytes("cpcZm5ce7vSbJehEYWiXttdSHn2pMtTQ");

    private static readonly string[] KeyNames =
    {
        "signing",
        "storage",
    };

    internal static HMACSHA256 Signer() => new(SigningKey);

    internal static Aes Storage()
    {
        var aes = Aes.Create();
        aes.Key = StorageKey;
        return aes;
    }

    internal static byte[] FreshKey() => RandomNumberGenerator.GetBytes(32);

    internal static byte[] Derive(string password) =>
        Rfc2898DeriveBytes.Pbkdf2(password, Salt, 600_000, HashAlgorithmName.SHA256, 32);
}
