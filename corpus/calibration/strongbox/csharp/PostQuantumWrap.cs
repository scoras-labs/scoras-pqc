using System.Security.Cryptography;

namespace Strongbox;

public static class PostQuantumWrap
{
    public static MLKem NewRecipientKey() => MLKem.GenerateKey(MLKemAlgorithm.MLKem768);

    public static byte[] Seal(MLKem recipient, byte[] nonce, byte[] data, byte[] tag, out byte[] ciphertext)
    {
        recipient.Encapsulate(out ciphertext, out byte[] sharedSecret);
        using var aes = new AesGcm(sharedSecret, 16);
        var sealedData = new byte[data.Length];
        aes.Encrypt(nonce, data, sealedData, tag);
        return sealedData;
    }
}
