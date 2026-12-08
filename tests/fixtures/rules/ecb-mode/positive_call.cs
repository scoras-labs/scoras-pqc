using System.Security.Cryptography;

namespace Example.Desk
{
    public static class Records
    {
        public static byte[] Seal(byte[] key, byte[] note)
        {
            using var aes = Aes.Create();
            aes.Key = key;
            return aes.EncryptEcb(note, PaddingMode.PKCS7);
        }
    }
}
