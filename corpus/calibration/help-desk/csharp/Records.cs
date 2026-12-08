using System.Security.Cryptography;

namespace Example.Desk
{
    public static class Records
    {
        public static byte[] SealV1(byte[] key, byte[] note)
        {
            using var aes = Aes.Create();
            aes.Key = key;
            aes.Mode = CipherMode.ECB;
            using var encryptor = aes.CreateEncryptor();
            return encryptor.TransformFinalBlock(note, 0, note.Length);
        }

        public static byte[] SealV2(byte[] key, byte[] note)
        {
            using var aes = Aes.Create();
            aes.Key = key;
            return aes.EncryptEcb(note, PaddingMode.PKCS7);
        }

        public static void Seal(byte[] key, byte[] nonce, byte[] note, byte[] sealedNote, byte[] tag)
        {
            using var aes = new AesGcm(key, 16);
            aes.Encrypt(nonce, note, sealedNote, tag);
        }
    }
}
