using System.Security.Cryptography;

namespace Example.Vault
{
    /// <summary>Reads and writes the notes of the first store, which are in CBC.</summary>
    public static class LegacySealer
    {
        // The first version: an IV of zeros.
        public static byte[] SealV1(byte[] key, byte[] note)
        {
            using var aes = Aes.Create();
            aes.Mode = CipherMode.CBC;
            aes.Key = key;
            aes.IV = new byte[16];
            using var encryptor = aes.CreateEncryptor();
            return encryptor.TransformFinalBlock(note, 0, note.Length);
        }

        // The last version of the format: the IV is drawn for each note.
        public static (byte[] Iv, byte[] Body) Seal(byte[] key, byte[] note)
        {
            using var aes = Aes.Create();
            aes.Key = key;
            aes.GenerateIV();
            using var encryptor = aes.CreateEncryptor();
            return (aes.IV, encryptor.TransformFinalBlock(note, 0, note.Length));
        }
    }
}
