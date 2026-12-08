using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace Example.Vault
{
    /// <summary>Seals the notes of a record before they are stored.</summary>
    public sealed class Sealer
    {
        private readonly byte[] _storeKey;

        public Sealer(byte[] storeKey)
        {
            _storeKey = (byte[])storeKey.Clone();
        }

        public static Sealer FromConfiguration(IReadOnlyDictionary<string, string> configuration)
        {
            return new Sealer(Convert.FromBase64String(configuration["Vault:StoreKey"]));
        }

        // The first version: the key and the nonce are in the class.
        public byte[] SealV1(byte[] note)
        {
            using var aes = new AesGcm(Convert.FromBase64String("18pPlOLr3tQwlsHbiq/bj1DJmIh7PPvwRMn6SKGHyvc="));
            var cipher = new byte[note.Length];
            var tag = new byte[16];
            aes.Encrypt(new byte[12], note, cipher, tag);
            return Join(cipher, tag);
        }

        // The second version: another key, still in the class.
        public byte[] SealV2(byte[] note)
        {
            using var aes = new AesGcm(Encoding.UTF8.GetBytes("9RS2WXMSRLkZHmk3bRZKNJ4nKci4mvn7"));
            var fresh = RandomNumberGenerator.GetBytes(12);
            var cipher = new byte[note.Length];
            var tag = new byte[16];
            aes.Encrypt(fresh, note, cipher, tag);
            return Join(fresh, Join(cipher, tag));
        }

        // The current version: the key is given, the nonce is drawn for each note.
        public byte[] Seal(byte[] note)
        {
            using var aes = new AesGcm(_storeKey);
            var nonce = new byte[12];
            RandomNumberGenerator.Fill(nonce);
            var cipher = new byte[note.Length];
            var tag = new byte[16];
            aes.Encrypt(nonce, note, cipher, tag);
            return Join(nonce, Join(cipher, tag));
        }

        public static string SignV1(byte[] body)
        {
            using var mac = new HMACSHA256(Encoding.ASCII.GetBytes("v63fuEvErZFD35LSLfLw8Bes"));
            return Convert.ToHexString(mac.ComputeHash(body));
        }

        public static string Sign(byte[] key, byte[] body)
        {
            using var mac = new HMACSHA256(key);
            return Convert.ToHexString(mac.ComputeHash(body));
        }

        public static byte[] DeriveV1(string passphrase)
        {
            using var kdf = new Rfc2898DeriveBytes(passphrase, Encoding.ASCII.GetBytes("vault-salt"), 100000, HashAlgorithmName.SHA256);
            return kdf.GetBytes(32);
        }

        public static byte[] Derive(string passphrase, byte[] salt)
        {
            using var kdf = new Rfc2898DeriveBytes(passphrase, salt, 600000, HashAlgorithmName.SHA256);
            return kdf.GetBytes(32);
        }

        private static byte[] Join(byte[] head, byte[] tail)
        {
            var result = new byte[head.Length + tail.Length];
            Buffer.BlockCopy(head, 0, result, 0, head.Length);
            Buffer.BlockCopy(tail, 0, result, head.Length, tail.Length);
            return result;
        }
    }
}
