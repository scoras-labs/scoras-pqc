using System;
using System.Security.Cryptography;

namespace Example.Courier
{
    public static class Envelope
    {
        public static RSA NewTransportKey() => RSA.Create(3072);

        public static byte[] WrapKey(RSA recipient, byte[] contentKey) =>
            recipient.Encrypt(contentKey, RSAEncryptionPadding.OaepSHA256);

        public static byte[] SignReceipt(RSA signer, byte[] receipt) =>
            signer.SignData(receipt, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

        public static ECDsa NewSigningKey() => ECDsa.Create(ECCurve.NamedCurves.nistP256);

        public static byte[] Sign(ECDsa key, byte[] receipt) => key.SignData(receipt, HashAlgorithmName.SHA256);

        public static byte[] Agree(ECDiffieHellmanPublicKey peer)
        {
            using var mine = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
            return mine.DeriveKeyFromHash(peer, HashAlgorithmName.SHA256);
        }

        public static RSACryptoServiceProvider LegacyKey() => new RSACryptoServiceProvider(2048);

        public static DSA LegacySigner() => DSA.Create(2048);

        public static MLKem NewPostQuantumKey() => MLKem.GenerateKey(MLKemAlgorithm.MLKem768);

        public static byte[] Mac(byte[] key, byte[] note) => HMACSHA256.HashData(key, note);

        public static void Require(string algorithm)
        {
            if (algorithm == "RSA")
            {
                throw new NotSupportedException("RSA keys are no longer accepted");
            }
        }
    }
}
