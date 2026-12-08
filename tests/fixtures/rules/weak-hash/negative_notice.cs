using System;
using System.Security.Cryptography;

namespace Example.Uploads
{
    public static class Digests
    {
        [Obsolete("Use Sha256Hex: MD5 is kept for the old clients only")]
        public static string Hex(byte[] body) => Convert.ToHexString(SHA256.HashData(body));
    }
}
