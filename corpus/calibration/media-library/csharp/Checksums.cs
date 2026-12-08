using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Example.Library
{
    public static class Checksums
    {
        public static string FileMd5(string path)
        {
            using var md5 = MD5.Create();
            using var stream = File.OpenRead(path);
            return Convert.ToHexString(md5.ComputeHash(stream));
        }

        public static string ETag(byte[] body) => "\"" + Convert.ToHexString(SHA1.HashData(body)) + "\"";

        public static Guid NameGuid(string name) => new Guid(MD5.HashData(Encoding.UTF8.GetBytes(name)));

        [Obsolete("Use Sha256Hex: MD5 is kept for the old clients only")]
        public static string Legacy(byte[] body) => Convert.ToHexString(MD5.HashData(body));
    }
}
