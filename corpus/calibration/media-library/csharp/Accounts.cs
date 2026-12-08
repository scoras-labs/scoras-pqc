using System;
using System.Security.Cryptography;
using System.Text;

namespace Example.Library
{
    public static class Accounts
    {
        public static string HashPassword(string password) =>
            Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(password)));

        public static string ResetToken(string email, DateTime now)
        {
            using var md5 = MD5.Create();
            return Convert.ToHexString(md5.ComputeHash(Encoding.UTF8.GetBytes(email + now.Ticks)));
        }
    }
}
