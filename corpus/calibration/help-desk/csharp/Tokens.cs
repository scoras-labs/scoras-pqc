using System;
using System.Security.Cryptography;

namespace Example.Desk
{
    public static class Tokens
    {
        private const string Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

        public static string SessionToken()
        {
            var random = new Random();
            var chars = new char[32];
            for (var i = 0; i < chars.Length; i++)
            {
                chars[i] = Alphabet[random.Next(Alphabet.Length)];
            }
            return new string(chars);
        }

        public static string ResetCode() => Random.Shared.Next(100000, 1000000).ToString();

        public static string NewSessionToken() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(24));

        public static int NewResetCode() => RandomNumberGenerator.GetInt32(100000, 1000000);

        public static TimeSpan RetryDelay(int attempt) =>
            TimeSpan.FromMilliseconds(100 * Math.Pow(2, attempt) + Random.Shared.Next(250));
    }
}
