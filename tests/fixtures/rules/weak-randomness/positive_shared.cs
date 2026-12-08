using System;

namespace Example.Desk
{
    public static class Codes
    {
        public static string ResetCode() => Random.Shared.Next(100000, 1000000).ToString();
    }
}
