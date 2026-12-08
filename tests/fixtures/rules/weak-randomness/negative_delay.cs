using System;

namespace Example.Desk
{
    public static class Delays
    {
        public static TimeSpan RetryDelay(int attempt) =>
            TimeSpan.FromMilliseconds(100 * Math.Pow(2, attempt) + Random.Shared.Next(250));
    }
}
