using System.Diagnostics;

namespace Drover.Core.Client;

public sealed class SentinelClientOptions
{
    public int MaxRetries { get; set; } = 4;
    public TimeSpan BaseRetryDelay { get; set; } = TimeSpan.FromMilliseconds(500);
    public TimeSpan MaxRetryDelay { get; set; } = TimeSpan.FromSeconds(30);
    public TimeSpan LroPollInterval { get; set; } = TimeSpan.FromSeconds(2);
    public TimeSpan LroTimeout { get; set; } = TimeSpan.FromMinutes(15);
    public int ArmWriteRequestsPerMinute { get; set; } = 200;
    public int ThreatIntelRequestsPerMinute { get; set; } = 95;
    public TimeSpan HttpTimeout { get; set; } = TimeSpan.FromSeconds(120);
}

public sealed class SlidingWindowRateLimiter(int maxRequests, TimeSpan window) : IDisposable
{
    private readonly Queue<long> _timestamps = new();
    private readonly SemaphoreSlim _gate = new(1, 1);

    public bool IsEnabled => maxRequests > 0 && window > TimeSpan.Zero;

    public async Task WaitAsync(CancellationToken ct = default)
    {
        if (!IsEnabled) return;
        var windowTicks = (long)(window.TotalSeconds * Stopwatch.Frequency);
        while (true)
        {
            TimeSpan delay;
            await _gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var now = Stopwatch.GetTimestamp();
                while (_timestamps.Count > 0 && now - _timestamps.Peek() >= windowTicks) _timestamps.Dequeue();
                if (_timestamps.Count < maxRequests) { _timestamps.Enqueue(now); return; }
                delay = TimeSpan.FromSeconds(Math.Max(0.01, (double)(windowTicks - (now - _timestamps.Peek())) / Stopwatch.Frequency));
            }
            finally { _gate.Release(); }
            await Task.Delay(delay, ct).ConfigureAwait(false);
        }
    }

    public void Dispose() => _gate.Dispose();
}
