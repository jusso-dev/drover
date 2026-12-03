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

/// <summary>
/// Thread-safe sliding-window rate limiter enforcing a maximum number of requests per window.
/// </summary>
public sealed class SlidingWindowRateLimiter : IDisposable
{
    private readonly int _maxRequests;
    private readonly TimeSpan _window;
    private readonly Queue<long> _timestamps = new();
    private readonly SemaphoreSlim _gate = new(1, 1);

    public SlidingWindowRateLimiter(int maxRequests, TimeSpan window)
    {
        _maxRequests = maxRequests;
        _window = window;
    }

    public bool IsEnabled => _maxRequests > 0 && _window > TimeSpan.Zero;

    public async Task WaitAsync(CancellationToken ct = default)
    {
        if (!IsEnabled) return;

        while (true)
        {
            TimeSpan delay;
            await _gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var now = Stopwatch.GetTimestamp();
                var windowTicks = (long)(_window.TotalSeconds * Stopwatch.Frequency);

                while (_timestamps.Count > 0 && now - _timestamps.Peek() >= windowTicks)
                {
                    _timestamps.Dequeue();
                }

                if (_timestamps.Count < _maxRequests)
                {
                    _timestamps.Enqueue(now);
                    return;
                }

                var oldest = _timestamps.Peek();
                var remainingTicks = windowTicks - (now - oldest);
                var remainingSeconds = Math.Max(0.01, (double)remainingTicks / Stopwatch.Frequency);
                delay = TimeSpan.FromSeconds(remainingSeconds);
            }
            finally
            {
                _gate.Release();
            }

            await Task.Delay(delay, ct).ConfigureAwait(false);
        }
    }

    public void Dispose() => _gate.Dispose();
}
