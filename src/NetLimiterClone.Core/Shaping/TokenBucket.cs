namespace NetLimiterClone.Core.Shaping;

/// <summary>
/// Token bucket for rate limiting. Thread-safe.
/// </summary>
public sealed class TokenBucket
{
    private readonly object _lock = new();
    private double _tokens;
    private DateTime _lastRefill;
    private readonly double _capacity;
    private readonly double _refillPerSecond;

    public TokenBucket(long bytesPerSecond, long burstBytes = 0)
    {
        _refillPerSecond = bytesPerSecond;
        _capacity = burstBytes > 0 ? burstBytes : bytesPerSecond * 1.5;
        _tokens = _capacity;
        _lastRefill = DateTime.UtcNow;
    }

    public bool TryConsume(long bytes)
    {
        lock (_lock)
        {
            Refill();
            if (_tokens >= bytes)
            {
                _tokens -= bytes;
                return true;
            }
            return false;
        }
    }

    public TimeSpan TimeUntil(long bytes)
    {
        lock (_lock)
        {
            Refill();
            if (_tokens >= bytes) return TimeSpan.Zero;
            double need = bytes - _tokens;
            double secs = need / _refillPerSecond;
            if (double.IsInfinity(secs) || double.IsNaN(secs)) return TimeSpan.FromSeconds(1);
            return TimeSpan.FromSeconds(secs);
        }
    }

    private void Refill()
    {
        var now = DateTime.UtcNow;
        double secs = (now - _lastRefill).TotalSeconds;
        if (secs <= 0) return;
        _tokens = Math.Min(_capacity, _tokens + secs * _refillPerSecond);
        _lastRefill = now;
    }

    public long BytesPerSecond => (long)_refillPerSecond;
}

/// <summary>
/// Mutable wrapper so RuleEngine can update limits without recreating buckets.
/// </summary>
public sealed class MutableTokenBucket
{
    private TokenBucket _inner;
    private long _rate;
    public MutableTokenBucket(long bps) { _rate = bps; _inner = new TokenBucket(bps); }
    public long Rate => _rate;
    public void SetRate(long bps)
    {
        if (_rate == bps) return;
        _rate = bps;
        _inner = new TokenBucket(bps <= 0 ? long.MaxValue : bps);
    }
    public bool TryConsume(long bytes) => _rate <= 0 ? true : _inner.TryConsume(bytes);
    public TimeSpan TimeUntil(long bytes) => _rate <= 0 ? TimeSpan.Zero : _inner.TimeUntil(bytes);
}
