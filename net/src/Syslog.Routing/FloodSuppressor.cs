namespace Syslog.Routing;

/// <summary>
/// Per-rule sliding-window limiter for flush protection. Keeps the ring of recent fire times;
/// <see cref="TryAcquire"/> returns true (and records a fire) while fewer than <c>limit</c> fires
/// happened in the trailing <c>window</c>, and false once the rule is flooding. Thread-safe.
/// </summary>
public sealed class FloodSuppressor
{
    private readonly Dictionary<string, Queue<long>> _fires = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();

    /// <summary>True if the rule may fire now; records the fire when allowed.</summary>
    public bool TryAcquire(string ruleId, int limit, TimeSpan window)
    {
        var now = Environment.TickCount64;
        var cutoff = now - (long)window.TotalMilliseconds;
        lock (_gate)
        {
            if (!_fires.TryGetValue(ruleId, out var q))
            {
                q = new Queue<long>();
                _fires[ruleId] = q;
            }
            while (q.Count > 0 && q.Peek() < cutoff)
            {
                q.Dequeue();
            }
            if (q.Count >= limit)
            {
                return false;
            }
            q.Enqueue(now);
            return true;
        }
    }

    /// <summary>Forgets all state (called when the catalog reloads).</summary>
    public void Reset()
    {
        lock (_gate)
        {
            _fires.Clear();
        }
    }
}
