using System.Diagnostics;
using NetLimiterClone.Core.Models;

namespace NetLimiterClone.Core.Shaping;

public enum PacketVerdict
{
    /// <summary>Reinject the packet (possibly after shaping delay).</summary>
    Pass,
    /// <summary>Swallow the packet (block rule).</summary>
    Drop,
}

public sealed class TrafficRuleEngine
{
    private readonly List<TrafficRule> _rules = new();
    private readonly object _lock = new();

    // rule.Id -> token bucket
    private readonly Dictionary<Guid, MutableTokenBucket> _buckets = new();

    public event Action? OnRulesChanged;

    public IReadOnlyList<TrafficRule> Rules
    {
        get { lock (_lock) return _rules.ToList(); }
    }

    public void AddOrUpdate(TrafficRule rule)
    {
        lock (_lock)
        {
            var idx = _rules.FindIndex(r => r.Id == rule.Id);
            if (idx >= 0) _rules[idx] = rule; else _rules.Add(rule);

            if (rule.Action == RuleAction.Limit)
            {
                if (!_buckets.TryGetValue(rule.Id, out var b)) _buckets[rule.Id] = new MutableTokenBucket(rule.BytesPerSecond);
                else b.SetRate(rule.BytesPerSecond);
            }
            else
            {
                _buckets.Remove(rule.Id);
            }
        }
        OnRulesChanged?.Invoke();
        if (rule.Action == RuleAction.Block && rule.Enabled)
            TryApplyFirewall(rule, true);
        else if (rule.Action == RuleAction.Block && !rule.Enabled)
            TryApplyFirewall(rule, false);
        else if (rule.Action != RuleAction.Block)
            TryApplyFirewall(rule, false);
    }

    public bool Remove(Guid id)
    {
        TrafficRule? removed = null;
        lock (_lock)
        {
            var idx = _rules.FindIndex(r => r.Id == id);
            if (idx >= 0) { removed = _rules[idx]; _rules.RemoveAt(idx); _buckets.Remove(id); }
        }
        if (removed != null)
        {
            TryApplyFirewall(removed, false);
            OnRulesChanged?.Invoke();
            return true;
        }
        return false;
    }

    // Firewall ops (COM/netsh) can take seconds, so never run them on the caller's thread.
    private static void TryApplyFirewall(TrafficRule rule, bool block)
    {
        if (rule.TargetType != RuleTargetType.Process) return;
        string target = rule.Target;
        if (target == "*" || target.StartsWith("pid:")) return;
        Task.Run(() =>
        {
            try
            {
                string? path = target;
                if (!Path.IsPathRooted(path))
                {
                    var proc = System.Diagnostics.Process.GetProcessesByName(Path.GetFileNameWithoutExtension(path)).FirstOrDefault();
                    try { path = proc?.MainModule?.FileName ?? path; } catch { /* protected process */ }
                }
                // A bare exe name produces a firewall rule that never matches anything
                // (and leaves orphaned rules behind). Only touch the firewall with a
                // fully rooted path.
                if (string.IsNullOrWhiteSpace(path) || !Path.IsPathRooted(path)) return;
                if (block) FirewallManager.BlockProcess(path, $"NLC_{rule.Id}");
                else FirewallManager.UnblockProcess(path, $"NLC_{rule.Id}");
            }
            catch { }
        });
    }

    // Evaluate per-process: returns (uploadLimit, downloadLimit, blocked). 0 = unlimited.
    // Runs on the WinDivert pump for every packet, so keep it cheap (one lock).
    public (long uploadLimit, long downloadLimit, bool blocked) Evaluate(ProcessNetworkInfo proc)
    {
        long up = 0, down = 0;
        lock (_lock)
        {
            foreach (var r in _rules)
            {
                if (!r.Enabled || !r.Matches(proc)) continue;
                if (r.Action == RuleAction.Block)
                    return (0, 0, true);
                if (r.Action == RuleAction.Limit)
                {
                    if (r.Direction is Direction.Upload or Direction.Both)
                        up = up == 0 ? r.BytesPerSecond : Math.Min(up, r.BytesPerSecond);
                    if (r.Direction is Direction.Download or Direction.Both)
                        down = down == 0 ? r.BytesPerSecond : Math.Min(down, r.BytesPerSecond);
                }
            }
        }
        return (up, down, false);
    }

    public long GetSystemLimit(Direction dir)
    {
        lock (_lock)
        {
            var sys = _rules.Where(r => r.Enabled && r.TargetType == RuleTargetType.System).ToList();
            long lim = 0;
            foreach (var r in sys)
            {
                if (r.Action != RuleAction.Limit) continue;
                if (r.Direction == dir || r.Direction == Direction.Both)
                    lim = lim == 0 ? r.BytesPerSecond : Math.Min(lim, r.BytesPerSecond);
            }
            return lim;
        }
    }

    /// <summary>
    /// Kernel enforcement path (WinDivert pump). MUST stay non-blocking: the pump is a
    /// serial capture loop handling every packet of a direction, so sleeping here would
    /// stall ALL traffic (and retransmits would pile into the same exhausted bucket,
    /// wedging the network permanently). Block -> Drop. Limited -> consume tokens if
    /// available, otherwise Drop; TCP backoff comes from the retransmit timer.
    /// </summary>
    public PacketVerdict TryAdmitPacket(ProcessNetworkInfo proc, long bytes, Direction dir)
    {
        lock (_lock)
        {
            MutableTokenBucket? best = null;
            foreach (var r in _rules)
            {
                if (!r.Enabled || !r.Matches(proc)) continue;
                if (r.Action == RuleAction.Block)
                    return PacketVerdict.Drop;
                if (r.Action != RuleAction.Limit) continue;
                if (r.Direction != dir && r.Direction != Direction.Both) continue;
                if (_buckets.TryGetValue(r.Id, out var b) && b.Rate > 0 && (best == null || b.Rate < best.Rate))
                    best = b;
            }
            if (best == null) return PacketVerdict.Pass;
            return best.TryConsume(bytes) ? PacketVerdict.Pass : PacketVerdict.Drop;
        }
    }

    /// <summary>
    /// Enforcement for packets that could not be attributed to a PID (unknown sender,
    /// fresh connection not in the flow table yet, broadcast/multicast, IPv6 w/o mapping).
    /// Per-process rules cannot match these, but System-wide rules must still apply.
    /// </summary>
    public PacketVerdict TryAdmitUnknown(long bytes, Direction dir)
    {
        lock (_lock)
        {
            MutableTokenBucket? best = null;
            foreach (var r in _rules)
            {
                if (!r.Enabled || r.TargetType != RuleTargetType.System) continue;
                if (r.Action == RuleAction.Block)
                    return PacketVerdict.Drop;
                if (r.Action != RuleAction.Limit) continue;
                if (r.Direction != dir && r.Direction != Direction.Both) continue;
                if (_buckets.TryGetValue(r.Id, out var b) && b.Rate > 0 && (best == null || b.Rate < best.Rate))
                    best = b;
            }
            if (best == null) return PacketVerdict.Pass;
            return best.TryConsume(bytes) ? PacketVerdict.Pass : PacketVerdict.Drop;
        }
    }

    public void Load(IEnumerable<TrafficRule> rules)
    {
        lock (_lock)
        {
            _rules.Clear(); _buckets.Clear();
            foreach (var r in rules)
            {
                _rules.Add(r);
                if (r.Action == RuleAction.Limit) _buckets[r.Id] = new MutableTokenBucket(r.BytesPerSecond);
            }
        }
    }
}
