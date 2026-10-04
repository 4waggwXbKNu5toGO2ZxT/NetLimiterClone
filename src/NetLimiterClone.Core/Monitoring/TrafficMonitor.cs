using System.Collections.Concurrent;
using System.Diagnostics;
using NetLimiterClone.Core.Models;
using NetLimiterClone.Core.Shaping;

namespace NetLimiterClone.Core.Monitoring;

/// <summary>
/// Core monitor that polls ConnectionTable + SystemBandwidthMonitor and attributes bandwidth per-process.
///
/// Source priority:
/// 1. ETW kernel trace (accurate per-PID bytes incl. UDP; needs admin)
/// 2. GetPerTcpConnectionEStats deltas (TCP only)
/// 3. Proportional estimate by connection count (marked "estimate")
/// </summary>
public sealed class TrafficMonitor : IDisposable
{
    private readonly SystemBandwidthMonitor _sysMon = new();
    private readonly EtwTrafficTracker _etw = new();
    private readonly ConcurrentDictionary<int, ProcessNetworkInfo> _procs = new();
    private readonly ConcurrentDictionary<(int pid, string local, int lp, string remote, int rp), (ulong inB, ulong outB)> _prevPerConnBytes = new();
    private static readonly ConcurrentDictionary<int, (string sid, string user)> _ownerCache = new();
    private readonly Timer _timer;
    private readonly object _historyLock = new();
    private readonly Queue<SystemStats> _history = new();
    private const int HistoryMax = 60;
    /// <summary>Hard cap so the tracked set (and the UI table built from it) cannot
    /// grow without bound under heavy connection churn (VPN/torrent) and wedge the UI.</summary>
    private const int MaxTrackedProcs = 600;
    /// <summary>Skip per-connection EStats above this many connections: it costs
    /// several syscalls + allocations per connection per poll and burns the timer
    /// thread exactly when the system is busiest. Estimates are fine up there.</summary>
    private const int EstatsConnCap = 400;

    private long _totalRxBytes, _totalTxBytes;
    private long _curRxBps, _curTxBps;
    private int _activeConns;
    private DateTime _lastPoll = DateTime.UtcNow;
    private volatile string _sourceMode = "?";

    public event Action<IReadOnlyList<ProcessNetworkInfo>, SystemStats>? OnUpdate;

    public TrafficRuleEngine? RuleEngine { get; set; }

    /// <summary>"ETW", "EStats" or "estimate"</summary>
    public string SourceMode => _sourceMode;
    public bool IsEtwRunning => _etw.IsRunning;
    public string? EtwError => _etw.LastError;

    public TrafficMonitor(int pollMs = 1000, bool enableEtw = true)
    {
        // ETW session setup does kernel calls that can take seconds. Never run them
        // synchronously on the constructing thread (the UI thread at startup).
        if (enableEtw) Task.Run(() => _etw.Start());
        _timer = new Timer(_ => PollOnce(), null, pollMs, pollMs);
    }

    public IReadOnlyList<ProcessNetworkInfo> SnapshotProcesses()
        => _procs.Values.OrderByDescending(p => p.DownloadBps + p.UploadBps).ToList();

    public SystemStats SnapshotSystem()
    {
        lock (_historyLock)
        {
            var s = new SystemStats
            {
                Timestamp = DateTime.UtcNow,
                TotalDownloadBps = _curRxBps,
                TotalUploadBps = _curTxBps,
                TotalDownloadBytes = _totalRxBytes,
                TotalUploadBytes = _totalTxBytes,
                ActiveConnections = _activeConns,
                ActiveProcesses = _procs.Count,
                History = _history.ToList()
            };
            if (RuleEngine != null)
            {
                s.NativeDownloadLimit = RuleEngine.GetSystemLimit(Direction.Download);
                s.NativeUploadLimit = RuleEngine.GetSystemLimit(Direction.Upload);
            }
            return s;
        }
    }

    public IReadOnlyList<ConnectionEntry> GetConnectionsForPid(int pid)
        => ConnectionTable.GetAll().Where(c => c.Pid == pid).ToList();

    private static readonly ProcessNetworkInfo UnknownProc = new() { Pid = 0, ProcessName = "", UserName = "" };

    /// <summary>Live info for a PID; creates a placeholder if unknown so system rules still evaluate.
    /// Never inserts pid&lt;=0 placeholders (unattributable packets) into the tracked set.</summary>
    public ProcessNetworkInfo GetOrCreateProcInfo(int pid)
        => pid <= 0 ? UnknownProc : _procs.GetOrAdd(pid, p => new ProcessNetworkInfo { Pid = p, ProcessName = "", UserName = "" });

    /// <summary>Lookup without inserting. The WinDivert pump handles every packet of a
    /// direction system-wide, so it must not grow the tracked set per packet. Use this on hot paths.</summary>
    public bool TryGetProcInfo(int pid, out ProcessNetworkInfo info)
    {
        if (pid <= 0) { info = UnknownProc; return true; }
        return _procs.TryGetValue(pid, out info!);
    }

    private readonly ConcurrentDictionary<int, (string name, string path, long ticks)> _identityCache = new();
    private static readonly TimeSpan IdentityCacheTtl = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Best-effort synchronous identity for a PID (name + exe path), for the shaper's
    /// rule matching. Placeholders created by the pump carry empty names, which match
    /// no per-process rule, so without this the first seconds of every connection
    /// (and short-lived connections entirely) escape their limits. Prefers the
    /// monitor's enriched entry, falls back to a short-TTL direct process lookup.
    /// Never throws, never blocks on the network.
    /// </summary>
    public (string name, string path) ResolveIdentity(int pid)
    {
        if (pid <= 0) return ("", "");
        if (_procs.TryGetValue(pid, out var tracked)
            && (!string.IsNullOrEmpty(tracked.ProcessName) || !string.IsNullOrEmpty(tracked.ExePath)))
            return (tracked.ProcessName, tracked.ExePath);
        var now = DateTime.UtcNow.Ticks;
        if (_identityCache.TryGetValue(pid, out var cached) && (now - cached.ticks) < IdentityCacheTtl.Ticks)
            return (cached.name, cached.path);
        string name = "", path = "";
        try
        {
            var proc = Process.GetProcessById(pid);
            name = proc.ProcessName + ".exe";
            try { path = proc.MainModule?.FileName ?? ""; } catch { path = ""; }
        }
        catch { }
        _identityCache[pid] = (name, path, now);
        return (name, path);
    }

    private int _polling;

    private void PollOnce()
    {
        if (Interlocked.CompareExchange(ref _polling, 1, 0) != 0) return; // never overlap
        try
        {
            PollOnceCore();
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"[TrafficMonitor] poll error: {ex}");
        }
        finally
        {
            Interlocked.Exchange(ref _polling, 0);
        }
    }

    private void PollOnceCore()
    {
        try
        {
            var now = DateTime.UtcNow;
            double elapsedSecs = (now - _lastPoll).TotalSeconds;
            if (elapsedSecs < 0.2) elapsedSecs = 0.2;
            _lastPoll = now;

            var (rxBps, txBps, totalRx, totalTx) = _sysMon.Poll();
            _curRxBps = rxBps; _curTxBps = txBps;
            _totalRxBytes = totalRx; _totalTxBytes = totalTx;

            var conns = ConnectionTable.GetAll();
            _activeConns = conns.Count;
            var byPid = conns.GroupBy(c => c.Pid).ToDictionary(g => g.Key, g => g.ToList());

            // per-pid Bps by best available source
            var pidBps = new Dictionary<int, (long down, long up)>();

            if (_etw.IsRunning)
            {
                _sourceMode = "ETW";
                foreach (var kv in _etw.Drain())
                    pidBps[kv.Key] = ((long)(kv.Value.rx / elapsedSecs), (long)(kv.Value.tx / elapsedSecs));
            }
            else
            {
                var (deltas, available) = conns.Count > EstatsConnCap
                    ? (new Dictionary<int, (long down, long up)>(), false)
                    : TryEstatsDeltas(byPid);
                if (available)
                {
                    _sourceMode = "EStats";
                    foreach (var kv in deltas)
                        pidBps[kv.Key] = ((long)(kv.Value.down / elapsedSecs), (long)(kv.Value.up / elapsedSecs));
                }
                else
                {
                    // proportional estimate by connection share
                    _sourceMode = "estimate";
                    if (_activeConns > 0)
                    {
                        foreach (var kv in byPid)
                        {
                            double share = (double)kv.Value.Count / _activeConns;
                            pidBps[kv.Key] = ((long)(rxBps * share), (long)(txBps * share));
                        }
                    }
                }
            }

            // apply
            var allPids = new HashSet<int>(byPid.Keys);
            foreach (var pid in pidBps.Keys) allPids.Add(pid);
            foreach (var pid in _procs.Keys) allPids.Add(pid);

            foreach (var pid in allPids)
            {
                if (pid <= 0) continue;
                bool hasConn = byPid.ContainsKey(pid);
                int connCount = hasConn ? byPid[pid].Count : 0;
                bool hasTraffic = pidBps.TryGetValue(pid, out var bps);

                var existing = _procs.GetOrAdd(pid, _ => CreateProcInfo(pid));

                if (!hasConn && !hasTraffic)
                {
                    long down = existing.DownloadBps / 2;
                    long up = existing.UploadBps / 2;
                    if (down < 1024 && up < 1024 && (now - existing.LastSeen).TotalSeconds > 5)
                    {
                        _procs.TryRemove(pid, out _);
                        _ownerCache.TryRemove(pid, out _);
                        _identityCache.TryRemove(pid, out _);
                        continue;
                    }
                    bps = (down, up);
                }
                else if (!hasTraffic)
                {
                    bps = (0, 0);
                }

                existing.DownloadBps = bps.down;
                existing.UploadBps = bps.up;
                existing.ConnectionCount = connCount;
                existing.LastSeen = now;
                existing.TotalDownloadBytes += Math.Min(bps.down, 100_000_000);
                existing.TotalUploadBytes += Math.Min(bps.up, 100_000_000);

                if (RuleEngine != null)
                {
                    var (effUp, effDown, blocked) = RuleEngine.Evaluate(existing);
                    existing.EffectiveUploadLimit = effUp;
                    existing.EffectiveDownloadLimit = effDown;
                    existing.IsBlocked = blocked;
                }

                if ((string.IsNullOrEmpty(existing.ProcessName) || string.IsNullOrEmpty(existing.ExePath)) && existing.EnrichAttempts < 4)
                    TryEnrich(existing);
            }

            lock (_historyLock)
            {
                _history.Enqueue(new SystemStats
                {
                    Timestamp = now,
                    TotalDownloadBps = rxBps,
                    TotalUploadBps = txBps,
                    TotalDownloadBytes = totalRx,
                    TotalUploadBytes = totalTx,
                    ActiveConnections = _activeConns,
                    ActiveProcesses = _procs.Count
                });
                while (_history.Count > HistoryMax) _history.Dequeue();
            }

            EnforceProcCap();

            OnUpdate?.Invoke(SnapshotProcesses(), SnapshotSystem());
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"[TrafficMonitor] poll error: {ex}");
        }
    }

    private void EnforceProcCap()
    {
        if (_procs.Count <= MaxTrackedProcs) return;
        // Evict idle entries first (quietest, least-recently-seen), so the live table
        // stays bounded no matter how fast PIDs churn underneath us.
        foreach (var kv in _procs.OrderBy(kv => kv.Value.DownloadBps + kv.Value.UploadBps).ThenBy(kv => kv.Value.LastSeen))
        {
            if (_procs.Count <= MaxTrackedProcs) break;
            if (_procs.TryRemove(kv.Key, out _))
            {
                _ownerCache.TryRemove(kv.Key, out _);
                _identityCache.TryRemove(kv.Key, out _);
            }
        }
    }

    private (Dictionary<int, (long down, long up)> deltas, bool available) TryEstatsDeltas(Dictionary<int, List<ConnectionEntry>> byPid)
    {
        var deltas = new Dictionary<int, (long down, long up)>();
        var seenKeys = new HashSet<(int, string, int, string, int)>();
        bool available = false;

        try
        {
            foreach (var kv in byPid)
            {
                long dIn = 0, dOut = 0;
                foreach (var c in kv.Value)
                {
                    var key = (kv.Key, c.LocalAddress.ToString(), c.LocalPort, c.RemoteAddress.ToString(), c.RemotePort);
                    if (!ConnectionTable.TryGetTcpBytes(c, out var bIn, out var bOut)) continue;
                    available = true;
                    seenKeys.Add(key);
                    if (_prevPerConnBytes.TryGetValue(key, out var prev))
                    {
                        long di = bIn >= prev.inB ? (long)Math.Min(bIn - prev.inB, int.MaxValue) : 0;
                        long dO = bOut >= prev.outB ? (long)Math.Min(bOut - prev.outB, int.MaxValue) : 0;
                        dIn += di;
                        dOut += dO;
                    }
                    _prevPerConnBytes[key] = (bIn, bOut);
                }
                if (dIn != 0 || dOut != 0) deltas[kv.Key] = (dIn, dOut);
            }

            foreach (var staleKey in _prevPerConnBytes.Keys)
                if (!seenKeys.Contains(staleKey))
                    _prevPerConnBytes.TryRemove(staleKey, out _);
        }
        catch { available = false; }

        return (deltas, available);
    }

    private static ProcessNetworkInfo CreateProcInfo(int pid)
    {
        var info = new ProcessNetworkInfo { Pid = pid };
        TryEnrich(info);
        return info;
    }

    private static void TryEnrich(ProcessNetworkInfo info)
    {
        if (info.Pid <= 0) return;
        if (info.EnrichAttempts >= 4) return;
        info.EnrichAttempts++;
        try
        {
            var proc = Process.GetProcessById(info.Pid);
            info.ProcessName = proc.ProcessName + ".exe";
            try { info.ExePath = proc.MainModule?.FileName ?? ""; } catch { info.ExePath = ""; }
        }
        catch
        {
            if (string.IsNullOrEmpty(info.ProcessName)) info.ProcessName = $"pid:{info.Pid}";
        }

        var owner = _ownerCache.GetOrAdd(info.Pid, pid =>
        {
            var o = Interop.ProcessOwner.Get(pid);
            return o ?? ("", "");
        });
        info.UserSid = owner.Item1;
        info.UserName = string.IsNullOrEmpty(owner.Item2) ? Environment.UserName : owner.Item2;
    }

    public void Dispose()
    {
        _timer.Dispose();
        _etw.Dispose();
        _sysMon.Dispose();
    }
}
