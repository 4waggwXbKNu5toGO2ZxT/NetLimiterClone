using System.Collections.Concurrent;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

namespace NetLimiterClone.Core.Monitoring;

/// <summary>
/// Real per-process network byte accounting via the ETW kernel TCP/IP provider.
/// Requires elevation; degrades gracefully (IsRunning=false) otherwise.
/// </summary>
public sealed class EtwTrafficTracker : IDisposable
{
    private const string SessionNamePrefix = "NetLimiterCloneEtw";

    private TraceEventSession? _session;
    private Task? _pump;
    private readonly ConcurrentDictionary<int, (long rx, long tx)> _window = new();
    private volatile bool _running;
    private readonly object _startLock = new();

    public bool IsRunning => _running;
    public string? LastError { get; private set; }

    public void Start()
    {
        lock (_startLock)
        {
            if (_running || _session != null || !OperatingSystem.IsWindows()) return;

            try
            {
                if (TraceEventSession.IsElevated() != true)
                {
                    LastError = "not elevated";
                    return;
                }

                // clean stale sessions left by crashed runs
                foreach (var name in TraceEventSession.GetActiveSessionNames()
                             .Where(n => n.StartsWith(SessionNamePrefix, StringComparison.OrdinalIgnoreCase)))
                {
                    try
                    {
                        using var stale = new TraceEventSession(name);
                        stale.Stop();
                    }
                    catch { }
                }

                var sessionName = SessionNamePrefix + "_" + Guid.NewGuid().ToString("N")[..8];
                var session = new TraceEventSession(sessionName);
                session.EnableKernelProvider(KernelTraceEventParser.Keywords.NetworkTCPIP);
                _session = session;
                _running = true;

                _pump = Task.Run(() =>
                {
                    try
                    {
                        using var source = new ETWTraceEventSource(sessionName, TraceEventSourceType.Session);
                        var kernel = source.Kernel;
                        kernel.TcpIpSend += e => Add(e.ProcessID, 0, e.size);
                        kernel.TcpIpSendIPV6 += e => Add(e.ProcessID, 0, e.size);
                        kernel.TcpIpRecv += e => Add(e.ProcessID, e.size, 0);
                        kernel.TcpIpRecvIPV6 += e => Add(e.ProcessID, e.size, 0);
                        kernel.UdpIpSend += e => Add(e.ProcessID, 0, e.size);
                        kernel.UdpIpSendIPV6 += e => Add(e.ProcessID, 0, e.size);
                        kernel.UdpIpRecv += e => Add(e.ProcessID, e.size, 0);
                        kernel.UdpIpRecvIPV6 += e => Add(e.ProcessID, e.size, 0);
                        source.Process();
                    }
                    catch (Exception ex)
                    {
                        _running = false;
                        LastError = "etw pump: " + ex.Message;
                    }
                    finally { _running = false; }
                });
            }
            catch (Exception ex)
            {
                _running = false;
                LastError = ex.Message;
                try { _session?.Dispose(); } catch { }
                _session = null;
            }
        }
    }

    private void Add(int pid, long rx, long tx)
    {
        if (pid <= 0) return;
        if (rx == 0 && tx == 0) return;
        _window.AddOrUpdate(pid, (rx, tx), (_, c) => (c.rx + rx, c.tx + tx));
    }

    /// <summary>Bytes accumulated since the previous Drain call.</summary>
    public Dictionary<int, (long rx, long tx)> Drain()
    {
        var result = new Dictionary<int, (long rx, long tx)>();
        foreach (var pid in _window.Keys)
            if (_window.TryRemove(pid, out var v) && (v.rx != 0 || v.tx != 0))
                result[pid] = v;
        return result;
    }

    public void Dispose()
    {
        try { _session?.Stop(); } catch { }
        try { _session?.Dispose(); } catch { }
        _session = null;
        _running = false;
    }
}
