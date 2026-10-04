using System.Net.NetworkInformation;
using NetLimiterClone.Core.Models;

namespace NetLimiterClone.Core.Monitoring;

/// <summary>
/// Polls NetworkInterface.GetIPv4Statistics() for system-wide totals
/// and computes Bps via delta. Works cross-platform, no admin needed.
/// </summary>
public sealed class SystemBandwidthMonitor : IDisposable
{
    private long _prevIn, _prevOut;
    private DateTime _prevTime = DateTime.UtcNow;
    private NetworkInterface[] _interfaces = Array.Empty<NetworkInterface>();

    public SystemBandwidthMonitor()
    {
        RefreshInterfaces();
        var (rx, tx) = SampleTotals();
        _prevIn = rx; _prevOut = tx;
    }

    private void RefreshInterfaces()
    {
        _interfaces = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up
                     && n.NetworkInterfaceType != NetworkInterfaceType.Loopback
                     && n.NetworkInterfaceType != NetworkInterfaceType.Tunnel)
            .ToArray();
        if (_interfaces.Length == 0)
            _interfaces = NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up).ToArray();
    }

    private (long rx, long tx) SampleTotals()
    {
        long rx = 0, tx = 0;
        foreach (var nic in _interfaces)
        {
            try
            {
                var stats = nic.GetIPv4Statistics();
                rx += stats.BytesReceived;
                tx += stats.BytesSent;
            }
            catch { }
        }
        return (rx, tx);
    }

    public (long rxBps, long txBps, long totalRx, long totalTx) Poll()
    {
        var (rx, tx) = SampleTotals();
        var now = DateTime.UtcNow;
        double secs = (now - _prevTime).TotalSeconds;
        if (secs < 0.1) secs = 0.1;
        long rxBps = (long)((rx - _prevIn) / secs);
        long txBps = (long)((tx - _prevOut) / secs);
        if (rxBps < 0) rxBps = 0;
        if (txBps < 0) txBps = 0;
        _prevIn = rx; _prevOut = tx; _prevTime = now;
        return (rxBps, txBps, rx, tx);
    }

    public void Dispose() { }
}
