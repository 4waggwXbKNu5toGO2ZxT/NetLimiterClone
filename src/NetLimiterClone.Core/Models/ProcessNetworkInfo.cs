namespace NetLimiterClone.Core.Models;

public sealed class ProcessNetworkInfo
{
    public int Pid { get; set; }
    public string ProcessName { get; set; } = "";
    public string ExePath { get; set; } = "";
    public string UserName { get; set; } = "";
    public string UserSid { get; set; } = "";
    // bytes per second (instant)
    public long UploadBps { get; set; }
    public long DownloadBps { get; set; }
    // total bytes since monitor start
    public long TotalUploadBytes { get; set; }
    public long TotalDownloadBytes { get; set; }
    public int ConnectionCount { get; set; }
    public DateTime LastSeen { get; set; } = DateTime.UtcNow;

    // Effective limit applied (0=unlimited, -1=blocked)
    public long EffectiveUploadLimit { get; set; }
    public long EffectiveDownloadLimit { get; set; }
    public bool IsBlocked { get; set; }
    public int EnrichAttempts { get; set; }

    public string DisplayUp => TrafficRule.FormatBytes(UploadBps) + "/s";
    public string DisplayDown => TrafficRule.FormatBytes(DownloadBps) + "/s";
    public string DisplayTotal => $"{TrafficRule.FormatBytes(TotalUploadBytes)} ↑ / {TrafficRule.FormatBytes(TotalDownloadBytes)} ↓";
}
