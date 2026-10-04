namespace NetLimiterClone.Core.Models;

public sealed class SystemStats
{
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public long TotalUploadBps { get; set; }
    public long TotalDownloadBps { get; set; }
    public long TotalUploadBytes { get; set; }
    public long TotalDownloadBytes { get; set; }
    public int ActiveConnections { get; set; }
    public int ActiveProcesses { get; set; }
    public long NativeUploadLimit { get; set; } // system-wide limit if any
    public long NativeDownloadLimit { get; set; }

    // history for chart (last N samples)
    public List<SystemStats> History { get; set; } = new();
}
