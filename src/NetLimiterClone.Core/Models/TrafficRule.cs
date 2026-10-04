namespace NetLimiterClone.Core.Models;

public sealed class TrafficRule
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public RuleTargetType TargetType { get; set; }
    // For Process: process name or full path or PID (e.g. "chrome.exe" or "C:\...\chrome.exe" or "pid:1234")
    // For User: SID or username
    // For System: "*" / "system"
    public string Target { get; set; } = "*";
    public Direction Direction { get; set; } = Direction.Both;
    public RuleAction Action { get; set; } = RuleAction.Limit;
    // bytes per second; 0 = unlimited for Limit. For Priority: 0-7 (higher is higher priority)
    public long BytesPerSecond { get; set; }
    public bool Enabled { get; set; } = true;
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    public string DisplayLimit => Action switch
    {
        RuleAction.Block => "BLOCKED",
        RuleAction.Allow => "ALLOW",
        RuleAction.Priority => $"PRIO {BytesPerSecond}",
        _ => BytesPerSecond <= 0 ? "∞" : FormatBytes(BytesPerSecond) + "/s"
    };

    public static string FormatBytes(long bytes)
    {
        string[] suf = { "B", "KB", "MB", "GB" };
        double b = bytes;
        int i = 0;
        while (b >= 1024 && i < suf.Length - 1) { b /= 1024; i++; }
        return $"{b:0.##} {suf[i]}";
    }

    public bool Matches(ProcessNetworkInfo proc, string? userSid = null)
    {
        if (!Enabled) return false;
        return TargetType switch
        {
            RuleTargetType.System => true,
            RuleTargetType.User => userSid != null && (Target == "*" || Target.Equals(userSid, StringComparison.OrdinalIgnoreCase) || Target.Equals(proc.UserName, StringComparison.OrdinalIgnoreCase)),
            RuleTargetType.Process => MatchesProcess(proc),
            _ => false
        };
    }

    private bool MatchesProcess(ProcessNetworkInfo proc)
    {
        if (Target == "*" || Target == "system") return true;
        if (Target.StartsWith("pid:", StringComparison.OrdinalIgnoreCase))
        {
            if (int.TryParse(Target[4..], out var pid)) return pid == proc.Pid;
        }
        // exact exe name or full path
        return string.Equals(proc.ProcessName, Target, StringComparison.OrdinalIgnoreCase)
            || string.Equals(proc.ExePath, Target, StringComparison.OrdinalIgnoreCase)
            || proc.ProcessName.Equals(Path.GetFileName(Target), StringComparison.OrdinalIgnoreCase);
    }
}
