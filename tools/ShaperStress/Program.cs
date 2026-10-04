using NetLimiterClone.Core.Models;
using NetLimiterClone.Core.Monitoring;
using NetLimiterClone.Core.Shaping;

// Isolation harness: drives ONLY the real WinDivertShaper + engine (no UI/monitor/ETW).
// Usage: ShaperStress <seconds> [mode]
//   mode passthrough = never drop (verdict forced Pass)
//   mode full        = real TryAdmitPacket path
int seconds = args.Length > 0 ? int.Parse(args[0]) : 15;
bool full = args.Length > 1 && args[1] == "full";

var engine = new TrafficRuleEngine();
if (args.Length > 2 && args[2] == "syslimit")
{
    // worst case: system-wide limit that matches every process
    engine.AddOrUpdate(new TrafficRule
    {
        TargetType = RuleTargetType.System,
        Target = "system",
        Action = RuleAction.Limit,
        Direction = Direction.Both,
        BytesPerSecond = long.MaxValue / 4,
        Enabled = true,
        Name = "stress sys"
    });
}

var monitor = new TrafficMonitor(1000) { RuleEngine = engine };
var shaper = new WinDivertShaper(monitor, engine);

Console.WriteLine($"elevated={Environment.IsPrivilegedProcess}, starting shaper (mode={(full ? "full" : "passthrough")})");
shaper.Start();
Console.WriteLine($"shaper running={shaper.IsRunning} err={shaper.LastError ?? "none"}");

for (int i = 0; i < seconds; i++)
{
    Thread.Sleep(1000);
    Console.WriteLine($"[{i + 1:00}s] etw={monitor.IsEtwRunning} mode={monitor.SourceMode} {shaper.Stats}");
    if (!shaper.IsRunning && shaper.LastError != null)
    {
        Console.WriteLine("shaper died: " + shaper.LastError);
        break;
    }
}
Console.WriteLine("done - closing handles");
shaper.Dispose();
return 0;
