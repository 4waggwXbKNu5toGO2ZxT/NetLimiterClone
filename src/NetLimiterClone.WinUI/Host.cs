using System.Collections.Concurrent;
using System.Net.NetworkInformation;
using System.Text.Json;
using NetLimiterClone.Core.Monitoring;
using NetLimiterClone.Core.Models;
using NetLimiterClone.Core.Shaping;

namespace NetLimiterClone.WinUI;

public static class Host
{
    /// <summary>Bump on every fix so nlc.log proves which build actually ran.</summary>
    public const string BuildTag = "2026.09.21-fix2";
    public static TrafficRuleEngine Engine { get; } = new();
    public static TrafficMonitor Monitor { get; }
    public static WinDivertShaper? Shaper { get; private set; }
    public static bool IsAdmin { get; private set; }

    /// <summary>Launch with --safe to skip rule loading and kernel enforcement entirely
    /// (escape hatch when a stale block/limit rule breaks things).</summary>
    public static bool SafeMode { get; } =
        Environment.GetCommandLineArgs().Any(a => a.Equals("--safe", StringComparison.OrdinalIgnoreCase));

    /// <summary>Launch with --no-etw to disable the kernel trace session (debug bisecting).</summary>
    public static bool NoEtw { get; } =
        Environment.GetCommandLineArgs().Any(a => a.Equals("--no-etw", StringComparison.OrdinalIgnoreCase));

    public static string EnforcementStatus =>
        SafeMode ? "SAFE MODE (-safe: no rules loaded, no enforcement)"
        : Shaper?.IsRunning == true ? "enforcement: WinDivert ACTIVE"
        : IsAdmin && IsVpnActive() ? "enforcement: auto-OFF (VPN detected - re-enable manually only if you accept breakage)"
        : IsAdmin ? "enforcement: FAILED to start (see nlc.log)"
        : "enforcement: passive - run as admin";

    private static readonly string[] VpnProcessNames =
        { "mullvad", "mullvad-daemon", "mullvad-vpn", "tailscaled", "tailscale", "tailscale-ipn", "wireguard", "wg",
          "openvpn", "openvpn-gui", "nordvpn", "protonvpn", "windscribe", "surfshark", "expressvpn",
          "clash", "v2ray", "sing-box", "zerotier", "zt" };

    /// <summary>
    /// Dynamic VPN check. True when a known VPN client process runs, or a tunnel-type
    /// interface is up (Mullvad uses wintun). Cached for 5s; this runs on the 1s UI tick.
    /// </summary>
    public static bool VpnDetected => IsVpnActive();

    private static bool _vpnCached;
    private static long _vpnCheckedTicks;

    public static bool IsVpnActive()
    {
        long now = DateTime.UtcNow.Ticks;
        if ((now - Volatile.Read(ref _vpnCheckedTicks)) < TimeSpan.TicksPerSecond * 5)
            return _vpnCached;
        bool active = DetectVpn();
        _vpnCached = active;
        Volatile.Write(ref _vpnCheckedTicks, now);
        return active;
    }

    private static bool DetectVpn()
    {
        try
        {
            foreach (var name in VpnProcessNames)
                if (System.Diagnostics.Process.GetProcessesByName(name).Length > 0) return true;
        }
        catch { }
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel) return true;
                string desc = (nic.Description + " " + nic.Name).ToLowerInvariant();
                if (desc.Contains("mullvad") || desc.Contains("wintun") || desc.Contains("wireguard")
                    || desc.Contains("tailscale") || desc.Contains("tun") || desc.Contains("tap-windows"))
                    return true;
            }
        }
        catch { }
        return false;
    }

    private static readonly string RulesPath = Path.Combine(AppContext.BaseDirectory, "rules.json");
    public static string RulesPathPublic => RulesPath;

    static Host()
    {
        try
        {
            IsAdmin = new System.Security.Principal.WindowsPrincipal(
                System.Security.Principal.WindowsIdentity.GetCurrent())
                .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        }
        catch { IsAdmin = false; }

        Monitor = new TrafficMonitor(1000, enableEtw: !NoEtw) { RuleEngine = Engine };
        // SaveRules stays wired even in safe mode: deleting a stuck rule via the UI
        // must persist the cleanup, otherwise it comes back on next normal launch.
        Engine.OnRulesChanged += SaveRulesAsync;
        if (!SafeMode) LoadRules();
        else Log("SAFE MODE: skipping rule load + enforcement");

        if (IsAdmin && !SafeMode)
        {
            if (IsVpnActive())
                Log("VPN detected at startup - enforcement left OFF to avoid breaking networking (toggle it on manually to override)");
            else
                CreateShaper();
        }

        Log($"start {BuildTag} (admin={IsAdmin}, etw={Monitor.IsEtwRunning}{(Monitor.EtwError is null ? "" : $", etwErr={Monitor.EtwError}")}{(SafeMode ? ", SAFE MODE" : "")})");
    }

    private static void CreateShaper()
    {
        Shaper = new WinDivertShaper(Monitor, Engine);
        var shaper = Shaper;
        Task.Run(() =>
        {
            shaper.Start();
            Log($"shaper started={shaper.IsRunning} err={shaper.LastError ?? "none"}");
            if (shaper.IsRunning)
                Log("note: VPN/kill-switch software (Mullvad, Tailscale, ...)" +
                    " hooks the same kernel layer as WinDivert - running both will break networking.");
        });
    }

    /// <summary>Turn kernel enforcement off at runtime (e.g. before connecting a VPN).</summary>
    public static void DisableEnforcement()
    {
        var s = Shaper;
        Shaper = null;
        s?.Dispose();
        VpnOverride = false;
        Log("enforcement disabled");
    }

    /// <summary>Explicit user opt-in to run enforcement despite an active VPN.
    /// Auto-disable stands down until the VPN goes away.</summary>
    public static bool VpnOverride { get; private set; }

    /// <summary>Turn kernel enforcement back on at runtime.
    /// Refuses while a VPN is active unless force=true (the UI toggle passes force:
    /// an explicit user opt-in to the known VPN conflict).</summary>
    public static void EnableEnforcement(bool force = false)
    {
        if (!IsAdmin || SafeMode) return;
        if (Shaper?.IsRunning == true) return;
        if (!force && IsVpnActive())
        {
            Log("enforcement NOT started - VPN active (use the toggle again to force it, networking may break)");
            return;
        }
        if (force && IsVpnActive())
        {
            VpnOverride = true;
            Log("enforcement forced ON despite VPN (override - networking may break)");
        }
        CreateShaper();
    }

    /// <summary>
    /// Called from the 1s UI tick. If a VPN came up while enforcement runs, stop the
    /// shaper before the driver conflict wedges networking. Returns true if it acted.
    /// Stands down while a manual VpnOverride holds (user explicitly forced it on).
    /// </summary>
    public static bool CheckVpnAutoDisable()
    {
        if (!IsVpnActive())
        {
            VpnOverride = false; // VPN gone, so the override lapses
            return false;
        }
        if (VpnOverride) return false;
        if (Shaper?.IsRunning != true) return false;
        DisableEnforcement();
        Log("VPN detected at runtime - enforcement auto-disabled to protect networking");
        return true;
    }

    public static void LoadRules()
    {
        try
        {
            if (File.Exists(RulesPath))
            {
                var rules = JsonSerializer.Deserialize<List<TrafficRule>>(File.ReadAllText(RulesPath));
                if (rules != null) Engine.Load(rules);
            }
        }
        catch { }
    }

    public static void SaveRulesAsync()
    {
        var snapshot = Engine.Rules;
        Task.Run(() =>
        {
            try { File.WriteAllText(RulesPath, System.Text.Json.JsonSerializer.Serialize(snapshot)); }
            catch (Exception ex) { Log("save rules: " + ex.Message); }
        });
    }

    private static readonly object _logLock = new();
    private static readonly ConcurrentQueue<string> _logQueue = new();
    private static int _logFlushRunning;

    public static void Log(string msg)
    {
        _logQueue.Enqueue($"{DateTime.Now:HH:mm:ss.fff} {msg}");
        KickLogFlush();
    }

    private static void KickLogFlush()
    {
        if (Interlocked.Exchange(ref _logFlushRunning, 1) == 1) return;
        Task.Run(() =>
        {
            try
            {
                lock (_logLock)
                {
                    var path = Path.Combine(AppContext.BaseDirectory, "nlc.log");
                    var fi = new FileInfo(path);
                    if (fi.Exists && fi.Length > 1_000_000) fi.Delete();
                    while (_logQueue.TryDequeue(out var line))
                        File.AppendAllText(path, line + Environment.NewLine);
                }
            }
            catch { }
            finally
            {
                Interlocked.Exchange(ref _logFlushRunning, 0);
            }
            if (!_logQueue.IsEmpty) KickLogFlush(); // raced items
        });
    }

    public static void SetProcessLimit(string target, Direction dir, long bps)
    {
        var existing = Engine.Rules.FirstOrDefault(r =>
            r.TargetType == RuleTargetType.Process && r.Action == RuleAction.Limit &&
            r.Target.Equals(target, StringComparison.OrdinalIgnoreCase) && r.Direction == dir);
        if (bps <= 0)
        {
            if (existing != null) Engine.Remove(existing.Id);
            return;
        }
        var rule = existing ?? new TrafficRule { TargetType = RuleTargetType.Process, Target = target, Action = RuleAction.Limit };
        rule.Direction = dir;
        rule.BytesPerSecond = bps;
        rule.Enabled = true;
        rule.Name = $"{Path.GetFileName(target)} {dir} {rule.DisplayLimit}";
        Engine.AddOrUpdate(rule);
    }

    public static void SetSystemLimit(Direction dir, long bps)
    {
        var existing = Engine.Rules.FirstOrDefault(r =>
            r.TargetType == RuleTargetType.System && r.Action == RuleAction.Limit && r.Direction == dir);
        if (bps <= 0)
        {
            if (existing != null) Engine.Remove(existing.Id);
            return;
        }
        var rule = existing ?? new TrafficRule { TargetType = RuleTargetType.System, Target = "system", Action = RuleAction.Limit };
        rule.Direction = dir;
        rule.BytesPerSecond = bps;
        rule.Enabled = true;
        rule.Name = $"SYSTEM {dir} {rule.DisplayLimit}";
        Engine.AddOrUpdate(rule);
    }

    public static void ClearSystemLimits()
    {
        foreach (var r in Engine.Rules.Where(r => r.TargetType == RuleTargetType.System).ToList())
            Engine.Remove(r.Id);
    }

    public static void SetBlocked(ProcessNetworkInfo proc, bool blocked)
    {
        string target = !string.IsNullOrEmpty(proc.ExePath) ? proc.ExePath : proc.ProcessName;
        var existing = Engine.Rules.FirstOrDefault(r =>
            r.TargetType == RuleTargetType.Process && r.Action == RuleAction.Block &&
            r.Target.Equals(target, StringComparison.OrdinalIgnoreCase));
        if (blocked)
        {
            if (existing == null)
            {
                Engine.AddOrUpdate(new TrafficRule
                {
                    TargetType = RuleTargetType.Process,
                    Target = target,
                    Action = RuleAction.Block,
                    Direction = Direction.Both,
                    Enabled = true,
                    Name = $"BLOCK {proc.ProcessName}"
                });
            }
            else
            {
                existing.Enabled = true;
                Engine.AddOrUpdate(existing);
            }
        }
        else
        {
            if (existing != null) Engine.Remove(existing.Id);
            Task.Run(() =>
            {
                try { FirewallManager.UnblockProcess(target, ""); } catch { }
            });
        }
    }

    public static string FormatBytes(long bytes)
    {
        string[] suf = { "B", "KB", "MB", "GB", "TB" };
        double b = bytes;
        int i = 0;
        while (b >= 1024 && i < suf.Length - 1) { b /= 1024; i++; }
        return $"{b:0.##} {suf[i]}";
    }

    public static string FormatSpeed(long bps) => FormatBytes(bps) + "/s";
}
