using System.Diagnostics;
using System.Runtime.InteropServices;

namespace NetLimiterClone.Core.Shaping;

/// <summary>
/// Blocks/unblocks processes using Windows Firewall (netsh / COM INetFwPolicy2).
/// Requires admin. Falls back to netsh.
/// </summary>
public static class FirewallManager
{
    private const string RulePrefix = "NetLimiterClone_Block_";

    public static bool IsSupported => OperatingSystem.IsWindows();

    public static bool BlockProcess(string exePath, string ruleName)
    {
        if (!IsSupported) return false;
        if (string.IsNullOrWhiteSpace(exePath)) return false;
        // A bare exe name ("chrome.exe") creates a rule that never matches, so refuse.
        // Callers (RuleEngine) resolve to a full path first.
        if (!Path.IsPathRooted(exePath)) return false;
        try
        {
            // Try COM first
            if (TryComBlock(exePath, ruleName, true)) return true;
        }
        catch { }
        return NetshBlock(exePath, ruleName, true);
    }

    public static bool UnblockProcess(string exePath, string ruleName)
    {
        if (!IsSupported) return false;
        try
        {
            if (TryComBlock(exePath, ruleName, false)) return true;
        }
        catch { }
        return NetshBlock(exePath, ruleName, false);
    }

    public static bool IsBlocked(string exePath)
    {
        if (!IsSupported) return false;
        try
        {
            var name = RuleNameFor(exePath);
            var policy = GetPolicy();
            if (policy != null)
            {
                dynamic rules = policy.GetType().InvokeMember("Rules", System.Reflection.BindingFlags.GetProperty, null, policy, null)!;
                foreach (dynamic r in rules)
                {
                    string rName = r.Name;
                    if (rName == name) return true;
                }
            }
        }
        catch { }
        return false;
    }

    private static string RuleNameFor(string exePath) => RulePrefix + Path.GetFileNameWithoutExtension(exePath) + "_" + exePath.GetHashCode().ToString("X");

    private static bool TryComBlock(string exePath, string ruleName, bool block)
    {
        var policy = GetPolicy();
        if (policy == null) return false;
        var ruleType = Type.GetTypeFromProgID("HNetCfg.FWRule");
        if (ruleType == null) return false;

        string name = string.IsNullOrEmpty(ruleName) ? RuleNameFor(exePath) : ruleName;
        dynamic rules = policy.GetType().InvokeMember("Rules", System.Reflection.BindingFlags.GetProperty, null, policy, null)!;

        if (!block)
        {
            try { rules.Remove(name); } catch { }
            return true;
        }

        dynamic rule = Activator.CreateInstance(ruleType)!;
        rule.Name = name;
        rule.Description = $"NetLimiterClone block for {exePath}";
        rule.ApplicationName = exePath;
        rule.Action = 0; // 0 = block, 1 = allow
        rule.Direction = 2; // NET_FW_RULE_DIRECTION_OUT
        rule.Enabled = true;
        rule.InterfaceTypes = "All";
        rule.Profiles = 0x7FFFFFFF; // all profiles

        // add outbound
        rules.Add(rule);

        // inbound block
        dynamic ruleIn = Activator.CreateInstance(ruleType)!;
        ruleIn.Name = name + "_IN";
        ruleIn.Description = $"NetLimiterClone block IN for {exePath}";
        ruleIn.ApplicationName = exePath;
        ruleIn.Action = 0;
        ruleIn.Direction = 1;
        ruleIn.Enabled = true;
        ruleIn.InterfaceTypes = "All";
        ruleIn.Profiles = 0x7FFFFFFF;
        try { rules.Add(ruleIn); } catch { }

        return true;
    }

    private static object? GetPolicy()
    {
        var t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
        if (t == null) return null;
        return Activator.CreateInstance(t);
    }

    private static bool NetshBlock(string exePath, string ruleName, bool block)
    {
        try
        {
            string name = string.IsNullOrEmpty(ruleName) ? RuleNameFor(exePath) : ruleName;
            string args;
            if (block)
            {
                args = $"advfirewall firewall add rule name=\"{name}\" dir=out action=block program=\"{exePath}\" enable=yes profile=any";
                RunNetsh(args);
                args = $"advfirewall firewall add rule name=\"{name}_IN\" dir=in action=block program=\"{exePath}\" enable=yes profile=any";
                RunNetsh(args);
                return true;
            }
            else
            {
                args = $"advfirewall firewall delete rule name=\"{name}\"";
                RunNetsh(args);
                args = $"advfirewall firewall delete rule name=\"{name}_IN\"";
                RunNetsh(args);
                return true;
            }
        }
        catch { return false; }
    }

    private static void RunNetsh(string args)
    {
        var psi = new ProcessStartInfo("netsh", args)
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        using var p = Process.Start(psi);
        p?.WaitForExit(5000);
    }
}
