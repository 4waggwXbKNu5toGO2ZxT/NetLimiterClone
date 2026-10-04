using System.ComponentModel;
using System.Runtime.CompilerServices;
using NetLimiterClone.Core.Models;

namespace NetLimiterClone.WinUI.VMs;

public sealed class ProcessRowVM : INotifyPropertyChanged
{
    public int Pid { get; private set; }
    public ProcessNetworkInfo Info { get; private set; } = new();

    // raw sort values
    public long DownRaw;
    public long UpRaw;
    public long TotalUpRaw;
    public long TotalDownRaw;
    public int ConnsRaw;

    private string _name = "";
    public string Name { get => _name; private set => Set(ref _name, value); }

    private string _user = "";
    public string User { get => _user; private set => Set(ref _user, value); }

    private string _down = "";
    public string Down { get => _down; private set => Set(ref _down, value); }

    private string _up = "";
    public string Up { get => _up; private set => Set(ref _up, value); }

    private string _totUp = "";
    public string TotUp { get => _totUp; private set => Set(ref _totUp, value); }

    private string _totDown = "";
    public string TotDown { get => _totDown; private set => Set(ref _totDown, value); }

    private string _conns = "";
    public string Conns { get => _conns; private set => Set(ref _conns, value); }

    private string _limits = "∞";
    public string Limits { get => _limits; private set => Set(ref _limits, value); }

    private string _blockLabel = "Block";
    public string BlockLabel { get => _blockLabel; private set => Set(ref _blockLabel, value); }

    private bool _isBlocked;
    public bool IsBlocked { get => _isBlocked; private set => Set(ref _isBlocked, value); }

    public void Update(ProcessNetworkInfo p)
    {
        Info = p;
        Pid = p.Pid;
        Name = string.IsNullOrEmpty(p.ProcessName) ? $"pid:{p.Pid}" : p.ProcessName;
        User = p.UserName;
        DownRaw = p.DownloadBps;
        UpRaw = p.UploadBps;
        TotalUpRaw = p.TotalUploadBytes;
        TotalDownRaw = p.TotalDownloadBytes;
        ConnsRaw = p.ConnectionCount;

        bool est = Host.Monitor.SourceMode == "estimate";
        Down = (est ? "~" : "") + Host.FormatSpeed(p.DownloadBps);
        Up = (est ? "~" : "") + Host.FormatSpeed(p.UploadBps);
        TotUp = Host.FormatBytes(p.TotalUploadBytes);
        TotDown = Host.FormatBytes(p.TotalDownloadBytes);
        Conns = p.ConnectionCount.ToString();
        IsBlocked = p.IsBlocked;

        if (p.IsBlocked) Limits = "BLOCKED";
        else
        {
            string d = p.EffectiveDownloadLimit > 0 ? "↓" + Host.FormatSpeed(p.EffectiveDownloadLimit) : "↓∞";
            string u = p.EffectiveUploadLimit > 0 ? "↑" + Host.FormatSpeed(p.EffectiveUploadLimit) : "↑∞";
            Limits = $"{d} {u}";
        }
        BlockLabel = p.IsBlocked ? "Unblock" : "Block";
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    private void Set<T>(ref T field, T value, [CallerMemberName] string? prop = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return;
        field = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(prop));
    }
}

public sealed class RuleVM
{
    public TrafficRule Rule { get; }
    public RuleVM(TrafficRule rule) => Rule = rule;
    public string Name => Rule.Name;
    public string TargetType => Rule.TargetType.ToString();
    public string Target => Rule.Target;
    public string Direction => Rule.Direction.ToString();
    public string Action => Rule.Action.ToString();
    public string Limit => Rule.DisplayLimit;
}
