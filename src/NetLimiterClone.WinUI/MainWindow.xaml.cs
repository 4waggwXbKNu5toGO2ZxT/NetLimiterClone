using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Microsoft.UI.Windowing;
using NetLimiterClone.Core.Models;
using NetLimiterClone.Core.Monitoring;
using NetLimiterClone.WinUI.VMs;
using Windows.Foundation;
using Windows.UI;

namespace NetLimiterClone.WinUI;

public sealed partial class MainWindow : Window
{
    private readonly ObservableCollection<ProcessRowVM> _visibleRows = new();
    private readonly Dictionary<int, ProcessRowVM> _rows = new();
    private readonly Dictionary<string, Button> _headers = new();
    private readonly Dictionary<string, string> _headerBase = new()
    {
        ["Name"] = "Process", ["Pid"] = "PID", ["User"] = "User",
        ["Down"] = "Down/s", ["Up"] = "Up/s", ["TotUp"] = "Total Up",
        ["TotDown"] = "Total Down", ["Conns"] = "Conns"
    };

    private string _sortKey = "Down";
    private bool _sortDesc = true;
    private string _filter = "";
    private bool _paused;
    private bool _dialogOpen;
    private bool _ticking;
    private int _tickCount;
    private int _skippedTicks;
    private int _cooldownTicks; // adaptive skip after a slow tick so work can't pile up
    private ContentDialog? _currentDialog;
    private IReadOnlyList<SystemStats>? _lastHistory;
    private readonly RowComparer _comparer;
    // MUST stay rooted in a field: as a local, GC could collect its COM wrapper mid-run,
    // silently stopping all ticks (frozen top bar/readings while the window still scrolls).
    private readonly Microsoft.UI.Dispatching.DispatcherQueueTimer _uiTimer;

    public MainWindow()
    {
        InitializeComponent();
        FreezeWatchdog.Start(this.DispatcherQueue);
        _comparer = new RowComparer { Owner = this };

        Title = "NetLimiterClone";
        AppWindow.Resize(new Windows.Graphics.SizeInt32(1340, 900));

        _headers["Name"] = HName; _headers["Pid"] = HPid; _headers["User"] = HUser;
        _headers["Down"] = HDown; _headers["Up"] = HUp; _headers["TotUp"] = HTotUp;
        _headers["TotDown"] = HTotDown; _headers["Conns"] = HConns;

        ProcList.ItemsSource = _visibleRows;
        EnforceBtn.Content = Host.Shaper?.IsRunning == true || (Host.IsAdmin && !Host.SafeMode) ? "Enforcement: ON" : "Enforcement: OFF";
        UpdateSortGlyphs();
        UpdateAdminBadge();
        RefreshRulesUi();

        // auto-close any open dialog on focus loss, which prevents a stuck-modal freeze after alt-tab
        Activated += OnWindowActivated;

        // Keep the rules panel live: limit/block dialogs change rules without touching it.
        // The engine event fires on the caller's thread, so hop to the UI thread.
        Host.Engine.OnRulesChanged += () => DispatcherQueue.TryEnqueue(RefreshRulesUi);

        _uiTimer = DispatcherQueue.CreateTimer();
        _uiTimer.Interval = TimeSpan.FromSeconds(1);
        _uiTimer.Tick += (_, _) => Tick();
        _uiTimer.Start();

        Tick();
    }

    private void OnWindowActivated(object sender, WindowActivatedEventArgs args)
    {
        if (args.WindowActivationState == WindowActivationState.Deactivated && _currentDialog is not null)
        {
            try { _currentDialog.Hide(); } catch { }
        }
    }

    private void UpdateAdminBadge()
    {
        if (Host.IsAdmin)
        {
            AdminBadge.Text = "ADMIN";
            AdminBadge.Foreground = new SolidColorBrush(Color.FromArgb(255, 53, 208, 127));
            ElevateBtn.Visibility = Visibility.Collapsed;
        }
        else
        {
            AdminBadge.Text = "NOT ADMIN";
            AdminBadge.Foreground = new SolidColorBrush(Color.FromArgb(255, 255, 82, 82));
            ElevateBtn.Visibility = Visibility.Visible;
        }
    }

    // Main loop

    private void Tick()
    {
        if (_paused || _ticking) return; // reentrancy guard: never pile up work after resume
        if (_cooldownTicks > 0) { _cooldownTicks--; _skippedTicks++; return; } // drain after slow tick
        _ticking = true;
        var sw = Stopwatch.StartNew();
        try
        {
            // Auto-stand-down before a VPN + WinDivert driver conflict wedges networking.
            if (Host.CheckVpnAutoDisable())
                EnforceBtn.Content = "Enforcement: OFF";
            // Keep the toggle honest: the shaper can also die on its own (failed pump).
            EnforceBtn.Content = Host.Shaper?.IsRunning == true ? "Enforcement: ON" : "Enforcement: OFF";
            // skip heavy UI work while hidden; the monitor keeps running and the next tick syncs everything.
        // NOTE: deliberately NOT using AppWindow.IsVisible / Presenter.State here, because they can
        // get permanently wrong after input (WinUI bug), freezing all readings while the
        // window is clearly visible. Native IsIconic/IsWindowVisible never lie.
        IntPtr hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
        if (NativeWindow.IsIconic(hwnd))
        {
            _skippedTicks++;
            return;
        }

            var sys = Host.Monitor.SnapshotSystem();
            SysDownVal.Text = Host.FormatSpeed(sys.TotalDownloadBps);
            SysUpVal.Text = Host.FormatSpeed(sys.TotalUploadBps);
            ConnsVal.Text = sys.ActiveConnections.ToString();
            ProcsVal.Text = sys.ActiveProcesses.ToString();
            SysLimitVal.Text =
                (sys.NativeDownloadLimit > 0 ? "\u2193" + Host.FormatSpeed(sys.NativeDownloadLimit) : "\u2193\u221E") + " " +
                (sys.NativeUploadLimit > 0 ? "\u2191" + Host.FormatSpeed(sys.NativeUploadLimit) : "\u2191\u221E");

            _lastHistory = sys.History;
            DrawChart(_lastHistory);

            int selPid = (_visibleRows.Count > 0 && ProcList.SelectedItem is ProcessRowVM sv) ? sv.Pid : -1;

            SyncRows(Host.Monitor.SnapshotProcesses());

            if (selPid > 0)
                ProcList.SelectedItem = _visibleRows.FirstOrDefault(v => v.Pid == selPid);

            string modeInfo = Host.Monitor.SourceMode;
            if (!Host.IsAdmin) modeInfo += " (estimates - run as admin for exact)";
            else if (Host.Monitor.EtwError is not null && Host.Monitor.SourceMode != "ETW") modeInfo += $" (etw: {Host.Monitor.EtwError})";
            StatusText.Text = $"source: {modeInfo} | {Host.EnforcementStatus} | {_rows.Count} procs"
                + (Host.Shaper?.IsRunning == true && Host.VpnDetected ? " | WARNING: VPN detected - enforcement WILL break networking while the VPN runs" : "");

            if (++_tickCount % 30 == 0)
                Host.Log($"heartbeat rows={_rows.Count} mode={Host.Monitor.SourceMode} shaper={(Host.Shaper?.IsRunning == true)} lastTickMs={sw.ElapsedMilliseconds} skipped={_skippedTicks} {(Host.Shaper?.IsRunning == true ? Host.Shaper.Stats : "")}");

            if (sw.ElapsedMilliseconds > 500)
            {
                Host.Log($"slow tick: {sw.ElapsedMilliseconds}ms, rows={_rows.Count}");
                // Give the UI thread room to drain: skip the next tick(s) instead of
                // piling another full sort/layout pass on top of the backlog.
                _cooldownTicks = sw.ElapsedMilliseconds > 1500 ? 2 : 1;
            }
        }
        catch (Exception ex)
        {
            StatusText.Text = "tick error: " + ex.Message;
            Host.Log("tick error: " + ex);
        }
        finally
        {
            _ticking = false;
        }
    }

    private void SyncRows(IReadOnlyList<ProcessNetworkInfo> infos)
    {
        var seen = new HashSet<int>();
        foreach (var p in infos)
        {
            seen.Add(p.Pid);
            if (!_rows.TryGetValue(p.Pid, out var vm))
                _rows[p.Pid] = vm = new ProcessRowVM();
            vm.Update(p);
        }
        foreach (var dead in _rows.Keys.Where(pid => !seen.Contains(pid)).ToList())
            _rows.Remove(dead);

        ReapplyOrder();
    }

    private void ReapplyOrder()
    {
        IEnumerable<ProcessRowVM> q = _rows.Values;
        if (_filter.Length > 0)
            q = q.Where(v =>
                v.Name.Contains(_filter, StringComparison.OrdinalIgnoreCase) ||
                v.User.Contains(_filter, StringComparison.OrdinalIgnoreCase) ||
                v.Pid.ToString(CultureInfo.InvariantCulture).Contains(_filter));

        var desired = q.OrderBy(v => v, _comparer).ToList();

        var desiredSet = new HashSet<ProcessRowVM>(desired);
        for (int i = _visibleRows.Count - 1; i >= 0; i--)
            if (!desiredSet.Contains(_visibleRows[i]))
                _visibleRows.RemoveAt(i);

        for (int i = 0; i < desired.Count; i++)
        {
            var item = desired[i];
            int cur = _visibleRows.IndexOf(item);
            if (cur == -1) _visibleRows.Insert(i, item);
            else if (cur != i) _visibleRows.Move(cur, i);
        }
    }

    private sealed class RowComparer : IComparer<ProcessRowVM>
    {
        public MainWindow? Owner;

        // quantize so live values don't reshuffle rows every tick
        private static long Bucket(long v, long step) => v / step;

        public int Compare(ProcessRowVM? a, ProcessRowVM? b)
        {
            if (a is null || b is null) return 0;
            int r = Owner!._sortKey switch
            {
                "Pid" => a.Pid.CompareTo(b.Pid),
                "User" => string.Compare(a.User, b.User, StringComparison.OrdinalIgnoreCase),
                "Down" => Bucket(a.DownRaw, 16 * 1024).CompareTo(Bucket(b.DownRaw, 16 * 1024)),
                "Up" => Bucket(a.UpRaw, 16 * 1024).CompareTo(Bucket(b.UpRaw, 16 * 1024)),
                "TotUp" => Bucket(a.TotalUpRaw, 256 * 1024).CompareTo(Bucket(b.TotalUpRaw, 256 * 1024)),
                "TotDown" => Bucket(a.TotalDownRaw, 256 * 1024).CompareTo(Bucket(b.TotalDownRaw, 256 * 1024)),
                "Conns" => a.ConnsRaw.CompareTo(b.ConnsRaw),
                _ => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase),
            };
            return Owner!._sortDesc ? -r : r;
        }
    }

    // Sorting UI

    private void Sort_Click(object sender, RoutedEventArgs e)
    {
        var key = ((Button)sender).Tag as string ?? "Name";
        if (_sortKey == key) _sortDesc = !_sortDesc;
        else
        {
            _sortKey = key;
            _sortDesc = key is "Name" or "User" ? false : true;
        }
        UpdateSortGlyphs();
        ReapplyOrder();
    }

    private void UpdateSortGlyphs()
    {
        foreach (var kv in _headers)
        {
            string label = _headerBase[kv.Key];
            if (kv.Key == _sortKey)
                label += _sortDesc ? " \u25BC" : " \u25B2";
            kv.Value.Content = label;
        }
    }

    // Toolbar

    private void Filter_TextChanged(object sender, TextChangedEventArgs e)
    {
        _filter = FilterBox.Text?.Trim() ?? "";
        ReapplyOrder();
    }

    private void Pause_Click(object sender, RoutedEventArgs e)
    {
        _paused = PauseBtn.IsChecked == true;
        PauseBtn.Content = _paused ? "Resume" : "Pause";
    }

    private void ToggleRules_Click(object sender, RoutedEventArgs e)
    {
        RulesPanel.Visibility = RulesPanel.Visibility == Visibility.Visible ? Visibility.Collapsed : Visibility.Visible;
    }

    private void ClearSysLimits_Click(object sender, RoutedEventArgs e) => Host.ClearSystemLimits();

    private void ToggleEnforcement_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (Host.Shaper?.IsRunning == true)
            {
                Host.DisableEnforcement();
                EnforceBtn.Content = "Enforcement: OFF";
            }
            else
            {
                // Explicit user action = opt-in to the VPN conflict (sets VpnOverride).
                Host.EnableEnforcement(force: true);
                EnforceBtn.Content = Host.Shaper?.IsRunning == true ? "Enforcement: ON" : "Enforcement: FAILED (see log)";
            }
        }
        catch (Exception ex) { Host.Log("toggle enforcement: " + ex); }
    }

    private void Elevate_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var exe = Environment.ProcessPath;
            if (exe == null) return;
            Process.Start(new ProcessStartInfo(exe) { Verb = "runas", UseShellExecute = true });
            Application.Current.Exit();
        }
        catch { /* user cancelled UAC */ }
    }

    // Dialogs

    private static ProcessRowVM? VmFromSender(object sender)
        => (sender as FrameworkElement)?.DataContext as ProcessRowVM;

    private async void LimitDown_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (VmFromSender(sender) is not { } vm) return;
            await ShowLimitDialogAsync($"Limit {vm.Name}", Direction.Download,
                vm.Info.EffectiveDownloadLimit,
                (dir, bps) => { Host.SetProcessLimit(TargetOf(vm.Info), dir, bps); return Task.CompletedTask; });
        }
        catch (Exception ex) { Host.Log("LimitDown: " + ex); }
    }

    private async void LimitUp_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (VmFromSender(sender) is not { } vm) return;
            await ShowLimitDialogAsync($"Limit {vm.Name}", Direction.Upload,
                vm.Info.EffectiveUploadLimit,
                (dir, bps) => { Host.SetProcessLimit(TargetOf(vm.Info), dir, bps); return Task.CompletedTask; });
        }
        catch (Exception ex) { Host.Log("LimitUp: " + ex); }
    }

    private async void SystemLimit_Click(object sender, RoutedEventArgs e)
    {
        await ShowLimitDialogAsync("System-wide limit", Direction.Both, 0,
            (dir, bps) => { Host.SetSystemLimit(dir, bps); return Task.CompletedTask; });
    }

    private static string TargetOf(ProcessNetworkInfo info)
        => !string.IsNullOrEmpty(info.ExePath) ? info.ExePath : info.ProcessName;

    private async Task ShowLimitDialogAsync(string title, Direction initDir, long currentBps, Func<Direction, long, Task> apply)
    {
        if (_dialogOpen || Content.XamlRoot is null) return;
        _dialogOpen = true;
        try
        {
            var units = new (string label, long mult)[] { ("KB/s", 1024), ("MB/s", 1024 * 1024), ("GB/s", 1024L * 1024 * 1024) };

            var dirCombo = new ComboBox { Width = 150, HorizontalAlignment = HorizontalAlignment.Left };
            foreach (var d in new[] { "Both", "Download", "Upload" }) dirCombo.Items.Add(d);
            dirCombo.SelectedIndex = initDir switch { Direction.Download => 1, Direction.Upload => 2, _ => 0 };

            var valueBox = new TextBox { PlaceholderText = "0 = unlimited", Width = 150 };
            var unitCombo = new ComboBox { Width = 110 };
            foreach (var u in units) unitCombo.Items.Add(u.label);
            unitCombo.SelectedIndex = 0;

            if (currentBps >= units[1].mult) { valueBox.Text = (currentBps / (double)units[1].mult).ToString("0.##"); unitCombo.SelectedIndex = 1; }
            else if (currentBps > 0) { valueBox.Text = (currentBps / (double)units[0].mult).ToString("0.##"); }

            var presetsPanel = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4 };
            foreach (var (label, bps) in new[] { ("64 KB/s", 64L * 1024), ("256 KB/s", 256L * 1024), ("1 MB/s", 1048576L), ("5 MB/s", 5L * 1024 * 1024), ("10 MB/s", 10L * 1024 * 1024) })
            {
                var btn = new Button { Content = label, Padding = new Thickness(8, 2, 8, 2), MinWidth = 0 };
                btn.Click += (_, _) =>
                {
                    valueBox.Text = bps < units[1].mult ? (bps / 1024.0).ToString("0.##") : (bps / 1048576.0).ToString("0.##");
                    unitCombo.SelectedIndex = bps < units[1].mult ? 0 : 1;
                };
                presetsPanel.Children.Add(btn);
            }

            var stack = new StackPanel { Spacing = 12, MinWidth = 340 };
            stack.Children.Add(Label("Direction"));
            stack.Children.Add(dirCombo);
            stack.Children.Add(Label("Speed (0 = unlimited)"));
            var speedRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            speedRow.Children.Add(valueBox);
            speedRow.Children.Add(unitCombo);
            stack.Children.Add(speedRow);
            stack.Children.Add(presetsPanel);

            var dlg = new ContentDialog
            {
                Title = title,
                XamlRoot = Content.XamlRoot,
                PrimaryButtonText = "Apply",
                CloseButtonText = "Cancel",
                DefaultButton = ContentDialogButton.Primary,
                Content = stack
            };

            _currentDialog = dlg;
            ContentDialogResult result;
            try { result = await dlg.ShowAsync(); }
            finally { _currentDialog = null; }
            if (result != ContentDialogResult.Primary) return;

            double.TryParse(valueBox.Text?.Trim(), NumberStyles.Any, CultureInfo.InvariantCulture, out var v);
            long mult = units[Math.Clamp(unitCombo.SelectedIndex, 0, units.Length - 1)].mult;
            long finalBps = (long)(v * mult);
            var finalDir = dirCombo.SelectedIndex switch { 1 => Direction.Download, 2 => Direction.Upload, _ => Direction.Both };
            await apply(finalDir, finalBps);
        }
        finally { _dialogOpen = false; }
    }

    private static TextBlock Label(string t) => new() { Text = t, Foreground = new SolidColorBrush(Color.FromArgb(255, 124, 130, 142)), FontSize = 12 };

    private async void Block_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (VmFromSender(sender) is not { } vm) return;
            if (_dialogOpen || Content.XamlRoot is null) return;
            _dialogOpen = true;
            try
            {
                bool blocking = !vm.IsBlocked;
                var dlg = new ContentDialog
                {
                    Title = blocking ? $"Block {vm.Name}?" : $"Unblock {vm.Name}?",
                    Content = blocking
                        ? "Adds Windows Firewall rules blocking ALL inbound + outbound traffic for this executable."
                        : "Removes firewall block rules for this executable.",
                    PrimaryButtonText = blocking ? "Block" : "Unblock",
                    CloseButtonText = "Cancel",
                    DefaultButton = ContentDialogButton.Primary,
                    XamlRoot = Content.XamlRoot
                };
                _currentDialog = dlg;
                ContentDialogResult blockResult;
                try { blockResult = await dlg.ShowAsync(); }
                finally { _currentDialog = null; }
                if (blockResult == ContentDialogResult.Primary)
                    Host.SetBlocked(vm.Info, blocking);
            }
            finally { _dialogOpen = false; }
        }
        catch (Exception ex) { Host.Log("Block: " + ex); }
    }

    private async void Conns_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (VmFromSender(sender) is not { } vm) return;
            if (_dialogOpen || Content.XamlRoot is null) return;
            _dialogOpen = true;
            try
            {
                var conns = Host.Monitor.GetConnectionsForPid(vm.Pid);
                var sb = new System.Text.StringBuilder();
                sb.AppendLine($"{conns.Count} connection(s) for {vm.Name} (pid {vm.Pid})");
                sb.AppendLine();
                foreach (var c in conns.Take(200))
                    sb.AppendLine($"{c.Protocol,-4} {c.LocalAddress}:{c.LocalPort,-6} -> {c.RemoteAddress}:{c.RemotePort,-6} {StateName(c.State)}");

                var tb = new TextBlock { Text = sb.ToString(), FontFamily = new FontFamily("Consolas"), FontSize = 12, IsTextSelectionEnabled = true };
                var scroll = new ScrollViewer { Content = tb, MaxHeight = 420, Padding = new Thickness(0, 4, 8, 4) };

                var dlg = new ContentDialog
                {
                    Title = $"Connections - {vm.Name}",
                    Content = scroll,
                    CloseButtonText = "Close",
                    XamlRoot = Content.XamlRoot
                };
                _currentDialog = dlg;
                try { await dlg.ShowAsync(); }
                finally { _currentDialog = null; }
            }
            finally { _dialogOpen = false; }
        }
        catch (Exception ex) { Host.Log("Conns: " + ex); }
    }

    private static string StateName(uint s) => s switch
    {
        1 => "CLOSED", 2 => "LISTEN", 3 => "SYN_SENT", 4 => "SYN_RCVD", 5 => "ESTABLISHED",
        6 => "FIN_WAIT1", 7 => "FIN_WAIT2", 8 => "CLOSE_WAIT", 9 => "CLOSING", 10 => "LAST_ACK",
        11 => "TIME_WAIT", 12 => "DELETE_TCB", _ => s.ToString()
    };

    // Rules panel

    private void RefreshRulesUi()
    {
        var rules = Host.Engine.Rules;
        RulesList.ItemsSource = rules.Select(r => new RuleVM(r)).ToList();
        RulesToggleBtn.Content = $"Rules ({rules.Count})";
    }

    private void DeleteRule_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is RuleVM vm)
        {
            Host.Engine.Remove(vm.Rule.Id);
            RefreshRulesUi();
        }
    }

    private void RuleEnabled_Changed(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is RuleVM vm && sender is CheckBox cb)
        {
            vm.Rule.Enabled = cb.IsChecked == true;
            // Route through AddOrUpdate so the toggle actually takes effect: it syncs
            // the token buckets AND the firewall rules. Mutating the flag alone left
            // blocks in the firewall and limits in stale buckets (toggle looked dead).
            Host.Engine.AddOrUpdate(vm.Rule);
        }
    }

    // Chart

    private void Chart_SizeChanged(object sender, SizeChangedEventArgs e) => DrawChart(_lastHistory);

    private void DrawChart(IReadOnlyList<SystemStats>? history)
    {
        ChartCanvas.Children.Clear();
        double w = ChartCanvas.ActualWidth, h = ChartCanvas.ActualHeight;
        if (w <= 0 || h <= 0 || history is null || history.Count < 2) return;

        double maxV = Math.Max(1024, history.Max(s => Math.Max(s.TotalDownloadBps, s.TotalUploadBps)));

        var gridBrush = new SolidColorBrush(Color.FromArgb(255, 38, 43, 54));
        for (int i = 1; i <= 3; i++)
        {
            ChartCanvas.Children.Add(new Line
            {
                X1 = 0, Y1 = h * i / 4, X2 = w, Y2 = h * i / 4,
                Stroke = gridBrush, StrokeThickness = 1
            });
        }

        AddSeries(history, s => s.TotalDownloadBps, w, h, maxV, Color.FromArgb(255, 53, 208, 127));
        AddSeries(history, s => s.TotalUploadBps, w, h, maxV, Color.FromArgb(255, 255, 159, 67));
    }

    private void AddSeries(IReadOnlyList<SystemStats> history, Func<SystemStats, long> val, double w, double h, double maxV, Color color)
    {
        var pc = new PointCollection();
        int n = history.Count;
        for (int i = 0; i < n; i++)
        {
            double x = w * i / (n - 1);
            double y = h - val(history[i]) / maxV * (h - 8) - 4;
            pc.Add(new Point(x, y));
        }
        ChartCanvas.Children.Add(new Polyline
        {
            Points = pc,
            Stroke = new SolidColorBrush(color),
            StrokeThickness = 2,
            StrokeLineJoin = PenLineJoin.Round
        });
    }
}
