using System.Runtime.InteropServices;

namespace NetLimiterClone.WinUI;

/// <summary>
/// Watches the UI thread; when it stops pumping for >8s writes a minidump next to the
/// exe so the blocking stack can be analyzed post-mortem instead of guessed at.
/// </summary>
public static class FreezeWatchdog
{
    [DllImport("dbghelp.dll", SetLastError = true)]
    private static extern bool MiniDumpWriteDump(IntPtr hProcess, uint processId, IntPtr hFile, int dumpType,
        IntPtr exceptionParam, IntPtr userStreamParam, IntPtr callbackParam);

    private const int MiniDumpNormal = 0x0;
    private const int MiniDumpWithDataSegs = 0x1;
    private const int MiniDumpWithHandleData = 0x4;

    private static long _uiBeat = DateTime.UtcNow.Ticks;
    private static int _dumpTaken;

    public static void Start(Microsoft.UI.Dispatching.DispatcherQueue dq)
    {
        _ = Task.Run(async () =>
        {
            while (true)
            {
                await Task.Delay(1500);
                dq.TryEnqueue(() => Volatile.Write(ref _uiBeat, DateTime.UtcNow.Ticks));
                await Task.Delay(3000);
                long idleSecs = (DateTime.UtcNow.Ticks - Volatile.Read(ref _uiBeat)) / TimeSpan.TicksPerSecond;
                if (idleSecs >= 8 && Interlocked.Exchange(ref _dumpTaken, 1) == 0)
                {
                    try
                    {
                        string path = Path.Combine(AppContext.BaseDirectory, $"ui_freeze_{DateTime.Now:HHmmss}.dmp");
                        using var fs = File.Create(path);
                        MiniDumpWriteDump(System.Diagnostics.Process.GetCurrentProcess().Handle,
                            (uint)Environment.ProcessId, fs.SafeFileHandle.DangerousGetHandle(),
                            MiniDumpWithDataSegs | MiniDumpWithHandleData,
                            IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                        Host.Log($"watchdog: UI unresponsive {idleSecs}s -> dump: {Path.GetFileName(path)}");
                    }
                    catch { }
                }
                if (idleSecs < 8) Volatile.Write(ref _dumpTaken, 0);
            }
        });
    }
}
