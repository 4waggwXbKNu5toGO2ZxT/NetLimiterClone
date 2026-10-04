using System.Runtime.InteropServices;

namespace NetLimiterClone.WinUI;

/// <summary>Authoritative window state via Win32. WinUI's AppWindow can report
/// stale or wrong visibility after input, which froze all UI updates.</summary>
internal static class NativeWindow
{
    [DllImport("user32.dll")]
    public static extern bool IsIconic(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern bool IsWindowVisible(IntPtr hWnd);
}
