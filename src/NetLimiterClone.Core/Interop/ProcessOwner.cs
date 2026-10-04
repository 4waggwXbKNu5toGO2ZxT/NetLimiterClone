using System.Runtime.InteropServices;
using System.Text;

namespace NetLimiterClone.Core.Interop;

/// <summary>
/// Resolves the owning user (SID + account name) of a process via its token.
/// Works for most processes without full admin; elevated/system processes may fail.
/// </summary>
public static class ProcessOwner
{
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint TOKEN_QUERY = 0x0008;
    private const int TokenUserClass = 1;

    public static (string sid, string account)? Get(int pid)
    {
        if (!OperatingSystem.IsWindows()) return null;
        IntPtr proc = IntPtr.Zero, tok = IntPtr.Zero, tokInfo = IntPtr.Zero;
        try
        {
            proc = NativeMethods.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (proc == IntPtr.Zero) return null;
            if (!NativeMethods.OpenProcessToken(proc, TOKEN_QUERY, out tok)) return null;

            uint len = 0;
            NativeMethods.GetTokenInformation(tok, TokenUserClass, IntPtr.Zero, 0, out len);
            if (len == 0) return null;
            tokInfo = Marshal.AllocHGlobal((int)len);
            if (!NativeMethods.GetTokenInformation(tok, TokenUserClass, tokInfo, len, out _)) return null;

            // TOKEN_USER { SID_AND_ATTRIBUTES User } -> first pointer is the SID
            IntPtr sidPtr = Marshal.ReadIntPtr(tokInfo);
            if (sidPtr == IntPtr.Zero) return null;

            string sid = SidToString(sidPtr);
            string acct = LookupAccount(sidPtr);
            if (sid.Length == 0 && acct.Length == 0) return null;
            return (sid, acct);
        }
        catch { return null; }
        finally
        {
            if (tokInfo != IntPtr.Zero) Marshal.FreeHGlobal(tokInfo);
            if (tok != IntPtr.Zero) NativeMethods.CloseHandle(tok);
            if (proc != IntPtr.Zero) NativeMethods.CloseHandle(proc);
        }
    }

    private static string SidToString(IntPtr sidPtr)
    {
        try
        {
            if (NativeMethods.ConvertSidToStringSidW(sidPtr, out var strPtr))
            {
                using var sb = new AutoFree(strPtr);
                return Marshal.PtrToStringUni(strPtr) ?? "";
            }
        }
        catch { }
        return "";
    }

    private static string LookupAccount(IntPtr sidPtr)
    {
        try
        {
            uint nameLen = 0, domLen = 0;
            NativeMethods.LookupAccountSidW(null, sidPtr, null!, ref nameLen, null!, ref domLen, out _);
            if (nameLen == 0) return "";
            var name = new StringBuilder((int)nameLen);
            var dom = new StringBuilder((int)Math.Max(domLen, 1u));
            if (NativeMethods.LookupAccountSidW(null, sidPtr, name, ref nameLen, dom, ref domLen, out _))
                return dom.Length > 0 ? $"{dom}\\{name}" : name.ToString();
        }
        catch { }
        return "";
    }

    private sealed class AutoFree : IDisposable
    {
        private IntPtr _p;
        public AutoFree(IntPtr p) => _p = p;
        public void Dispose() { if (_p != IntPtr.Zero) { NativeMethods.LocalFree(_p); _p = IntPtr.Zero; } }
    }
}
