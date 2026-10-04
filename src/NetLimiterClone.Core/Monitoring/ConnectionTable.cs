using System.Net;
using System.Runtime.InteropServices;
using NetLimiterClone.Core.Interop;

namespace NetLimiterClone.Core.Monitoring;

public sealed record ConnectionEntry(
    int Pid,
    IPAddress LocalAddress, int LocalPort,
    IPAddress RemoteAddress, int RemotePort,
    string Protocol, // TCP/UDP
    uint State
);

public static class ConnectionTable
{
    public static List<ConnectionEntry> GetAll()
    {
        var list = new List<ConnectionEntry>();
        if (!OperatingSystem.IsWindows()) return list;

        try { list.AddRange(GetTcp4()); } catch { }
        try { list.AddRange(GetUdp4()); } catch { }
        try { list.AddRange(GetTcp6()); } catch { }
        try { list.AddRange(GetUdp6()); } catch { }
        return list;
    }

    private static IEnumerable<ConnectionEntry> GetTcp4()
    {
        int size = 0;
        NativeMethods.GetExtendedTcpTable(IntPtr.Zero, ref size, true, NativeMethods.AF_INET, NativeMethods.TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_ALL, 0);
        IntPtr ptr = Marshal.AllocHGlobal(size);
        try
        {
            uint ret = NativeMethods.GetExtendedTcpTable(ptr, ref size, true, NativeMethods.AF_INET, NativeMethods.TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_ALL, 0);
            if (ret != 0) yield break;
            uint num = (uint)Marshal.ReadInt32(ptr);
            IntPtr rowPtr = ptr + sizeof(uint);
            int rowSize = Marshal.SizeOf<NativeMethods.MIB_TCPROW_OWNER_PID>();
            for (int i = 0; i < num; i++)
            {
                var row = Marshal.PtrToStructure<NativeMethods.MIB_TCPROW_OWNER_PID>(rowPtr + i * rowSize);
                yield return new ConnectionEntry(
                    (int)row.owningPid,
                    NativeMethods.DecodeAddress(row.localAddr),
                    NativeMethods.DecodePort(row.localPort),
                    NativeMethods.DecodeAddress(row.remoteAddr),
                    NativeMethods.DecodePort(row.remotePort),
                    "TCP",
                    row.state
                );
            }
        }
        finally { Marshal.FreeHGlobal(ptr); }
    }

    private static IEnumerable<ConnectionEntry> GetUdp4()
    {
        int size = 0;
        NativeMethods.GetExtendedUdpTable(IntPtr.Zero, ref size, true, NativeMethods.AF_INET, NativeMethods.UDP_TABLE_CLASS.UDP_TABLE_OWNER_PID, 0);
        IntPtr ptr = Marshal.AllocHGlobal(size);
        try
        {
            uint ret = NativeMethods.GetExtendedUdpTable(ptr, ref size, true, NativeMethods.AF_INET, NativeMethods.UDP_TABLE_CLASS.UDP_TABLE_OWNER_PID, 0);
            if (ret != 0) yield break;
            uint num = (uint)Marshal.ReadInt32(ptr);
            IntPtr rowPtr = ptr + sizeof(uint);
            int rowSize = Marshal.SizeOf<NativeMethods.MIB_UDPROW_OWNER_PID>();
            for (int i = 0; i < num; i++)
            {
                var row = Marshal.PtrToStructure<NativeMethods.MIB_UDPROW_OWNER_PID>(rowPtr + i * rowSize);
                yield return new ConnectionEntry(
                    (int)row.owningPid,
                    NativeMethods.DecodeAddress(row.localAddr),
                    NativeMethods.DecodePort(row.localPort),
                    IPAddress.Any, 0,
                    "UDP",
                    0
                );
            }
        }
        finally { Marshal.FreeHGlobal(ptr); }
    }

    private static IEnumerable<ConnectionEntry> GetTcp6()
    {
        int size = 0;
        NativeMethods.GetExtendedTcpTable(IntPtr.Zero, ref size, true, NativeMethods.AF_INET6, NativeMethods.TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_ALL, 0);
        IntPtr ptr = Marshal.AllocHGlobal(size);
        try
        {
            uint ret = NativeMethods.GetExtendedTcpTable(ptr, ref size, true, NativeMethods.AF_INET6, NativeMethods.TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_ALL, 0);
            if (ret != 0) yield break;
            uint num = (uint)Marshal.ReadInt32(ptr);
            IntPtr rowPtr = ptr + sizeof(uint);
            int rowSize = Marshal.SizeOf<NativeMethods.MIB_TCP6ROW_OWNER_PID>();
            for (int i = 0; i < num; i++)
            {
                var row = Marshal.PtrToStructure<NativeMethods.MIB_TCP6ROW_OWNER_PID>(rowPtr + i * rowSize);
                yield return new ConnectionEntry(
                    (int)row.owningPid,
                    new IPAddress(row.localAddr),
                    NativeMethods.DecodePort(row.localPort),
                    new IPAddress(row.remoteAddr),
                    NativeMethods.DecodePort(row.remotePort),
                    "TCP",
                    row.state
                );
            }
        }
        finally { Marshal.FreeHGlobal(ptr); }
    }

    private static IEnumerable<ConnectionEntry> GetUdp6()
    {
        int size = 0;
        NativeMethods.GetExtendedUdpTable(IntPtr.Zero, ref size, true, NativeMethods.AF_INET6, NativeMethods.UDP_TABLE_CLASS.UDP_TABLE_OWNER_PID, 0);
        IntPtr ptr = Marshal.AllocHGlobal(size);
        try
        {
            uint ret = NativeMethods.GetExtendedUdpTable(ptr, ref size, true, NativeMethods.AF_INET6, NativeMethods.UDP_TABLE_CLASS.UDP_TABLE_OWNER_PID, 0);
            if (ret != 0) yield break;
            uint num = (uint)Marshal.ReadInt32(ptr);
            IntPtr rowPtr = ptr + sizeof(uint);
            int rowSize = Marshal.SizeOf<NativeMethods.MIB_UDP6ROW_OWNER_PID>();
            for (int i = 0; i < num; i++)
            {
                var row = Marshal.PtrToStructure<NativeMethods.MIB_UDP6ROW_OWNER_PID>(rowPtr + i * rowSize);
                yield return new ConnectionEntry(
                    (int)row.owningPid,
                    new IPAddress(row.localAddr),
                    NativeMethods.DecodePort(row.localPort),
                    IPAddress.IPv6Any, 0,
                    "UDP",
                    0
                );
            }
        }
        finally { Marshal.FreeHGlobal(ptr); }
    }

    // Tries to get per-connection cumulative bytes via GetPerTcpConnectionEStats (needs collection enabled; best on admin)
    // IPv4 TCP only (the EStats row struct below is v4-sized).
    public static bool TryGetTcpBytes(ConnectionEntry c, out ulong bytesIn, out ulong bytesOut)
    {
        bytesIn = bytesOut = 0;
        if (!OperatingSystem.IsWindows()) return false;
        if (c.Protocol != "TCP") return false;
        if (c.LocalAddress.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
        if (c.RemoteAddress.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
        try
        {
            var row = new NativeMethods.MIB_TCPROW
            {
                state = c.State,
                localAddr = BitConverter.ToUInt32(c.LocalAddress.GetAddressBytes(), 0),
                localPort = (uint)IPAddress.HostToNetworkOrder((short)c.LocalPort) & 0xFFFFu,
                remoteAddr = BitConverter.ToUInt32(c.RemoteAddress.GetAddressBytes(), 0),
                remotePort = (uint)IPAddress.HostToNetworkOrder((short)c.RemotePort) & 0xFFFFu
            };
            int rowSize = Marshal.SizeOf<NativeMethods.MIB_TCPROW>();
            IntPtr rowPtr = Marshal.AllocHGlobal(rowSize);
            Marshal.StructureToPtr(row, rowPtr, false);

            var rw = new NativeMethods.TCP_ESTATS_DATA_RW_v0 { EnableCollection = 1 };
            int rwSize = Marshal.SizeOf<NativeMethods.TCP_ESTATS_DATA_RW_v0>();
            IntPtr rwPtr = Marshal.AllocHGlobal(rwSize);
            Marshal.StructureToPtr(rw, rwPtr, false);

            int rodSize = Marshal.SizeOf<NativeMethods.TCP_ESTATS_DATA_ROD_v0>();
            IntPtr rodPtr = Marshal.AllocHGlobal(rodSize);
            try
            {
                int ret = NativeMethods.GetPerTcpConnectionEStats(rowPtr, NativeMethods.TCP_ESTATS_TYPE.TcpConnectionEstatsData,
                    rwPtr, 0, rwSize, IntPtr.Zero, 0, 0, rodPtr, 0, rodSize);
                if (ret == 0)
                {
                    var rod = Marshal.PtrToStructure<NativeMethods.TCP_ESTATS_DATA_ROD_v0>(rodPtr);
                    bytesIn = rod.DataBytesIn;
                    bytesOut = rod.DataBytesOut;
                    return true;
                }
            }
            finally { Marshal.FreeHGlobal(rowPtr); Marshal.FreeHGlobal(rwPtr); Marshal.FreeHGlobal(rodPtr); }
        }
        catch { }
        return false;
    }
}
