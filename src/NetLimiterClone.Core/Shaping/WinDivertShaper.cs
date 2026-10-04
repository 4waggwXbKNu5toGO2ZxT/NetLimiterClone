using System.Buffers.Binary;
using System.Runtime.InteropServices;
using NetLimiterClone.Core.Monitoring;
using NetLimiterClone.Core.Models;

namespace NetLimiterClone.Core.Shaping;

/// <summary>
/// Real packet-level shaping via WinDivert (kernel interception).
/// Upload handle: "outbound and !loopback and (ip or ipv6)".
/// Download handle: "inbound and !loopback and (ip or ipv6)".
/// For each packet the owning PID is resolved through the connection table and the
/// rule engine returns a verdict: blocked or over-budget packets are dropped (TCP
/// retransmits provide the backoff), everything else is reinjected. Packets that
/// cannot be attributed to a PID still go through system-wide rules.
/// The pump must never block: it is a serial loop handling every packet of a
/// direction system-wide, so any sleep here stalls all traffic.
///
/// Requires admin. WinDivert.dll and WinDivert64.sys must sit next to the exe
/// (they are copied automatically from Core/native).
///
/// Do not run alongside VPN clients (Mullvad, etc.): both hook the same kernel
/// path and the combination breaks networking. See the Host VPN guard.
/// </summary>
public sealed class WinDivertShaper : IDisposable
{
    private const int LAYER_NETWORK = 0;
    private const ushort PROTO_TCP = 6;
    private const ushort PROTO_UDP = 17;
    private const int MAX_CONSECUTIVE_ERRORS = 200;

    private readonly TrafficRuleEngine _engine;
    private readonly TrafficMonitor _monitor;

    private IntPtr _upHandle = IntPtr.Zero;
    private IntPtr _downHandle = IntPtr.Zero;
    private CancellationTokenSource? _cts;
    private Task? _flowMapTask;
    private Task? _upPumpTask;
    private Task? _downPumpTask;

    // Keyed numerically; the lookup runs for every packet, so string keys would allocate.
    private volatile Dictionary<(bool udp, uint ip, int port), int> _flowMap = new();
    // IPv6: keyed by (proto, local port). Local ports are effectively unique per
    // host, so the 16-byte addresses are not needed for attribution.
    private volatile Dictionary<(bool udp, int port), int> _flowMap6 = new();

    public bool IsRunning { get; private set; }
    public string? LastError { get; private set; }

    // diagnostics (per direction)
    public long UpRecv, UpSend, UpDrop, UpSendFail;
    public long DownRecv, DownSend, DownDrop, DownSendFail;

    public string Stats => $"up[recv={Interlocked.Read(ref UpRecv)} send={Interlocked.Read(ref UpSend)} drop={Interlocked.Read(ref UpDrop)} fail={Interlocked.Read(ref UpSendFail)}] " +
                           $"down[recv={Interlocked.Read(ref DownRecv)} send={Interlocked.Read(ref DownSend)} drop={Interlocked.Read(ref DownDrop)} fail={Interlocked.Read(ref DownSendFail)}]";

    private void Count(Direction dir, string which)
    {
        if (dir == Direction.Upload)
        {
            if (which == "recv") Interlocked.Increment(ref UpRecv);
            else if (which == "drop") Interlocked.Increment(ref UpDrop);
            else if (which == "fail") Interlocked.Increment(ref UpSendFail);
            else Interlocked.Increment(ref UpSend);
        }
        else
        {
            if (which == "recv") Interlocked.Increment(ref DownRecv);
            else if (which == "drop") Interlocked.Increment(ref DownDrop);
            else if (which == "fail") Interlocked.Increment(ref DownSendFail);
            else Interlocked.Increment(ref DownSend);
        }
    }

    public WinDivertShaper(TrafficMonitor monitor, TrafficRuleEngine engine)
    {
        _engine = engine;
        _monitor = monitor;
    }

    // P/Invoke. WinDivert 2.2 exports RecvEx/SendEx (the plain Recv/Send are macros).
    // Buffers are pinned once per pump and passed as IntPtr; marshaling byte[] would
    // pin/unpin 64KB on every call, at thousands of calls per second.

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertOpen", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern IntPtr WinDivertOpen(string filter, int layer, short priority, ulong flags);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertClose", SetLastError = true)]
    private static extern bool WinDivertClose(IntPtr handle);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertRecvEx", SetLastError = true)]
    private static extern bool WinDivertRecvEx(IntPtr handle, IntPtr pPacket, uint packetLen, out uint pRecvLen,
        ulong flags, IntPtr pAddr, ref uint pAddrLen, IntPtr lpOverlapped);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertSendEx", SetLastError = true)]
    private static extern bool WinDivertSendEx(IntPtr handle, IntPtr pPacket, uint packetLen, out uint pSendLen,
        ulong flags, IntPtr pAddr, uint addrLen, IntPtr lpOverlapped);

    public void Start()
    {
        if (IsRunning || _upHandle != IntPtr.Zero) return;
        try
        {
            _upHandle = WinDivertOpen("outbound and !loopback and (ip or ipv6)", LAYER_NETWORK, 0, 0);
            ThrowIfBadHandle(_upHandle, "outbound");
            _downHandle = WinDivertOpen("inbound and !loopback and (ip or ipv6)", LAYER_NETWORK, 0, 0);
            ThrowIfBadHandle(_downHandle, "inbound");

            IsRunning = true;
            LastError = null;
            _cts = new CancellationTokenSource();
            StartFlowMapLoop(_cts.Token);

            var ct = _cts.Token;
            _upPumpTask = Task.Run(() => Pump(_upHandle, Direction.Upload, ct), ct);
            _downPumpTask = Task.Run(() => Pump(_downHandle, Direction.Download, ct), ct);
            _upPumpTask.ContinueWith(t => OnPumpExited(Direction.Upload, t), TaskScheduler.Default);
            _downPumpTask.ContinueWith(t => OnPumpExited(Direction.Download, t), TaskScheduler.Default);
        }
        catch (Exception ex)
        {
            IsRunning = false;
            LastError = ex.Message;
            CloseHandles();
        }
    }

    /// <summary>
    /// A pump that exits on its own (fault or unexpected return) flips the shaper to
    /// failed so the UI can show it, instead of silently stopping enforcement.
    /// </summary>
    private void OnPumpExited(Direction dir, Task t)
    {
        if (_cts?.IsCancellationRequested == true) return; // intentional shutdown
        if (t.IsFaulted)
            LastError = $"pump({dir}) died: " + (t.Exception?.GetBaseException().Message ?? "unknown");
        else if (LastError == null)
            LastError = $"pump({dir}) exited unexpectedly";
        IsRunning = false;
    }

    private static void ThrowIfBadHandle(IntPtr h, string what)
    {
        if (h == IntPtr.Zero || h == new IntPtr(-1))
            throw new InvalidOperationException($"WinDivertOpen({what}) failed, win32err={Marshal.GetLastWin32Error()}");
    }

    // flow table

    private void StartFlowMapLoop(CancellationToken ct)
    {
        _flowMapTask = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    var map = new Dictionary<(bool udp, uint ip, int port), int>();
                    var map6 = new Dictionary<(bool udp, int port), int>();
                    foreach (var c in ConnectionTable.GetAll())
                    {
                        var bytes = c.LocalAddress.GetAddressBytes();
                        if (bytes.Length == 4)
                            map[(c.Protocol == "UDP", BitConverter.ToUInt32(bytes, 0), c.LocalPort)] = c.Pid;
                        else if (bytes.Length == 16)
                            map6[(c.Protocol == "UDP", c.LocalPort)] = c.Pid;
                    }
                    _flowMap = map;
                    _flowMap6 = map6;
                }
                catch { }
                // 1s like the monitor poll: a new connection's first packets can only be
                // system-limited until its flow entry arrives, so keep this window short.
                await Task.Delay(1000, ct).ContinueWith(_ => { });
            }
        }, ct);
    }

    /// <summary>Caller guarantees total >= payloadOfs + 4 for IPv4, total >= 44 for IPv6.</summary>
    private int LookupPid(Direction dir, byte[] pkt, int payloadOfs)
    {
        if ((pkt[0] >> 4) == 6)
        {
            // IPv6: fixed 40-byte header (no extension headers; those are reinjected
            // untouched, see NeedsInspection). Ports live at 40..43.
            bool v6udp = pkt[6] == PROTO_UDP;
            int v6port = dir == Direction.Upload
                ? BE16(pkt[40], pkt[41])   // src port
                : BE16(pkt[42], pkt[43]);  // dst port
            return _flowMap6.TryGetValue((v6udp, v6port), out var pid6) ? pid6 : -1;
        }

        bool udp = pkt[9] == PROTO_UDP;
        uint ip;
        int port;

        if (dir == Direction.Upload)
        {
            ip = BinaryPrimitives.ReadUInt32LittleEndian(pkt.AsSpan(12, 4)); // src IP
            port = BE16(pkt[payloadOfs], pkt[payloadOfs + 1]);               // src port
        }
        else
        {
            ip = BinaryPrimitives.ReadUInt32LittleEndian(pkt.AsSpan(16, 4)); // dst IP
            port = BE16(pkt[payloadOfs + 2], pkt[payloadOfs + 3]);           // dst port
        }

        return _flowMap.TryGetValue((udp, ip, port), out var pid) ? pid : -1;
    }

    private static readonly ProcessNetworkInfo UnknownProc = new() { Pid = 0, ProcessName = "" };

    /// <summary>
    /// Resolve a PID to rule-matchable info without inserting placeholders into the
    /// monitor's tracked set. Placeholders carry empty names and match no per-process
    /// rule, so inserting them would grow the table without bound under churn.
    /// </summary>
    private ProcessNetworkInfo ResolveProc(int pid)
    {
        try
        {
            if (_monitor.TryGetProcInfo(pid, out var tracked) &&
                (!string.IsNullOrEmpty(tracked.ProcessName) || !string.IsNullOrEmpty(tracked.ExePath)))
                return tracked;
            var (name, path) = _monitor.ResolveIdentity(pid);
            if (string.IsNullOrEmpty(name) && string.IsNullOrEmpty(path))
                return UnknownProc;
            return new ProcessNetworkInfo { Pid = pid, ProcessName = name, ExePath = path };
        }
        catch { return UnknownProc; }
    }

    // pump

    private void Pump(IntPtr handle, Direction dir, CancellationToken ct)
    {
        var pkt = new byte[65535];
        var addr = new byte[128]; // sizeof(WINDIVERT_ADDRESS) is 64 on x64
        var pktPin = GCHandle.Alloc(pkt, GCHandleType.Pinned);
        var addrPin = GCHandle.Alloc(addr, GCHandleType.Pinned);
        try
        {
            IntPtr pktPtr = pktPin.AddrOfPinnedObject();
            IntPtr addrPtr = addrPin.AddrOfPinnedObject();
            int consecutiveErrors = 0;

            while (!ct.IsCancellationRequested)
            {
                uint addrLen = (uint)addr.Length;
                if (!WinDivertRecvEx(handle, pktPtr, (uint)pkt.Length, out var recvLen, 0, addrPtr, ref addrLen, IntPtr.Zero))
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err == 995 || ct.IsCancellationRequested) break; // ERROR_OPERATION_ABORTED (handle closed)
                    if (++consecutiveErrors > MAX_CONSECUTIVE_ERRORS)
                    {
                        LastError = $"pump({dir}): recv failing, win32err={err}";
                        break;
                    }
                    Thread.Sleep(10);
                    continue;
                }
                consecutiveErrors = 0;

                int total = (int)recvLen;
                Count(dir, "recv");
                if (NeedsInspection(pkt, total))
                {
                    bool isV6 = (pkt[0] >> 4) == 6;
                    int ofs = isV6 ? 40 : (pkt[0] & 0x0F) * 4;
                    int pid = LookupPid(dir, pkt, ofs);
                    PacketVerdict verdict = pid > 0
                        ? _engine.TryAdmitPacket(ResolveProc(pid), total, dir)
                        : _engine.TryAdmitUnknown(total, dir);
                    if (verdict == PacketVerdict.Pass)
                    {
                        Reinject(handle, pktPtr, recvLen, addrPtr, addrLen, dir);
                    }
                    else Count(dir, "drop");
                    // Drop: block rule or over budget. TCP retransmits when unblocked.
                }
                else
                {
                    // non-TCP/UDP, fragment continuation or malformed: reinject untouched
                    Reinject(handle, pktPtr, recvLen, addrPtr, addrLen, dir);
                }
            }
        }
        catch (Exception ex)
        {
            LastError = $"pump({dir}): " + ex.Message;
        }
        finally
        {
            pktPin.Free();
            addrPin.Free();
        }
    }

    private void Reinject(IntPtr handle, IntPtr pktPtr, uint len, IntPtr addrPtr, uint addrLen, Direction dir)
    {
        if (!WinDivertSendEx(handle, pktPtr, len, out _, 0, addrPtr, addrLen, IntPtr.Zero))
        {
            Count(dir, "fail");
            Thread.Sleep(1); // transient kernel queue pressure; packet dropped, TCP recovers
            int err = Marshal.GetLastWin32Error();
            if (err != 0 && LastError == null) LastError = $"send win32err={err}";
        }
        else Count(dir, "send");
    }

    /// <summary>True if this is a TCP/UDP first fragment with a readable port header.
    /// Handles IPv4 and IPv6 (without extension headers; those are reinjected
    /// untouched rather than mis-attributed).</summary>
    private static bool NeedsInspection(byte[] b, int total)
    {
        if (total < 20) return false;
        int ver = b[0] >> 4;
        if (ver == 6)
        {
            // Fixed 40-byte header + 4 bytes of ports. Extension headers (Hop-by-Hop 0,
            // Routing 43, Fragment 44, DestOpts 60, ...) move the ports. A packet whose
            // first next-header isn't TCP/UDP is reinjected untouched, never guessed at.
            if (total < 44) return false;
            byte next = b[6];
            return next == PROTO_TCP || next == PROTO_UDP;
        }
        if (ver != 4) return false;
        int ihl = (b[0] & 0x0F) * 4;
        if (ihl < 20 || ihl + 4 > total) return false;
        ushort proto = b[9];
        if (proto != PROTO_TCP && proto != PROTO_UDP) return false;
        // non-first fragments carry no L4 header; reading ports there would be garbage
        int fragOffset = ((b[6] & 0x1F) << 8) | b[7];
        return fragOffset == 0;
    }

    private static int BE16(byte hi, byte lo) => (hi << 8) | lo;

    private void CloseHandles()
    {
        foreach (var h in new[] { _upHandle, _downHandle })
            if (h != IntPtr.Zero && h != new IntPtr(-1))
                try { WinDivertClose(h); } catch { }
        _upHandle = _downHandle = IntPtr.Zero;
    }

    public void Dispose()
    {
        try { _cts?.Cancel(); } catch { }
        CloseHandles();
        IsRunning = false;
        try { _cts?.Dispose(); } catch { }
    }
}
