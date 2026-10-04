# NetLimiterClone

A Windows per-process network monitor and traffic limiter built with WinUI 3 and .NET 8. It shows which processes are using bandwidth and can block or rate-limit them.

## What it does

- Live per-process upload and download rates, plus totals and connection counts
- Per-process and system-wide rate limits
- Block or unblock a process through the Windows Firewall
- System-wide totals and a rolling history graph

## How bandwidth is attributed

Three sources are used, in priority order:

1. The ETW kernel TCP/IP provider for accurate per-process byte counts, including UDP. Requires administrator rights.
2. Per-connection TCP statistics from `GetPerTcpConnectionEStats` as a fallback.
3. A proportional estimate by connection count when neither of the above is available. Estimated values are shown with a `~`.

## How shaping works

Traffic is shaped at the packet level with WinDivert. For each packet the shaper resolves the owning PID through the connection table and asks the rule engine for a verdict. Packets are then passed back through or dropped. Blocked and over-budget packets are dropped, and TCP retransmission provides the backoff. Packets that cannot be attributed to a process still go through system-wide rules.

## Requirements

- Windows 10 1809 or later
- .NET 8 SDK to build
- Administrator rights for enforcement and ETW accounting

## Build and run

```
dotnet build NetLimiterClone.sln -c Debug -p:Platform=x64
```

Run the app as administrator:

```
src\NetLimiterClone.WinUI\bin\x64\Debug\net8.0-windows10.0.19041.0\NetLimiterClone.WinUI.exe
```

Command line flags:

- `--safe`: skip rule loading and kernel enforcement. Useful if a stale rule breaks networking.
- `--no-etw`: disable the ETW kernel trace session.

## Project layout

- `src/NetLimiterClone.Core`: monitoring, rules, and shaping, with no UI dependencies
- `src/NetLimiterClone.WinUI`: the WinUI 3 desktop app
- `tools/ShaperStress`: a small console harness that drives only the shaper and rule engine

## WinDivert

The shaper uses WinDivert. `WinDivert.dll` and `WinDivert64.sys` live in `src/NetLimiterClone.Core/native/` and are copied next to the executable on build. WinDivert is licensed under the LGPL; see `src/NetLimiterClone.Core/native/WinDivert-LICENSE`.

## Warning

Do not run enforcement alongside a VPN client (Mullvad, WireGuard, Tailscale, and similar). Both hook the same kernel network path and the combination can break networking. The app detects common VPN clients and disables enforcement automatically, but it can still be enabled manually at your own risk.
