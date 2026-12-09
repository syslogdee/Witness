using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using Syslog.Core;
using Syslog.Core.Snmp;

namespace Syslog.Collector;

/// <summary>Tunables for the SNMP trap listener.</summary>
public sealed class TrapListenOptions
{
    public int Port { get; set; } = 162;
    public int ReceiveBufferMB { get; set; } = 8;
    public int MaxMessage { get; set; } = 65536;

    /// <summary>Community strings to accept for v1/v2c. Empty = accept any (log-only deployments).</summary>
    public IReadOnlyList<string> Communities { get; set; } = [];
}

/// <summary>
/// Listens for SNMP v1/v2c traps on a UDP port and feeds each decoded trap into the same
/// <c>submit</c> pipeline as syslog (so traps are stored, routed, and alerted on identically).
/// Malformed or non-trap datagrams are counted and dropped, never thrown. Runs on the thread pool;
/// startup and shutdown mirror <see cref="Listeners"/>.
/// </summary>
public sealed partial class TrapListener : IAsyncDisposable
{
    private readonly Action<SyslogRecord> _submit;
    private readonly TrapListenOptions _o;
    private readonly ILogger _log;
    private readonly CancellationTokenSource _stop = new();
    private readonly List<Socket> _sockets = [];
    private readonly List<Task> _loops = [];
    private readonly ConcurrentDictionary<string, long> _counters = new(StringComparer.Ordinal);

    public TrapListener(Action<SyslogRecord> submit, TrapListenOptions options, ILogger<TrapListener> log)
    {
        _submit = submit;
        _o = options;
        _log = log;
    }

    public Dictionary<string, long> Stats() => new(_counters, StringComparer.Ordinal);

    /// <summary>Binds the UDP trap port on every host; returns the number bound.</summary>
    public int Start(IEnumerable<string> hosts)
    {
        var opened = 0;
        foreach (var host in hosts)
        {
            if (!IPAddress.TryParse(host, out var addr))
            {
                continue;
            }
            try
            {
                var sock = new Socket(addr.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                sock.ReceiveBufferSize = _o.ReceiveBufferMB * 1024 * 1024;
                sock.Bind(new IPEndPoint(addr, _o.Port));
                _sockets.Add(sock);
                _loops.Add(Task.Run(() => LoopAsync(sock)));
                Log.Listening(_log, "trap/udp", host, _o.Port);
                opened++;
            }
            catch (SocketException e)
            {
                Log.CannotListen(_log, host, _o.Port, e.Message);
            }
        }
        return opened;
    }

    private async Task LoopAsync(Socket sock)
    {
        var buffer = new byte[_o.MaxMessage];
        EndPoint remote = new IPEndPoint(sock.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        while (!_stop.IsCancellationRequested)
        {
            SocketReceiveFromResult result;
            try
            {
                result = await sock.ReceiveFromAsync(buffer, SocketFlags.None, remote, _stop.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (SocketException e)
            {
                if (_stop.IsCancellationRequested)
                {
                    break;
                }
                Increment("socket_errors");
                Log.LoopError(_log, e.Message);
                await Task.Delay(100).ConfigureAwait(false);
                continue;
            }

            Increment("received");
            var n = result.ReceivedBytes;
            if (n <= 0)
            {
                continue;
            }
            var packet = new byte[n];
            Array.Copy(buffer, packet, n);
            var ip = (result.RemoteEndPoint as IPEndPoint)?.Address.ToString();
            Deliver(packet, ip);
        }
    }

    internal void Deliver(byte[] packet, string? ip)
    {
        var trap = SnmpTrapDecoder.Decode(packet);
        if (trap is null)
        {
            Increment("not_a_trap");
            return;
        }
        if (_o.Communities.Count > 0 && trap.Community is not null
            && !_o.Communities.Contains(trap.Community, StringComparer.Ordinal))
        {
            Increment("community_rejected");
            return;
        }
        try
        {
            _submit(SnmpTrapMapper.ToRecord(trap, ip, packet, DateTimeOffset.UtcNow).Normalized());
            Increment("delivered");
        }
#pragma warning disable CA1031 // a single bad trap must never stop the listener
        catch (Exception e)
#pragma warning restore CA1031
        {
            Increment("submit_failed");
            Log.DeliverFailed(_log, ip ?? "?", e.Message);
        }
    }

    private void Increment(string name) => _counters.AddOrUpdate(name, 1, (_, v) => v + 1);

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync().ConfigureAwait(false);
        foreach (var s in _sockets)
        {
            try { s.Dispose(); } catch (ObjectDisposedException) { /* already closed */ }
        }
        try
        {
            await Task.WhenAll(_loops).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            // loops did not end promptly; sockets are already disposed.
        }
        _stop.Dispose();
    }

    private static partial class Log
    {
        [LoggerMessage(4301, LogLevel.Information, "Listening for {Protocol} traps on {Host}:{Port}")]
        public static partial void Listening(ILogger log, string protocol, string host, int port);

        [LoggerMessage(4302, LogLevel.Warning, "Cannot bind trap listener on {Host}:{Port}: {Error}")]
        public static partial void CannotListen(ILogger log, string host, int port, string error);

        [LoggerMessage(4303, LogLevel.Warning, "Trap listener loop error: {Error}")]
        public static partial void LoopError(ILogger log, string error);

        [LoggerMessage(4304, LogLevel.Warning, "Trap deliver failed from {Ip}: {Error}")]
        public static partial void DeliverFailed(ILogger log, string ip, string error);
    }
}
