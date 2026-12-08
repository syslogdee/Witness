using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using Syslog.Core;

namespace Syslog.Collector;

/// <summary>Settings shared by every listener.</summary>
public sealed class ListenOptions
{
    public IReadOnlyList<string> Hosts { get; set; } = ["0.0.0.0", "::"];
    public int MaxMessage { get; set; } = 65536;
    public int MaxConnections { get; set; } = 2000;
    public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromMinutes(15);
}

/// <summary>Thread-safe counters for one listener.</summary>
public sealed class ListenerCounters
{
    private readonly ConcurrentDictionary<string, long> _c = new(StringComparer.Ordinal);

    public ListenerCounters(params string[] names)
    {
        foreach (var n in names)
        {
            _c[n] = 0;
        }
    }

    public void Add(string name, long n = 1) => _c.AddOrUpdate(name, n, (_, v) => v + n);

    public long this[string name] => _c.TryGetValue(name, out var v) ? v : 0;

    public Dictionary<string, long> Snapshot() => new(_c, StringComparer.Ordinal);
}

/// <summary>
/// Starts and stops every listener: UDP, TCP and TLS syslog. Every frame received is parsed
/// (<see cref="SyslogParser.Parse"/> never throws) and handed to <c>submit</c> (the store's
/// Submit, which never blocks for long), so nothing a sender sends can stop a listener.
/// TCP and TLS accept both RFC 6587 framings on the same port (see <see cref="FrameSplitter"/>).
/// </summary>
public sealed partial class Listeners : IAsyncDisposable
{
    private readonly Action<SyslogRecord> _submit;
    private readonly ListenOptions _o;
    private readonly ILogger _log;
    private readonly CancellationTokenSource _stop = new();
    private readonly List<Socket> _udp = [];
    private readonly List<TcpListener> _tcp = [];
    private readonly List<Task> _loops = [];
    private readonly ConcurrentDictionary<Task, byte> _connections = new();
    private int _open;

    public Listeners(Action<SyslogRecord> submit, ListenOptions options, ILogger<Listeners> log)
    {
        _submit = submit;
        _o = options;
        _log = log;
    }

    public ConcurrentDictionary<string, ListenerCounters> Counters { get; } = new(StringComparer.Ordinal);

    public Dictionary<string, Dictionary<string, long>> Stats() =>
        Counters.ToDictionary(kv => kv.Key, kv => kv.Value.Snapshot(), StringComparer.Ordinal);

    /// <summary>Parses and stores one frame. Returns false (and the caller counts an error)
    /// only if something unexpected failed; a listener loop never stops because of it.</summary>
    private bool Deliver(byte[] frame, string? ip)
    {
        if (frame.Length > _o.MaxMessage)
        {
            frame = frame[.._o.MaxMessage];
        }
        try
        {
            _submit(SyslogParser.Parse(frame, ip, DateTimeOffset.UtcNow));
            return true;
        }
#pragma warning disable CA1031 // a listener must survive anything; the failure is counted and logged
        catch (Exception e)
#pragma warning restore CA1031
        {
            CollectorLog.DeliverFailed(_log, ip ?? "?", e.Message, e);
            return false;
        }
    }

    private static string? Ip(EndPoint? ep)
    {
        if (ep is not IPEndPoint ip)
        {
            return null;
        }
        var a = ip.Address.IsIPv4MappedToIPv6 ? ip.Address.MapToIPv4() : ip.Address;
        if (a.AddressFamily == AddressFamily.InterNetworkV6 && a.ScopeId != 0)
        {
            a = new IPAddress(a.GetAddressBytes());      // drop the %zone suffix
        }
        return a.ToString();
    }

    // ── UDP ──────────────────────────────────────────────────────────────

    /// <summary>Opens UDP on every host; returns how many sockets opened.</summary>
    public int StartUdp(int port, int receiveBufferBytes, int receivers)
    {
        var c = Counters.GetOrAdd($"udp/{port}", _ => new ListenerCounters("received", "bytes", "errors"));
        var opened = 0;
        foreach (var host in _o.Hosts)
        {
            Socket sock;
            try
            {
                var addr = IPAddress.Parse(host);
                sock = new Socket(addr.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                if (addr.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    sock.DualMode = false;
                }
                sock.ReceiveBufferSize = receiveBufferBytes;
                sock.Bind(new IPEndPoint(addr, port));
            }
            catch (Exception e) when (e is SocketException or FormatException)
            {
                CollectorLog.CannotListen(_log, "UDP", host, port, e.Message);
                continue;
            }
            _udp.Add(sock);
            opened++;
            CollectorLog.Listening(_log, "UDP", host, port);
            for (var i = 0; i < Math.Max(1, receivers); i++)
            {
                _loops.Add(Task.Run(() => UdpLoopAsync(sock, c)));
            }
        }
        return opened;
    }

    private async Task UdpLoopAsync(Socket sock, ListenerCounters c)
    {
        var buffer = new byte[65536];
        var from = new SocketAddress(sock.AddressFamily);
        while (!_stop.IsCancellationRequested)
        {
            int n;
            try
            {
                n = await sock.ReceiveFromAsync(buffer, SocketFlags.None, from, _stop.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException)
            {
                c.Add("errors");          // e.g. ICMP port unreachable echoed back; keep listening
                continue;
            }
#pragma warning disable CA1031 // the receive loop must survive anything
            catch (Exception e)
#pragma warning restore CA1031
            {
                c.Add("errors");
                CollectorLog.LoopError(_log, "UDP", e.Message, e);
                await Task.Delay(100, CancellationToken.None).ConfigureAwait(false);
                continue;
            }
            c.Add("received");
            c.Add("bytes", n);
            string? ip = null;
            try
            {
                ip = Ip(new IPEndPoint(sock.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any, 0).Create(from));
            }
            catch (Exception e) when (e is ArgumentException or SocketException)
            {
                c.Add("errors");
            }
            if (!Deliver(buffer.AsSpan(0, n).ToArray(), ip))
            {
                c.Add("errors");
            }
        }
    }

    // ── TCP / TLS ────────────────────────────────────────────────────────

    /// <summary>Opens TCP (or TLS, when a certificate is given) on every host; returns how many opened.</summary>
    public int StartStream(int port, X509Certificate2? certificate = null, bool requireClientCertificate = false)
    {
        var name = $"{(certificate is null ? "tcp" : "tls")}/{port}";
        var c = Counters.GetOrAdd(name, _ => new ListenerCounters(
            "received", "bytes", "connections", "open", "refused", "truncated", "idle_closed", "errors", "tls_failed"));
        var opened = 0;
        foreach (var host in _o.Hosts)
        {
            TcpListener? listener = null;
            try
            {
                var addr = IPAddress.Parse(host);
                listener = new TcpListener(addr, port);
                if (addr.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    listener.Server.DualMode = false;
                }
                listener.Start(512);
            }
            catch (Exception e) when (e is SocketException or FormatException)
            {
                CollectorLog.CannotListen(_log, certificate is null ? "TCP" : "TLS", host, port, e.Message);
                listener?.Dispose();
                continue;
            }
            _tcp.Add(listener);
            opened++;
            CollectorLog.Listening(_log, certificate is null ? "TCP" : "TLS", host, port);
            _loops.Add(Task.Run(() => AcceptLoopAsync(listener, c, certificate, requireClientCertificate)));
        }
        return opened;
    }

    private async Task AcceptLoopAsync(TcpListener listener, ListenerCounters c, X509Certificate2? cert, bool requireClient)
    {
        while (!_stop.IsCancellationRequested)
        {
            Socket client;
            try
            {
                client = await listener.AcceptSocketAsync(_stop.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException)
            {
                c.Add("errors");
                continue;
            }
#pragma warning disable CA1031 // the accept loop must survive anything
            catch (Exception e)
#pragma warning restore CA1031
            {
                c.Add("errors");
                CollectorLog.LoopError(_log, "accept", e.Message, e);
                await Task.Delay(100, CancellationToken.None).ConfigureAwait(false);
                continue;
            }
            if (Volatile.Read(ref _open) >= _o.MaxConnections)
            {
                c.Add("refused");
                client.Dispose();
                continue;
            }
            Interlocked.Increment(ref _open);
            var task = HandleAsync(client, c, cert, requireClient);
            _connections[task] = 0;
            _ = task.ContinueWith(t => _connections.TryRemove(t, out _), TaskScheduler.Default);
        }
    }

    private async Task HandleAsync(Socket client, ListenerCounters c, X509Certificate2? cert, bool requireClient)
    {
        await Task.Yield();
        c.Add("connections");
        c.Add("open");
        var fs = new FrameSplitter(_o.MaxMessage);
        Stream? stream = null;
        string? ip = null;
        try
        {
            ip = Ip(client.RemoteEndPoint);
            client.NoDelay = true;
            stream = new NetworkStream(client, ownsSocket: true);
            if (cert is not null)
            {
                var ssl = new SslStream(stream, leaveInnerStreamOpen: false);
                stream = ssl;
                using var hs = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
                hs.CancelAfter(TimeSpan.FromSeconds(15));
                try
                {
                    await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificate = cert,
                        ClientCertificateRequired = requireClient,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    }, hs.Token).ConfigureAwait(false);
                }
                catch (Exception e) when (e is AuthenticationException or IOException or OperationCanceledException)
                {
                    c.Add("tls_failed");
                    return;
                }
            }
            var buffer = new byte[65536];
            while (!_stop.IsCancellationRequested)
            {
                int n;
                using (var idle = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token))
                {
                    idle.CancelAfter(_o.IdleTimeout);
                    try
                    {
                        n = await stream.ReadAsync(buffer, idle.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (!_stop.IsCancellationRequested)
                    {
                        c.Add("idle_closed");
                        break;
                    }
                }
                if (n == 0)
                {
                    break;
                }
                c.Add("bytes", n);
                var frames = fs.Feed(buffer.AsSpan(0, n));
                foreach (var f in frames)
                {
                    if (!Deliver(f, ip))
                    {
                        c.Add("errors");
                    }
                }
                c.Add("received", frames.Count);
            }
        }
        catch (OperationCanceledException)
        {
            // shutting down
        }
#pragma warning disable CA1031 // one connection's failure must never affect the listener
        catch (Exception e)
#pragma warning restore CA1031
        {
            c.Add("errors");
            if (e is not (IOException or SocketException or ObjectDisposedException or AuthenticationException))
            {
                CollectorLog.ConnectionFailed(_log, ip ?? "?", e.Message, e);
            }
        }
        finally
        {
            foreach (var f in fs.Flush())
            {
                if (!Deliver(f, ip))
                {
                    c.Add("errors");
                }
                c.Add("received");
            }
            c.Add("truncated", fs.Truncated);
            c.Add("open", -1);
            Interlocked.Decrement(ref _open);
            if (stream is not null)
            {
                await stream.DisposeAsync().ConfigureAwait(false);
            }
            else
            {
                client.Dispose();
            }
        }
    }

    // ── shutdown ─────────────────────────────────────────────────────────

    /// <summary>Closes every socket; connections finish delivering what they already received.</summary>
    public async Task StopAsync()
    {
        await _stop.CancelAsync().ConfigureAwait(false);
        foreach (var s in _udp)
        {
            s.Dispose();
        }
        foreach (var t in _tcp)
        {
            t.Stop();
        }
        var all = Task.WhenAll(_loops.Concat(_connections.Keys));
        await Task.WhenAny(all, Task.Delay(TimeSpan.FromSeconds(10))).ConfigureAwait(false);
    }

    public async ValueTask DisposeAsync()
    {
        if (!_stop.IsCancellationRequested)
        {
            await StopAsync().ConfigureAwait(false);
        }
        _stop.Dispose();
    }

    // ── certificates ─────────────────────────────────────────────────────

    /// <summary>
    /// The TLS server certificate, from (in order): the Windows certificate store by thumbprint
    /// (LocalMachine\My), a PFX file, or PEM certificate and key files.
    /// </summary>
    public static X509Certificate2 LoadCertificate(string? thumbprint, string? pfxFile, string? pfxPassword,
                                                   string? pemCertFile, string? pemKeyFile)
    {
        if (!string.IsNullOrWhiteSpace(thumbprint))
        {
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly);
            var found = store.Certificates.Find(X509FindType.FindByThumbprint,
                                                thumbprint.Replace(" ", "", StringComparison.Ordinal), validOnly: false);
            return found.Count > 0 ? found[0]
                : throw new InvalidOperationException($"No certificate with thumbprint {thumbprint} in LocalMachine\\My");
        }
        if (!string.IsNullOrWhiteSpace(pfxFile))
        {
            return X509CertificateLoader.LoadPkcs12FromFile(pfxFile, pfxPassword, X509KeyStorageFlags.MachineKeySet);
        }
        if (!string.IsNullOrWhiteSpace(pemCertFile))
        {
            using var pem = X509Certificate2.CreateFromPemFile(pemCertFile, string.IsNullOrWhiteSpace(pemKeyFile) ? null : pemKeyFile);
            // Re-import so the key is usable by SChannel on Windows.
            return X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pkcs12), null);
        }
        throw new InvalidOperationException("TLS is enabled but no certificate is set (thumbprint, PFX file or PEM files)");
    }
}

internal static partial class CollectorLog
{
    [LoggerMessage(2001, LogLevel.Information, "{Protocol} listening on {Host} port {Port}")]
    public static partial void Listening(ILogger log, string protocol, string host, int port);

    [LoggerMessage(2003, LogLevel.Error, "Could not store a message from {Ip}: {Error}")]
    public static partial void DeliverFailed(ILogger log, string ip, string error, Exception exception);

    [LoggerMessage(2004, LogLevel.Error, "Connection from {Ip} failed unexpectedly: {Error}")]
    public static partial void ConnectionFailed(ILogger log, string ip, string error, Exception exception);

    [LoggerMessage(2005, LogLevel.Error, "Unexpected error in the {Loop} loop (it keeps running): {Error}")]
    public static partial void LoopError(ILogger log, string loop, string error, Exception exception);

    [LoggerMessage(2002, LogLevel.Warning, "{Protocol} on {Host} port {Port}: cannot listen ({Error})")]
    public static partial void CannotListen(ILogger log, string protocol, string host, int port, string error);
}
