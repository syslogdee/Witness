using Microsoft.Extensions.Logging;
using Syslog.Core;

namespace Syslog.Routing;

/// <summary>Tunables for routing actions (bound from appsettings "Routing").</summary>
public sealed class RoutingSettings
{
    public bool Enabled { get; set; }
    public string CatalogFile { get; set; } = "routes.json";

    /// <summary>Where the logfile action writes by default when a rule gives no path.</summary>
    public string LogDirectory { get; set; } = @"D:\SyslogV2\routed";

    /// <summary>Forward actions: milliseconds to wait for a UDP/TCP send before giving up.</summary>
    public int ForwardTimeoutMs { get; set; } = 3000;

    /// <summary>Webhook actions: the shared secret sent as X-Witness-Secret (optional).</summary>
    public string? WebhookSecret { get; set; }

    /// <summary>
    /// Programs the runprogram action may execute, by full path (case-insensitive). Empty means
    /// the action is disabled. This allow-list is the security boundary: a rule can only run a
    /// program an administrator pre-approved here, never an arbitrary path from routes.json.
    /// </summary>
    public string[] AllowedPrograms { get; set; } = [];

    /// <summary>
    /// Actions waiting to run (e-mail, forward, webhook, programs, log files). When the queue is
    /// full, further actions are dropped and counted, so a flood of matching messages can never
    /// exhaust threads, sockets or processes or slow down collection.
    /// </summary>
    public int ActionQueueSize { get; set; } = 2000;

    /// <summary>How many actions run at the same time.</summary>
    public int ActionWorkers { get; set; } = 4;

    /// <summary>
    /// Default limit per rule and action type, for rules without their own flood setting: at
    /// most this many e-mails, forwards, webhooks or program runs a minute (log files are not
    /// limited). 0 = no limit.
    /// </summary>
    public int DefaultActionsPerMinute { get; set; } = 60;

    /// <summary>runprogram actions: milliseconds a spawned program may run before it is killed.</summary>
    public int RunProgramTimeoutMs { get; set; } = 60_000;

    /// <summary>
    /// Folder holding the read-only evidence-collection scripts the `collect` action may run
    /// (e.g. collect-service-hash.ps1). `collect` is deliberately limited to programs inside this
    /// folder, so generated rules can never point at an arbitrary path.
    /// </summary>
    public string CollectorsDirectory { get; set; } = @"D:\SyslogV2\collectors";

    /// <summary>
    /// Minutes a collect action for the same rule is suppressed after it fires once. Prevents a
    /// chatty rule from spawning a collector hundreds of times a minute. 0 disables the cooldown.
    /// </summary>
    public int CollectCooldownMinutes { get; set; } = 5;

    /// <summary>
    /// JWT secret for the read-only API (bound from appsettings "Api"). When the API is enabled
    /// this must be a strong random value; it is never logged.
    /// </summary>
    public string ApiSecret { get; set; } = "";
}


/// <summary>
/// Executes a rule's actions against one message without ever holding up collection: <see cref="Run"/>
/// only decides and queues; a few workers run the queued actions. The queue is bounded and each
/// rule's actions are rate-limited, so a flood of matching (possibly spoofed) messages costs at
/// most a counted, logged drop. Every failure is logged, never thrown back to the listener.
/// </summary>
public sealed partial class ActionRunner : IDisposable
{
    private readonly RoutingSettings settings;
    private readonly Syslog.Reports.EmailSettings email;
    private readonly ILogger<ActionRunner> log;
    private readonly System.Threading.Channels.Channel<(RouteAction Action, SyslogRecord Rec, string RuleId)> _queue;
    private readonly Task[] _workers;
    private readonly FloodSuppressor _rate = new();
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, object> _fileLocks = new(StringComparer.OrdinalIgnoreCase);
    private long _dropped;
    private long _rateLimited;
    private long _lastDropLog;

    public ActionRunner(RoutingSettings settings, Syslog.Reports.EmailSettings email, ILogger<ActionRunner> log)
    {
        this.settings = settings;
        this.email = email;
        this.log = log;
        _queue = System.Threading.Channels.Channel.CreateBounded<(RouteAction, SyslogRecord, string)>(
            new System.Threading.Channels.BoundedChannelOptions(Math.Max(10, settings.ActionQueueSize))
            {
                // Wait (not DropWrite): with Wait, TryWrite on a full queue returns false at once, so the
                // drop is seen and counted; DropWrite would discard silently and still report success.
                FullMode = System.Threading.Channels.BoundedChannelFullMode.Wait,
                SingleWriter = false,
                SingleReader = false,
            });
        _workers = Enumerable.Range(0, Math.Clamp(settings.ActionWorkers, 1, 32)).Select(_ => Task.Run(WorkAsync)).ToArray();
    }

    /// <summary>Actions dropped because the queue was full, and actions skipped by the per-rule limit.</summary>
    public (long Dropped, long RateLimited) Counters => (Interlocked.Read(ref _dropped), Interlocked.Read(ref _rateLimited));

    /// <summary>Queues the actions in order; returns true when a Stop action was reached.</summary>
    public bool Run(IReadOnlyList<RouteAction> actions, SyslogRecord rec, string ruleId, bool ruleHasFloodLimit = false)
    {
        var stopped = false;
        foreach (var action in actions)
        {
            var type = action.Type.ToLowerInvariant();
            switch (type)
            {
                case "stop":
                    stopped = true;
                    continue;
                case "logfile" or "forward" or "webhook" or "email" or "runprogram" or "collect":
                    break;
                default:
                    Log.UnknownAction(log, action.Type, ruleId);
                    continue;
            }
            if (type != "logfile" && !ruleHasFloodLimit && settings.DefaultActionsPerMinute > 0
                && !_rate.TryAcquire(ruleId + "|" + type, settings.DefaultActionsPerMinute, TimeSpan.FromMinutes(1)))
            {
                Interlocked.Increment(ref _rateLimited);
                continue;
            }
            if (!_queue.Writer.TryWrite((action, rec, ruleId)))
            {
                var n = Interlocked.Increment(ref _dropped);
                var now = Environment.TickCount64;
                var last = Interlocked.Read(ref _lastDropLog);
                if (now - last > 60_000 && Interlocked.CompareExchange(ref _lastDropLog, now, last) == last)
                {
                    Log.QueueFull(log, n);
                }
            }
        }
        return stopped;
    }

    private async Task WorkAsync()
    {
        await foreach (var (action, rec, ruleId) in _queue.Reader.ReadAllAsync().ConfigureAwait(false))
        {
            try
            {
                switch (action.Type.ToLowerInvariant())
                {
                    case "logfile":
                        LogFile(action, rec, ruleId);
                        break;
                    case "forward":
                        await ForwardAsync(action, rec).ConfigureAwait(false);
                        break;
                    case "webhook":
                        await WebhookAsync(action, rec).ConfigureAwait(false);
                        break;
                    case "email":
                        await EmailAsync(action, rec, ruleId).ConfigureAwait(false);
                        break;
                    case "runprogram":
                        await RunProgramAsync(action, rec, ruleId).ConfigureAwait(false);
                        break;
                    case "collect":
                        await CollectAsync(action, rec, ruleId).ConfigureAwait(false);
                        break;
                }
            }
#pragma warning disable CA1031 // a worker must survive any single action's failure
            catch (Exception e)
#pragma warning restore CA1031
            {
                Log.ActionFailed(log, action.Type, ruleId, e.Message);
            }
        }
    }

    /// <summary>Stops taking actions and gives the queued ones a few seconds to finish.</summary>
    public void Dispose()
    {
        _queue.Writer.TryComplete();
        Task.WaitAll(_workers, TimeSpan.FromSeconds(5));
    }

    private async Task EmailAsync(RouteAction action, SyslogRecord rec, string ruleId)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(action.To) && !new Syslog.Reports.Mailer(email).Ready)
            {
                Log.ActionFailed(log, "email", ruleId, "email is not configured and the rule has no recipient");
                return;
            }
            var subject = string.IsNullOrWhiteSpace(action.Subject) ? "Witness routed alert" : action.Subject!;
            var body = Format(action, rec);
            // Route to the rule's recipient if given; otherwise the configured default recipients.
            var rcptSettings = string.IsNullOrWhiteSpace(action.To)
                ? email
                : new Syslog.Reports.EmailSettings
                {
                    Enabled = true, Server = email.Server, Port = email.Port, Security = email.Security,
                    Username = email.Username, Password = email.Password, From = email.From,
                    To = [.. action.To!.Split(',', ';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)],
                    TimeoutSeconds = email.TimeoutSeconds,
                };
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(Math.Max(5, email.TimeoutSeconds)));
            await new Syslog.Reports.Mailer(rcptSettings)
                .SendAsync(subject, "<pre>" + System.Net.WebUtility.HtmlEncode(body) + "</pre>", body, null, null, timeout.Token)
                .ConfigureAwait(false);
        }
        catch (Exception e) when (e is System.Net.Mail.SmtpException or IOException or InvalidOperationException
                                      or System.FormatException or OperationCanceledException
                                      or MailKit.Net.Smtp.SmtpCommandException or MailKit.Net.Smtp.SmtpProtocolException)
        {
            Log.ActionFailed(log, "email", ruleId, e.Message);
        }
    }

    private async Task RunProgramAsync(RouteAction action, SyslogRecord rec, string ruleId)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(action.Program))
            {
                Log.ActionFailed(log, "runprogram", ruleId, "program missing");
                return;
            }
            // Security boundary: only a program an admin pre-approved in Routing:AllowedPrograms
            // may run. Paths are compared after resolving to a full, normalised path.
            var allowed = settings.AllowedPrograms
                .Select(p => Path.GetFullPath(p))
                .Contains(Path.GetFullPath(action.Program!), StringComparer.OrdinalIgnoreCase);
            if (!allowed)
            {
                Log.ProgramNotAllowed(log, ruleId, action.Program!);
                return;
            }
            var psi = BuildLaunch(action.Program!, Template(action.Arguments, rec, action.Program!.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase)));
            AddEventEnvironment(psi, rec, ruleId);
            using var proc = System.Diagnostics.Process.Start(psi);
            if (proc is null)
            {
                Log.ActionFailed(log, "runprogram", ruleId, "process did not start");
                return;
            }
            using var timeout = new CancellationTokenSource(settings.RunProgramTimeoutMs);
            try
            {
                await proc.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                try { proc.Kill(entireProcessTree: true); } catch (InvalidOperationException) { /* already gone */ }
                Log.ActionFailed(log, "runprogram", ruleId, $"timed out after {settings.RunProgramTimeoutMs} ms; killed");
            }
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            Log.ActionFailed(log, "runprogram", ruleId, e.Message);
        }
    }

    private readonly FloodSuppressor _collectGate = new();

    /// <summary>
    /// Read-only evidence collection: runs a script from <see cref="RoutingSettings.CollectorsDirectory"/>
    /// with the event templated into its arguments. Non-destructive by construction (the collector
    /// only observes), allow-listed to that folder, and rate-limited by CollectCooldownMinutes.
    /// </summary>
    private async Task CollectAsync(RouteAction action, SyslogRecord rec, string ruleId)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(action.Program))
            {
                Log.ActionFailed(log, "collect", ruleId, "collector missing");
                return;
            }
            // Relative = the program folder (a service's working folder is System32).
            var dir = Path.GetFullPath(settings.CollectorsDirectory, AppContext.BaseDirectory);
            var program = Path.GetFullPath(action.Program!, dir);
            if (!program.StartsWith(dir.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            {
                Log.ActionFailed(log, "collect", ruleId, $"collector must live under {settings.CollectorsDirectory}");
                return;
            }
            if (!File.Exists(program))
            {
                Log.ActionFailed(log, "collect", ruleId, $"collector not found: {program}");
                return;
            }
            if (settings.CollectCooldownMinutes > 0
                && !_collectGate.TryAcquire(ruleId, 1, TimeSpan.FromMinutes(settings.CollectCooldownMinutes)))
            {
                Log.CollectSuppressed(log, ruleId, settings.CollectCooldownMinutes);
                return;
            }

            var psi = BuildLaunch(program, Template(action.Arguments, rec, program.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase)));
            AddEventEnvironment(psi, rec, ruleId);
            using var proc = System.Diagnostics.Process.Start(psi);
            if (proc is null)
            {
                Log.ActionFailed(log, "collect", ruleId, "collector did not start");
                return;
            }
            using var timeout = new CancellationTokenSource(settings.RunProgramTimeoutMs);
            try
            {
                await proc.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                try { proc.Kill(entireProcessTree: true); } catch (InvalidOperationException) { /* gone */ }
                Log.ActionFailed(log, "collect", ruleId, $"timed out after {settings.RunProgramTimeoutMs} ms; killed");
            }
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            Log.ActionFailed(log, "collect", ruleId, e.Message);
        }
    }

    /// <summary>
    /// Builds a program's arguments from a rule's template. The template (written by an
    /// administrator) is split into arguments first, honouring double quotes; only then are
    /// {hostname} {sourceip} {eventid} {severity} {appname} {message} replaced inside each one.
    /// Message content (which a sender controls) therefore always stays inside its own argument,
    /// whatever quotes or backslashes it holds; arguments are passed to the program one by one,
    /// never as a command line. For a PowerShell script, a substituted value that starts with "-"
    /// gets a leading space, so it cannot be taken for a parameter name.
    /// </summary>
    internal static List<string> Template(string? template, SyslogRecord rec, bool powershell = false)
    {
        var args = new List<string>();
        if (string.IsNullOrWhiteSpace(template))
        {
            return args;
        }
        foreach (var token in Split(template))
        {
            var hasField = token.Contains('{', StringComparison.Ordinal);
            var value = token
                .Replace("{hostname}", rec.Hostname ?? "", StringComparison.Ordinal)
                .Replace("{sourceip}", rec.SourceIp ?? "", StringComparison.Ordinal)
                .Replace("{eventid}", rec.EventId?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "", StringComparison.Ordinal)
                .Replace("{severity}", rec.Severity?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "", StringComparison.Ordinal)
                .Replace("{appname}", rec.AppName ?? "", StringComparison.Ordinal)
                .Replace("{message}", rec.Message ?? "", StringComparison.Ordinal)
                .Replace("\0", " ", StringComparison.Ordinal);
            if (powershell && hasField && value.StartsWith('-'))
            {
                value = " " + value;
            }
            args.Add(value);
        }
        return args;
    }

    /// <summary>Splits an administrator's argument template on spaces, keeping "quoted parts" together.</summary>
    private static IEnumerable<string> Split(string template)
    {
        var cur = new System.Text.StringBuilder();
        var quoted = false;
        var any = false;
        foreach (var c in template)
        {
            if (c == '"')
            {
                quoted = !quoted;
                any = true;
            }
            else if (char.IsWhiteSpace(c) && !quoted)
            {
                if (any)
                {
                    yield return cur.ToString();
                }
                cur.Clear();
                any = false;
            }
            else
            {
                cur.Append(c);
                any = true;
            }
        }
        if (any)
        {
            yield return cur.ToString();
        }
    }

    /// <summary>The event's fields as WITNESS_* environment variables: the safest way for a script to read them.</summary>
    private static void AddEventEnvironment(System.Diagnostics.ProcessStartInfo psi, SyslogRecord rec, string ruleId)
    {
        psi.Environment["WITNESS_RULE"] = ruleId;
        psi.Environment["WITNESS_HOSTNAME"] = rec.Hostname ?? "";
        psi.Environment["WITNESS_SOURCEIP"] = rec.SourceIp ?? "";
        psi.Environment["WITNESS_EVENTID"] = rec.EventId?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "";
        psi.Environment["WITNESS_SEVERITY"] = rec.Severity?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "";
        psi.Environment["WITNESS_APPNAME"] = rec.AppName ?? "";
        psi.Environment["WITNESS_MESSAGE"] = (rec.Message ?? "").Replace("\0", " ", StringComparison.Ordinal);
    }

    /// <summary>Builds the launch info for a program, arguments passed one by one. On Windows, a .ps1
    /// is run through powershell.exe -File (a script is not directly executable).</summary>
    internal static System.Diagnostics.ProcessStartInfo BuildLaunch(string program, IReadOnlyList<string> arguments)
    {
        var ps1 = program.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase);
        var psi = new System.Diagnostics.ProcessStartInfo
        {
            FileName = ps1 ? "powershell.exe" : program,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        if (ps1)
        {
            foreach (var a in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", program })
            {
                psi.ArgumentList.Add(a);
            }
        }
        foreach (var a in arguments)
        {
            psi.ArgumentList.Add(a);
        }
        return psi;
    }

    private void LogFile(RouteAction action, SyslogRecord rec, string ruleId)
    {
        try
        {
            // A rule may name a sub-folder, but only inside Routing:LogDirectory: rules are edited in
            // the web console, and must not be able to write files elsewhere on the server.
            var root = Path.GetFullPath(settings.LogDirectory, AppContext.BaseDirectory);
            var directory = string.IsNullOrWhiteSpace(action.Path) ? root : Path.GetFullPath(Path.Combine(root, action.Path!));
            if (!directory.Equals(root, StringComparison.OrdinalIgnoreCase)
                && !directory.StartsWith(root.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            {
                Log.ActionFailed(log, "logfile", ruleId, $"path must be inside {settings.LogDirectory}");
                return;
            }
            Directory.CreateDirectory(directory);
            var file = Path.Combine(directory, $"{SanitizeHost(rec.Hostname)}-{DateTimeOffset.UtcNow:yyyy-MM-dd}.log");
            var line = Format(action, rec);
            lock (_fileLocks.GetOrAdd(file, _ => new object()))
            {
                File.AppendAllText(file, line + Environment.NewLine);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            Log.ActionFailed(log, "logfile", ruleId, e.Message);
        }
    }

    private async Task ForwardAsync(RouteAction action, SyslogRecord rec)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(action.Host) || action.Port is null)
            {
                Log.ActionFailed(log, "forward", "", "host/port missing");
                return;
            }
            var payload = System.Text.Encoding.UTF8.GetBytes(Format(action, rec));
            var protocol = (action.Protocol ?? "udp").ToLowerInvariant();
            using var timeout = new CancellationTokenSource(settings.ForwardTimeoutMs);
            if (protocol == "tcp")
            {
                using var client = new System.Net.Sockets.TcpClient();
                await client.ConnectAsync(action.Host, action.Port.Value, timeout.Token).ConfigureAwait(false);
                await using var stream = client.GetStream();
                await stream.WriteAsync(payload, timeout.Token).ConfigureAwait(false);
            }
            else
            {
                using var client = new System.Net.Sockets.UdpClient();
                await client.SendAsync(payload, action.Host, action.Port.Value, timeout.Token).ConfigureAwait(false);
            }
        }
        catch (Exception e) when (e is System.Net.Sockets.SocketException or OperationCanceledException or IOException)
        {
            Log.ActionFailed(log, "forward", "", e.Message);
        }
    }

    private async Task WebhookAsync(RouteAction action, SyslogRecord rec)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(action.Url))
            {
                Log.ActionFailed(log, "webhook", "", "url missing");
                return;
            }
            using var http = new HttpClient { Timeout = TimeSpan.FromMilliseconds(settings.ForwardTimeoutMs) };
            using var req = new HttpRequestMessage(HttpMethod.Post, action.Url)
            {
                Content = new StringContent(Format(action, rec), System.Text.Encoding.UTF8, "application/json"),
            };
            if (!string.IsNullOrWhiteSpace(settings.WebhookSecret))
            {
                req.Headers.Add("X-Witness-Secret", settings.WebhookSecret);
            }
            using var resp = await http.SendAsync(req, CancellationToken.None).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                Log.ActionFailed(log, "webhook", "", $"HTTP {(int)resp.StatusCode}");
            }
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or UriFormatException or InvalidOperationException)
        {
            Log.ActionFailed(log, "webhook", "", e.Message);
        }
    }

    /// <summary>Formats a message for output. "raw" forwards the original bytes verbatim
    /// (correct for syslog re-emit); "json" emits a compact object of the parsed fields.</summary>
    internal static string Format(RouteAction action, SyslogRecord rec)
    {
        var format = (action.Format ?? "raw").ToLowerInvariant();
        if (format == "json")
        {
            return System.Text.Json.JsonSerializer.Serialize(new
            {
                received_at = rec.ReceivedAt.ToString("o"),
                source_ip = rec.SourceIp,
                hostname = rec.Hostname,
                facility = rec.Facility,
                severity = rec.Severity,
                app_name = rec.AppName,
                event_id = rec.EventId,
                message = rec.Message,
            });
        }
        // raw: original bytes exactly as received
        return System.Text.Encoding.UTF8.GetString(rec.Raw).TrimEnd('\r', '\n');
    }

    internal static string SanitizeHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return "unknown";
        }
        var invalid = Path.GetInvalidFileNameChars();
        var chars = host.Select(c => Array.IndexOf(invalid, c) >= 0 ? '_' : c).ToArray();
        return new string(chars);
    }

    private static partial class Log
    {
        [LoggerMessage(4101, LogLevel.Warning, "Routing action {Type} failed (rule {Rule}): {Error}")]
        public static partial void ActionFailed(ILogger log, string type, string rule, string error);

        [LoggerMessage(4102, LogLevel.Warning, "Routing rule {Rule}: unknown action type {Type}")]
        public static partial void UnknownAction(ILogger log, string type, string rule);

        [LoggerMessage(4110, LogLevel.Warning, "Routing action queue full: {Total} action(s) dropped so far (raise Routing:ActionQueueSize, or limit the rule)")]
        public static partial void QueueFull(ILogger log, long total);

        [LoggerMessage(4103, LogLevel.Warning, "Routing rule {Rule}: runprogram program {Program} is not in Routing:AllowedPrograms; refused")]
        public static partial void ProgramNotAllowed(ILogger log, string rule, string program);

        [LoggerMessage(4105, LogLevel.Information, "Routing rule {Rule}: collect suppressed (fired within {Minutes} min cooldown)")]
        public static partial void CollectSuppressed(ILogger log, string rule, int minutes);
    }
}
