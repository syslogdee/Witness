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
/// Executes a rule's actions against one message. Best-effort and non-blocking to ingestion:
/// each action is fire-and-forget on the thread pool and every failure is logged, never thrown
/// back to the listener. All I/O is bounded by <see cref="RoutingSettings.ForwardTimeoutMs"/>.
/// </summary>
public sealed partial class ActionRunner(RoutingSettings settings, Syslog.Reports.EmailSettings email, ILogger<ActionRunner> log)
{
    /// <summary>Runs the actions in order; returns true when a Stop action was reached.</summary>
    public bool Run(IReadOnlyList<RouteAction> actions, SyslogRecord rec, string ruleId)
    {
        var stopped = false;
        foreach (var action in actions)
        {
            switch (action.Type.ToLowerInvariant())
            {
                case "stop":
                    stopped = true;
                    break;
                case "logfile":
                    _ = Task.Run(() => LogFile(action, rec, ruleId));
                    break;
                case "forward":
                    _ = Task.Run(() => ForwardAsync(action, rec));
                    break;
                case "webhook":
                    _ = Task.Run(() => WebhookAsync(action, rec));
                    break;
                case "email":
                    _ = Task.Run(() => EmailAsync(action, rec, ruleId));
                    break;
                case "runprogram":
                    _ = Task.Run(() => RunProgramAsync(action, rec, ruleId));
                    break;
                case "collect":
                    _ = Task.Run(() => CollectAsync(action, rec, ruleId));
                    break;
                default:
                    Log.UnknownAction(log, action.Type, ruleId);
                    break;
            }
        }
        return stopped;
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
            var psi = BuildLaunch(action.Program!, Template(action.Arguments, rec));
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
            var dir = Path.GetFullPath(settings.CollectorsDirectory);
            var program = Path.GetFullPath(action.Program!);
            if (!program.StartsWith(dir, StringComparison.OrdinalIgnoreCase))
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

            var psi = BuildLaunch(program, Template(action.Arguments, rec));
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

    /// <summary>Substitutes {hostname} {sourceip} {eventid} {severity} {appname} {message} into a
    /// command line. Values are quoted to keep one field one argument.</summary>
    internal static string Template(string? template, SyslogRecord rec)
    {
        if (string.IsNullOrEmpty(template))
        {
            return "";
        }
        return template
            .Replace("{hostname}", Quote(rec.Hostname))
            .Replace("{sourceip}", Quote(rec.SourceIp))
            .Replace("{eventid}", Quote(rec.EventId?.ToString(System.Globalization.CultureInfo.InvariantCulture)))
            .Replace("{severity}", Quote(rec.Severity?.ToString(System.Globalization.CultureInfo.InvariantCulture)))
            .Replace("{appname}", Quote(rec.AppName))
            .Replace("{message}", Quote(rec.Message));
    }

    private static string Quote(string? value) => "\"" + (value ?? "").Replace("\"", "'", StringComparison.Ordinal) + "\"";

    /// <summary>Builds the launch info for a program. On Windows, a .ps1 is run through
    /// powershell.exe -File (a script is not directly executable); anything else is run directly.</summary>
    internal static System.Diagnostics.ProcessStartInfo BuildLaunch(string program, string arguments)
    {
        if (program.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase))
        {
            return new System.Diagnostics.ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{program}\" {arguments}".TrimEnd(),
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
        }
        return new System.Diagnostics.ProcessStartInfo
        {
            FileName = program,
            Arguments = arguments,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
    }

    private void LogFile(RouteAction action, SyslogRecord rec, string ruleId)
    {
        try
        {
            var directory = string.IsNullOrWhiteSpace(action.Path) ? settings.LogDirectory : action.Path!;
            Directory.CreateDirectory(directory);
            var file = Path.Combine(directory, $"{SanitizeHost(rec.Hostname)}-{DateTimeOffset.UtcNow:yyyy-MM-dd}.log");
            var line = Format(action, rec);
            File.AppendAllText(file, line + Environment.NewLine);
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

        [LoggerMessage(4103, LogLevel.Warning, "Routing rule {Rule}: runprogram program {Program} is not in Routing:AllowedPrograms; refused")]
        public static partial void ProgramNotAllowed(ILogger log, string rule, string program);

        [LoggerMessage(4105, LogLevel.Information, "Routing rule {Rule}: collect suppressed (fired within {Minutes} min cooldown)")]
        public static partial void CollectSuppressed(ILogger log, string rule, int minutes);
    }
}
