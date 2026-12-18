using Syslog.Collector;
using Syslog.Storage;

namespace Syslog.Service;

#pragma warning disable CA1819 // settings arrays are bound from appsettings.json

/// <summary>Everything in appsettings.json, bound by section.</summary>
public sealed class Settings
{
    /// <summary>
    /// Fills list defaults after binding. (The .NET settings binder adds configured list items
    /// to any defaults set in code instead of replacing them, so lists start empty and get
    /// their defaults here, only when the file leaves them out.) Also removes duplicates.
    /// </summary>
    public Settings WithDefaults()
    {
        Listen.Hosts = Listen.Hosts.Length == 0 ? ["0.0.0.0", "::"] : Listen.Hosts.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        Tcp.Ports = Tcp.Ports.Length == 0 ? [1468, 601] : Tcp.Ports.Distinct().ToArray();
        Syslog.Reports.HostAliasFile.Apply(Hosts, HostAliasesFile);     // names set from the console
        Syslog.Reports.SiteSettingsFile.Apply(Reports, Email, SiteSettingsFile);    // report schedule and recipients set from the console
        Syslog.Reports.Watchlist.SiteFile = WatchlistSiteFile;          // business hours, rule choices set from the console
        return this;
    }

    /// <summary>Report schedule and e-mail recipients set from the console (laid over Reports and Email).</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string SiteSettingsFile => Path.Combine(DataDirectory, "site-settings.json");

    /// <summary>Watchlist choices set from the console (laid over watchlist.json).</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string WatchlistSiteFile => Path.Combine(DataDirectory, "watchlist-site.json");

    /// <summary>Sender names set from the console (laid over Hosts:Aliases).</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string HostAliasesFile => Path.Combine(DataDirectory, "host-aliases.json");

    public DatabaseSettings Database { get; set; } = new();
    public ListenSettings Listen { get; set; } = new();
    public UdpSettings Udp { get; set; } = new();
    public TcpSettings Tcp { get; set; } = new();
    public TlsSettings Tls { get; set; } = new();
    public SnmpSettings Snmp { get; set; } = new();
    public StatusSettings Status { get; set; } = new();
    public LogSettings Log { get; set; } = new();
    public CompareSettings Compare { get; set; } = new();
    public Syslog.Reports.ReportSettings Reports { get; set; } = new();
    public Syslog.Reports.EmailSettings Email { get; set; } = new();
    public Syslog.Ops.BackupSettings Backup { get; set; } = new();
    public Syslog.Ops.HealthSettings Health { get; set; } = new();
    public Syslog.Reports.HostSettings Hosts { get; set; } = new();
    public Syslog.Ops.HostLogSettings HostLogs { get; set; } = new();
    public Syslog.Ops.AlertSettings Alerts { get; set; } = new();
    public Syslog.Routing.RoutingSettings Routing { get; set; } = new();
    public Syslog.Api.ApiOptions Api { get; set; } = new();

    /// <summary>The data folder (where status.json is): users, the token signing key, login state, the console certificate.</summary>
    public string DataDirectory => StatusDir;

    internal string StatusDir => Path.GetDirectoryName(Path.GetFullPath(string.IsNullOrWhiteSpace(Status.File) ? "status.json" : Status.File))!;

    /// <summary>The file Witness Notifier reads: Alerts:File, else alerts.json beside status.json.</summary>
    public string AlertsFile => !string.IsNullOrWhiteSpace(Alerts.File) ? Alerts.File : Path.Combine(StatusDir, "alerts.json");

    public string AlertsStateFile => Path.Combine(StatusDir, "alerts_state.json");

    /// <summary>Where the health monitor writes its state: Health:File, else health.json beside status.json.</summary>
    public string HealthFile => !string.IsNullOrWhiteSpace(Health.File) ? Health.File
        : Path.Combine(Path.GetDirectoryName(Path.GetFullPath(string.IsNullOrWhiteSpace(Status.File) ? "status.json" : Status.File))!, "health.json");

    public StoreOptions ToStoreOptions() => new()
    {
        ConnectionString = Database.ConnectionString,
        SpoolDirectory = Database.SpoolDirectory,
        RetentionDays = Database.RetentionDays,
        BatchSize = Database.BatchSize,
        FlushInterval = TimeSpan.FromSeconds(Database.FlushIntervalSeconds),
    };

    public ListenOptions ToListenOptions() => new()
    {
        Hosts = Listen.Hosts,
        MaxMessage = Listen.MaxMessage,
        MaxConnections = Listen.MaxConnections,
        IdleTimeout = TimeSpan.FromSeconds(Listen.IdleTimeoutSeconds),
    };

    /// <summary>Problems that would stop the service from working, in plain words.</summary>
    public List<string> Validate()
    {
        var p = new List<string>();
        if (string.IsNullOrWhiteSpace(Database.ConnectionString) || Database.ConnectionString.Contains("CHANGE_ME", StringComparison.Ordinal))
        {
            p.Add("Database:ConnectionString is not set (still CHANGE_ME)");
        }
        if (string.IsNullOrWhiteSpace(Database.SpoolDirectory))
        {
            p.Add("Database:SpoolDirectory is empty");
        }
        if (Database.RetentionDays < 1)
        {
            p.Add("Database:RetentionDays must be at least 1");
        }
        if (Listen.Hosts.Length == 0)
        {
            p.Add("Listen:Hosts is empty");
        }
        foreach (var h in Listen.Hosts)
        {
            if (!System.Net.IPAddress.TryParse(h, out _))
            {
                p.Add($"Listen:Hosts has \"{h}\", which is not an IP address");
            }
        }
        if (Listen.MaxMessage is < 480 or > 1048576)
        {
            p.Add("Listen:MaxMessage must be between 480 and 1048576");
        }
        var ports = Ports().ToList();
        foreach (var dup in ports.GroupBy(x => x).Where(g => g.Count() > 1))
        {
            p.Add($"{dup.Key.Protocol} port {dup.Key.Port} is configured twice");
        }
        if (ports.Any(x => x.Port is < 1 or > 65535))
        {
            p.Add("a port is outside 1-65535");
        }
        if (!Udp.Enabled && !Tcp.Enabled && !Tls.Enabled)
        {
            p.Add("Udp, Tcp and Tls are all disabled: nothing would be received");
        }
        if (Email.Enabled && (string.IsNullOrWhiteSpace(Email.Server) || string.IsNullOrWhiteSpace(Email.From) || Email.To.Length == 0))
        {
            p.Add("Email is enabled but Server, From or To is empty");
        }
        foreach (var (name, value) in new[] { ("Reports:DailyAt", Reports.DailyAt), ("Reports:WeeklyAt", Reports.WeeklyAt) })
        {
            if (!TimeOnly.TryParse(value, System.Globalization.CultureInfo.InvariantCulture, out _))
            {
                p.Add($"{name} must be a time like 06:00");
            }
        }
        foreach (var (name, value) in new[] { ("Alerts:EmailMinimum", Alerts.EmailMinimum), ("Alerts:NotifyMinimum", Alerts.NotifyMinimum) })
        {
            if (value is not ("high" or "medium" or "low" or "none"))
            {
                p.Add($"{name} must be high, medium, low or none");
            }
        }
        foreach (var (name, value) in new[] { ("Backup:At", Backup.At), ("Backup:RestoreTestAt", Backup.RestoreTestAt) })
        {
            if (!TimeSpan.TryParseExact(value, @"hh\:mm", System.Globalization.CultureInfo.InvariantCulture, out _))
            {
                p.Add($"{name} must be a time like 01:30");
            }
        }
        if (!Enum.GetNames<DayOfWeek>().Any(d => d.StartsWith(Backup.RestoreTestDay ?? "", StringComparison.OrdinalIgnoreCase)) || string.IsNullOrWhiteSpace(Backup.RestoreTestDay))
        {
            p.Add("Backup:RestoreTestDay must be a day such as Sun");
        }
        if (Backup.TimeLimitMinutes is < 1 or > 1440)
        {
            p.Add("Backup:TimeLimitMinutes must be between 1 and 1440 minutes");
        }
        if (Backup.Enabled)
        {
            if (string.IsNullOrWhiteSpace(Backup.Directory))
            {
                p.Add("Backup:Directory is empty");
            }
            if (Backup.ConnectionString.Contains("CHANGE_ME", StringComparison.Ordinal))
            {
                p.Add("Backup:ConnectionString is not set (still CHANGE_ME): the syslog_backup password");
            }
            if (Backup.KeepDays < 1 || Backup.KeepAtLeast < 1)
            {
                p.Add("Backup:KeepDays and Backup:KeepAtLeast must be at least 1");
            }
            if (Backup.RestoreTestPort is < 1024 or > 65535 || Ports().Any(x => x.Port == Backup.RestoreTestPort))
            {
                p.Add("Backup:RestoreTestPort must be a free port between 1024 and 65535");
            }
        }
        if (Tls.Enabled && string.IsNullOrWhiteSpace(Tls.CertificateThumbprint) && string.IsNullOrWhiteSpace(Tls.PfxFile)
            && string.IsNullOrWhiteSpace(Tls.PemCertificateFile))
        {
            p.Add("Tls is enabled but no certificate is set (CertificateThumbprint, PfxFile or PemCertificateFile)");
        }
        return p;
    }

    /// <summary>Every port the service listens on, for firewall rules.</summary>
    public IEnumerable<(string Protocol, int Port)> Ports()
    {
        if (Udp.Enabled)
        {
            yield return ("UDP", Udp.Port);
        }
        if (Tcp.Enabled)
        {
            foreach (var p in Tcp.Ports)
            {
                yield return ("TCP", p);
            }
        }
        if (Tls.Enabled)
        {
            yield return ("TCP", Tls.Port);
        }
    }
}

public sealed class DatabaseSettings
{
    public string ConnectionString { get; set; } = "";
    public string SpoolDirectory { get; set; } = @"D:\SyslogV2\spool";
    public int RetentionDays { get; set; } = 730;
    public int BatchSize { get; set; } = 2000;
    public double FlushIntervalSeconds { get; set; } = 1.0;
}

public sealed class ListenSettings
{
    public string[] Hosts { get; set; } = [];
    public int MaxMessage { get; set; } = 65536;
    public int MaxConnections { get; set; } = 2000;
    public int IdleTimeoutSeconds { get; set; } = 900;
}

public sealed class UdpSettings
{
    public bool Enabled { get; set; } = true;
    public int Port { get; set; } = 514;
    public int ReceiveBufferMB { get; set; } = 8;
    public int Receivers { get; set; } = 2;
}

public sealed class TcpSettings
{
    public bool Enabled { get; set; } = true;
    public int[] Ports { get; set; } = [];
}

public sealed class SnmpSettings
{
    public bool Enabled { get; set; }

    /// <summary>Trap port (UDP). 162 is the SNMP standard; a high port is handy for testing.</summary>
    public int Port { get; set; } = 162;
    public int ReceiveBufferMB { get; set; } = 8;

    /// <summary>Community strings to accept (v1/v2c). Empty accepts any — fine for log-only.</summary>
    public string[] Communities { get; set; } = [];

    public Syslog.Collector.TrapListenOptions ToTrapOptions() => new()
    {
        Port = Port,
        ReceiveBufferMB = ReceiveBufferMB,
        Communities = Communities,
    };
}

public sealed class TlsSettings
{
    public bool Enabled { get; set; }
    public int Port { get; set; } = 6514;
    public string CertificateThumbprint { get; set; } = "";
    public string PfxFile { get; set; } = "";
    public string PfxPassword { get; set; } = "";
    public string PemCertificateFile { get; set; } = "";
    public string PemKeyFile { get; set; } = "";
    public bool RequireClientCertificate { get; set; }
}

public sealed class StatusSettings
{
    public string File { get; set; } = @"D:\SyslogV2\status.json";
    public int IntervalSeconds { get; set; } = 5;
}

public sealed class CompareSettings
{
    /// <summary>The old (production) server's SQLite database, opened read-only.</summary>
    public string OldDatabase { get; set; } = @"D:\Syslog_Server\SyslogServer\syslog.db";
    /// <summary>Where comparison and replay reports are written.</summary>
    public string Directory { get; set; } = @"D:\SyslogV2\compare";
    /// <summary>
    /// The Windows event logs the OLD server is sent. Windows events from any other log reach only this
    /// server, so the comparison leaves them out. Empty: everything is compared.
    /// </summary>
#pragma warning disable CA1819 // arrays bound from appsettings.json
    public string[] OldWindowsLogs { get; set; } = [];
    /// <summary>Event numbers the old server's forwarder drops; left out of the comparison in the same way.</summary>
    public int[] OldWindowsDroppedEvents { get; set; } = [];
#pragma warning restore CA1819
}

public sealed class LogSettings
{
    public string Directory { get; set; } = @"D:\SyslogV2\logs";
    public int RetainDays { get; set; } = 90;
}
