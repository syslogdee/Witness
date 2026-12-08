using System.Diagnostics;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Witness.Notifier;

/// <summary>
/// Witness Notifier: a tray icon for whoever is signed in to the server. Every few seconds it
/// reads the alerts file the Witness service keeps (alerts.json) and shows a Windows notification
/// for each new alert. It needs no network and no database password: it only reads that file.
/// One copy per signed-in user (a second start just exits).
/// </summary>
internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        using var single = new Mutex(true, @"Local\WitnessNotifier", out var first);
        if (!first)
        {
            return;
        }
        ApplicationConfiguration.Initialize();
        using var app = new TrayApp(args);
        Application.Run();
    }
}

internal sealed record AlertView(long Id, DateTimeOffset Raised, string Severity, string Headline, string Detail, string Nist, bool Acknowledged);

internal sealed class TrayApp : IDisposable
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
    private readonly NotifyIcon _tray;
    private readonly System.Windows.Forms.Timer _timer;
    private readonly string _alertsFile;
    private readonly string _reportsDir;
    private readonly string _statePath;
    private readonly Dictionary<string, Icon> _icons = [];
    private long _lastSeen = -1;
    private DateTime _pausedUntil = DateTime.MinValue;
    private List<AlertView> _alerts = [];
    private AlertView? _balloon;
    private AlertsForm? _form;

    public TrayApp(string[] args)
    {
        var dir = AppContext.BaseDirectory;
        (_alertsFile, _reportsDir) = Locate(dir, args);
        _statePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Witness", "notifier.json");
        _lastSeen = LoadLastSeen();
        var menu = new ContextMenuStrip();
        menu.Items.Add("Show alerts", null, (_, _) => ShowAlerts());
        menu.Items.Add("Open the latest daily report", null, (_, _) => OpenLatest("daily"));
        menu.Items.Add("Open the latest weekly packet", null, (_, _) => OpenLatest("weekly"));
        menu.Items.Add("Open the reports folder", null, (_, _) => Open(_reportsDir));
        menu.Items.Add(new ToolStripSeparator());
        var pause = new ToolStripMenuItem("Pause notifications for 1 hour");
        pause.Click += (_, _) =>
        {
            _pausedUntil = _pausedUntil > DateTime.Now ? DateTime.MinValue : DateTime.Now.AddHours(1);
            pause.Checked = _pausedUntil > DateTime.Now;
            Refresh();
        };
        menu.Items.Add(pause);
        menu.Items.Add("Exit", null, (_, _) => Application.Exit());
        _tray = new NotifyIcon { Icon = IconFor("grey"), Visible = true, Text = "Witness", ContextMenuStrip = menu };
        _tray.DoubleClick += (_, _) => ShowAlerts();
        _tray.BalloonTipClicked += (_, _) => ShowAlerts(_balloon?.Id);
        _timer = new System.Windows.Forms.Timer { Interval = 5000 };
        _timer.Tick += (_, _) => Refresh();
        _timer.Start();
        Refresh();
    }

    /// <summary>
    /// Where alerts.json and the reports are: from appsettings.json next to this program (as the
    /// service has them), or --alerts / --reports, or the defaults under D:\SyslogV2.
    /// </summary>
    private static (string Alerts, string Reports) Locate(string dir, string[] args)
    {
        string? Arg(string name)
        {
            var i = Array.FindIndex(args, a => a.Equals(name, StringComparison.OrdinalIgnoreCase));
            return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
        }
        string alerts = @"D:\SyslogV2\alerts.json", reports = @"D:\SyslogV2\reports";
        try
        {
            var settings = Path.Combine(dir, "appsettings.json");
            if (File.Exists(settings))
            {
                var j = JsonNode.Parse(File.ReadAllText(settings), documentOptions: new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
                var file = j?["Alerts"]?["File"]?.GetValue<string>();
                var status = j?["Status"]?["File"]?.GetValue<string>();
                if (!string.IsNullOrWhiteSpace(file))
                {
                    alerts = file;
                }
                else if (!string.IsNullOrWhiteSpace(status))
                {
                    alerts = Path.Combine(Path.GetDirectoryName(status) ?? @"D:\SyslogV2", "alerts.json");
                }
                reports = j?["Reports"]?["Directory"]?.GetValue<string>() ?? reports;
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException)
        {
            // the defaults below
        }
        return (Arg("--alerts") ?? alerts, Arg("--reports") ?? reports);
    }

    private void Refresh()
    {
        DateTimeOffset written;
        try
        {
            var j = JsonNode.Parse(File.ReadAllText(_alertsFile))!;
            written = j["written"]!.GetValue<DateTimeOffset>();
            _alerts = j["alerts"]!.AsArray().Select(a => new AlertView(
                a!["id"]!.GetValue<long>(), a["raised"]!.GetValue<DateTimeOffset>(), a["severity"]!.GetValue<string>(),
                a["headline"]!.GetValue<string>(), a["detail"]?.GetValue<string>() ?? "", a["nist"]?.GetValue<string>() ?? "",
                a["acknowledged"]?.GetValue<bool>() ?? false)).ToList();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException or NullReferenceException or FormatException)
        {
            SetIcon("grey", $"Witness: cannot read {Path.GetFileName(_alertsFile)}");
            return;
        }
        var open = _alerts.Where(a => !a.Acknowledged).ToList();
        var paused = _pausedUntil > DateTime.Now;
        if (DateTimeOffset.UtcNow - written > TimeSpan.FromMinutes(3))
        {
            SetIcon("grey", $"Witness: alerts not updated since {written.ToLocalTime():HH:mm}: is the service running?");
        }
        else
        {
            var colour = open.Any(a => a.Severity == "high") ? "red" : open.Count > 0 ? "orange" : "green";
            SetIcon(colour, open.Count == 0 ? "Witness: no open alerts" : $"Witness: {open.Count} open alert(s){(paused ? " (paused)" : "")}");
        }
        var newest = _alerts.Count == 0 ? 0 : _alerts.Max(a => a.Id);
        if (_lastSeen < 0)
        {
            _lastSeen = newest;               // first run: what is already there is not "new"
            SaveLastSeen();
            return;
        }
        var fresh = _alerts.Where(a => a.Id > _lastSeen && !a.Acknowledged).OrderBy(a => a.Id).ToList();
        if (fresh.Count > 0 && !paused)
        {
            var a = fresh[^1];
            _balloon = a;
            var title = fresh.Count == 1 ? $"Witness: {a.Severity} alert" : $"Witness: {fresh.Count} new alerts";
            var text = fresh.Count == 1 ? $"{a.Headline}\n{a.Detail}" : string.Join("\n", fresh.TakeLast(4).Select(x => x.Headline));
            _tray.ShowBalloonTip(15000, title, text.Length > 250 ? text[..250] : text, a.Severity == "high" ? ToolTipIcon.Error : ToolTipIcon.Warning);
        }
        if (newest > _lastSeen)
        {
            _lastSeen = newest;
            SaveLastSeen();
        }
        if (_form is { IsDisposed: false, Visible: true })
        {
            _form.Fill(_alerts);
        }
    }

    private void SetIcon(string colour, string tip)
    {
        _tray.Icon = IconFor(colour);
        _tray.Text = tip.Length > 120 ? tip[..120] : tip;
    }

    /// <summary>A round "W" badge in the given colour, drawn once.</summary>
    private Icon IconFor(string colour)
    {
        if (_icons.TryGetValue(colour, out var ic))
        {
            return ic;
        }
        var c = colour switch
        {
            "red" => Color.FromArgb(207, 34, 46),
            "orange" => Color.FromArgb(188, 76, 0),
            "green" => Color.FromArgb(26, 127, 55),
            _ => Color.FromArgb(110, 119, 129),
        };
        using var bmp = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
            using var b = new SolidBrush(c);
            g.FillEllipse(b, 1, 1, 30, 30);
            using var f = new Font("Segoe UI", 15, FontStyle.Bold, GraphicsUnit.Pixel);
            using var sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
            g.DrawString("W", f, Brushes.White, new RectangleF(0, 1, 32, 32), sf);
        }
        ic = Icon.FromHandle(bmp.GetHicon());
        _icons[colour] = ic;
        return ic;
    }

    private void ShowAlerts(long? select = null)
    {
        if (_form is null || _form.IsDisposed)
        {
            _form = new AlertsForm(_alertsFile);
        }
        _form.Fill(_alerts, select);
        _form.Show();
        _form.Activate();
    }

    private void OpenLatest(string job)
    {
        var dir = Path.Combine(_reportsDir, job);
        var latest = Directory.Exists(dir) ? new DirectoryInfo(dir).GetFiles($"{job}_*.html").MaxBy(f => f.LastWriteTimeUtc) : null;
        if (latest is null)
        {
            MessageBox.Show($"No {job} report in {dir} yet.", "Witness", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }
        Open(latest.FullName);
    }

    private static void Open(string path)
    {
        try
        {
            Process.Start(new ProcessStartInfo(path) { UseShellExecute = true })?.Dispose();
        }
        catch (System.ComponentModel.Win32Exception e)
        {
            MessageBox.Show($"Cannot open {path}: {e.Message}", "Witness", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private long LoadLastSeen()
    {
        try
        {
            return File.Exists(_statePath) ? long.Parse(File.ReadAllText(_statePath).Trim(), Inv) : -1;
        }
        catch (Exception e) when (e is IOException or FormatException or UnauthorizedAccessException)
        {
            return -1;
        }
    }

    private void SaveLastSeen()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_statePath)!);
            File.WriteAllText(_statePath, _lastSeen.ToString(Inv));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // shown again after a restart at worst
        }
    }

    public void Dispose()
    {
        _timer.Dispose();
        _tray.Visible = false;
        _tray.Dispose();
        _form?.Dispose();
        foreach (var i in _icons.Values)
        {
            i.Dispose();
        }
    }
}

/// <summary>The recent alerts, newest first; open (unacknowledged) ones in bold.</summary>
internal sealed class AlertsForm : Form
{
    private readonly ListView _list;
    private readonly TextBox _detail;

    public AlertsForm(string file)
    {
        Text = "Witness: alerts";
        Width = 1000;
        Height = 560;
        StartPosition = FormStartPosition.CenterScreen;
        _list = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, MultiSelect = false, HideSelection = false };
        _list.Columns.Add("#", 60);
        _list.Columns.Add("Raised", 120);
        _list.Columns.Add("Severity", 70);
        _list.Columns.Add("Alert", 480);
        _list.Columns.Add("Detail", 240);
        _detail = new TextBox { Dock = DockStyle.Bottom, Height = 110, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical };
        _list.SelectedIndexChanged += (_, _) =>
        {
            if (_list.SelectedItems.Count == 1 && _list.SelectedItems[0].Tag is AlertView a)
            {
                _detail.Text = $"#{a.Id}  {a.Raised.ToLocalTime():yyyy-MM-dd HH:mm:ss}  {a.Severity}\r\n{a.Headline}\r\n{a.Detail}\r\nNIST SP 800-53: {a.Nist}\r\n" +
                               (a.Acknowledged ? "Acknowledged." : $"Open. Acknowledge on the server: SyslogServer.exe alerts ack {a.Id} --by \"Name\"");
            }
        };
        var note = new Label { Dock = DockStyle.Bottom, Height = 22, Text = $"  From {file}. Bold = not yet acknowledged.", ForeColor = SystemColors.GrayText };
        Controls.Add(_list);
        Controls.Add(_detail);
        Controls.Add(note);
        FormClosing += (_, e) =>
        {
            if (e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                Hide();
            }
        };
    }

    public void Fill(List<AlertView> alerts, long? select = null)
    {
        var keep = select ?? (_list.SelectedItems.Count == 1 && _list.SelectedItems[0].Tag is AlertView s ? s.Id : null);
        _list.BeginUpdate();
        _list.Items.Clear();
        foreach (var a in alerts.OrderByDescending(a => a.Id))
        {
            var item = new ListViewItem([$"{a.Id}", a.Raised.ToLocalTime().ToString("MM-dd HH:mm", CultureInfo.InvariantCulture), a.Severity, a.Headline, a.Detail]) { Tag = a };
            if (!a.Acknowledged)
            {
                item.Font = new Font(_list.Font, FontStyle.Bold);
            }
            if (a.Severity == "high")
            {
                item.ForeColor = Color.FromArgb(207, 34, 46);
            }
            _list.Items.Add(item);
            if (a.Id == keep)
            {
                item.Selected = true;
            }
        }
        _list.EndUpdate();
    }
}
