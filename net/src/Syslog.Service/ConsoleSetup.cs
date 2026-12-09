using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text.Json.Nodes;
using Syslog.Api;
using Syslog.Ops;

namespace Syslog.Service;

/// <summary>
/// SyslogServer.exe console setup [--port 8443]: everything the web console needs, once, as
/// administrator: an https certificate (the one already set, or a new one for this server), the
/// listening address and a firewall rule, the first Admin account, then Api:Enabled and a
/// restart of the service. Re-running it is safe: what is done is kept.
/// </summary>
public static class ConsoleSetup
{
    public static int Run(Settings s, string[] args)
    {
        ArgumentNullException.ThrowIfNull(s);
        ArgumentNullException.ThrowIfNull(args);
        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine("console setup is for the Windows server.");
            return 2;
        }
        return RunWindows(s, args);
    }

    [SupportedOSPlatform("windows")]
    private static int RunWindows(Settings s, string[] args)
    {
        using (var id = WindowsIdentity.GetCurrent())
        {
            if (!new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
            {
                Console.WriteLine("Run this in PowerShell opened as administrator.");
                return 1;
            }
        }
        var p = Array.FindIndex(args, a => a.Equals("--port", StringComparison.OrdinalIgnoreCase));
        var port = p >= 0 && p + 1 < args.Length ? int.Parse(args[p + 1], System.Globalization.CultureInfo.InvariantCulture) : 8443;
        var settingsPath = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        var root = JsonNode.Parse(File.ReadAllText(settingsPath))!.AsObject();
        var api = root["Api"] as JsonObject ?? new JsonObject();
        root["Api"] = api;
        var data = s.DataDirectory;
        Directory.CreateDirectory(data);
        var host = Dns.GetHostName();
        string fqdn;
        try
        {
            fqdn = Dns.GetHostEntry(host).HostName;
        }
        catch (System.Net.Sockets.SocketException)
        {
            fqdn = host;
        }
        void Ok(string what, string detail = "") => Console.WriteLine($"  OK    {what}{(detail.Length > 0 ? ": " + detail : "")}");

        // 1. Certificate.
        X509Certificate2? existing = null;
        try
        {
            existing = ApiService.Certificate(s.Api, data);
        }
        catch (Exception e) when (e is InvalidOperationException or CryptographicException or IOException)
        {
            Console.WriteLine($"  NOTE  the certificate set in Api cannot be used ({e.Message}); making a new one");
        }
        if (existing is not null && existing.NotAfter > DateTime.Now.AddDays(30))
        {
            Ok("certificate", $"keeping {existing.Subject}, valid until {existing.NotAfter:yyyy-MM-dd}");
            existing.Dispose();
        }
        else
        {
            existing?.Dispose();
            var password = RandomNumberGenerator.GetString("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789", 32);
            using var rsa = RSA.Create(3072);
            var req = new CertificateRequest($"CN={fqdn}, O=Witness", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var san = new SubjectAlternativeNameBuilder();
            foreach (var n in new[] { fqdn, host, "localhost" }.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                san.AddDnsName(n);
            }
            foreach (var a in NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up)
                         .SelectMany(n => n.GetIPProperties().UnicastAddresses).Select(u => u.Address)
                         .Where(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork))
            {
                san.AddIpAddress(a);
            }
            req.CertificateExtensions.Add(san.Build());
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
            using var cert = req.CreateSelfSigned(DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddYears(5));
            File.WriteAllBytes(Path.Combine(data, "console.pfx"), cert.Export(X509ContentType.Pkcs12, password));
            File.WriteAllBytes(Path.Combine(data, "console.cer"), cert.Export(X509ContentType.Cert));
            api["CertificateThumbprint"] = "";
            api["CertificatePfx"] = "console.pfx";
            api["CertificatePfxPassword"] = password;
            Ok("certificate made for this server", $"{fqdn}, valid 5 years: {Path.Combine(data, "console.pfx")}; the public part for PCs is console.cer beside it");
        }

        // 2. Address and firewall.
        var urls = api["Urls"]?.GetValue<string>() ?? "";
        if (string.IsNullOrWhiteSpace(urls) || urls.StartsWith("http://127.0.0.1", StringComparison.Ordinal) || urls.StartsWith("http://localhost", StringComparison.Ordinal))
        {
            urls = $"https://0.0.0.0:{port}";
            api["Urls"] = urls;
        }
        var rule = $"Witness console (TCP {port})";
        Run("netsh.exe", ["advfirewall", "firewall", "delete", "rule", $"name={rule}"]);
        var fw = Run("netsh.exe", ["advfirewall", "firewall", "add", "rule", $"name={rule}", "dir=in", "action=allow", "protocol=TCP", $"localport={port}"]);
        Ok("listening address", urls);
        Console.WriteLine(fw ? $"  OK    firewall: inbound TCP {port} allowed" : $"  WARN  could not add the firewall rule for TCP {port}");

        // 3. The first Admin.
        var usersFile = Path.IsPathRooted(s.Api.UsersFile) ? s.Api.UsersFile : Path.Combine(data, s.Api.UsersFile);
        var users = new UserStore(usersFile);
        if (users.Users.Any(u => u.Enabled && u.Role == UserRole.Admin))
        {
            Ok("admin account", "one exists already (manage accounts in the console, Users)");
        }
        else
        {
            Console.Write("  Name for the first console administrator [admin]: ");
            var name = Console.ReadLine()?.Trim();
            name = string.IsNullOrWhiteSpace(name) ? "admin" : name;
            string pw;
            while (true)
            {
                pw = Upgrade.ReadPassword($"  Password for {name} (12 characters or more): ");
                if (pw.Length < 12)
                {
                    Console.WriteLine("  Too short.");
                    continue;
                }
                if (Upgrade.ReadPassword("  Same password again: ") == pw)
                {
                    break;
                }
                Console.WriteLine("  They differ; again.");
            }
            users.Upsert(name, pw, UserRole.Admin, enabled: true);
            Ok("admin account created", name);
        }

        // 4. Turn it on and restart.
        api["Enabled"] = true;
        api["AllowBootstrapAdmin"] = false;
        File.Copy(settingsPath, settingsPath + ".before-console-setup", overwrite: true);
        File.WriteAllText(settingsPath, SettingsMerge.Format(root));
        Ok("Api:Enabled set to true", "the previous appsettings.json is kept beside it");
        try
        {
            using var svc = new ServiceController(Commands.ServiceName);
            if (svc.Status == ServiceControllerStatus.Running)
            {
                svc.Stop();
                svc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(60));
            }
            svc.Start();
            svc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(60));
            Ok("Witness restarted");
        }
        catch (Exception e) when (e is InvalidOperationException or System.ServiceProcess.TimeoutException)
        {
            Console.WriteLine($"  WARN  restart Witness yourself: Restart-Service {Commands.ServiceName} ({e.Message})");
        }
        Console.WriteLine();
        Console.WriteLine($"Open:  https://{fqdn}:{port}   (from this server: https://localhost:{port})");
        Console.WriteLine("Browsers warn about the certificate until each PC trusts it: copy console.cer from");
        Console.WriteLine($"{data} to the PC, double-click it, Install Certificate, Local Machine,");
        Console.WriteLine("\"Trusted Root Certification Authorities\". (Or give Api:CertificateThumbprint a certificate from your own CA.)");
        Console.WriteLine("If it does not open: Event Viewer, Application log, source SyslogServerV2, \"Web console\".");
        return 0;
    }

    private static bool Run(string exe, string[] args)
    {
        var psi = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }
        using var p = Process.Start(psi)!;
        p.StandardOutput.ReadToEnd();
        p.StandardError.ReadToEnd();
        p.WaitForExit();
        return p.ExitCode == 0;
    }
}
