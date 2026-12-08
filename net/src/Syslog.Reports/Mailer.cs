using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;

namespace Syslog.Reports;

#pragma warning disable CA1819 // bound from appsettings.json

/// <summary>E-mail settings (appsettings.json "Email"). Same fields as the old server's [email].</summary>
public sealed class EmailSettings
{
    public bool Enabled { get; set; }
    public string Server { get; set; } = "localhost";
    public int Port { get; set; } = 25;
    /// <summary>Auto, None, StartTls, StartTlsWhenAvailable or SslOnConnect.</summary>
    public string Security { get; set; } = "Auto";
    public string Username { get; set; } = "";
    public string Password { get; set; } = "";
    public string From { get; set; } = "";
    public string[] To { get; set; } = [];
    public int TimeoutSeconds { get; set; } = 60;
}

/// <summary>Sends reports and alerts through SMTP (MailKit).</summary>
public sealed class Mailer(EmailSettings s)
{
    public bool Ready => s.Enabled && s.To.Length > 0 && !string.IsNullOrWhiteSpace(s.From) && !string.IsNullOrWhiteSpace(s.Server);

    public async Task SendAsync(string subject, string html, string text, IReadOnlyDictionary<string, byte[]>? attachments,
                                Action<string>? trace, CancellationToken ct)
    {
        var msg = new MimeMessage();
        msg.From.Add(MailboxAddress.Parse(s.From));
        foreach (var to in s.To.Where(t => !string.IsNullOrWhiteSpace(t)))
        {
            msg.To.Add(MailboxAddress.Parse(to.Trim()));
        }
        msg.Subject = subject;
        var body = new BodyBuilder { HtmlBody = html, TextBody = text };
        foreach (var (name, data) in attachments ?? new Dictionary<string, byte[]>())
        {
            body.Attachments.Add(name, data);
        }
        msg.Body = body.ToMessageBody();

        using var client = new SmtpClient { Timeout = s.TimeoutSeconds * 1000 };
        var security = s.Security.ToUpperInvariant() switch
        {
            "NONE" => SecureSocketOptions.None,
            "STARTTLS" => SecureSocketOptions.StartTls,
            "STARTTLSWHENAVAILABLE" => SecureSocketOptions.StartTlsWhenAvailable,
            "SSLONCONNECT" or "SSL" or "TLS" => SecureSocketOptions.SslOnConnect,
            _ => SecureSocketOptions.Auto,
        };
        trace?.Invoke($"connecting to {s.Server}:{s.Port} ({security})");
        await client.ConnectAsync(s.Server, s.Port, security, ct).ConfigureAwait(false);
        trace?.Invoke($"connected; {(client.IsSecure ? $"encrypted ({client.SslProtocol})" : "not encrypted")}; server offers: {client.Capabilities}");
        if (!string.IsNullOrEmpty(s.Username))
        {
            await client.AuthenticateAsync(s.Username, s.Password, ct).ConfigureAwait(false);
            trace?.Invoke($"signed in as {s.Username}");
        }
        var response = await client.SendAsync(msg, ct).ConfigureAwait(false);
        trace?.Invoke($"accepted by the server: {response}");
        await client.DisconnectAsync(true, ct).ConfigureAwait(false);
    }
}
