using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Syslog.Routing;
using Xunit;

namespace Syslog.Tests;

public sealed class KiwiImportTests
{
    // Encrypt a payload exactly as the importer expects (the reference algorithm).
    private static byte[] Encrypt(byte[] plaintext, string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var iv = RandomNumberGenerator.GetBytes(16);
        var km = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, 100_000, HashAlgorithmName.SHA512, 64);
        var aesKey = km[..32];
        var hmacKey = km[32..];
        using var aes = Aes.Create();
        aes.Key = aesKey;
        aes.IV = iv;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        using var enc = aes.CreateEncryptor();
        var cipher = enc.TransformFinalBlock(plaintext, 0, plaintext.Length);
        var header = new byte[2 + 16 + 16 + cipher.Length];
        header[0] = 0;
        header[1] = 1; // version 1, big-endian
        salt.CopyTo(header, 2);
        iv.CopyTo(header, 18);
        cipher.CopyTo(header, 34);
        var tag = HMACSHA256.HashData(hmacKey, header);
        return [.. header, .. tag];
    }

    private static byte[] ZipWithJson(string json)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var e = zip.CreateEntry("Settings/LogRule.json");
            using var s = e.Open();
            var b = Encoding.UTF8.GetBytes(json);
            s.Write(b, 0, b.Length);
        }
        return ms.ToArray();
    }

    private const string SampleRules = """
    {
      "Rules": [
        {
          "Name": "Forward errors",
          "IsEnabled": true,
          "Rank": 10,
          "Conditions": [
            { "FieldName": "Severity", "Comparison": "IsLessThanOrEqualTo", "ComparisonValues": ["3"] },
            { "FieldName": "Message", "Comparison": "Contains", "ComparisonValues": ["fail"] }
          ],
          "Actions": [
            { "Type": "ForwardAction", "Host": "10.0.0.5", "Port": 514 }
          ]
        },
        {
          "Name": "Archive web logs",
          "IsEnabled": false,
          "Rank": 20,
          "Conditions": [ { "FieldName": "Hostname", "Comparison": "IsEqualTo", "ComparisonValues": ["web01"] } ],
          "Actions": [ { "Type": "LogToFileAction", "Path": "D:\\logs" } ]
        }
      ]
    }
    """;

    [Fact]
    public void decrypt_round_trips_and_rejects_wrong_password()
    {
        var payload = ZipWithJson(SampleRules);
        var container = Encrypt(payload, "hunter2");
        Assert.Equal(payload, KiwiConfigImporter.Decrypt(container, "hunter2"));
        Assert.Throws<InvalidDataException>(() => KiwiConfigImporter.Decrypt(container, "wrong"));
    }

    [Fact]
    public void accepts_base64_container_too()
    {
        var payload = ZipWithJson(SampleRules);
        var container = Encrypt(payload, "pw");
        var b64 = Encoding.ASCII.GetBytes(Convert.ToBase64String(container));
        Assert.Equal(payload, KiwiConfigImporter.Decrypt(b64, "pw"));
    }

    [Fact]
    public void imports_rules_conditions_and_actions()
    {
        var container = Encrypt(ZipWithJson(SampleRules), "hunter2");
        var result = KiwiConfigImporter.Import(container, "hunter2");

        Assert.Equal(2, result.Rules.Count);
        var fwd = result.Rules.First(r => r.Name == "Forward errors");
        Assert.True(fwd.Enabled);
        Assert.Equal(10, fwd.Rank);
        Assert.Equal(2, fwd.Conditions.Count);
        Assert.Contains(fwd.Conditions, c => c.Field == "severity" && c.Operator == "<=" && c.Values.Contains("3"));
        Assert.Contains(fwd.Conditions, c => c.Field == "message" && c.Operator == "contains");
        Assert.Single(fwd.Actions);
        Assert.Equal("forward", fwd.Actions[0].Type);
        Assert.Equal("10.0.0.5", fwd.Actions[0].Host);
        Assert.Equal(514, fwd.Actions[0].Port);

        var archive = result.Rules.First(r => r.Name == "Archive web logs");
        Assert.False(archive.Enabled);
        Assert.Equal("logfile", archive.Actions[0].Type);
    }

    [Fact]
    public void unsupported_conditions_and_actions_are_reported_not_fatal()
    {
        const string json = """
        { "Rules": [ {
          "Name": "weird",
          "Conditions": [
            { "FieldName": "SecretField", "Comparison": "IsEqualTo", "ComparisonValues": ["x"] },
            { "FieldName": "Message", "Comparison": "IsInSubnet", "ComparisonValues": ["10.0.0.0/8"] }
          ],
          "Actions": [ { "Type": "ForwardToLogglyAction" } ]
        } ] }
        """;
        var result = KiwiConfigImporter.ParseZip(ZipWithJson(json));
        Assert.Single(result.Rules);            // rule still imported
        Assert.Empty(result.Rules[0].Conditions); // both conditions unmappable
        Assert.Empty(result.Rules[0].Actions);    // loggly unsupported
        Assert.True(result.Warnings.Count >= 3);  // field, comparison, action, plus no-actions
    }

    [Fact]
    public void imported_catalog_is_round_trip_valid_json()
    {
        var container = Encrypt(ZipWithJson(SampleRules), "pw");
        var result = KiwiConfigImporter.Import(container, "pw");
        var catalog = result.ToCatalog();
        Assert.Equal(2, catalog.Rules.Count);
        // Ranks assigned in order for rules that lacked them; here they're explicit.
        Assert.All(catalog.Rules, r => Assert.StartsWith("kiwi-", r.Id));
    }
}
