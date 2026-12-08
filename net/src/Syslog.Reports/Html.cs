using System.Globalization;
using System.Net;
using System.Text;

namespace Syslog.Reports;

/// <summary>Small helpers for self-contained, printable, e-mail-safe HTML reports.</summary>
internal static class Html
{
    public static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    public static string E(string? s) => WebUtility.HtmlEncode(s ?? "");

    public static string N(long n) => n.ToString("N0", Inv);

    public static string Local(DateTimeOffset t) => TimeZoneInfo.ConvertTime(t, TimeZoneInfo.Local).ToString("ddd MMM d HH:mm", Inv);

    public const string Style = """
        <style>
        body{font:14px/1.45 "Segoe UI",Arial,sans-serif;color:#1f2328;background:#fff;margin:0;padding:24px;max-width:1100px}
        h1{font-size:22px;margin:0 0 4px} h2{font-size:17px;margin:28px 0 8px;padding-bottom:4px;border-bottom:2px solid #d0d7de}
        h3{font-size:15px;margin:18px 0 6px} .sub{color:#59636e;margin:0 0 16px}
        table{border-collapse:collapse;width:100%;margin:6px 0 10px;font-size:13px}
        th,td{border:1px solid #d0d7de;padding:4px 7px;text-align:left;vertical-align:top}
        th{background:#f6f8fa;font-weight:600} td.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
        tr.zero td{color:#8c959f} .ex{font-family:Consolas,monospace;font-size:11.5px;color:#59636e;word-break:break-all}
        .sev{display:inline-block;padding:0 6px;border-radius:9px;font-size:11.5px;font-weight:600;color:#fff}
        .high{background:#cf222e} .medium{background:#bc4c00} .low{background:#6e7781}
        .box{border:1px solid #d0d7de;border-radius:6px;padding:10px 14px;margin:8px 0}
        .ok{border-left:5px solid #1a7f37} .bad{border-left:5px solid #cf222e} .warn{border-left:5px solid #bc4c00}
        .ok b{color:#1a7f37} .bad b{color:#cf222e} .warn b{color:#bc4c00}
        .small{font-size:12px;color:#59636e} .nist{font-size:11.5px;color:#0969da;white-space:nowrap}
        .sign td{height:34px}
        @media print{body{padding:0} h2{break-after:avoid} tr{break-inside:avoid}}
        </style>
        """;

    public static string Sev(string s) => $"<span class=\"sev {s}\">{s}</span>";

    public static void Status(StringBuilder b, string cls, string label, string text) =>
        b.Append(Inv, $"<div class=\"box {cls}\"><b>{E(label)}</b> &nbsp;{text}</div>");

    /// <summary>A simple bar chart as inline SVG (renders in browsers and when printed).</summary>
    public static string Bars(IReadOnlyList<(string Label, long Value)> data, int width = 720, int height = 140)
    {
        if (data.Count == 0)
        {
            return "";
        }
        var max = Math.Max(1, data.Max(d => d.Value));
        var bw = (width - 40) / (double)data.Count;
        var sb = new StringBuilder();
        sb.Append(Inv, $"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{width}\" height=\"{height + 30}\" role=\"img\">");
        for (var i = 0; i < data.Count; i++)
        {
            var h = data[i].Value / (double)max * height;
            var x = 30 + (i * bw);
            sb.Append(Inv, $"<rect x=\"{x:F1}\" y=\"{height - h:F1}\" width=\"{Math.Max(1, bw - 2):F1}\" height=\"{h:F1}\" fill=\"#0969da\"><title>{E(data[i].Label)}: {N(data[i].Value)}</title></rect>");
            if (data.Count <= 14 || i % Math.Max(1, data.Count / 14) == 0)
            {
                sb.Append(Inv, $"<text x=\"{x + (bw / 2):F1}\" y=\"{height + 14}\" font-size=\"10\" text-anchor=\"middle\" fill=\"#59636e\">{E(data[i].Label)}</text>");
            }
        }
        sb.Append(Inv, $"<text x=\"0\" y=\"10\" font-size=\"10\" fill=\"#59636e\">{N(max)}</text>");
        sb.Append(Inv, $"<line x1=\"28\" y1=\"{height}\" x2=\"{width}\" y2=\"{height}\" stroke=\"#d0d7de\"/></svg>");
        return sb.ToString();
    }

    public static string Csv(IEnumerable<string?> fields) =>
        string.Join(",", fields.Select(f =>
        {
            f ??= "";
            // neutralise spreadsheet formulas, then quote when needed
            if (f.Length > 0 && f[0] is '=' or '+' or '-' or '@')
            {
                f = "'" + f;
            }
            return f.IndexOfAny([',', '"', '\n', '\r']) >= 0 ? "\"" + f.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"" : f;
        }));
}
