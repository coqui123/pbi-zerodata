using System.Globalization;
using System.Text.RegularExpressions;

namespace PbzEngine;

internal static class PlanScan
{
    static readonly Regex RecordsRx = new(@"#Records\s*=\s*(\d+)", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public static int CountToken(string text, string token)
        => Regex.Count(text, Regex.Escape(token), RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static int LargeSpools(string text)
    {
        int count = 0;
        var plan = text.AsSpan();
        while (!plan.IsEmpty)
        {
            int newline = plan.IndexOf('\n');
            var line = newline < 0 ? plan : plan[..newline];
            plan = newline < 0 ? default : plan[(newline + 1)..];
            if (!line.Contains("Spool", StringComparison.OrdinalIgnoreCase)) continue;
            foreach (var match in RecordsRx.EnumerateMatches(line))
            {
                int end = match.Index + match.Length;
                int start = end - 1;
                while (char.IsDigit(line[start - 1])) start--;
                if (!long.TryParse(line[start..end], NumberStyles.None, CultureInfo.InvariantCulture, out long records))
                    continue;
                if (Buckets.Count(records) is "1k-9k" or "10k+")
                {
                    count++;
                    break;
                }
            }
        }
        return count;
    }
}
