using System;
using System.Collections.Generic;

namespace PbzEngine;

/// <summary>Single projection for diagnostic messages: CleanMessage first, then the scrubber.</summary>
public static class MessageProjection
{
    public static string Project(Scrubber scrub, string? message, string? lineText) =>
        scrub.Scrub(CleanMessage(message ?? string.Empty, lineText));

    /// <summary>Drops the Document / Line Number / Line parts (the line text may hold literals).</summary>
    static string CleanMessage(string message, string? lineText)
    {
        var kept = new List<string>();
        foreach (var raw in message.Split('\n'))
        {
            string l = raw.Trim();
            if (l.StartsWith("Document -", StringComparison.OrdinalIgnoreCase)) continue;
            if (l.StartsWith("Line Number -", StringComparison.OrdinalIgnoreCase)) continue;
            if (l.StartsWith("Line -", StringComparison.OrdinalIgnoreCase)) continue;
            kept.Add(l);
        }
        string s = string.Join(" ", kept);
        if (!string.IsNullOrEmpty(lineText)) s = s.Replace(lineText, " ");
        return s;
    }
}
