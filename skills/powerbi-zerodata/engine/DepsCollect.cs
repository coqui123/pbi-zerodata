using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace PbzEngine;

public static class DepsScrub
{
    static readonly Regex TypeRe = new(@"\A[A-Z_]{1,40}\z", RegexOptions.CultureInvariant);

    public static string Name(object? v, IReadOnlySet<string> known)
    {
        string s = v == null ? "" : Convert.ToString(v, CultureInfo.InvariantCulture) ?? "";
        return s.Length == 0 || known.Contains(s) ? s : "?";
    }

    public static string Type(object? v)
    {
        string s = v == null ? "" : Convert.ToString(v, CultureInfo.InvariantCulture) ?? "";
        return TypeRe.IsMatch(s) ? s : "?";
    }

    public static Func<object?, string> NameMapper(IReadOnlySet<string> known) => v => Name(v, known);
}

/// <summary>
/// deps enumeration: deduplicate a raw DISCOVER_CALC_DEPENDENCY row stream
/// into published edges, bounded by a raw-row cap applied BEFORE
/// deduplication. The cap is demonstrated, not inferred: truncated is true
/// exactly when a (cap + 1)th raw row exists, i.e. the stream was not
/// exhausted within the cap. At most cap + 1 rows are ever pulled from the
/// iterator. Published edges are the deduplication, in first-seen order, of
/// the first cap raw rows, with the caller's name/type scrubbing applied per
/// cell (type for cells 0 and 3, name for cells 1, 2, 4 and 5).
/// </summary>
public static class DepsCollect
{
    public const int Cap = 200000;

    public static (JsonArray Edges, bool Truncated) Collect(
        IEnumerable<object?[]> rawRows, int cap,
        Func<object?, string> name, Func<object?, string> type)
    {
        // E16-2: a negative cap is a caller error, refused before enumeration.
        if (cap < 0) throw new ArgumentOutOfRangeException(nameof(cap));
        var edges = new JsonArray();
        var seen = new HashSet<(string, string, string, string, string, string)>();
        int taken = 0;
        bool truncated = false;
        foreach (var r in rawRows)
        {
            if (taken >= cap)
            {
                truncated = true;
                break;
            }
            taken++;
            string objectType = type(r[0]);
            string objectTable = name(r[1]);
            string objectName = name(r[2]);
            string referenceType = type(r[3]);
            string referenceTable = name(r[4]);
            string referenceName = name(r[5]);
            if (!seen.Add((objectType, objectTable, objectName, referenceType, referenceTable, referenceName))) continue;
            var a = new JsonArray();
            a.Add(objectType);
            a.Add(objectTable);
            a.Add(objectName);
            a.Add(referenceType);
            a.Add(referenceTable);
            a.Add(referenceName);
            edges.Add(a);
        }
        return (edges, truncated);
    }
}
