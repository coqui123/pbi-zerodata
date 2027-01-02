using System.Text.Json.Nodes;

namespace PbzEngine;

/// <summary>probe: fixed shape facts for one table (booleans in both tiers, buckets in shape tier).</summary>
public static class Probe
{
    public static JsonObject Run(Req req, Ctx ctx)
    {
        int port = req.Port();
        string tableName = J.ReqStr(req.Obj, "table");
        var colNames = req.StrList("columns");
        using var conn = Conn.Open(ctx, port);
        var t = conn.Meta.FindTable(tableName) ?? throw new EngineException(ErrorClass.UNKNOWN_OBJECT, "probe table not found");
        List<ColumnMeta> cols;
        if (colNames == null || colNames.Count == 0) cols = t.Columns.ToList();
        else
        {
            cols = new List<ColumnMeta>();
            var seen = new HashSet<ColumnMeta>(ReferenceEqualityComparer.Instance);
            foreach (var n in colNames)
            {
                var parsed = Dax.ParseColRef(n);
                if (parsed != null && !string.Equals(parsed.Value.Table, t.Name, StringComparison.OrdinalIgnoreCase))
                    throw new EngineException(ErrorClass.UNKNOWN_OBJECT, "probe column not found");
                string colName = parsed?.Column ?? n;
                var c = conn.Meta.FindColumn(t.Name, colName) ?? throw new EngineException(ErrorClass.UNKNOWN_OBJECT, "probe column not found");
                if (seen.Add(c)) cols.Add(c);
            }
        }
        var (rows, stats) = ColumnStats.Compute(conn, t, cols);
        var outCols = new JsonArray();
        foreach (var c in cols)
        {
            stats.TryGetValue(c, out var s);
            outCols.Add(ProbeColumn(c.Name, c.TypeName, c.IsNumeric, c.IsDate, c.IsBinary, s, ctx.Strict, rows));
        }
        var resp = new JsonObject { ["table"] = t.Name };
        if (!ctx.Strict) resp["rows_bucket"] = Buckets.Count(rows);
        resp["columns"] = outCols;
        return Ctx.Ok("probe", resp);
    }

    // Without a row count, use the upper bound for the blank share.
    internal static JsonObject ProbeColumn(string name, string type, bool isNumeric, bool isDate,
        bool isBinary, ColStats? stats, bool strict) =>
        ProbeColumn(name, type, isNumeric, isDate, isBinary, stats, strict, stats?.Blanks ?? 0);

    private static JsonObject ProbeColumn(string name, string type, bool isNumeric, bool isDate,
        bool isBinary, ColStats? stats, bool strict, long rows)
    {
        var o = new JsonObject { ["column"] = name, ["type"] = type };
        if (stats == null)
        {
            if (!isBinary)
                throw new EngineException(ErrorClass.OTHER, "probe stats missing for column");
            return o;
        }

        o["has_blanks"] = stats.Blanks > 0;
        if (isNumeric) o["has_negatives"] = stats.Negatives;
        if (isDate) o["has_future_dates"] = stats.Future;
        if (!strict)
        {
            o["blank_bucket"] = Buckets.Share(stats.Blanks, rows);
            o["card_bucket"] = Buckets.Count(stats.Distinct);
            if (isDate) o["year_span_bucket"] = YearSpanBucket(stats);
        }
        return o;
    }

    static string YearSpanBucket(ColStats stats)
    {
        if (stats.Distinct == 0 || stats.YearMin is not int min || stats.YearMax is not int max || max < min)
            return "none";
        return ((long)max - min + 1) switch
        {
            1 => "1",
            <= 5 => "2-5",
            <= 10 => "6-10",
            <= 25 => "11-25",
            <= 50 => "26-50",
            _ => "51+",
        };
    }
}
