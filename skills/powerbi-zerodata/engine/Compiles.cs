using System.Text.Json.Nodes;

namespace PbzEngine;

/// <summary>
/// compiles: bind-check DAX scalar expressions without evaluating them.
/// Spike result: DEFINE MEASURE + EVALUATE ROW("x", IF(FALSE(), [m])) surfaces syntax and bind errors
/// (unknown column/measure/table/function, naked column) but never evaluates the expression (ERROR() and
/// conversion failures stay silent), and the only cell returned is BLANK. TOPN(0, ...) does evaluate, so it is
/// not used.
/// </summary>
public static class Compiles
{
    public const string ProbeMeasure = "__pbz_c";

    public static string Query(string table, string expr) => Query(table, expr, ProbeMeasure);

    public static string Query(string table, string expr, string probeName)
        => "DEFINE MEASURE " + Dax.QTable(table) + "[" + probeName + "] = " + expr + "\n" +
           "EVALUATE ROW(\"x\", IF(FALSE(), [" + probeName + "]))";

    /// <summary>The first probe name that collides with nothing: not a model name in
    /// taken, not a bracketed reference in the expression, and not a bare word in it.
    /// All comparisons are OrdinalIgnoreCase (DAX identifiers are case-insensitive),
    /// applied here rather than delegated to the caller's set comparer.</summary>
    internal static string PickProbeName(string expr, IReadOnlySet<string> taken)
    {
        var bracketed = new HashSet<string>(Dax.BracketedNames(expr), StringComparer.OrdinalIgnoreCase);
        var bare = new HashSet<string>(Dax.BareWords(expr), StringComparer.OrdinalIgnoreCase);
        for (int i = 0; ; i++)
        {
            string candidate = i == 0 ? ProbeMeasure : ProbeMeasure + "_" + i;
            if (taken.Any(t => string.Equals(t, candidate, StringComparison.OrdinalIgnoreCase))) continue;
            if (bracketed.Contains(candidate) || bare.Contains(candidate)) continue;
            return candidate;
        }
    }

    /// <summary>The scrubber for one item's error message: the model's known names
    /// plus that item's chosen probe name, so the generated name survives scrubbing
    /// exactly as the fixed name did. When the default name was chosen, the scrubber
    /// is built from the known names alone, identical to the base construction.</summary>
    internal static Scrubber ItemScrubber(IEnumerable<string> knownNames, string probeName)
        => string.Equals(probeName, ProbeMeasure, StringComparison.Ordinal)
            ? new Scrubber(knownNames)
            : new Scrubber(knownNames.Append(probeName));

    public static JsonObject Run(Req req, Ctx ctx)
    {
        int port = req.Port();
        var items = req.Arr("items") ?? throw new BadRequestException("items is required");
        using var conn = Conn.Open(ctx, port);
        var knownNames = conn.Meta.KnownNames().ToList();
        var scrub = new Scrubber(knownNames);
        var taken = new HashSet<string>(knownNames, StringComparer.OrdinalIgnoreCase);
        // Successful binds can be reused while the model is stable within this request.
        var cache = new CompileCache();
        var outItems = new JsonArray();
        foreach (var node in items)
        {
            if (node is not JsonObject item) throw new BadRequestException("items must be objects");
            string id = J.Id(item);
            var res = new JsonObject { ["id"] = id };
            string? query = null;
            string? expr = null;
            string? probeName = null;
            try
            {
                string table = J.ReqStr(item, "table");
                expr = J.ReqStr(item, "expression");
                Dax.Guard(expr, "expression");
                probeName = PickProbeName(expr, taken);
                query = Query(table, expr, probeName);
                cache.Bind(query, () => conn.Rows(query, 1));
                res["status"] = "PASS";
            }
            catch (Exception ex)
            {
                var echoes = new List<string>();
                if (query != null) echoes.Add(query);
                if (expr != null) echoes.Add(expr);
                var cls = Errors.Classify(ex, echoes);
                res["status"] = "ERROR";
                res["class"] = cls.ToString();
                // Messages only for engine bind errors (metadata level); local request errors carry the class alone.
                if (ex is not BadRequestException and not EngineException and not TimeoutException)
                    res["message"] = (probeName == null ? scrub : ItemScrubber(knownNames, probeName)).Scrub(Errors.Chain(ex), echoes);
                var logId = ctx.Log(ex, id);
                if (logId != null) res["log_id"] = logId;
                if (cls == ErrorClass.TIMEOUT)
                {
                    cache.Clear();
                    conn.Reset();
                }
            }
            outItems.Add(res);
        }
        return Ctx.Ok("compiles", new JsonObject { ["items"] = outItems });
    }
}
