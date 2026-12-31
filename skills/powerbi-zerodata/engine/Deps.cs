using System.Text.Json.Nodes;

namespace PbzEngine;

/// <summary>
/// deps: the engine's own object dependency list, for cross-checking pbz's metadata parser.
/// Reads $SYSTEM.DISCOVER_CALC_DEPENDENCY with a fixed column list: object identity only. The EXPRESSION,
/// REFERENCED_EXPRESSION and QUERY columns (formula text, which can hold literals) are never selected.
/// Every name must equal a TMSCHEMA object name (table, column, measure, hierarchy, partition,
/// relationship), else it is replaced by "?"; object types must match ^[A-Z_]{1,40}$, else "?".
/// The raw stream is capped before deduplication (DepsCollect.Cap); the response reports truncated when the stream was not exhausted within the cap.
/// </summary>
public static class Deps
{
    const string Statement =
        "SELECT [OBJECT_TYPE], [TABLE], [OBJECT], [REFERENCED_OBJECT_TYPE], [REFERENCED_TABLE], [REFERENCED_OBJECT] " +
        "FROM $SYSTEM.DISCOVER_CALC_DEPENDENCY";

    public static JsonObject Run(Req req, Ctx ctx)
    {
        int port = req.Port();
        using var conn = Conn.Open(ctx, port);
        var meta = conn.Meta;
        var known = new HashSet<string>(meta.KnownNames(), StringComparer.Ordinal);
        foreach (var t in meta.Tables)
            foreach (var p in t.Partitions) known.Add(p.Name);
        foreach (var r in meta.Relationships) known.Add(r.Name);

        var raw = conn.Rows(Statement, DepsCollect.Cap + 1);
        var (edges, truncated) = DepsCollect.Collect(raw, DepsCollect.Cap, DepsScrub.NameMapper(known), DepsScrub.Type);
        return Ctx.Ok("deps", new JsonObject { ["edges"] = edges, ["truncated"] = truncated });
    }
}
