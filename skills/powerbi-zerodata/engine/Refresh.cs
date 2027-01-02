using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using TOM = Microsoft.AnalysisServices.Tabular;

namespace PbzEngine;

/// <summary>E13-1 decision over the requested refresh tables.</summary>
internal enum RefreshTablesDecision { UnknownObject, Unsupported, Execute }

/// <summary>
/// refresh (v1.1): the engine never refreshes data partitions. Power BI Desktop refuses external refreshes of M
/// partitions (its Power Query session is not available to external clients and it raises a modal error), so data
/// refresh is the user's job via Desktop's Refresh button.
///  - no "tables": TMSL refresh type "calculate" on the database (recalc of calculated tables/columns, only where needed);
///  - "tables": every listed table must consist of calculated (DAX) or calculation-group partitions only; they get a
///    forced recalculation (TMSL "full" on calculated partitions, which is DAX-only). If any listed table has an M or
///    other data-source partition the response is status UNSUPPORTED and nothing is attempted.
/// Engine messages are logged only.
/// </summary>
public static class Refresh
{
    const int SourceCalculated = 2, SourceCalculationGroup = 7;

    /// <summary>
    /// E13-1: an unknown table wins over
    /// an unsupported one whatever the request order (UNKNOWN_OBJECT
    /// precedence is deliberate); only then is the unsupported check applied
    /// to the full set. A table with no partitions is unsupported.
    /// </summary>
    internal static RefreshTablesDecision DecideRefreshTables(
        IReadOnlyList<(string Name, bool Exists, IReadOnlyList<int> PartitionSourceTypes)> tables)
    {
        foreach (var t in tables)
            if (!t.Exists) return RefreshTablesDecision.UnknownObject;
        return FirstUnsupported(tables) != null
            ? RefreshTablesDecision.Unsupported
            : RefreshTablesDecision.Execute;
    }

    internal static (string Name, string Reason)? FirstUnsupported(
        IReadOnlyList<(string Name, bool Exists, IReadOnlyList<int> PartitionSourceTypes)> tables)
    {
        foreach (var t in tables)
            if (!t.Exists) return null;
        foreach (var t in tables)
        {
            if (t.PartitionSourceTypes.Count == 0)
                return (t.Name, "no_partitions");
            if (t.PartitionSourceTypes.Any(p => p is not (SourceCalculated or SourceCalculationGroup)))
                return (t.Name, "unsupported_source_type");
        }
        return null;
    }

    public static JsonObject Run(Req req, Ctx ctx)
    {
        int port = req.Port();
        var tables = req.StrList("tables");
        string dbName;
        var names = new List<string>();
        var distinctTables = new List<TableMeta>();
        // One entry per distinct object (database, table, partition); multiplicity is
        // retained so a bare name shared by distinct objects can be suppressed (E13-4).
        var candidates = new List<string>();
        using (var conn = Conn.Open(ctx, port))
        {
            dbName = conn.Meta.DatabaseName;
            if (tables != null)
            {
                if (tables.Count == 0) throw new BadRequestException("tables must not be empty");
                // E13-1: resolve every table first, then decide over the full
                // set, so a mixed unknown/unsupported list refuses the same
                // way in either order.
                var resolved = tables.Select(t => conn.Meta.FindTable(t)).ToList();
                var requested = tables.Select((t, i) => (
                    Name: t,
                    Exists: resolved[i] != null,
                    PartitionSourceTypes: (IReadOnlyList<int>)(
                        resolved[i]?.Partitions.Select(p => p.SourceType).ToList()
                        ?? new List<int>()))).ToList();
                var decision = DecideRefreshTables(requested);
                if (decision == RefreshTablesDecision.UnknownObject)
                    throw new EngineException(ErrorClass.UNKNOWN_OBJECT, "refresh table not found");
                if (decision == RefreshTablesDecision.Unsupported)
                {
                    var (name, reason) = FirstUnsupported(requested)!.Value;
                    ctx.LogText("refresh unsupported table=" + Dax.Cap(name, 128) + " reason=" + reason);
                    return Ctx.Ok("refresh", new JsonObject { ["status"] = "UNSUPPORTED" });
                }
                var seen = new HashSet<string>(StringComparer.Ordinal);
                foreach (var tm in resolved)
                {
                    if (!seen.Add(tm!.Name)) continue;
                    names.Add(tm.Name);
                    distinctTables.Add(tm);
                }
            }
            Allow(candidates, dbName);
            if (names.Count == 0)
            {
                foreach (var t in conn.Meta.UserTables)
                {
                    Allow(candidates, t.Name);
                    foreach (var p in t.Partitions) Allow(candidates, p.Name);
                }
            }
            else
            {
                foreach (var tm in distinctTables)
                {
                    Allow(candidates, tm.Name);
                    foreach (var p in tm.Partitions) Allow(candidates, p.Name);
                }
            }
        }

        string tmsl = BuildTmsl(dbName, names);
        var server = new TOM.Server();
        EngineTrace? trace = null;
        try
        {
            ctx.Guard(() =>
            {
                server.Connect("Data Source=localhost:" + port.ToString(CultureInfo.InvariantCulture) + ";");
                return 0;
            }, Math.Min(ctx.TimeoutSec, 60));
            if (names.Count > 0)
            {
                // E13-2: re-validate the requested tables against the execution session's own
                // metadata before anything executes; the pre-validation above ran on a
                // different (metadata) connection. Unreadable execution metadata, a vanished
                // table, an emptied table, or a partition that changed type all refuse with
                // the same UNSUPPORTED status, before the trace starts and before Execute.
                var snapshot = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
                bool metadataOk = true;
                try
                {
                    ctx.Guard(() =>
                    {
                        var db = server.Databases.FindByName(dbName)
                            ?? throw new InvalidOperationException("refresh database not found in the execution session");
                        foreach (var table in db.Model.Tables)
                        {
                            var types = new List<string>();
                            foreach (var partition in table.Partitions) types.Add(partition.SourceType.ToString());
                            snapshot[table.Name] = types;
                        }
                        return 0;
                    }, Math.Min(ctx.TimeoutSec, 60));
                }
                catch (Exception)
                {
                    metadataOk = false;
                }
                if (RefreshTargets.Decide(names, snapshot, metadataOk) == RefreshDecision.Unsupported)
                    return Ctx.Ok("refresh", new JsonObject { ["status"] = "UNSUPPORTED" });
            }
            // A trace that cannot start must not fail the refresh. M partitions already returned UNSUPPORTED.
            trace = EngineTrace.TryStart(server, new[] { "ProgressReportEnd" }, ctx);
            trace?.Arm();
            var results = ctx.Guard(() => server.Execute(tmsl));
            List<EngineTrace.Hit> hits = new();
            bool incomplete = false;
            if (trace != null && trace.Started)
            {
                try { (hits, incomplete) = trace.CollectComplete(200, null); }
                catch (Exception ex)
                {
                    ctx.LogText("trace collect failed " + Errors.Classify(ex));
                    hits = new();
                }
            }
            if (results != null && results.ContainsErrors)
            {
                var sb = new StringBuilder("refresh returned errors:");
                foreach (Microsoft.AnalysisServices.XmlaResult r in results)
                    foreach (Microsoft.AnalysisServices.XmlaMessage msg in r.Messages)
                        sb.Append('\n').Append(msg.Description);
                string text = sb.ToString();
                var o = new JsonObject { ["ok"] = false, ["verb"] = "refresh", ["class"] = Errors.ClassifyMessage(text).ToString() };
                var id = ctx.LogText(text);
                if (id != null) o["log_id"] = id;
                return o;
            }
            var fields = new JsonObject { ["status"] = "PASS" };
            if (incomplete)
                fields["trace"] = "INCOMPLETE";
            else
            {
                var objects = DurationObjects(hits, candidates);
                if (objects != null) fields["objects"] = objects;
            }
            return Ctx.Ok("refresh", fields);
        }
        finally
        {
            Bounded.Cleanup(
                () => trace?.Dispose(),
                () => { if (server.Connected) server.Disconnect(); },
                () => server.Dispose());
        }
    }

    static void Allow(List<string> candidates, string name)
    {
        if (Printable(name)) candidates.Add(name);
    }

    static bool Printable(string name)
    {
        if (name.Length is < 1 or > 512) return false;
        foreach (char c in name)
            if (c < ' ') return false;
        return true;
    }

    /// <summary>
    /// Known table, partition and database names only, one candidate entry per distinct object.
    /// A bare name shared by distinct objects, or a raw name with more than one recognized
    /// interpretation, is suppressed rather than attributed (E13-4). Raw durations stay in
    /// this process. Null when nothing was captured.
    /// </summary>
    static JsonArray? DurationObjects(List<EngineTrace.Hit> hits, List<string> candidates)
    {
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var candidate in candidates)
        {
            if (!Printable(candidate)) continue;
            counts[candidate] = counts.TryGetValue(candidate, out int seen) ? seen + 1 : 1;
        }
        var best = new Dictionary<string, long>(StringComparer.Ordinal);
        foreach (var h in hits)
        {
            if (!string.Equals(h.Class, "ProgressReportEnd", StringComparison.Ordinal)) continue;
            string? name = MatchName(h.ObjectName, counts);
            if (name == null) continue;
            long d = h.Duration < 0 ? 0 : h.Duration;
            if (!best.TryGetValue(name, out long cur) || d > cur) best[name] = d;
        }
        if (best.Count == 0) return null;
        var arr = new JsonArray();
        foreach (var name in best.Keys.OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ThenBy(n => n, StringComparer.Ordinal))
        {
            arr.Add(new JsonObject
            {
                ["name"] = name,
                ["duration_band"] = TraceBands.Duration(best[name]),
            });
        }
        return arr;
    }

    static string? MatchName(string raw, Dictionary<string, int> counts)
    {
        // Eligibility is exactly the base rule: an exact known name, else the substring
        // after the final dot when known, else ignored. Intermediate dot suffixes are
        // ambiguity evidence only and never make a name eligible.
        string? eligible = null;
        if (counts.ContainsKey(raw))
        {
            eligible = raw;
        }
        else
        {
            int dot = raw.LastIndexOf('.');
            if (dot >= 0 && dot + 1 < raw.Length)
            {
                string tail = raw[(dot + 1)..];
                if (counts.ContainsKey(tail)) eligible = tail;
            }
        }
        if (eligible == null || counts[eligible] != 1) return null;
        // Suppress when any other recognized interpretation exists: the exact raw name
        // or any dot suffix present in the counts map.
        if (!string.Equals(raw, eligible, StringComparison.Ordinal) && counts.ContainsKey(raw))
            return null;
        for (int i = 0; i < raw.Length; i++)
        {
            if (raw[i] != '.' || i + 1 >= raw.Length) continue;
            string suffix = raw[(i + 1)..];
            if (!string.Equals(suffix, eligible, StringComparison.Ordinal)
                && counts.ContainsKey(suffix))
                return null;
        }
        return eligible;
    }

    static string BuildTmsl(string db, List<string> tables)
    {
        var objs = new JsonArray();
        if (tables.Count == 0) objs.Add(new JsonObject { ["database"] = db });
        else foreach (var t in tables) objs.Add(new JsonObject { ["database"] = db, ["table"] = t });
        return new JsonObject
        {
            ["refresh"] = new JsonObject { ["type"] = tables.Count == 0 ? "calculate" : "full", ["objects"] = objs },
        }.ToJsonString();
    }
}

