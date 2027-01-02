using System.Text.Json.Nodes;

namespace PbzEngine;

/// <summary>
/// health: object counts and object states from TMSCHEMA_* only.
/// Only measure errors carry a (scrubbed) message; column, partition, hierarchy and relationship errors can
/// quote data values (refresh and evaluation errors), so they carry the class alone.
/// </summary>
public static class Health
{
    const int SemanticError = 5, EvaluationError = 6, DependencyError = 7;

    static bool IsErrorState(int s) => s is SemanticError or EvaluationError or DependencyError;

    static ErrorClass ClassOf(int state, string? error)
    {
        var cls = Errors.ClassifyMessage(error);
        if (cls == ErrorClass.OTHER && state == DependencyError && string.IsNullOrWhiteSpace(error)) return ErrorClass.UNKNOWN_OBJECT;
        return cls;
    }

    public static JsonObject Run(Req req, Ctx ctx)
    {
        int port = req.Port();
        bool includeSummary = req.Bool("state_summary") ?? false;
        using var conn = Conn.Open(ctx, port);
        var meta = conn.Meta;
        var scrub = new Scrubber(meta.KnownNames());
        var userTables = meta.UserTables.ToList();

        var errors = new JsonArray();
        var tables = new List<HealthTable>(userTables.Count);
        foreach (var t in userTables)
        {
            tables.Add(new HealthTable(
                t.Name,
                t.Partitions.Select(p => p.State).ToArray(),
                t.Columns.Select(c => c.State).ToArray(),
                t.Measures.Select(m => m.State).ToArray(),
                t.HierarchyStates.Select(h => h.State).ToArray()));
            foreach (var m in t.Measures.Where(m => IsErrorState(m.State) || !string.IsNullOrWhiteSpace(m.Error)))
            {
                errors.Add(new JsonObject
                {
                    ["kind"] = "measure",
                    ["table"] = t.Name,
                    ["name"] = m.Name,
                    ["class"] = ClassOf(m.State, m.Error).ToString(),
                    ["message"] = scrub.Scrub(m.Error),
                });
            }
            foreach (var c in t.Columns.Where(c => IsErrorState(c.State) || !string.IsNullOrWhiteSpace(c.Error)))
            {
                errors.Add(new JsonObject
                {
                    ["kind"] = "column",
                    ["table"] = t.Name,
                    ["name"] = c.Name,
                    ["class"] = ClassOf(c.State, c.Error).ToString(),
                });
            }
            foreach (var p in t.Partitions.Where(p => IsErrorState(p.State) || !string.IsNullOrWhiteSpace(p.Error)))
            {
                errors.Add(new JsonObject
                {
                    ["kind"] = "partition",
                    ["table"] = t.Name,
                    ["name"] = p.Name,
                    ["class"] = ClassOf(p.State, p.Error).ToString(),
                });
            }
            foreach (var h in t.HierarchyStates.Where(h => IsErrorState(h.State)))
            {
                errors.Add(new JsonObject
                {
                    ["kind"] = "hierarchy",
                    ["table"] = t.Name,
                    ["name"] = h.Name,
                    ["class"] = ClassOf(h.State, null).ToString(),
                });
            }
        }
        var userTableSet = new HashSet<TableMeta>(userTables);
        var rels = meta.Relationships.Where(r => r.From == null || r.To == null || (userTableSet.Contains(r.From.Table) && userTableSet.Contains(r.To.Table))).ToList();
        foreach (var r in rels.Where(r => IsErrorState(r.State)))
        {
            errors.Add(new JsonObject
            {
                ["kind"] = "relationship",
                ["table"] = r.From?.Table.Name ?? "",
                ["name"] = r.Name,
                ["class"] = ClassOf(r.State, null).ToString(),
            });
        }

        var relStates = rels.Select(r => r.State).ToArray();
        var body = HealthStates.Report(tables, relStates, errors, includeSummary);
        return Ctx.Ok("health", body);
    }
}
