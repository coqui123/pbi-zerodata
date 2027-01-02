using System.Text.Json.Nodes;

namespace PbzEngine;

public sealed record HealthTable(string Name, int[] Partitions, int[] Columns, int[] Measures, int[] Hierarchies);

public static class HealthStates
{
    public static bool IsPending(int state) => state is 3 or 4 or 8 or 10;

    public static string StateName(int state) => state switch
    {
        1 => "READY",
        3 => "NO_DATA",
        4 => "CALCULATION_NEEDED",
        5 => "SEMANTIC_ERROR",
        6 => "EVALUATION_ERROR",
        7 => "DEPENDENCY_ERROR",
        8 => "INCOMPLETE",
        9 => "SYNTAX_ERROR",
        10 => "FORCE_CALCULATION_NEEDED",
        _ => "STATE_UNKNOWN",
    };

    public static JsonObject Report(IReadOnlyList<HealthTable> tables, int[] relationshipStates, JsonArray errors, bool includeSummary)
    {
        var unprocessed = new JsonArray();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var table in tables)
        {
            if ((table.Partitions.Any(IsPending) || table.Columns.Any(IsPending)) && seen.Add(table.Name))
                unprocessed.Add(table.Name);
        }

        return new JsonObject
        {
            ["objects"] = new JsonObject
            {
                ["tables"] = tables.Count,
                ["columns"] = tables.Sum(table => table.Columns.Length),
                ["measures"] = tables.Sum(table => table.Measures.Length),
                ["relationships"] = relationshipStates.Length,
            },
            ["errors"] = errors,
            ["unprocessed_tables"] = unprocessed,
        };
    }
}
