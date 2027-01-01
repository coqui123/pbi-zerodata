using System.Text.Json.Nodes;

namespace PbzEngine;

internal static class Canonicalize
{
    static bool IsRowNumber(JsonNode? node) => node is JsonObject obj && obj["type"]?.ToString() == "rowNumber";

    public static List<JsonNode?> Values(JsonArray array)
    {
        bool filter = false, allNamed = true;
        foreach (var node in array)
        {
            if (IsRowNumber(node)) filter = true;
            else if (node is not JsonObject obj || obj["name"] == null) allNamed = false;
        }

        IEnumerable<JsonNode?> values = filter ? array.Where(node => !IsRowNumber(node)) : array;
        if (allNamed) values = values.OrderBy(node => node!["name"]!.ToString(), StringComparer.Ordinal);
        return values.ToList();
    }
}
