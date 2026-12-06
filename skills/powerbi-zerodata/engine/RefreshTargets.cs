namespace PbzEngine;

public enum RefreshDecision { Execute, Unsupported }

/// <summary>
/// Pure validate-to-execute decision for the refresh verb (E13-2): given the canonical
/// requested table names, a snapshot of the execution session's current metadata (table name
/// to its partitions' source-type names), and whether that metadata could be read at all,
/// decide whether the refresh may execute. Any doubt refuses: unreadable metadata, a
/// requested table absent from the snapshot, a requested table with zero partitions, or a
/// partition whose source type is not Calculated/CalculationGroup is Unsupported.
/// </summary>
public static class RefreshTargets
{
    public static RefreshDecision Decide(IReadOnlyList<string> requested,
        IReadOnlyDictionary<string, IReadOnlyList<string>> snapshot, bool metadataOk)
    {
        if (!metadataOk) return RefreshDecision.Unsupported;
        foreach (var name in requested)
        {
            if (!snapshot.TryGetValue(name, out var sourceTypes)) return RefreshDecision.Unsupported;
            if (sourceTypes.Count == 0) return RefreshDecision.Unsupported;
            foreach (var sourceType in sourceTypes)
                if (sourceType is not ("Calculated" or "CalculationGroup")) return RefreshDecision.Unsupported;
        }
        return RefreshDecision.Execute;
    }
}
