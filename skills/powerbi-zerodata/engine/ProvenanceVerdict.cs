namespace PbzEngine;

/// <summary>
/// Pure refresh verdict for the provenance verb (E10-1), extracted so the full
/// flag table can be exercised without a live connection
/// (engine/boundary-tests). A user table with zero partitions is unobserved:
/// it makes the refresh UNKNOWN (unless a partition is already STALE) and the
/// coverage PARTIAL, exactly like an unknown partition state. Coverage is
/// COMPLETE only when at least one partition was observed and no table is
/// empty and no partition state is unknown; staleness alone does not degrade
/// coverage.
/// </summary>
public static class ProvenanceVerdict
{
    public static int MaxAgeLimit(int? maxAgeHours)
    {
        int limit = maxAgeHours ?? 24;
        if (limit < 1 || limit > 8760) throw new BadRequestException("invalid max age");
        return limit;
    }

    public static (string Refresh, string Coverage) Verdict(
        bool anyPartition, bool anyEmptyTable, bool stale, bool unknown)
    {
        string refresh = stale ? "STALE"
            : unknown || anyEmptyTable || !anyPartition ? "UNKNOWN"
            : "FRESH";
        string coverage = anyPartition && !anyEmptyTable && !unknown ? "COMPLETE" : "PARTIAL";
        return (refresh, coverage);
    }
}
