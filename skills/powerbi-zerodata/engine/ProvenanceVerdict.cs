using System.Text.Json.Nodes;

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
    public static JsonObject PrivateDocument(DateTime capturedUtc, int limitHours, string? modelName, JsonArray records)
    {
        return new JsonObject
        {
            ["version"] = 2,
            ["captured"] = capturedUtc.ToString("O", System.Globalization.CultureInfo.InvariantCulture),
            ["max_age_hours"] = limitHours,
            ["model"] = string.IsNullOrWhiteSpace(modelName) ? null : modelName,
            ["partitions"] = records
        };
    }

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

    public static (string State, string? Reason, string? RefreshedUtc) Classify(
        DateTime? refreshed, DateTime nowUtc, int limitHours)
    {
        if (nowUtc.Kind != DateTimeKind.Utc)
            throw new ArgumentException("Expected a UTC timestamp.", nameof(nowUtc));
        if (!refreshed.HasValue)
            return ("UNKNOWN", "MISSING_TIMESTAMP", null);

        var timestamp = refreshed.Value;
        if (timestamp <= DateTime.MinValue)
            return ("UNKNOWN", "MIN_VALUE_TIMESTAMP", null);

        var utc = timestamp.Kind switch
        {
            DateTimeKind.Unspecified => DateTime.SpecifyKind(timestamp, DateTimeKind.Utc),
            DateTimeKind.Local => timestamp.ToUniversalTime(),
            _ => timestamp
        };
        var refreshedUtc = utc.ToString("O", System.Globalization.CultureInfo.InvariantCulture);
        if (utc > nowUtc)
            return ("UNKNOWN", "FUTURE_TIMESTAMP", refreshedUtc);

        return ((nowUtc - utc) <= TimeSpan.FromHours(limitHours) ? "FRESH" : "STALE", null, refreshedUtc);
    }
}
