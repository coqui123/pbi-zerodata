namespace PbzEngine;

/// <summary>
/// Accumulates the referential-integrity counts of one memory scan: one count
/// per relationship, plus a per-column aggregate summed over that column's
/// relationships. Extracted from Memory.RunIntegrity so the accumulation rules
/// can be exercised without a live connection (engine/boundary-tests).
/// A count that errors removes its column's aggregate and suppresses later
/// counts for the same column; a scan abandoned early is marked with Break().
/// </summary>
public sealed class RiAgg<TCol> where TCol : notnull
{
    public Dictionary<ulong, long> Rel { get; } = new();
    public Dictionary<TCol, long> Col { get; } = new();
    readonly HashSet<TCol> _skipped = new();

    /// <summary>False once the scan has been abandoned early (see Break).</summary>
    public bool Complete { get; private set; } = true;

    /// <summary>Records one successful relationship count: the relationship
    /// result always lands; the column aggregate grows unless the column was
    /// suppressed by an earlier error. Negative counts clamp to zero.</summary>
    public void Add(ulong relId, TCol from, long n)
    {
        if (n < 0) n = 0;
        Rel[relId] = n;
        if (!_skipped.Contains(from))
            Col[from] = AddCap(Col.GetValueOrDefault(from), n);
    }

    /// <summary>A relationship whose count query errored: its column's
    /// aggregate is dropped, and later counts for the same column do not
    /// rebuild it.</summary>
    public void Error(TCol from)
    {
        Col.Remove(from);
        _skipped.Add(from);
    }

    /// <summary>Marks the scan incomplete: the counting loop is being abandoned
    /// before every eligible relationship was counted (budget deadline reached,
    /// no time left to dispatch another query, or a query timed out).</summary>
    public void Break() => Complete = false;

    /// <summary>Ends the scan and settles the aggregates for publication. An
    /// incomplete scan publishes no column aggregates at all: a partial sum
    /// would read as a complete count. Relationship results are unaffected.</summary>
    public void Finish()
    {
        if (!Complete) Col.Clear();
    }

    static long AddCap(long a, long b)
    {
        if (b < 0) b = 0;
        if (a > long.MaxValue - b) return long.MaxValue;
        return a + b;
    }
}
