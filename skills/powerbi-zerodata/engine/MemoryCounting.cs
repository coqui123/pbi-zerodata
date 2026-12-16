namespace PbzEngine;

/// <summary>
/// Pure counting rules for the memory verb (E03-5/E03-6), extracted so they can be
/// exercised without a live connection (engine/boundary-tests). Byte inputs are
/// non-negative (Memory.Bytes caps each row); accumulation saturates at
/// long.MaxValue instead of wrapping, and the caller-owned flag records that a
/// cap happened so coverage can degrade to PARTIAL. The flag is sticky: AddCap
/// only ever sets it, never clears it.
/// </summary>
public static class MemoryCounting
{
    public enum Attribution { Column, TableRest, Unattributed }

    /// <summary>Which bucket a default-kind storage object belongs to. A known
    /// RowNumber column id is table rest whatever its name; otherwise a resolved
    /// user column takes its own storage; anything else is unattributed. The
    /// object name plays no part.</summary>
    public static Attribution Classify(bool knownRowNumberId, bool columnResolved)
        => knownRowNumberId ? Attribution.TableRest
            : columnResolved ? Attribution.Column
            : Attribution.Unattributed;

    /// <summary>Saturating addition: a + b capped at long.MaxValue, setting
    /// <paramref name="saturated"/> when the cap loses bytes. A negative b
    /// clamps to zero, as in RiAgg. An exact long.MaxValue sum loses nothing
    /// and does not set the flag.</summary>
    public static long AddCap(long a, long b, ref bool saturated)
    {
        if (b < 0) b = 0;
        if (a > long.MaxValue - b)
        {
            saturated = true;
            return long.MaxValue;
        }
        return a + b;
    }

    /// <summary>True when the dictionary is at least half of the column storage
    /// (dictionary + data + hierarchy), computed from the components so no
    /// multiplication or total can overflow. Components are non-negative, so
    /// the subtraction cannot underflow once the first comparison holds.</summary>
    public static bool DictionaryHeavy(long dictionary, long data, long hierarchy)
        => dictionary >= data && dictionary - data >= hierarchy;
}
