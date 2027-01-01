using System.Globalization;
using System.Text.Json.Nodes;
using PbzEngine;

// Synthetic boundary tests for DepsCollect.Collect, the production deps
// enumeration seam, for RiAgg, the referential-integrity accumulator seam,
// and for the MemoryCounting and ProvenanceVerdict seams. No Desktop and no
// model: synthetic inputs only. Prints one PASS/FAIL line per case and exits
// nonzero on any failure.

int failures = 0;

void Check(string name, bool ok, string detail = "")
{
    Console.WriteLine((ok ? "PASS " : "FAIL ") + name + (ok || detail.Length == 0 ? "" : " :: " + detail));
    if (!ok) failures++;
}

string[] Row(string obj, string refObj) =>
    new[] { "MEASURE", "Sales", obj, "COLUMN", "Sales", refObj };

object?[] Raw(string[] cells) => Array.ConvertAll(cells, c => (object?)c);

// Use the production dependency scrubbers with synthetic names.
var known = new HashSet<string>(StringComparer.Ordinal) { "Sales", "Amount", "Total", "Other", "Extra" };
string NameOf(object? v) => DepsScrub.Name(v, known);
string TypeOf(object? v) => DepsScrub.Type(v);
string Identity(object? v) => v is string s ? s : "";

bool EdgesEqual(JsonArray edges, params string[][] expected)
{
    if (edges.Count != expected.Length) return false;
    for (int i = 0; i < expected.Length; i++)
    {
        var row = edges[i]!.AsArray();
        if (row.Count != expected[i].Length) return false;
        for (int j = 0; j < expected[i].Length; j++)
            if (row[j]!.GetValue<string>() != expected[i][j]) return false;
    }
    return true;
}

IEnumerable<object?[]> Rows(params string[][] rows) => rows.Select(Raw);

IEnumerable<object?[]> Gen(int n, Func<int, string[]> make)
{
    for (int i = 0; i < n; i++) yield return Raw(make(i));
}

IEnumerable<object?[]> Infinite()
{
    for (int i = 0; ; i++)
        yield return Raw(new[] { "MEASURE", "Sales", "M" + i, "COLUMN", "Sales", "Amount" });
}

var A = Row("Total", "Amount");
var B = Row("Other", "Amount");
var C = Row("Extra", "Amount");
var D = Row("Total", "Extra");
var E = Row("Other", "Extra");

// 1. Below the cap: complete, first-seen order, every row pulled.
{
    var it = new Counting(Rows(A, B, C));
    var (edges, truncated) = DepsCollect.Collect(it, 4, NameOf, TypeOf);
    Check("below-cap", !truncated && it.Pulls == 3 && EdgesEqual(edges, A, B, C));
}
// 2. Exactly at the cap: complete.
{
    var it = new Counting(Rows(A, B, C, D));
    var (edges, truncated) = DepsCollect.Collect(it, 4, NameOf, TypeOf);
    Check("at-cap", !truncated && it.Pulls == 4 && EdgesEqual(edges, A, B, C, D));
}
// 3. One row above the cap: truncated, the lookahead row is not published.
{
    var it = new Counting(Rows(A, B, C, D, E));
    var (edges, truncated) = DepsCollect.Collect(it, 4, NameOf, TypeOf);
    Check("above-cap", truncated && it.Pulls == 5 && EdgesEqual(edges, A, B, C, D));
}
// 4. Above the cap with only duplicates past it: still truncated, and
// consumption stops at the lookahead row.
{
    var it = new Counting(Rows(A, B, C, D, A, B, A, C, D));
    var (edges, truncated) = DepsCollect.Collect(it, 4, NameOf, TypeOf);
    Check("duplicate-overflow", truncated && it.Pulls == 5 && EdgesEqual(edges, A, B, C, D));
}
// 5. Duplicates inside the cap: deduplicated, first-seen order, complete.
{
    var it = new Counting(Rows(A, A, B, C));
    var (edges, truncated) = DepsCollect.Collect(it, 4, NameOf, TypeOf);
    Check("duplicate-inside", !truncated && it.Pulls == 4 && EdgesEqual(edges, A, B, C));
}
// 6. Duplicates inside the cap plus a distinct row past it: truncated and
// the past-cap row is not published.
{
    var it = new Counting(Rows(A, A, B, C, D));
    var (edges, truncated) = DepsCollect.Collect(it, 4, NameOf, TypeOf);
    Check("duplicate-inside-distinct-beyond", truncated && it.Pulls == 5 && EdgesEqual(edges, A, B, C));
}
// 7. Bounded consumption: an infinite iterator is pulled exactly cap + 1 times.
{
    var it = new Counting(Infinite());
    var (edges, truncated) = DepsCollect.Collect(it, 4, Identity, TypeOf);
    Check("bounded-consumption", truncated && it.Pulls == 5 && edges.Count == 4);
}
// 8. Full size at the production constant: exactly Cap rows complete,
// Cap + 1 rows truncated with Cap published edges. The identity name
// mapper keeps every generated row distinct after scrubbing.
{
    Check("cap-constant", DepsCollect.Cap == 200000);
    string[] Make(int i) => new[] { "MEASURE", "Sales", "M" + i, "COLUMN", "Sales", "Amount" };
    var atIt = new Counting(Gen(DepsCollect.Cap, Make));
    var (atEdges, atTruncated) = DepsCollect.Collect(atIt, DepsCollect.Cap, Identity, TypeOf);
    Check("full-size-at-cap", !atTruncated && atIt.Pulls == DepsCollect.Cap && atEdges.Count == DepsCollect.Cap);
    var overIt = new Counting(Gen(DepsCollect.Cap + 1, Make));
    var (overEdges, overTruncated) = DepsCollect.Collect(overIt, DepsCollect.Cap, Identity, TypeOf);
    Check("full-size-above-cap", overTruncated && overIt.Pulls == DepsCollect.Cap + 1 && overEdges.Count == DepsCollect.Cap);
}
// 9. Scrubbing is applied per cell position: unknown names and malformed
// types publish "?".
{
    var unknownName = new[] { "MEASURE", "Sales", "Secret", "COLUMN", "Sales", "Amount" };
    var badType = new[] { "measure", "Sales", "Total", "COLUMN", "Sales", "Amount" };
    var it = new Counting(Rows(unknownName, badType));
    var (edges, truncated) = DepsCollect.Collect(it, 4, NameOf, TypeOf);
    var expectedUnknown = new[] { "MEASURE", "Sales", "?", "COLUMN", "Sales", "Amount" };
    var expectedBadType = new[] { "?", "Sales", "Total", "COLUMN", "Sales", "Amount" };
    Check("scrubbing", !truncated && EdgesEqual(edges, expectedUnknown, expectedBadType));
}

// 10. RI aggregation (RiAgg): a completed scan keeps the per-column
// aggregates, summed over relationships that share a column.
{
    var agg = new RiAgg<string>();
    agg.Add(1, "A", 3);
    agg.Add(2, "A", 4);
    agg.Add(3, "B", 0);
    agg.Finish();
    Check("ri-complete", agg.Complete && agg.Col.Count == 2 && agg.Col["A"] == 7 && agg.Col["B"] == 0
        && agg.Rel.Count == 3 && agg.Rel[1] == 3 && agg.Rel[2] == 4 && agg.Rel[3] == 0);
}

// 11. Deadline exit: Break before Finish drops the column aggregates;
// the relationship results survive.
{
    var agg = new RiAgg<string>();
    agg.Add(1, "A", 3);
    agg.Add(2, "B", 5);
    agg.Break();
    agg.Finish();
    Check("ri-deadline-break", !agg.Complete && agg.Col.Count == 0
        && agg.Rel.Count == 2 && agg.Rel[1] == 3 && agg.Rel[2] == 5);
}

// 12. Zero-allocation exit: the loop converges on the same Break call.
{
    var agg = new RiAgg<string>();
    agg.Add(1, "A", 3);
    agg.Break();
    agg.Finish();
    Check("ri-alloc-break", agg.Col.Count == 0 && agg.Rel.Count == 1 && agg.Rel[1] == 3);
}

// 13. Timeout exit: the failing column is removed by Error, and the partial
// aggregates of the columns counted so far are dropped at Finish.
{
    var agg = new RiAgg<string>();
    agg.Add(1, "A", 3);
    agg.Add(2, "B", 5);
    agg.Error("B");
    agg.Break();
    agg.Finish();
    Check("ri-timeout-break", agg.Col.Count == 0
        && agg.Rel.Count == 2 && agg.Rel[1] == 3 && agg.Rel[2] == 5);
}

// 14. A non-timeout error removes only its own column and suppresses its
// rebuild; the scan continues and completes.
{
    var agg = new RiAgg<string>();
    agg.Add(1, "A", 3);
    agg.Error("A");
    agg.Add(2, "A", 7);
    agg.Add(3, "B", 2);
    agg.Finish();
    Check("ri-error-continues", agg.Complete && agg.Col.Count == 1 && agg.Col["B"] == 2
        && agg.Rel.Count == 3 && agg.Rel[1] == 3 && agg.Rel[2] == 7 && agg.Rel[3] == 2);
}

// 15. Count fidelity: negative counts clamp to zero in both maps, and a
// column aggregate saturates at long.MaxValue instead of overflowing.
{
    var agg = new RiAgg<string>();
    agg.Add(1, "A", -4);
    agg.Add(2, "B", long.MaxValue);
    agg.Add(3, "B", 1);
    agg.Finish();
    Check("ri-count-fidelity", agg.Rel.Count == 3 && agg.Rel[1] == 0 && agg.Rel[2] == long.MaxValue
        && agg.Rel[3] == 1 && agg.Col.Count == 2 && agg.Col["A"] == 0 && agg.Col["B"] == long.MaxValue);
}

// PKG-T1-15 (E13-2): RefreshTargets.Decide decision matrix. Green-on-arrival pins for the
// pure seam (it did not exist on base); the red witness is the T115-E13 call-site pin in
// tests/test_engine.py.
{
    var snapshot = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal)
    {
        ["Calc"] = new[] { "Calculated" },
        ["Group"] = new[] { "CalculationGroup", "Calculated" },
        ["Empty"] = Array.Empty<string>(),
        ["Data"] = new[] { "M" },
    };
    Check("refresh-decide-execute", RefreshTargets.Decide(new[] { "Calc", "Group" }, snapshot, true) == RefreshDecision.Execute);
    Check("refresh-decide-metadataOk-false", RefreshTargets.Decide(new[] { "Calc" }, snapshot, false) == RefreshDecision.Unsupported);
    Check("refresh-decide-missing-table", RefreshTargets.Decide(new[] { "Calc", "Gone" }, snapshot, true) == RefreshDecision.Unsupported);
    Check("refresh-decide-zero-partitions", RefreshTargets.Decide(new[] { "Empty" }, snapshot, true) == RefreshDecision.Unsupported);
    Check("refresh-decide-disallowed-partition-type", RefreshTargets.Decide(new[] { "Data" }, snapshot, true) == RefreshDecision.Unsupported);
}

// PKG-T2-03 (E03-5): MemoryCounting.Classify attribution matrix. The object
// name plays no part: a known RowNumber id is table rest whatever it is
// called and whether or not a user column also resolves; an unknown id with
// no resolved column is unattributed even when its name looks like a
// RowNumber column; a resolved user column takes its own storage.
{
    Check("classify-known-rownumber-unresolved",
        MemoryCounting.Classify(true, false) == MemoryCounting.Attribution.TableRest);
    Check("classify-known-rownumber-resolved",
        MemoryCounting.Classify(true, true) == MemoryCounting.Attribution.TableRest);
    Check("classify-unknown-resolved-column",
        MemoryCounting.Classify(false, true) == MemoryCounting.Attribution.Column);
    Check("classify-unknown-rownumber-name-unresolved",
        MemoryCounting.Classify(false, false) == MemoryCounting.Attribution.Unattributed);
    Check("classify-unknown-unrelated-unresolved",
        MemoryCounting.Classify(false, false) == MemoryCounting.Attribution.Unattributed);
}

// PKG-T2-03 (E03-6): MemoryCounting.AddCap saturates at long.MaxValue instead
// of wrapping. An exact long.MaxValue sum loses nothing and does not set the
// flag; a negative addend clamps to zero; once set, the flag is sticky and
// later additions still compute (and still cap).
{
    bool sat = false;
    Check("addcap-zero", MemoryCounting.AddCap(0, 0, ref sat) == 0 && !sat);
    Check("addcap-normal", MemoryCounting.AddCap(40, 2, ref sat) == 42 && !sat);
    Check("addcap-negative-clamp", MemoryCounting.AddCap(40, -5, ref sat) == 40 && !sat);
    Check("addcap-exact-max", MemoryCounting.AddCap(long.MaxValue - 5, 5, ref sat) == long.MaxValue && !sat);
    Check("addcap-max-plus-zero", MemoryCounting.AddCap(long.MaxValue, 0, ref sat) == long.MaxValue && !sat);
    Check("addcap-zero-plus-max", MemoryCounting.AddCap(0, long.MaxValue, ref sat) == long.MaxValue && !sat);
    Check("addcap-just-over", MemoryCounting.AddCap(long.MaxValue - 5, 6, ref sat) == long.MaxValue && sat);
    Check("addcap-flag-sticky-small", MemoryCounting.AddCap(1, 1, ref sat) == 2 && sat);
    Check("addcap-flag-sticky-capped", MemoryCounting.AddCap(long.MaxValue, 1, ref sat) == long.MaxValue && sat);
    bool sat2 = false;
    Check("addcap-max-plus-one", MemoryCounting.AddCap(long.MaxValue, 1, ref sat2) == long.MaxValue && sat2);
}

// PKG-T2-03 (E03-6): MemoryCounting.DictionaryHeavy is the exact component
// predicate (dictionary at least half of dictionary + data + hierarchy), so
// neither the multiplication nor the total can overflow. The caller keeps
// the bytes > 0 guard, so all-zero components never publish as heavy.
{
    Check("dictheavy-counterexample",
        !MemoryCounting.DictionaryHeavy(4_800_000_000_000_000_000L, 5_200_000_000_000_000_000L, 0));
    Check("dictheavy-exact-half", MemoryCounting.DictionaryHeavy(50, 30, 20));
    Check("dictheavy-just-below-half", !MemoryCounting.DictionaryHeavy(49, 31, 20));
    Check("dictheavy-just-above-half", MemoryCounting.DictionaryHeavy(51, 29, 20));
    Check("dictheavy-multiplication-overflow",
        MemoryCounting.DictionaryHeavy(5_000_000_000_000_000_000L, 1_000_000_000_000_000_000L, 0));
    Check("dictheavy-data-dominant", !MemoryCounting.DictionaryHeavy(30, 50, 0));
    Check("dictheavy-hierarchy-dominant", !MemoryCounting.DictionaryHeavy(10, 0, 90));
    Check("dictheavy-zero-components", MemoryCounting.DictionaryHeavy(0, 0, 0));
}

// PKG-T2-03 (E10-1): ProvenanceVerdict.Verdict over all 16 flag combinations
// (anyPartition, anyEmptyTable, stale, unknown). A zero-partition user table
// is unobserved: UNKNOWN/PARTIAL unless a partition is already STALE.
// Coverage is COMPLETE only when a partition was observed with no empty
// table and no unknown state; staleness alone keeps COMPLETE.
{
    var cases = new (bool Any, bool Empty, bool Stale, bool Unknown, string Refresh, string Coverage)[]
    {
        (false, false, false, false, "UNKNOWN", "PARTIAL"),
        (false, false, false, true, "UNKNOWN", "PARTIAL"),
        (false, false, true, false, "STALE", "PARTIAL"),
        (false, false, true, true, "STALE", "PARTIAL"),
        (false, true, false, false, "UNKNOWN", "PARTIAL"),
        (false, true, false, true, "UNKNOWN", "PARTIAL"),
        (false, true, true, false, "STALE", "PARTIAL"),
        (false, true, true, true, "STALE", "PARTIAL"),
        (true, false, false, false, "FRESH", "COMPLETE"),
        (true, false, false, true, "UNKNOWN", "PARTIAL"),
        (true, false, true, false, "STALE", "COMPLETE"),
        (true, false, true, true, "STALE", "PARTIAL"),
        (true, true, false, false, "UNKNOWN", "PARTIAL"),
        (true, true, false, true, "UNKNOWN", "PARTIAL"),
        (true, true, true, false, "STALE", "PARTIAL"),
        (true, true, true, true, "STALE", "PARTIAL"),
    };
    foreach (var c in cases)
    {
        var v = ProvenanceVerdict.Verdict(c.Any, c.Empty, c.Stale, c.Unknown);
        Check($"verdict-any={c.Any}-empty={c.Empty}-stale={c.Stale}-unknown={c.Unknown}",
            v.Refresh == c.Refresh && v.Coverage == c.Coverage,
            $"got {v.Refresh}/{v.Coverage}, want {c.Refresh}/{c.Coverage}");
    }
}

// PKG-T2-07 (E16-2): a negative cap is refused before any enumeration; zero
// keeps its one-row-lookahead semantics (truncated exactly when a row exists,
// that row pulled once and never published).
{
    var negIt = new Counting(Rows(A, B));
    bool negThrew = false;
    try { DepsCollect.Collect(negIt, -1, NameOf, TypeOf); }
    catch (ArgumentOutOfRangeException) { negThrew = true; }
    Check("negative-cap-throws", negThrew);
    Check("negative-cap-zero-pulls", negIt.Pulls == 0, $"pulls={negIt.Pulls}");
    var negFarIt = new Counting(Rows(A));
    bool negFarThrew = false;
    try { DepsCollect.Collect(negFarIt, -100, NameOf, TypeOf); }
    catch (ArgumentOutOfRangeException) { negFarThrew = true; }
    Check("negative-cap-far-throws-zero-pulls", negFarThrew && negFarIt.Pulls == 0,
        $"threw={negFarThrew} pulls={negFarIt.Pulls}");
    var zeroIt = new Counting(Rows(A, B));
    var (zeroEdges, zeroTruncated) = DepsCollect.Collect(zeroIt, 0, NameOf, TypeOf);
    Check("zero-cap-lookahead", zeroTruncated && zeroIt.Pulls == 1 && zeroEdges.Count == 0,
        $"truncated={zeroTruncated} pulls={zeroIt.Pulls} edges={zeroEdges.Count}");
    var zeroEmptyIt = new Counting(Rows());
    var (zeroEmptyEdges, zeroEmptyTruncated) = DepsCollect.Collect(zeroEmptyIt, 0, NameOf, TypeOf);
    Check("zero-cap-empty", !zeroEmptyTruncated && zeroEmptyIt.Pulls == 0 && zeroEmptyEdges.Count == 0,
        $"truncated={zeroEmptyTruncated} pulls={zeroEmptyIt.Pulls} edges={zeroEmptyEdges.Count}");
}

{
    var scrub = new Scrubber(new[] { "Sample Table" });
    const string lineText = "measure HiddenSample = 42";
    var syntax = MessageProjection.Project(scrub,
        $"Invalid syntax in 'Sample Table' {lineText}\r\nDocument - Sample.tmdl\r\nLine Number - 12\r\nLine - {lineText}",
        lineText);
    Check("message-projection-syntax", syntax.Contains("Invalid syntax") && syntax.Contains("'Sample Table'")
        && !syntax.Contains("HiddenSample") && !syntax.Contains("Document") && !syntax.Contains("Line"),
        $"got {syntax}");

    var resolution = MessageProjection.Project(scrub,
        "Cannot resolve table 'Sample Table'.\nLine - table HiddenSample", null);
    Check("message-projection-resolution", resolution.Contains("Cannot resolve") && resolution.Contains("'Sample Table'")
        && !resolution.Contains("HiddenSample") && !resolution.Contains("Line"),
        $"got {resolution}");
}

{
    var stages = new List<int>();
    Bounded.Cleanup(
        () => { stages.Add(1); throw new InvalidOperationException("Synthetic cleanup failure"); },
        () => stages.Add(2),
        () => stages.Add(3));
    Check("bounded-cleanup-continues-after-throw", stages.Contains(2) && stages.Contains(3));
    Check("bounded-cleanup-preserves-order", stages.SequenceEqual(new[] { 1, 2, 3 }));

    stages.Clear();
    Bounded.Cleanup(null, () => stages.Add(1), null, () => stages.Add(2), null);
    Check("bounded-cleanup-skips-null-stages", stages.SequenceEqual(new[] { 1, 2 }));

    var release = new ManualResetEventSlim(false);
    var laterRan = new ManualResetEventSlim(false);
    try
    {
        var cleanup = Task.Run(() => Bounded.Cleanup(
            () => release.Wait(),
            () => laterRan.Set()));
        bool returned = cleanup.Wait(TimeSpan.FromSeconds(10));
        Check("bounded-cleanup-continues-after-hang", returned && laterRan.IsSet);
    }
    finally
    {
        release.Set();
    }
}

{
    static Exception? Capture(Action action)
    {
        try { action(); return null; }
        catch (Exception ex) { return ex; }
    }

    static bool NoTempFiles(string path) => !Directory.EnumerateFiles(path, "*.tmp").Any();

    const string sample = "Synthetic vault test\n";
    var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N")));
    try
    {
        string atomicFailure = root.CreateSubdirectory("atomic-failure").FullName;
        string atomicDest = Directory.CreateDirectory(Path.Combine(atomicFailure, "dest")).FullName;
        var atomicError = Capture(() => Vault.WriteAtomic(atomicDest, sample));
        bool atomicClean = NoTempFiles(atomicFailure);
        bool atomicDestIntact = Directory.Exists(atomicDest);
        Check("vault-writeatomic-move-failure-cleans-tmp",
            (atomicError is IOException or UnauthorizedAccessException) && atomicClean && atomicDestIntact,
            $"exception={atomicError?.GetType().Name ?? "none"} noTmp={atomicClean} directoryIntact={atomicDestIntact}");

        string atomicSuccess = root.CreateSubdirectory("atomic-success").FullName;
        string atomicFile = Path.Combine(atomicSuccess, "sample.txt");
        var atomicSuccessError = Capture(() => Vault.WriteAtomic(atomicFile, sample));
        bool exactContent = File.Exists(atomicFile) && File.ReadAllText(atomicFile) == sample;
        bool atomicSuccessClean = NoTempFiles(atomicSuccess);
        Check("vault-writeatomic-success-no-tmp",
            atomicSuccessError == null && exactContent && atomicSuccessClean,
            $"exception={atomicSuccessError?.GetType().Name ?? "none"} exactContent={exactContent} noTmp={atomicSuccessClean}");

        string protectedFailure = root.CreateSubdirectory("protected-failure").FullName;
        string protectedDest = Directory.CreateDirectory(Path.Combine(protectedFailure, "dest")).FullName;
        var protectedError = Capture(() => Vault.WriteProtected(protectedDest, sample));
        bool protectedClean = NoTempFiles(protectedFailure);
        Check("vault-writeprotected-move-failure-cleans-tmp",
            (protectedError is IOException or UnauthorizedAccessException) && protectedClean,
            $"exception={protectedError?.GetType().Name ?? "none"} noTmp={protectedClean}");

        string openFailure = root.CreateSubdirectory("open-failure").FullName;
        Directory.CreateDirectory(Path.Combine(openFailure, "key.bin"));
        var openError = Capture(() => Vault.Open(openFailure));
        bool openClean = NoTempFiles(openFailure);
        Check("vault-open-noncreator-move-failure-rethrows",
            (openError is IOException or UnauthorizedAccessException) && openClean,
            $"exception={openError?.GetType().Name ?? "none"} noTmp={openClean}");

        string openSuccess = root.CreateSubdirectory("open-success").FullName;
        bool keyCreated = false;
        bool sameHmac = false;
        var openSuccessError = Capture(() =>
        {
            var first = Vault.Open(openSuccess);
            keyCreated = File.Exists(Path.Combine(openSuccess, "key.bin"));
            var second = Vault.Open(openSuccess);
            sameHmac = first.Hmac(sample) == second.Hmac(sample);
        });
        bool openSuccessClean = NoTempFiles(openSuccess);
        Check("vault-open-success-no-tmp", openSuccessError == null && keyCreated && sameHmac && openSuccessClean,
            $"exception={openSuccessError?.GetType().Name ?? "none"} keyCreated={keyCreated} sameHmac={sameHmac} noTmp={openSuccessClean}");
    }
    finally
    {
        try { root.Delete(recursive: true); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}

// PKG-T2-45 split 2 (E16-1): distinct tuples survive embedded separators.
{
    var r1 = new[] { "MEASURE", "A\u0001B", "C", "COLUMN", "Sales", "Amount" };
    var r2 = new[] { "MEASURE", "A", "B\u0001C", "COLUMN", "Sales", "Amount" };
    var (edges, truncated) = DepsCollect.Collect(Rows(r1, r2), 2, Identity, Identity);
    Check("E16-1 embedded separators", !truncated && EdgesEqual(edges, r1, r2));

    var (duplicates, duplicateTruncated) = DepsCollect.Collect(Rows(r1, (string[])r1.Clone()), 2, Identity, Identity);
    Check("E16-1 exact duplicate", !duplicateTruncated && EdgesEqual(duplicates, r1));

    var lowerCase = Row("total", "Amount");
    var (caseEdges, caseTruncated) = DepsCollect.Collect(Rows(A, lowerCase), 2, Identity, Identity);
    Check("E16-1 case-sensitive identity", !caseTruncated && EdgesEqual(caseEdges, A, lowerCase));

    var (capped, capTruncated) = DepsCollect.Collect(Rows(A, A, B), 2, Identity, Identity);
    Check("E16-1 duplicates count toward the cap", capTruncated && EdgesEqual(capped, A));
}

// PKG-T2-45 split 2 (E16-3): the mirror mappers will call DepsScrub.
{
    Check("E16-3 unknown integer name", NameOf(123) == "?");
    Check("E16-3 character type", TypeOf('A') == "A");
    Check("E16-3 object type", TypeOf(new Stub()) == "COLUMN");
    Check("E16-3 null name", NameOf(null) == "");
    Check("E16-3 null type", TypeOf(null) == "?");
    Check("E16-3 unknown Boolean name", NameOf(true) == "?");

    // The DepsScrub mapper for this case needs its own known-name set.
    var known15 = new HashSet<string>(StringComparer.Ordinal) { "1.5" };
    string Name15(object? v) => DepsScrub.Name(v, known15);

    var previousCulture = CultureInfo.CurrentCulture;
    try
    {
        CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("fr-FR");
        Check("E16-3 unknown fractional name", NameOf(1.5) == "?");
        Check("E16-3 known fractional name uses invariant culture", Name15(1.5) == "1.5");
    }
    finally { CultureInfo.CurrentCulture = previousCulture; }
}

// E12-5: DAX guard parity over synthetic expressions and queries.
{
    void GuardCase(string name, Action guard, string? expected = null)
    {
        string? actual = null;
        try { guard(); }
        catch (BadRequestException ex) { actual = ex.Message; }
        Check(name, actual == expected, $"got {actual ?? "accepted"}, expected {expected ?? "accepted"}");
    }

    const string hidden = "\"a\"\"EVALUATE\" + 'b''DEFINE'[c]]INFO.X] // INFO.X\r\n"
        + "-- EVALUATEANDLOG\n/* DEFINE \" */ + 1";
    const string unclosed = "dax contains an unclosed delimiter";
    const string forbidden = "dax uses a function that is not allowed";
    GuardCase("dax-expression-escapes-and-comments", () => Dax.Guard(hidden, "dax"));
    GuardCase("dax-query-escapes-and-comments", () => Dax.GuardQuery("/* DEFINE */ eVaLuAtE " + hidden, "dax"));
    GuardCase("dax-query-define-first", () => Dax.GuardQuery("dEfInE MEASURE Sample[Count] = 1 EVALUATE {1}", "dax"));
    foreach (string word in new[] { "eVaLuAtE", "dEfInE" })
        GuardCase($"dax-expression-keyword-{word}", () => Dax.Guard(word, "dax"), "dax contains a query keyword");
    foreach (string word in new[] { "iNfO.Sample()", "eVaLuAtEaNdLoG(1)" })
    {
        GuardCase($"dax-expression-forbidden-{word}", () => Dax.Guard(word, "dax"), forbidden);
        GuardCase($"dax-query-forbidden-{word}", () => Dax.GuardQuery("EVALUATE " + word, "dax"), forbidden);
    }
    foreach (string tail in new[] { "\"sample", "'sample", "[sample", "/* sample" })
    {
        GuardCase($"dax-expression-unclosed-{tail}", () => Dax.Guard(tail, "dax"), unclosed);
        GuardCase($"dax-query-unclosed-{tail}", () => Dax.GuardQuery("EVALUATE " + tail, "dax"), unclosed);
    }
    GuardCase("dax-expression-unclosed-precedes-forbidden", () => Dax.Guard("INFO.Sample() + [", "dax"), unclosed);
    GuardCase("dax-query-unclosed-precedes-forbidden", () => Dax.GuardQuery("EVALUATE INFO.Sample() + [", "dax"), unclosed);
    GuardCase("dax-query-first-token", () => Dax.GuardQuery("Sample EVALUATE {1}", "dax"),
        "dax must be a DAX query (DEFINE or EVALUATE first)");
    foreach (char prefix in new[] { '{', '<', '$' })
        GuardCase($"dax-query-leading-{prefix}", () => Dax.GuardQuery(" \uFEFF" + prefix + "EVALUATE {1}", "dax"),
            "dax must be a DAX query");
}

// E10-5: max-age validation table.
{
    Check("max-age-default", ProvenanceVerdict.MaxAgeLimit(null) == 24);
    Check("max-age-min", ProvenanceVerdict.MaxAgeLimit(1) == 1);
    Check("max-age-max", ProvenanceVerdict.MaxAgeLimit(8760) == 8760);
    foreach (int bad in new[] { 0, 8761 })
    {
        string? msg = null;
        try { ProvenanceVerdict.MaxAgeLimit(bad); }
        catch (BadRequestException ex) { msg = ex.Message; }
        Check($"max-age-reject-{bad}", msg == "invalid max age", msg ?? "accepted");
    }
}

Console.WriteLine(failures == 0 ? "ALL PASS" : $"{failures} FAILURE(S)");
return failures == 0 ? 0 : 1;

// Counting iterator: Pulls records how many rows were successfully yielded.
sealed class Counting : IEnumerable<object?[]>
{
    readonly IEnumerable<object?[]> inner;
    public int Pulls;
    public Counting(IEnumerable<object?[]> inner) => this.inner = inner;
    public IEnumerator<object?[]> GetEnumerator()
    {
        foreach (var r in inner)
        {
            Pulls++;
            yield return r;
        }
    }
    System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
}

sealed class Stub
{
    public override string ToString() => "COLUMN";
}

// Test-only stub for LinkGuard (real types linked under BOUNDARY_TESTS).
#if !BOUNDARY_TESTS
namespace PbzEngine
{
    public enum ErrorClass { OTHER }

    public sealed class EngineException : Exception
    {
        public ErrorClass Class { get; }
        public EngineException(ErrorClass cls, string message, Exception? inner = null) : base(message, inner) { Class = cls; }
    }
}
#endif
