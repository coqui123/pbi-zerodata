using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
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

#if PKG_T4_04_SPLIT2
const BindingFlags seams = BindingFlags.Static | BindingFlags.NonPublic;
const string budgetMessage = "candidate folder exceeds snapshot budget";

// E05-9: Run owns snapshot cleanup. The copy seam also takes a real cancellation token.
{
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.I1)]
    static extern bool CreateSymbolicLink(string linkPath, string targetPath, uint flags);

    var limits = typeof(TmdlValidate).GetField("CopyLimitsForTests", seams);
    var during = typeof(TmdlValidate).GetField("DuringCopyFileForTests", seams);
    var beforeInventory = typeof(TmdlValidate).GetField("BeforeInventoryForTests", seams)!;
    var copy = typeof(TmdlValidate).GetMethod("CopyTree", seams, null,
        new[] { typeof(string), typeof(string), typeof(CancellationToken) }, null);
    Check("E05-9 copy limit hook exists", limits != null);
    Check("E05-9 copy chunk hook exists", during != null);
    Check("E05-9 cancellable CopyTree entry point exists", copy != null);

    if (limits != null && during != null)
    {
        void Snapshot(string label, (int, int, long, int) budget, Action<string> arrange,
            Func<Exception?, bool> expected, Action<string>? onChunk = null)
        {
            DirectoryInfo? root = null;
            try
            {
                string folder;
                string scratch;
                try
                {
                    root = Directory.CreateTempSubdirectory("pbz-copy-budget-");
                    folder = root.CreateSubdirectory("candidate").FullName;
                    scratch = root.CreateSubdirectory("private").FullName;
                    arrange(folder);
                }
                catch (Exception ex)
                {
                    Check("E05-9 " + label + " arrange", false, $"{ex.GetType().Name}: {ex.Message}");
                    return;
                }
                var req = Req.Parse(new JsonObject
                {
                    ["folder"] = folder, ["private_dir"] = scratch
                }.ToJsonString());
                var ctx = new Ctx("tmdl-validate");
                ctx.Init(req);
                bool reachedInventory = false;
                limits.SetValue(null, budget);
                during.SetValue(null, onChunk);
                beforeInventory.SetValue(null, (Action)(() => reachedInventory = true));
                Exception? error = null;
                try { TmdlValidate.Run(req, ctx); }
                catch (Exception ex) { error = ex; }
                Check("E05-9 " + label, expected(error) && reachedInventory == (error == null),
                    error?.GetType().Name ?? "");
                Check("E05-9 " + label + " cleans snapshot and owner marker",
                    !Directory.EnumerateFileSystemEntries(scratch, "tmdl-validate-*").Any());
            }
            finally
            {
                beforeInventory.SetValue(null, null);
                during.SetValue(null, null);
                limits.SetValue(null, null);
                root?.Delete(recursive: true);
            }
        }

        bool Refused(Exception? ex) => ex is BadRequestException && ex.Message == budgetMessage;
        foreach (bool over in new[] { false, true })
        {
            int extra = over ? 1 : 0;
            string edge = over ? "one over" : "exact limit";
            Func<Exception?, bool> expected = over ? Refused : ex => ex == null;
            Snapshot("entries " + edge, (1, 10, 1024, 5), folder =>
            {
                File.WriteAllText(Path.Combine(folder, "ignored.txt"), "");
                if (over) Directory.CreateDirectory(Path.Combine(folder, "empty"));
            }, expected);
            Snapshot("files " + edge, (10, 1, 1024, 5), folder =>
            {
                File.WriteAllText(Path.Combine(folder, "first.tmdl"), "");
                if (over) File.WriteAllText(Path.Combine(folder, "second.tmdl"), "");
            }, expected);
            Snapshot("bytes " + edge, (10, 10, 4, 5), folder =>
            {
                File.WriteAllBytes(Path.Combine(folder, "first.tmdl"), new byte[2]);
                File.WriteAllBytes(Path.Combine(folder, "second.tmdl"), new byte[2 + extra]);
            }, expected);
            Snapshot("depth " + edge, (10, 10, 1024, 0), folder =>
            {
                if (over) Directory.CreateDirectory(Path.Combine(folder, "child"));
            }, expected);
        }

        const int chunk = 64 * 1024;
        bool grew = false;
        Snapshot("source grows across byte budget", (10, 10, chunk * 2, 5),
            folder => File.WriteAllBytes(Path.Combine(folder, "sample.tmdl"), new byte[chunk * 2]),
            ex => grew && Refused(ex), source =>
            {
                if (grew) return;
                using var writer = new FileStream(source, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
                writer.WriteByte(0);
                grew = true;
            });
        Snapshot("copy cancellation propagates", (10, 10, chunk * 2, 5),
            folder => File.WriteAllBytes(Path.Combine(folder, "sample.tmdl"), new byte[chunk * 2]),
            ex => ex is OperationCanceledException, _ => throw new OperationCanceledException());

        Snapshot("link refusal precedes entry budget", (0, 10, 1024, 5), folder =>
        {
            string target = Directory.CreateDirectory(Path.Combine(Path.GetDirectoryName(folder)!, "link target")).FullName;
            const uint directory = 0x1;
            const uint allowUnprivilegedCreate = 0x2;
            if (!CreateSymbolicLink(Path.Combine(folder, "link"), target, directory | allowUnprivilegedCreate))
                throw new IOException($"could not create test symlink (Win32 error {Marshal.GetLastWin32Error()})");
        }, ex => ex is EngineException { Class: ErrorClass.OTHER }
            && ex.Message == "refusing to read through a link");

        if (copy != null)
        {
            var root = Directory.CreateTempSubdirectory("pbz-copy-cancel-");
            using var cancellation = new CancellationTokenSource();
            try
            {
                string folder = root.CreateSubdirectory("candidate").FullName;
                string destination = Path.Combine(root.FullName, "snapshot");
                File.WriteAllBytes(Path.Combine(folder, "sample.tmdl"), new byte[chunk * 2]);
                int callbacks = 0;
                during.SetValue(null, (Action<string>)(_ => { callbacks++; cancellation.Cancel(); }));
                Exception? error = null;
                try { copy.Invoke(null, new object[] { folder, destination, cancellation.Token }); }
                catch (TargetInvocationException ex) { error = ex.InnerException; }
                Check("E05-9 cancellation stops the copy after the first chunk",
                    error is OperationCanceledException && callbacks == 1
                    && new FileInfo(Path.Combine(destination, "sample.tmdl")).Length == chunk);
            }
            finally
            {
                during.SetValue(null, null);
                root.Delete(recursive: true);
            }
        }
    }
}

// E08-15: exercise the existing internal ProbeColumn overload without a connection.
{
    var probe = typeof(Probe).GetMethod("ProbeColumn", seams, null,
        new[] { typeof(string), typeof(string), typeof(bool), typeof(bool), typeof(bool), typeof(ColStats), typeof(bool) },
        null);
    Check("E08-15 ProbeColumn seam exists", probe != null);
    if (probe != null)
    {
        JsonObject Column(ColStats stats, bool date = true, bool strict = false) =>
            (JsonObject)probe.Invoke(null, new object[]
            {
                "Sample", date ? "dateTime" : "double", !date, date, false, stats, strict
            })!;

        foreach (var (span, bucket) in new[]
        {
            (1, "1"), (2, "2-5"), (5, "2-5"), (6, "6-10"), (10, "6-10"),
            (11, "11-25"), (25, "11-25"), (26, "26-50"), (50, "26-50"), (51, "51+")
        })
        {
            var stats = new ColStats { YearMin = 1900, YearMax = 1899 + span, Distinct = span };
            Check($"E08-15 calendar span {span}", Column(stats)["year_span_bucket"]?.GetValue<string>() == bucket);
        }

        var sparse = new ColStats { YearMin = 1900, YearMax = 1950, Distinct = 2, Future = true, Negatives = true };
        Check("E08-15 sparse years use calendar span",
            Column(sparse)["year_span_bucket"]?.GetValue<string>() == "51+");
        foreach (var (label, stats) in new[]
        {
            ("no years", new ColStats { Distinct = 1 }),
            ("all null", new ColStats { Blanks = 4 }),
            ("inverted years", new ColStats { YearMin = 2020, YearMax = 2019 }),
            ("partial years", new ColStats { YearMin = 2020 })
        })
            Check("E08-15 " + label, Column(stats)["year_span_bucket"]?.GetValue<string>() == "none");

        Check("E08-15 non-date omits year span", !Column(sparse, date: false).ContainsKey("year_span_bucket"));
        Check("E08-15 strict omits year span", !Column(sparse, strict: true).ContainsKey("year_span_bucket"));
        foreach (bool strict in new[] { false, true })
        foreach (bool flag in new[] { false, true })
        {
            var stats = new ColStats { YearMin = 2020, YearMax = 2020, Future = flag, Negatives = flag };
            Check($"E08-15 date boolean strict={strict} value={flag}",
                Column(stats, strict: strict)["has_future_dates"]?.GetValue<bool>() == flag);
            Check($"E08-15 numeric boolean strict={strict} value={flag}",
                Column(stats, date: false, strict: strict)["has_negatives"]?.GetValue<bool>() == flag);
        }
    }
}

// A-tokens-4: mirror the Python identifier-token vectors and pin exact numeric limits.
{
    var isId = typeof(ValueIndex).GetMethod("IsIdColumn", seams, null, new[] { typeof(string) }, null);
    Check("A-tokens-4 IsIdColumn seam exists", isId != null);
    if (isId != null)
        foreach (var (name, expected) in new[]
        {
            ("CustomerID", true), ("Order Number", true), ("Project No", true), ("No", true),
            ("ID", true), ("KeyValue", true), ("YesorNo", false), ("OrderNo", false),
            ("Amount", false), ("Monkey", false)
        })
            Check("A-tokens-4 identifier column " + name, Equals(isId.Invoke(null, new object[] { name }), expected));

    var canonical = typeof(ValueIndex).GetMethod("TryCanonicalNumericId", seams, null,
        new[] { typeof(object), typeof(int), typeof(string).MakeByRefType() }, null);
    Check("A-tokens-4 numeric canonicalization seam exists", canonical != null);
    if (canonical != null)
        foreach (var (label, value, dataType, expected) in new (string, object?, int, string?)[]
        {
            ("integer", 123456L, 6, "123456"),
            ("long exact limit", 9007199254740992L, 6, "9007199254740992"),
            ("long over limit", 9007199254740993L, 6, null),
            ("double exact limit", 9007199254740991d, 8, "9007199254740991"),
            ("double over limit", 9007199254740992d, 8, null),
            ("fraction", 123456.5d, 8, null),
            ("negative", -123456L, 6, null),
            ("null", null, 6, null),
            ("NaN", double.NaN, 8, null)
        })
        {
            object?[] arguments = { value, dataType, null };
            bool accepted = (bool)canonical.Invoke(null, arguments)!;
            Check("A-tokens-4 numeric " + label, accepted == (expected != null)
                && (!accepted || Equals(arguments[2], expected)));
        }
}
#else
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

long Allocated(Action run)
{
    run();
    long before = GC.GetAllocatedBytesForCurrentThread();
    run();
    return GC.GetAllocatedBytesForCurrentThread() - before;
}

// E07-7: measure a conservative legacy control consisting of just the two
// materializing scans that Scrub and StripQuoted previously performed.
{
    var scrub = new Scrubber(new[] { "O'Brien", "A]B" });
    string payload = new('x', 50_000);
    string message = string.Join(" ", Enumerable.Repeat($"\"{payload}\"", 200)
        .Concat(Enumerable.Range(0, 20).Select(i => i % 2 == 0 ? $"'{payload}'" : $"[{payload}]")));
    string scrubbed = string.Join(" ", Enumerable.Repeat("«q»", 220))[..299];
    Check("E07-7 long quoted message parity", scrub.Scrub(message) == scrubbed
        && Scrubber.StripQuoted(message) == string.Join(" ", Enumerable.Repeat(" q ", 220)));
    long control = Allocated(() =>
    {
        for (int scan = 0; scan < 2; scan++)
            foreach (var segment in Scrubber.Segments(message))
                GC.KeepAlive(segment.Text);
    });
    long bytes = Allocated(() =>
    {
        scrub.Scrub(message);
        Scrubber.StripQuoted(message);
    });
    Check("E07-7 allocation <= 1 MiB", bytes <= 1_048_576, $"bytes={bytes}");
    Check("E07-7 allocation < 1% of measured materializing scans",
        bytes * 100 < control, $"bytes={bytes} control={control}");

    const string escaped = "'O''Brien' [A]]B] 'O'Brien' 'X''Y' [X]]Y] \"x\"\"y\" '' [] \"unfinished";
    Check("E07-7 escaped and unterminated parity",
        scrub.Scrub(escaped) == "'O''Brien' [A]]B] 'O''Brien' «q» «q» «q» «q» «q» «q»"
        && Scrubber.StripQuoted(escaped) == string.Join(" ", Enumerable.Repeat(" q ", 9)));
    const string knownSuffix = "'O''Brien'";
    foreach (int length in new[] { 299, 300, 301 })
    {
        string input = new string('(', length - knownSuffix.Length) + knownSuffix;
        Check($"E07-7 cap parity at {length}", scrub.Scrub(input) == input[..Math.Min(length, 300)]);
    }
}

// E15-7: fixed synthetic key, independent of platform DPAPI.
{
    byte[] key = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
    var constructor = typeof(Vault).GetConstructor(BindingFlags.Instance | BindingFlags.NonPublic,
        binder: null, types: new[] { typeof(byte[]) }, modifiers: null)!;
    var vault = (Vault)constructor.Invoke(new object[] { key });
    string Control(string input)
    {
        using var hmac = new HMACSHA256(key);
        return Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(input))).ToLowerInvariant();
    }

    foreach (string input in new[] { "", "synthetic", "café", "🧪", "\uD800", new string('界', 5000) })
        Check($"E15-7 lowercase hex parity (UTF-16 length {input.Length})", vault.HmacOf(input) == Control(input));

    string sample = new('x', 64);
    long control = Allocated(() =>
    {
        for (int i = 0; i < 100_000; i++) Control(sample);
    });
    long bytes = Allocated(() =>
    {
        for (int i = 0; i < 100_000; i++) vault.HmacOf(sample);
    });
    Check("E15-7 allocation <= 20 MB and <= 50% of measured control",
        bytes <= 20_000_000 && bytes * 2 <= control, $"bytes={bytes} control={control}");
}

// E16-5: reuse the input row so the measurement isolates Collect.
{
    var rows = Enumerable.Repeat(Raw(A), DepsCollect.Cap);
    var (edges, truncated) = DepsCollect.Collect(rows, DepsCollect.Cap, Identity, Identity);
    Check("E16-5 duplicate flood parity", !truncated && EdgesEqual(edges, A));
    long bytes = Allocated(() => DepsCollect.Collect(rows, DepsCollect.Cap, Identity, Identity));
    Check("E16-5 duplicate flood allocation <= 1 MB", bytes <= 1_000_000, $"bytes={bytes}");

    var calls = new List<(string Mapper, object? Value)>();
    string MapName(object? value) { calls.Add(("name", value)); return Identity(value); }
    string MapType(object? value) { calls.Add(("type", value)); return Identity(value); }
    DepsCollect.Collect(Rows(A, A, B), 2, MapName, MapType);
    var expected = A.Select((value, i) => (i is 0 or 3 ? "type" : "name", (object?)value));
    Check("E16-5 mapper order includes duplicates and excludes overflow",
        calls.SequenceEqual(expected.Concat(expected)));
}

#if T305_SEAMS
// E06-10: 20,000 newline-delimited lines, three tokens per line.
{
    var lines = Enumerable.Range(0, 20_000).Select(i =>
        $"CallbackDataID Spool_Iterator CrossApply #Records = {(i % 100 == 0 ? 10000 : 999)} {new string('x', 45)}");
    string plan = string.Join("\n", lines);
    (int, int, int, int) Scan() => (PlanScan.CountToken(plan, "CallbackDataID"),
        PlanScan.CountToken(plan, "Spool_Iterator"), PlanScan.CountToken(plan, "CrossApply"),
        PlanScan.LargeSpools(plan));
    Check("E06-10 large plan count parity", Scan() == (20_000, 20_000, 20_000, 200));
    long bytes = Allocated(() => Scan());
    Check("E06-10 plan allocation <= 128 KiB", bytes <= 131_072, $"bytes={bytes}");

    Check("E06-10 literal case-insensitive nonoverlapping tokens",
        PlanScan.CountToken("aAaAa A.A a.a AxA", "aa") == 2
        && PlanScan.CountToken("aAaAa A.A a.a AxA", "a.a") == 2);
    const string records = "spool #Records = 999\r\nSpool #records=1000\r\n"
        + "SPOOL #Records=9999\nspool #Records=10000\nspool #Records=9223372036854775808\n"
        + "spool #Records=١٠٠٠\nspool #Records=1000 #Records=10000\nother #Records=10000";
    Check("E06-10 spool line endings, overflow, digits, thresholds and repeated counts",
        PlanScan.LargeSpools(records) == 4 && PlanScan.LargeSpools(records + "\n") == 4
        && PlanScan.LargeSpools("Spool #Records=1000\rSpool #Records=10000") == 1
        && PlanScan.LargeSpools("spool #Records=10000") == 1);
}

// E10-6: measure the complete helper, including filtering and key conversion.
{
    List<JsonNode?> Control(JsonArray array)
    {
        var values = array.Where(n => n is not JsonObject o || o["type"]?.ToString() != "rowNumber").ToList();
        if (values.All(n => n is JsonObject o && o["name"] != null))
            values = values.OrderBy(n => n!["name"]!.ToString(), StringComparer.Ordinal).ToList();
        return values;
    }

    var array = new JsonArray();
    for (int i = 9999; i >= 0; i--)
        array.Add(new JsonObject { ["name"] = $"N{i:D4}", ["type"] = "string" });
    long control = Allocated(() => Control(array));
    long bytes = Allocated(() => Canonicalize.Values(array));
    Check("E10-6 single materialization saves >= 64 KiB",
        control - bytes >= 65_536, $"bytes={bytes} control={control}");
    foreach (string json in new[]
    {
        """[{"name":"z","value":[2,1]},{"name":"a","value":1},{"name":"a","value":2},{"type":"rowNumber","name":"0"}]""",
        """[{"name":"z"},null,{"type":"rowNumber"},{"name":"a"},{}]""",
        "[]"
    })
    {
        var fixture = JsonNode.Parse(json)!.AsArray();
        Check("E10-6 canonical order, stability and payload parity",
            Canonicalize.Values(fixture).SequenceEqual(Control(fixture)));
    }
}

// E11-6: Poll consumes only the snapshot tail provided for its generation.
{
    var cursor = new ReadinessCursor<int>();
    var hits = new List<int>();
    int control = 0, calls = 0;
    bool Miss(int _) { calls++; return false; }
    for (int batch = 0; batch < 20; batch++)
    {
        hits.AddRange(Enumerable.Range(batch * 50, 50));
        hits.Any(_ => { control++; return false; });
        cursor.Poll(0, hits.GetRange(cursor.GetOffset(0), hits.Count - cursor.GetOffset(0)), Miss);
    }
    Check("E11-6 predicate count including final poll", calls == 1_000 && control == 10_500,
        $"calls={calls} control={control}");
    hits.Add(1000);
    Check("E11-6 settle hit stays untested", calls == 1000 && cursor.GetOffset(0) == 1000);

    foreach (int length in new[] { 1, 2, 3 })
    {
        cursor = new ReadinessCursor<int>();
        cursor.Poll(0, new[] { 10, 11 }, Miss);
        int resetOffset = cursor.GetOffset(1);
        var seen = new List<int>();
        bool match = cursor.Poll(1, Enumerable.Range(0, length).Skip(resetOffset).ToArray(),
            hit => { seen.Add(hit); return hit == 0; });
        Check($"E11-6 generation reset and short-circuit (length {length})",
            resetOffset == 0 && match && seen.SequenceEqual(new[] { 0 }));
    }
    int generation = 2;
    int snapshotGeneration = generation;
    bool staleMatch = cursor.Poll(snapshotGeneration, new[] { 9 }, _ => { generation++; return true; });
    Check("E11-6 generation changes during predicate evaluation",
        staleMatch && snapshotGeneration != generation && cursor.GetOffset(generation) == 0
        && cursor.Poll(generation, new[] { 10 }, hit => hit == 10));
}

// E04-8: dual name indexes preserve list lookup semantics with no steady-state selectors.
{
    int selectors = 0;
    string? Name(T305Named entry) { selectors++; return entry.Name; }
    var tables = Enumerable.Range(0, 5000).Select(i => new T305Named($"T{i}")).ToList();
    var columns = tables.Select(_ => Enumerable.Range(0, 20).Select(i => new T305Named($"C{i}")).ToList()).ToList();
    var tableIndex = new NameIndex<T305Named>(tables, Name);
    var columnIndexes = columns.Select(items => new NameIndex<T305Named>(items, Name)).ToList();
    Check("E04-8 build selects each of 105000 entities once", selectors == 105_000);
    selectors = 0;
    bool matches = true;
    for (int i = 0; i < 5000; i++)
    {
        matches &= tableIndex.Find("t4999") == tables[^1];
        matches &= columnIndexes[^1].Find("c19") == columns[^1][^1];
    }
    Check("E04-8 steady-state indexed lookup parity and zero selectors", matches && selectors == 0);

    var duplicates = new List<T305Named> { new("XX", true), new("xx"), new("XX") };
    var index = new NameIndex<T305Named>(duplicates, Name);
    Check("E04-8 first exact match wins, private names remain findable, misses stay absent",
        ReferenceEquals(index.Find("XX"), duplicates[0]) && ReferenceEquals(index.Find("xx"), duplicates[1])
        && ReferenceEquals(index.Find("xX"), duplicates[0])
        && index.Find("missing") == null && index.Find(null) == null
        && index.Find("XX")?.Private == true);
    duplicates.Add(new T305Named(null, true));
    Check("E04-8 count mismatch fallback finds appended null", index.Find(null) == duplicates[^1]);
    duplicates.Add(new T305Named("new", true));
    bool foundNew = ReferenceEquals(index.Find("NEW"), duplicates[^1]);
    selectors = 0;
    Check("E04-8 count mismatch stays on linear fallback",
        foundNew && ReferenceEquals(index.Find("NEW"), duplicates[^1]) && selectors > 0);
    var nullIndex = new NameIndex<T305Named>(duplicates, Name);
    Check("E04-8 stored null and mixed case preserve fallback parity", nullIndex.Find(null) == duplicates[^2]
        && ReferenceEquals(nullIndex.Find("xx"), duplicates[1]));
}

// E12-6: bind only uncached queries, record success only, clear on timeout.
{
    var cache = new CompileCache();
    int binds = 0;
    bool Attempt(string query, string outcome)
    {
        try
        {
            cache.Bind(query, () =>
            {
                binds++;
                if (outcome == "timeout") throw new TimeoutException();
                if (outcome == "failure") throw new InvalidOperationException();
            });
            return true;
        }
        catch (TimeoutException) { cache.Clear(); return false; }
        catch (InvalidOperationException) { return false; }
    }

    bool parity = true;
    for (int i = 0; i < 90; i++) parity &= Attempt($"Q{i % 10}", "success");
    for (int i = 0; i < 5; i++) parity &= !Attempt("bad", "failure");
    Check("E12-6 95 items require 15 binds and preserve ordinary statuses", parity && binds == 15,
        $"binds={binds}");

    cache = new CompileCache();
    binds = 0;
    Check("E12-6 failed query retries and duplicate success suppresses later failure",
        !Attempt("query", "failure") && Attempt("query", "success") && Attempt("query", "failure")
        && binds == 2);
    Check("E12-6 case variants miss and unrelated timeout clears all successes",
        Attempt("QUERY", "success") && !Attempt("other", "timeout")
        && Attempt("query", "success") && Attempt("QUERY", "success") && binds == 6);
}
#endif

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

{
    EngineTrace.Hit? Read(
        Func<string>? readClass = null, Func<string>? readSubclass = null,
        Func<long>? readDuration = null, Func<string?>? readObject = null,
        Func<string?>? readSession = null, Func<string?>? readText = null) =>
        EngineTrace.ReadHitFields(
            readClass ?? (() => "QueryEnd"), readSubclass ?? (() => "Subclass"),
            readDuration ?? (() => 42L), readObject ?? (() => "Object"),
            readSession ?? (() => "Session"), readText ?? (() => "Text"));

    T ThrowField<T>() => throw new InvalidOperationException("synthetic unreadable field");

    bool Matches(EngineTrace.Hit? hit, string subclass = "Subclass", long duration = 42,
        string objectName = "Object", string session = "Session", string text = "Text") =>
        hit is not null && hit.Class == "QueryEnd" && hit.Subclass == subclass &&
        hit.Duration == duration && hit.ObjectName == objectName &&
        hit.Session == session && hit.Text == text;

    Check("T34-11 class failure", Read(readClass: ThrowField<string>) is null);
    Check("T34-11 subclass failure", Matches(Read(readSubclass: ThrowField<string>), subclass: ""));
    Check("T34-11 object failure", Matches(Read(readObject: ThrowField<string?>), objectName: ""));
    Check("T34-11 session failure", Matches(Read(readSession: ThrowField<string?>), session: ""));
    Check("T34-11 text failure", Matches(Read(readText: ThrowField<string?>), text: ""));
    Check("T34-11 duration failure",
        Matches(Read(readDuration: ThrowField<long>), duration: EngineTrace.Hit.MissingDuration));
    Check("T34-11 zero duration", Matches(Read(readDuration: () => 0), duration: 0));
    Check("T34-11 negative duration clamp", Matches(Read(readDuration: () => -7), duration: 0));

    string longText = new('x', 1_000_001);
    Check("T34-11 ordinary text clipped",
        Matches(Read(readText: () => longText), text: longText[..128_000]));
    Check("T34-11 plan text clipped",
        Read(readClass: () => "DAXQueryPlan", readText: () => longText)?.Text == longText[..1_000_000]);

    var missingProgress = new EngineTrace.Hit { Class = "ProgressReportEnd" };
    var zeroProgress = new EngineTrace.Hit { Class = "ProgressReportEnd", Duration = 0 };
    var missingQuery = Read(readDuration: ThrowField<long>)!;
    var validQuery = Read()!;
    var filtered = EngineTrace.FilterCollected(new[] { missingProgress, zeroProgress, missingQuery, validQuery });
    Check("T34-11 missing progress duration excluded", !filtered.Contains(missingProgress));
    Check("T34-11 zero progress duration kept", filtered.Contains(zeroProgress));
    Check("T34-11 other missing duration kept", filtered.Contains(missingQuery));
    Check("T34-11 valid hit kept", filtered.Contains(validQuery));
}

// PKG-T4-04 E11-5: the red boundary build requires the new trace completeness API.
{
    var query = new EngineTrace.Hit { Class = "QueryEnd", Duration = 42, Text = "EVALUATE {1}" };
    bool Admit(EngineTrace trace, EngineTrace.Hit hit) => trace.Admit(hit, trace.CaptureToken());

    using var count = new EngineTrace(maxHits: 1, maxRetainedChars: 100);
    count.Arm();
    int token = count.CaptureToken();
    Check("E11-5 exact hit count fits", Admit(count, query) && !count.CaptureIncomplete);
    var (complete, incomplete) = count.CollectComplete(0, h => h.Class == "QueryEnd");
    Check("E11-5 complete consumer sees QueryEnd", complete.SequenceEqual(new[] { query }) && !incomplete);
    Check("E11-5 stale token after CollectComplete leaves capture complete",
        !count.Admit(query, token) && !count.CaptureIncomplete && !count.OperationIncomplete);

    count.Arm();
    Check("E11-5 first hit admitted", Admit(count, query));
    var extra = new EngineTrace.Hit { Class = "QueryEnd", Duration = 1 };
    Check("E11-5 one hit over is rejected", !Admit(count, extra) && count.CaptureIncomplete);
    Check("E11-5 Collect retains the original hit and incomplete state",
        count.Collect(0, null).SequenceEqual(new[] { query }) && count.CaptureIncomplete);
    count.Arm();
    Check("E11-5 Arm resets capture completeness", !count.CaptureIncomplete);

    token = count.CaptureToken();
    Check("E11-5 Collect after Arm is empty and complete",
        count.Collect(0, null).Count == 0 && !count.CaptureIncomplete);
    Check("E11-5 stale token after Collect leaves capture complete",
        !count.Admit(query, token) && !count.CaptureIncomplete);

    var six = new EngineTrace.Hit { Class = "A", Subclass = "B", ObjectName = "C", Session = "D", Text = "EF" };
    using var chars = new EngineTrace(maxHits: 5, maxRetainedChars: 6);
    chars.Arm();
    Check("E11-5 exact character budget fits", Admit(chars, six) && !chars.CaptureIncomplete);
    Check("E11-5 one character over is rejected",
        !Admit(chars, new EngineTrace.Hit { Class = "G" }) && chars.CaptureIncomplete);
    Check("E11-5 character rejection keeps prior hits",
        chars.Collect(0, null).SequenceEqual(new[] { six }) && chars.CaptureIncomplete);

    EngineTrace.Hit Read(string kind, int length, string objectName = "", string session = "") =>
        EngineTrace.ReadHitFields(() => kind, () => "", () => 42L,
            () => objectName, () => session, () => new string('x', length))!;

    foreach (var (kind, limit) in new[] { ("QueryEnd", 128_000), ("DAXQueryPlan", 1_000_000) })
    {
        using var text = new EngineTrace(maxHits: 1, maxRetainedChars: limit + kind.Length);
        foreach (var clipped in new[] { false, true })
        {
            text.Arm();
            var hit = Read(kind, limit + (clipped ? 1 : 0));
            Check($"E11-5 {kind} at {limit} plus clipped={clipped}",
                hit.Text.Length == limit && hit.Clipped == clipped && Admit(text, hit)
                && text.Collect(0, null).SequenceEqual(new[] { hit }) && text.CaptureIncomplete == clipped);
        }
    }

    string huge = new('x', 10_000);
    var longFields = Read("QueryEnd", 0, huge, huge);
    int fieldCost = "QueryEnd".Length + 2 * 4096;
    Check("E11-5 ObjectName and Session are clipped",
        longFields.ObjectName.Length == 4096 && longFields.Session.Length == 4096 && longFields.Clipped);
    using var fields = new EngineTrace(maxHits: 2, maxRetainedChars: fieldCost);
    fields.Arm();
    Check("E11-5 clipped fields are admitted at exact retained size",
        Admit(fields, longFields) && fields.CaptureIncomplete);
    Check("E11-5 clipped fields count toward retained character budget",
        !Admit(fields, new EngineTrace.Hit { Class = "A" })
        && fields.Collect(0, null).SequenceEqual(new[] { longFields }));

    foreach (var (first, second) in new[] { (true, false), (false, true), (false, false) })
    {
        using var operation = new EngineTrace(maxHits: 1, maxRetainedChars: 100);
        foreach (var overflow in new[] { first, second })
        {
            operation.Arm();
            Check("E11-5 run budget resets and admits a usable QueryEnd", Admit(operation, query));
            if (overflow)
                Check("E11-5 overflowing run rejects second hit", !Admit(operation, extra));
            var (hits, captureIncomplete) = operation.CollectComplete(0, h => h.Class == "QueryEnd");
            Check($"E11-5 consumer result with overflow={overflow}",
                captureIncomplete == overflow && operation.CaptureIncomplete == overflow
                && (overflow ? hits.Count == 0 : hits.SequenceEqual(new[] { query })));
        }
        Check($"E11-5 operation latch after ({first}, {second})", operation.OperationIncomplete == (first || second));
        operation.ResetOperationLatch();
        Check("E11-5 reset clears operation latch", !operation.OperationIncomplete);
    }

    using var refresh = new EngineTrace(maxHits: 1, maxRetainedChars: 100);
    refresh.Arm();
    var progress = new EngineTrace.Hit { Class = "ProgressReportEnd", Duration = 42, ObjectName = "Sample" };
    Check("E11-5 refresh admits usable progress before overflow", Admit(refresh, progress));
    Check("E11-5 refresh rejects overflow", !Admit(refresh, extra));
    var (refreshHits, refreshIncomplete) = refresh.CollectComplete(0, null);
    Check("E11-5 incomplete refresh discards progress hits", refreshIncomplete && refreshHits.Count == 0);

    using var normal = new EngineTrace();
    normal.Arm();
    Check("E11-5 default budget admits a million-character plan", Admit(normal, Read("DAXQueryPlan", 1_000_000)));
    for (int i = 0; i < 100; i++)
        Check($"E11-5 default budget admits small hit {i}", Admit(normal, query));
    var (normalHits, normalIncomplete) = normal.CollectComplete(0, null);
    Check("E11-5 default budget capture stays complete", normalHits.Count == 101 && !normalIncomplete);
}

#endif

Console.WriteLine(failures == 0 ? "ALL PASS" : $"{failures} FAILURE(S)");
return failures == 0 ? 0 : 1;

#if !PKG_T4_04_SPLIT2
#if T305_SEAMS
sealed record T305Named(string? Name, bool Private = false);
#endif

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
#endif
