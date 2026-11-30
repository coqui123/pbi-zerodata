using System.Text.Json.Nodes;

namespace PbzEngine;

/// <summary>
/// The testable core of snapshot comparison: shaping a query result into its stored form, the stored form's
/// JSON round-trip, and the baseline comparison itself. Snapshots.cs owns the request, connection, file, and
/// response concerns and delegates here. Build receives raw cells transiently and retains none of them:
/// the stored form holds only HMACs and column names.
/// </summary>
public static class SnapshotCore
{
    public sealed class Result
    {
        public List<string> Columns = new();      // display names, in result order
        public List<int> KeyIdx = new();
        public Dictionary<string, List<List<string>>> Rows = new(StringComparer.Ordinal); // key hmac -> rows of value-cell hmacs
        public Dictionary<string, int> Multiset = new(StringComparer.Ordinal);
        public bool Keyed => KeyIdx.Count > 0;

        HashSet<int>? _keySet;
        HashSet<int> KeySet => _keySet ??= new HashSet<int>(KeyIdx);
        public List<string> ValueColumns => Columns.Where((_, i) => !KeySet.Contains(i)).ToList();
    }

    /// <summary>Element-wise ordinal row order: the first differing cell decides, a shorter row sorts first.</summary>
    static int CompareRows(List<string> x, List<string> y)
    {
        for (int i = 0; i < Math.Min(x.Count, y.Count); i++)
        {
            int c = string.CompareOrdinal(x[i], y[i]);
            if (c != 0) return c;
        }
        return x.Count.CompareTo(y.Count);
    }

    /// <summary>
    /// Shapes a raw query result into its stored form. Result column names that collide after normalization
    /// are refused: key resolution and comparison identify columns case-insensitively, so a collision would
    /// make attribution ambiguous. Key membership is precomputed once, not tested per cell.
    /// </summary>
    public static Result Build(List<string> rawColumns, List<object?[]> rows, IReadOnlyList<string> keys, Vault vault)
    {
        var res = new Result { Columns = rawColumns.Select(c => Dax.Cap(Dax.ResultName(c))).ToList() };
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in res.Columns)
            if (!seen.Add(name))
                throw new BadRequestException($"snapshot result column name '{name}' is ambiguous");
        foreach (var k in keys)
        {
            string want = Dax.ResultName(k);
            int idx = res.Columns.FindIndex(c => string.Equals(c, want, StringComparison.OrdinalIgnoreCase));
            if (idx < 0) throw new BadRequestException("snapshot key column not in the query result");
            if (!res.KeyIdx.Contains(idx)) res.KeyIdx.Add(idx);
        }
        var keySet = new HashSet<int>(res.KeyIdx);
        foreach (var r in rows)
        {
            if (res.Keyed)
            {
                string kh = vault.HmacTuple(res.KeyIdx.Select(i => r[i]));
                var cells = new List<string>(r.Length);
                for (int i = 0; i < r.Length; i++) if (!keySet.Contains(i)) cells.Add(vault.Hmac(r[i]));
                if (!res.Rows.TryGetValue(kh, out var list)) res.Rows[kh] = list = new List<List<string>>();
                list.Add(cells);
            }
            else
            {
                string rh = vault.HmacTuple(r);
                res.Multiset[rh] = res.Multiset.GetValueOrDefault(rh) + 1;
            }
        }
        foreach (var l in res.Rows.Values) l.Sort(CompareRows);
        return res;
    }

    public static JsonObject ToJson(Result r)
    {
        var o = new JsonObject
        {
            ["columns"] = new JsonArray(r.Columns.Select(c => (JsonNode)c).ToArray()),
            ["key_columns"] = new JsonArray(r.KeyIdx.Select(i => (JsonNode)i).ToArray()),
        };
        if (r.Keyed)
        {
            var rows = new JsonObject();
            foreach (var kv in r.Rows.OrderBy(k => k.Key, StringComparer.Ordinal))
                rows[kv.Key] = new JsonArray(kv.Value.Select(cells => (JsonNode)new JsonArray(cells.Select(c => (JsonNode)c).ToArray())).ToArray());
            o["rows"] = rows;
        }
        else
        {
            var ms = new JsonObject();
            foreach (var kv in r.Multiset.OrderBy(k => k.Key, StringComparer.Ordinal)) ms[kv.Key] = kv.Value;
            o["multiset"] = ms;
        }
        return o;
    }

    public static Result FromJson(JsonObject o)
    {
        const string columnsMsg = "snapshot baseline columns are malformed";
        const string keyColumnsMsg = "snapshot baseline key columns are malformed";
        const string payloadMsg = "snapshot baseline payload is malformed";
        const string rowsMsg = "snapshot baseline rows are malformed";
        const string multisetMsg = "snapshot baseline multiset is malformed";
        if (o["columns"] is not JsonArray colsArr) throw new BadRequestException(columnsMsg);
        var r = new Result();
        var seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var c in colsArr)
        {
            if (c is not JsonValue jv || !jv.TryGetValue<string>(out var s)) throw new BadRequestException(columnsMsg);
            if (!seenNames.Add(s)) throw new BadRequestException("snapshot baseline column names are ambiguous");
            r.Columns.Add(s);
        }
        if (o["key_columns"] is not JsonArray keysArr) throw new BadRequestException(keyColumnsMsg);
        foreach (var k in keysArr)
        {
            if (k is not JsonValue jv || !jv.TryGetValue<int>(out var idx)) throw new BadRequestException(keyColumnsMsg);
            if (idx < 0 || idx >= r.Columns.Count || r.KeyIdx.Contains(idx)) throw new BadRequestException(keyColumnsMsg);
            r.KeyIdx.Add(idx);
        }
        bool hasRows = o.ContainsKey("rows");
        bool hasMs = o.ContainsKey("multiset");
        if (hasRows == hasMs) throw new BadRequestException(payloadMsg);
        if (hasRows != r.Keyed) throw new BadRequestException(payloadMsg);
        int width = r.Columns.Count - r.KeyIdx.Count;
        if (hasRows)
        {
            if (o["rows"] is not JsonObject rows) throw new BadRequestException(rowsMsg);
            foreach (var kv in rows)
            {
                if (kv.Value is not JsonArray arr) throw new BadRequestException(rowsMsg);
                var list = new List<List<string>>();
                foreach (var cellsNode in arr)
                {
                    if (cellsNode is not JsonArray cells) throw new BadRequestException(rowsMsg);
                    if (cells.Count != width) throw new BadRequestException(rowsMsg);
                    var row = new List<string>();
                    foreach (var cell in cells)
                    {
                        if (cell is not JsonValue jv || !jv.TryGetValue<string>(out var s)) throw new BadRequestException(rowsMsg);
                        row.Add(s);
                    }
                    list.Add(row);
                }
                r.Rows[kv.Key] = list;
            }
        }
        else
        {
            if (o["multiset"] is not JsonObject ms) throw new BadRequestException(multisetMsg);
            foreach (var kv in ms)
            {
                if (kv.Value is not JsonValue jv || !jv.TryGetValue<int>(out var n) || n < 0) throw new BadRequestException(multisetMsg);
                r.Multiset[kv.Key] = n;
            }
        }
        return r;
    }

    /// <summary>Document-level baseline checks: version, the queries object, and the refreshed stamp.</summary>
    public static void ValidateDocument(JsonObject doc)
    {
        if (doc["version"] is not JsonValue jv || !jv.TryGetValue<int>(out var v) || v != 1)
            throw new BadRequestException("snapshot baseline version is unsupported");
        if (doc["queries"] is not JsonObject)
            throw new BadRequestException("snapshot baseline queries are malformed");
        if (doc["refreshed"] is not JsonValue rv || !rv.TryGetValue<string>(out _))
            throw new BadRequestException("snapshot baseline refreshed stamp is malformed");
    }

    /// <summary>Decodes every stored query entry eagerly, so a malformed entry fails before any verdict.</summary>
    public static Dictionary<string, Result> LoadQueries(JsonObject doc)
    {
        var queries = (JsonObject)doc["queries"]!;
        var decoded = new Dictionary<string, Result>(StringComparer.Ordinal);
        foreach (var kv in queries)
        {
            if (kv.Value is not JsonObject entry) throw new BadRequestException("snapshot baseline query entry is malformed");
            decoded[kv.Key] = FromJson(entry);
        }
        return decoded;
    }

    /// <summary>True when the model's latest-refresh stamp changed between the two samples.</summary>
    public static bool RefreshMoved(string? before, string? after) => !string.Equals(before, after, StringComparison.Ordinal);

    /// <summary>A verdict computed from data spanning a refresh movement is reported as STALE_DATA.</summary>
    public static string GuardedResult(string result, bool refreshMoved)
        => refreshMoved && (result == "SAME" || result == "DIFF") ? "STALE_DATA" : result;

    /// <summary>Publication requires at least one stored query and a stable refresh stamp.</summary>
    public static bool ShouldPublish(int storedCount, bool refreshMoved) => storedCount > 0 && !refreshMoved;

    static Dictionary<string, int> FirstPos(List<string> names)
    {
        var pos = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < names.Count; i++)
            if (!pos.TryAdd(names[i], i))
                throw new BadRequestException($"snapshot result column name '{names[i]}' is ambiguous");
        return pos;
    }

    /// <summary>Returns (same, differing column names, number of differing groups/rows).</summary>
    public static (bool Same, List<string> Columns, long Groups) Diff(Result a, Result b)
    {
        var aVals = a.ValueColumns;
        var bVals = b.ValueColumns;
        var diffCols = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var c in aVals.Except(bVals, StringComparer.OrdinalIgnoreCase)) diffCols.Add(c);
        foreach (var c in bVals.Except(aVals, StringComparer.OrdinalIgnoreCase)) diffCols.Add(c);
        bool columnSetDiffers = diffCols.Count > 0;
        var aKeys = a.KeyIdx.Select(i => a.Columns[i]).ToList();
        var bKeys = b.KeyIdx.Select(i => b.Columns[i]).ToList();
        bool keyShapeSame = a.Keyed == b.Keyed && aKeys.SequenceEqual(bKeys, StringComparer.OrdinalIgnoreCase);

        if (!keyShapeSame)
        {
            foreach (var c in aVals.Concat(bVals)) diffCols.Add(c);
            foreach (var c in aKeys.Concat(bKeys)) diffCols.Add(c);
            long n = Math.Max(
                a.Keyed ? a.Rows.Count : a.Multiset.Values.Sum(v => (long)v),
                b.Keyed ? b.Rows.Count : b.Multiset.Values.Sum(v => (long)v));
            return (false, diffCols.ToList(), Math.Max(1L, n));
        }

        if (!a.Keyed)
        {
            long delta = 0;
            foreach (var h in a.Multiset.Keys.Union(b.Multiset.Keys))
                delta += Math.Abs((long)a.Multiset.GetValueOrDefault(h) - b.Multiset.GetValueOrDefault(h));
            if (delta > 0)
            {
                foreach (var c in b.Columns) diffCols.Add(c);
                return (false, diffCols.ToList(), delta);
            }
            if (a.Columns.SequenceEqual(b.Columns, StringComparer.OrdinalIgnoreCase)) return (true, diffCols.ToList(), 0);
            // The data is identical but the ordered columns differ (a reorder, or a rename at a position):
            // attribute exactly the positions whose names changed.
            int n = Math.Max(a.Columns.Count, b.Columns.Count);
            for (int i = 0; i < n; i++)
            {
                string? x = i < a.Columns.Count ? a.Columns[i] : null;
                string? y = i < b.Columns.Count ? b.Columns[i] : null;
                if (!string.Equals(x, y, StringComparison.OrdinalIgnoreCase))
                {
                    if (x != null) diffCols.Add(x);
                    if (y != null) diffCols.Add(y);
                }
            }
            return (false, diffCols.ToList(), 0);
        }

        // keyed: compare per key, attributing differences to value columns by name
        var aPos = FirstPos(aVals);
        var bPos = FirstPos(bVals);
        var common = aVals.Where(c => bPos.ContainsKey(c)).ToList();
        long groups = 0;
        foreach (var key in a.Rows.Keys.Union(b.Rows.Keys))
        {
            bool inA = a.Rows.TryGetValue(key, out var ra);
            bool inB = b.Rows.TryGetValue(key, out var rb);
            if (!inA || !inB)
            {
                groups++;
                foreach (var c in aVals.Concat(bVals)) diffCols.Add(c);
                if (aVals.Count == 0 && bVals.Count == 0)
                    foreach (var c in inA ? aKeys : bKeys) diffCols.Add(c);
                continue;
            }
            if (!columnSetDiffers)
            {
                // Equal value-column sets: pair rows by their named values, not by stored position. Cancel
                // identical named tuples as multisets; if dropping exactly one column equalizes the
                // remainders, that column alone changed; otherwise pair the remainders in canonical order
                // and attribute the columns that differ within each pair.
                var canon = aVals.OrderBy(c => c, StringComparer.OrdinalIgnoreCase).ThenBy(c => c, StringComparer.Ordinal).ToList();
                var ta = ra!.Select(r => canon.Select(c => r[aPos[c]]).ToList()).ToList();
                var tb = rb!.Select(r => canon.Select(c => r[bPos[c]]).ToList()).ToList();
                ta.Sort(CompareRows);
                tb.Sort(CompareRows);
                var remA = new List<List<string>>();
                var remB = new List<List<string>>();
                int i = 0, j = 0;
                while (i < ta.Count && j < tb.Count)
                {
                    int cmp = CompareRows(ta[i], tb[j]);
                    if (cmp == 0) { i++; j++; }
                    else if (cmp < 0) remA.Add(ta[i++]);
                    else remB.Add(tb[j++]);
                }
                while (i < ta.Count) remA.Add(ta[i++]);
                while (j < tb.Count) remB.Add(tb[j++]);
                if (remA.Count == 0 && remB.Count == 0) continue;
                groups++;
                var drops = new List<string>();
                foreach (var c in canon)
                {
                    var pa = remA.Select(r => r.Where((_, idx) => canon[idx] != c).ToList()).ToList();
                    var pb = remB.Select(r => r.Where((_, idx) => canon[idx] != c).ToList()).ToList();
                    pa.Sort(CompareRows);
                    pb.Sort(CompareRows);
                    if (pa.Count == pb.Count && pa.Zip(pb).All(p => CompareRows(p.First, p.Second) == 0)) drops.Add(c);
                }
                if (drops.Count == 1) { diffCols.Add(drops[0]); continue; }
                int pairs = Math.Min(remA.Count, remB.Count);
                for (int p = 0; p < pairs; p++)
                    for (int ci = 0; ci < canon.Count; ci++)
                        if (!string.Equals(remA[p][ci], remB[p][ci], StringComparison.Ordinal)) diffCols.Add(canon[ci]);
                if (remA.Count != remB.Count) foreach (var c in canon) diffCols.Add(c);
                continue;
            }
            // Differing value-column sets: the stored rows cannot be matched by name across different
            // shapes, so keep the positional comparison over the common columns.
            if (ra!.Count != rb!.Count)
            {
                foreach (var c in common) diffCols.Add(c);
            }
            else
            {
                for (int r = 0; r < ra.Count; r++)
                    foreach (var c in common)
                        if (!string.Equals(ra[r][aPos[c]], rb[r][bPos[c]], StringComparison.Ordinal)) diffCols.Add(c);
            }
            groups++;
        }
        return (groups == 0 && diffCols.Count == 0, diffCols.ToList(), groups);
    }
}
