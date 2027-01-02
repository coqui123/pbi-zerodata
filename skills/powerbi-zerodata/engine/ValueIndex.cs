using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace PbzEngine;

/// <summary>Per-column aggregate facts computed inside the engine; only booleans and buckets leave the process.</summary>
public sealed class ColStats
{
    public long Blanks;
    public long Distinct;
    public bool Negatives;
    public bool Future;
    public int? YearMin;
    public int? YearMax;
}

[Flags]
internal enum StatsNeed
{
    None = 0,
    Blanks = 1,
    Distinct = 2,
    DistinctTextOnly = 4,
    Negatives = 8,
    Future = 16,
    Years = 32,
    Full = Blanks | Distinct | Negatives | Future | Years,
}

public static class ColumnStats
{
    /// <summary>One ROW query per table: row count plus blank/distinct/negative/future/year facts per column.</summary>
    public static (long Rows, Dictionary<ColumnMeta, ColStats> Stats) Compute(Conn conn, TableMeta t, IReadOnlyList<ColumnMeta> cols) =>
        Compute(conn, t, cols, StatsNeed.Full);

    internal static (string Query, List<string> Aliases) BuildStatsQuery(
        TableMeta t, IReadOnlyList<ColumnMeta> usable, StatsNeed need)
    {
        var parts = new List<string>();
        var aliases = new List<string>();
        void Add(string alias, string expression)
        {
            aliases.Add(alias);
            parts.Add("\"" + alias + "\"");
            parts.Add(expression);
        }

        string countRows = "COUNTROWS(" + Dax.QTable(t.Name) + ")";
        Add("r", countRows);
        int i = 0;
        foreach (var c in usable)
        {
            if (c.IsBinary) continue;
            string idx = (i++).ToString(CultureInfo.InvariantCulture);
            if (need.HasFlag(StatsNeed.Blanks))
                Add("b" + idx, "CALCULATE(" + countRows + ", " + c.BlankPredicate + ")");
            if (need.HasFlag(StatsNeed.Distinct) || (need.HasFlag(StatsNeed.DistinctTextOnly) && c.IsText))
                Add("d" + idx, "DISTINCTCOUNTNOBLANK(" + c.Ref + ")");
            if (need.HasFlag(StatsNeed.Negatives) && c.IsNumeric)
                Add("n" + idx, "IF(MIN(" + c.Ref + ") < 0, 1, 0)");
            if (need.HasFlag(StatsNeed.Future) && c.IsDate)
                Add("f" + idx, "IF(MAX(" + c.Ref + ") > NOW(), 1, 0)");
            if (need.HasFlag(StatsNeed.Years) && c.IsDate)
            {
                Add("y" + idx, "YEAR(MIN(" + c.Ref + "))");
                Add("z" + idx, "YEAR(MAX(" + c.Ref + "))");
            }
        }
        return ("EVALUATE ROW(" + string.Join(", ", parts) + ")", aliases);
    }

    internal static (long Rows, Dictionary<ColumnMeta, ColStats> Stats) Compute(
        Conn conn, TableMeta t, IReadOnlyList<ColumnMeta> cols, StatsNeed need)
    {
        var usable = cols.Where(c => !c.IsBinary).ToList();
        var (query, aliases) = BuildStatsQuery(t, usable, need);
        var (names, rows) = conn.Table(query, 1);
        if (rows.Count == 0) throw new EngineException(ErrorClass.OTHER, "stats query returned no row");
        var row = rows[0];
        var emitted = new HashSet<string>(aliases, StringComparer.Ordinal);
        var at = new Dictionary<string, object?>(StringComparer.Ordinal);
        for (int i = 0; i < names.Count; i++)
        {
            string alias = Dax.ResultName(names[i]);
            if (emitted.Contains(alias)) at[alias] = row[i];
        }
        // E08-1: validate the aggregate row before any conversion. Every emitted alias must be
        // present, and a non-null value must be a type L accepts as numeric; a missing or
        // wrong-typed value is a malformed row, never a silent zero.
        foreach (var alias in aliases)
        {
            if (!at.TryGetValue(alias, out var value))
                throw new EngineException(ErrorClass.OTHER, "stats query returned a malformed row");
            if (value != null && value is not bool && !Norm.IsNumeric(value))
                throw new EngineException(ErrorClass.OTHER, "stats query returned a malformed row");
        }
        try
        {
            long rowCount = L(at.GetValueOrDefault("r"));
            var stats = new Dictionary<ColumnMeta, ColStats>();
            for (int i = 0; i < usable.Count; i++)
            {
                var c = usable[i];
                string idx = i.ToString(CultureInfo.InvariantCulture);
                var s = new ColStats
                {
                    Blanks = L(at.GetValueOrDefault("b" + idx)),
                    Distinct = L(at.GetValueOrDefault("d" + idx)),
                    Negatives = c.IsNumeric && L(at.GetValueOrDefault("n" + idx)) == 1,
                    Future = c.IsDate && L(at.GetValueOrDefault("f" + idx)) == 1,
                };
                if (c.IsDate)
                {
                    var y0 = at.GetValueOrDefault("y" + idx);
                    var y1 = at.GetValueOrDefault("z" + idx);
                    if (y0 != null) s.YearMin = (int)L(y0);
                    if (y1 != null) s.YearMax = (int)L(y1);
                }
                stats[c] = s;
            }
            return (rowCount, stats);
        }
        catch (OverflowException)
        {
            throw new EngineException(ErrorClass.OTHER, "stats query returned a malformed row");
        }
    }

    public static long L(object? v) => v switch
    {
        null => 0,
        bool b => b ? 1 : 0,
        long l => l,
        int i => i,
        short s => s,
        sbyte sb => sb,
        byte by => by,
        uint ui => ui,
        ushort us => us,
        ulong ul => checked((long)ul),
        decimal m => (long)Math.Round(m),
        _ when Norm.IsNumeric(v) => checked((long)Math.Round(Norm.ToDouble(v))),
        _ => 0,
    };
}

/// <summary>
/// index: column classes for the mirror. Writes index.json (HMACs only) and categories.bin (DPAPI) in private_dir.
/// v2: name-like text columns also get word_hmacs (every word of every distinct value).
/// </summary>
public static class ValueIndex
{
    static readonly Regex ColumnTokenBoundary = new(
        @"[^\p{L}\p{Nd}]+|(?<=[\p{Ll}\p{Nd}])(?=\p{Lu})|(?<=\p{Lu})(?=\p{Lu}\p{Ll})",
        RegexOptions.CultureInvariant);

    internal static bool IsNameLikeColumn(string name)
    {
        var tokens = ColumnTokenBoundary.Split(name);
        for (int i = 0; i < tokens.Length; i++)
        {
            string token = tokens[i].ToLowerInvariant();
            if (token == "lead" && i + 1 < tokens.Length && tokens[i + 1].ToLowerInvariant() == "time")
                continue;
            if (token is "name" or "owner" or "manager" or "pm" or "leader" or "lead" or
                "supervisor" or "resource" or "person" or "employee" or "staff" or "member" or
                "assignee" or "requester" or "approver" or "sponsor" or "contact" or "user")
                return true;
            if (token.EndsWith("name", StringComparison.Ordinal) ||
                token.EndsWith("owner", StringComparison.Ordinal) ||
                token.EndsWith("user", StringComparison.Ordinal))
                return true;
        }
        return false;
    }

    public static JsonObject Run(Req req, Ctx ctx)
    {
        int port = req.Port();
        int? requested = req.Int("category_max");
        if (requested is int asked && (asked < 0 || asked > 100000))
            throw new BadRequestException("category_max out of range");
        // Policy owns the class boundary. A lower request value must not move it.
        string pd = ctx.RequirePrivateDir();
        int categoryMax = PolicyFile.CategoryMax(pd);
        int valueCap = req.Int("value_cap") ?? 50000;
        if (valueCap < 1 || valueCap > 5000000) throw new BadRequestException("value_cap out of range");
        var vault = Vault.Open(pd);
        using var conn = Conn.Open(ctx, port);
        string stampBefore = IndexFile.ModelStamp(conn);

        var indexCols = new JsonObject();
        var categories = new SortedDictionary<string, List<string>>(StringComparer.Ordinal);
        var outTables = new JsonArray();
        foreach (var t in conn.Meta.UserTables)
        {
            var cols = t.Columns.ToList();
            var (rows, stats) = ColumnStats.Compute(conn, t, cols,
                StatsNeed.DistinctTextOnly | (ctx.Strict ? StatsNeed.None : StatsNeed.Blanks));
            var outCols = new JsonArray();
            foreach (var c in cols)
            {
                var entry = new JsonObject { ["type"] = c.TypeName };
                var o = new JsonObject { ["column"] = c.Name, ["type"] = c.TypeName };
                stats.TryGetValue(c, out var s);
                if (c.IsText && s != null)
                {
                    string cls = s.Distinct == 0 ? "empty" : s.Distinct <= categoryMax ? "category" : "high";
                    entry["class"] = cls;
                    o["class"] = cls;
                    List<string>? values = null;
                    bool valuesTruncated = false;
                    if (cls == "category")
                    {
                        (values, valuesTruncated) = DistinctText(conn, c, categoryMax, s.Distinct>categoryMax);
                        if (valuesTruncated) entry["capped"] = true;
                        categories[c.Key] = values;
                    }
                    else if (cls == "high")
                    {
                        (values, valuesTruncated) = DistinctText(conn, c, valueCap, s.Distinct>valueCap);
                        var hmacs = values.Select(v => vault.Hmac(v)).Distinct().OrderBy(h => h, StringComparer.Ordinal).ToList();
                        entry["hmacs"] = ToArr(hmacs);
                        if (s.Distinct > valueCap || valuesTruncated) entry["capped"] = true;
                    }
                    if (values != null && IsNameLikeColumn(c.Name))
                    {
                        var (wordHmacs, wordCapped) = CollectWords(values, valueCap, vault.Hmac,
                            valuesTruncated || (cls == "high" && s.Distinct > valueCap));
                        entry["word_hmacs"] = ToArr(wordHmacs);
                        if (wordCapped) entry["word_capped"] = true;
                    }
                }
                else if (c.IsNumeric && IsIdColumn(c.Name))
                {
                    int fetchCap = valueCap + 1;
                    string query = DistinctQuery(c, fetchCap, capCanBind: true) + " ORDER BY " + c.Ref + " ASC";
                    var values = conn.Rows(query, fetchCap);
                    var hmacs = new SortedSet<string>(StringComparer.Ordinal);
                    foreach (var row in values.Take(valueCap))
                        if (TryCanonicalNumericId(row[0], c.DataType, out string id))
                            hmacs.Add(vault.Hmac(id));
                    entry["hmacs"] = ToArr(hmacs);
                    if (values.Count > valueCap) entry["capped"] = true;
                }
                if (!ctx.Strict && s != null)
                {
                    if (c.IsText) o["card_bucket"] = Buckets.Count(s.Distinct);
                    o["blank_bucket"] = Buckets.Share(s.Blanks, rows);
                }
                indexCols[c.Key] = entry;
                outCols.Add(o);
            }
            var to = new JsonObject { ["table"] = t.Name };
            if (!ctx.Strict) to["rows_bucket"] = Buckets.Count(rows);
            to["columns"] = outCols;
            outTables.Add(to);
        }

        string stampAfter = IndexFile.ModelStamp(conn);
        var indexDoc = new JsonObject { ["version"] = 2, ["columns"] = indexCols,
            ["database_id"] = conn.Meta.DatabaseId, ["port"] = conn.Port,
            ["model_stamp"] = stampAfter };
        IndexFile.PublishGuardedIndex(stampBefore, stampAfter, () =>
        {
            Vault.WriteAtomic(Path.Combine(pd, "index.json"), indexDoc.ToJsonString(new JsonSerializerOptions { WriteIndented = false }));
            var catJson = JsonSerializer.Serialize(categories, new JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
            Vault.WriteProtected(Path.Combine(pd, "categories.bin"), catJson);
        });

        return Ctx.Ok("index", new JsonObject { ["tables"] = outTables });
    }

    static readonly Regex IdTokenBoundary = new(
        @"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])",
        RegexOptions.CultureInvariant);
    static readonly Regex TrailingNo = new(
        @"(?:^|[\s\u001c-\u001f_.#-])[Nn][Oo]\.?$", RegexOptions.CultureInvariant);

    internal static bool IsIdColumn(string name) =>
        IdTokenBoundary.Split(name).Any(token => token.ToLowerInvariant() is
            "id" or "ids" or "number" or "num" or "code" or "key" or "guid" or "ssn")
        || TrailingNo.IsMatch(name);

    internal static bool TryCanonicalNumericId(object? value, int dataType, out string id)
    {
        const long exactLimit = 1L << 53;
        id = "";
        if (value is double floating)
        {
            // Test the binary value before any conversion to an exact numeric type.
            if (!(floating >= 0 && floating <= exactLimit - 1 && floating == Math.Truncate(floating)))
                return false;
            id = ((long)floating).ToString(CultureInfo.InvariantCulture);
            return true;
        }

        decimal exact;
        switch (value)
        {
            case long whole: exact = whole; break;
            case int integer: exact = integer; break;
            case decimal currency: exact = currency; break;
            default: return false;
        }
        long limit = dataType == 8 ? exactLimit - 1 : exactLimit;
        if (exact < 0 || exact > limit || exact != decimal.Truncate(exact)) return false;
        id = ((long)exact).ToString(CultureInfo.InvariantCulture);
        return true;
    }

    internal static string DistinctQuery(ColumnMeta c, int cap, bool capCanBind)
    {
        string filter = "FILTER(DISTINCT(" + c.Ref + "), NOT ISBLANK(" + c.Ref + "))";
        return capCanBind
            ? "EVALUATE TOPN(" + cap.ToString(CultureInfo.InvariantCulture) + ", " + filter + ", " + c.Ref + ", 1)"
            : "EVALUATE " + filter;
    }

    internal static (List<string> Values, bool Truncated) DistinctSelect(
        Func<bool, int, List<string>> fetch, int cap, bool capCanBind)
    {
        var list = capCanBind ? fetch(true, cap) : fetch(false, cap + 1);
        bool truncated = capCanBind || list.Count > cap;
        if (!capCanBind && truncated) list = fetch(true, cap);
        list.Sort(StringComparer.Ordinal);
        return (list, truncated);
    }

    /// <summary>Distinct non-blank text values, ascending, at most <paramref name="cap"/> (values stay in-process).</summary>
    static (List<string> Values, bool Truncated) DistinctText(Conn conn, ColumnMeta c, int cap, bool capCanBind)
    {
        if (cap <= 0) return (new List<string>(), false);
        return DistinctSelect((topn, max) =>
        {
            var rows = conn.Rows(DistinctQuery(c, cap, topn), max);
            var list = new List<string>(rows.Count);
            foreach (var r in rows)
                if (r[0] is string s) list.Add(s);
                else if (r[0] != null) list.Add(Convert.ToString(r[0], CultureInfo.InvariantCulture) ?? "");
            return list;
        }, cap, capCanBind);
    }

    /// <summary>Word HMACs for one column's values, capped at cap distinct words. A word
    /// already collected is never a cap event: the cap trips only when a genuinely new
    /// word arrives at a full set. sourceTruncated marks that the value list itself was
    /// truncated upstream, so words from unvisited values are missing even when the
    /// visited words fit. Returns the ordinally sorted HMACs and the capped flag.</summary>
    internal static (List<string> Hmacs, bool Capped) CollectWords(
        IEnumerable<string> values, int cap, Func<string, string> hmac, bool sourceTruncated)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var words = new HashSet<string>(StringComparer.Ordinal);
        bool refused = false;
        foreach (var v in values)
        {
            foreach (var w in Words(v))
            {
                if (seen.Contains(w)) continue;
                if (seen.Count < cap) seen.Add(w);
                string h = hmac(w);
                if (words.Contains(h)) continue;
                if (words.Count >= cap) { refused = true; break; }
                words.Add(h);
            }
            if (refused) break;
        }
        return (words.OrderBy(h => h, StringComparer.Ordinal).ToList(), refused || sourceTruncated);
    }

    /// <summary>Whitespace-separated words, non-letters stripped at both ends, kept when they hold at least 3 letters.</summary>
    public static IEnumerable<string> Words(string value)
    {
        foreach (var raw in value.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
        {
            int a = 0, b = raw.Length - 1;
            while (a <= b && !char.IsLetter(raw[a])) a++;
            while (b >= a && !char.IsLetter(raw[b])) b--;
            if (a > b) continue;
            string w = raw.Substring(a, b - a + 1);
            if (w.Count(char.IsLetter) >= 3) yield return w;
        }
    }

    static JsonArray ToArr(IEnumerable<string> items)
    {
        var a = new JsonArray();
        foreach (var i in items) a.Add(i);
        return a;
    }
}

/// <summary>category_max and reveal_columns from the private policy snapshot. A caller-supplied workspace is ignored.</summary>
public static class PolicyFile
{
    public const int DefaultCategoryMax = 50;

    enum Snapshot { Absent, Loaded, Invalid }

    internal static bool TryReadBounded(TextReader reader, int limit, out string text)
    {
        var buffer = new char[4096];
        var builder = new StringBuilder();
        while (true)
        {
            int remaining = limit - builder.Length;
            int count = reader.Read(buffer, 0, (int)Math.Min(buffer.Length, remaining + 1L));
            if (count == 0)
            {
                text = builder.ToString();
                return true;
            }
            if (count > remaining)
            {
                text = string.Empty;
                return false;
            }
            builder.Append(buffer, 0, count);
        }
    }

    // E08-2: three-way classification. Absent keeps the per-field defaults; Invalid (a snapshot
    // that is present but unreadable, escaping, linked, oversized, unparseable, not a JSON
    // object, or holding an invalid consumed field) makes both consumers throw instead of
    // silently falling back to a default or partial policy.
    static (Snapshot, JsonObject?) Load(string? privateDir)
    {
        if (string.IsNullOrWhiteSpace(privateDir) || !Path.IsPathFullyQualified(privateDir))
            return (Snapshot.Absent, null);
        string root;
        string path;
        try
        {
            root = Path.GetFullPath(privateDir);
            path = Path.GetFullPath(Path.Combine(root, "policy-snapshot.json"));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException or IOException)
        {
            return (Snapshot.Absent, null);
        }
        if (!path.StartsWith(root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            return (Snapshot.Invalid, null);
        // A link on the file or any ancestor, or a chain that cannot be inspected, is Invalid;
        // IsLinkDeep is false only when the whole chain was inspected and is link-free.
        if (LinkGuard.IsLinkDeep(path)) return (Snapshot.Invalid, null);
        // Read directly instead of File.Exists: Exists is also false for a directory at the
        // policy path, which is present-but-unreadable (Invalid), not simple non-existence.
        string text;
        try
        {
            using var reader = new StreamReader(path);
            if (!TryReadBounded(reader, 1_000_000, out text)) return (Snapshot.Invalid, null);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return (Snapshot.Absent, null);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (Snapshot.Invalid, null);
        }
        JsonNode? node;
        try
        {
            node = JsonNode.Parse(text);
        }
        catch (JsonException)
        {
            return (Snapshot.Invalid, null);
        }
        if (node is not JsonObject doc) return (Snapshot.Invalid, null);
        try
        {
            int? n = J.Int(doc, "category_max");
            if (n is < 0) return (Snapshot.Invalid, null);
            _ = J.StrList(doc, "reveal_columns");
        }
        catch (BadRequestException)
        {
            return (Snapshot.Invalid, null);
        }
        return (Snapshot.Loaded, doc);
    }

    public static int CategoryMax(string? privateDir)
    {
        var (kind, doc) = Load(privateDir);
        if (kind == Snapshot.Invalid)
            throw new EngineException(ErrorClass.OTHER, "policy snapshot is unreadable or malformed");
        if (kind == Snapshot.Absent || doc == null) return DefaultCategoryMax;
        int? n = J.Int(doc, "category_max");
        if (n == null) return DefaultCategoryMax;
        return n > 100000 ? 100000 : n.Value;
    }

    public static HashSet<string> RevealColumns(string? privateDir)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var (kind, doc) = Load(privateDir);
        if (kind == Snapshot.Invalid)
            throw new EngineException(ErrorClass.OTHER, "policy snapshot is unreadable or malformed");
        if (kind == Snapshot.Absent || doc == null) return set;
        var list = J.StrList(doc, "reveal_columns");
        if (list != null)
            foreach (var item in list) set.Add(item);
        return set;
    }
}

/// <summary>Read side of index.json (used only for internal decisions).</summary>
public static class IndexFile
{
    public static string ModelStamp(Conn conn)
    {
        // Structured serialization prevents delimiter collisions in model object names.
        var structure = conn.Meta.Tables.OrderBy(t => t.Name, StringComparer.Ordinal).Select(t => new
        {
            table = t.Name,
            columns = t.Columns.OrderBy(c => c.Name, StringComparer.Ordinal)
                .Select(c => new { column = c.Name, data_type = c.DataType }).ToArray(),
            partition_sources = t.Partitions.Select(p => p.SourceType).OrderBy(kind => kind).ToArray()
        }).ToArray();
        string payload = JsonSerializer.Serialize(new { structure, refreshed = conn.LatestRefresh() });
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(payload))).ToLowerInvariant();
    }

    /// <summary>Publishes the index only when the model stamp captured before collection
    /// still equals the stamp computed at document build, so data collected across a
    /// mid-run refresh is never published under the later refresh's stamp.</summary>
    internal static void PublishGuardedIndex(string stampBefore, string stampAfter, Action publish)
    {
        if (stampBefore != stampAfter)
            throw new EngineException(ErrorClass.OTHER, "model changed during index run");
        publish();
    }

    /// <summary>Closed index-load failure reasons (E08-6). Routine reasons (Missing,
    /// IdentityMismatch, StaleStamp) are normal states and never log; anomalous reasons
    /// log exactly their snake_case token, never a path or exception text.</summary>
    internal enum IndexLoadReason
    {
        Missing, Incomplete, BadGeneration, Link, HashMismatch,
        IdentityMismatch, StaleStamp, BadVersion, Unreadable,
    }

    public static JsonObject? TryLoad(string privateDir, Conn conn)
    {
        try
        {
            // E08-6: the model stamp is acquired lazily, only at the stale-stamp
            // check inside TryLoadCore, so a missing or invalid index never pays
            // for (or fails on) stamp computation, and a stamp failure there is
            // classified and logged instead of hitting this bare catch.
            return TryLoadCore(privateDir, conn.Meta.DatabaseId, conn.Port,
                () => ModelStamp(conn),
                token => EngineLog.Write(privateDir, token)).Index;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>Core of <see cref="TryLoad"/> with the connection identity and model stamp
    /// supplied by the caller. Reason is null exactly when Index is non-null. The log
    /// delegate is invoked at most once, only for an anomalous reason, with exactly the
    /// closed snake_case reason token; a throwing delegate is swallowed.</summary>
    internal static (JsonObject? Index, IndexLoadReason? Reason) TryLoadCore(
        string privateDir, string databaseId, int port, string modelStamp,
        Action<string>? log = null) =>
        TryLoadCore(privateDir, databaseId, port, () => modelStamp, log);

    /// <summary>Provider form of the core: <paramref name="modelStampProvider"/> is
    /// invoked only at the stale-stamp check, after every earlier validation has
    /// passed, so a missing or invalid index never invokes it. A throwing provider
    /// classifies as Unreadable (logging only the closed token, never exception
    /// text) and returns a null index.</summary>
    internal static (JsonObject? Index, IndexLoadReason? Reason) TryLoadCore(
        string privateDir, string databaseId, int port, Func<string> modelStampProvider,
        Action<string>? log = null)
    {
        (JsonObject? Index, IndexLoadReason? Reason) Fail(IndexLoadReason reason)
        {
            string? token = reason switch
            {
                IndexLoadReason.Incomplete => "incomplete",
                IndexLoadReason.BadGeneration => "bad_generation",
                IndexLoadReason.Link => "link",
                IndexLoadReason.HashMismatch => "hash_mismatch",
                IndexLoadReason.BadVersion => "bad_version",
                IndexLoadReason.Unreadable => "unreadable",
                _ => null,
            };
            if (token != null)
            {
                try { log?.Invoke(token); }
                catch { /* logging failure must not replace the null result */ }
            }
            return (null, reason);
        }

        try
        {
            // Only the Python publisher can mark a hardened generation complete. Legacy and
            // staging files are never consulted. Read the manifest once to pin this generation.
            string current = Path.Combine(privateDir, "index-current.json");
            if (RefusedAsLink(current)) return Fail(IndexLoadReason.Link);
            string manifestText;
            try
            {
                manifestText = File.ReadAllText(current);
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
                return Fail(IndexLoadReason.Missing);
            }
            if (JsonNode.Parse(manifestText) is not JsonObject manifest)
                return Fail(IndexLoadReason.Unreadable);
            if (manifest["complete"] is not JsonValue complete)
                return Fail(IndexLoadReason.Incomplete);
            if (!complete.TryGetValue<bool>(out bool done) || !done)
                return Fail(IndexLoadReason.Incomplete);
            string? generation;
            try { generation = J.Str(manifest, "generation"); }
            catch (BadRequestException) { return Fail(IndexLoadReason.BadGeneration); }
            if (generation == null || !Regex.IsMatch(generation, @"\Aindex-[0-9a-f]{32}\z"))
                return Fail(IndexLoadReason.BadGeneration);
            string directory = Path.Combine(privateDir, generation);
            if (RefusedAsLink(directory)) return Fail(IndexLoadReason.Link);
            if (manifest["sha256"] is not JsonObject hashes)
                return Fail(IndexLoadReason.Unreadable);
            var blobs = new Dictionary<string, byte[]>();
            foreach (string name in new[] { "index.json", "categories.bin", "index-summary.json" })
            {
                string path = Path.Combine(directory, name);
                if (RefusedAsLink(path)) return Fail(IndexLoadReason.Link);
                byte[] raw = File.ReadAllBytes(path);
                string hash = Convert.ToHexString(SHA256.HashData(raw)).ToLowerInvariant();
                string? want;
                try { want = J.Str(hashes, name); }
                catch (BadRequestException) { return Fail(IndexLoadReason.HashMismatch); }
                if (hash != want) return Fail(IndexLoadReason.HashMismatch);
                blobs[name] = raw;
            }
            if (JsonNode.Parse(Encoding.UTF8.GetString(blobs["index.json"])) is not JsonObject index)
                return Fail(IndexLoadReason.Unreadable);
            // Version gates interpretation of every other field: anything but the
            // version this engine writes (including a missing or mistyped version)
            // rejects; older indexes are regenerable.
            int? version;
            try { version = J.Int(index, "version"); }
            catch (BadRequestException) { return Fail(IndexLoadReason.BadVersion); }
            if (version != 2) return Fail(IndexLoadReason.BadVersion);
            // Bind to the actual connection identity, live structure and refresh time.
            string? indexDatabaseId;
            int? indexPort;
            try
            {
                indexDatabaseId = J.Str(index, "database_id");
                indexPort = J.Int(index, "port");
            }
            catch (BadRequestException) { return Fail(IndexLoadReason.IdentityMismatch); }
            if (indexDatabaseId != databaseId || indexPort != port)
                return Fail(IndexLoadReason.IdentityMismatch);
            string? indexStamp;
            try { indexStamp = J.Str(index, "model_stamp"); }
            catch (BadRequestException) { return Fail(IndexLoadReason.StaleStamp); }
            if (indexStamp == null) return Fail(IndexLoadReason.StaleStamp);
            // The stamp is acquired only here, at its validation point: every
            // missing/invalid-index rejection above returns without invoking the
            // provider, and a provider failure classifies as Unreadable with
            // only the closed token logged.
            string modelStamp;
            try { modelStamp = modelStampProvider(); }
            catch { return Fail(IndexLoadReason.Unreadable); }
            if (indexStamp != modelStamp) return Fail(IndexLoadReason.StaleStamp);
            index["categories"] = JsonNode.Parse(Encoding.UTF8.GetString(Dpapi.Unprotect(blobs["categories.bin"])));
            return (index, null);
        }
        catch
        {
            return Fail(IndexLoadReason.Unreadable);
        }
    }

    static bool RefusedAsLink(string path)
    {
        try
        {
            LinkGuard.Refuse(path);
            return false;
        }
        catch (EngineException)
        {
            return true;
        }
    }
}
