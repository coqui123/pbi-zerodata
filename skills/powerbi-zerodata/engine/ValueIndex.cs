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

public static class ColumnStats
{
    /// <summary>One ROW query per table: row count plus blank/distinct/negative/future/year facts per column.</summary>
    public static (long Rows, Dictionary<ColumnMeta, ColStats> Stats) Compute(Conn conn, TableMeta t, IReadOnlyList<ColumnMeta> cols)
    {
        var parts = new List<string> { "\"r\"", "COUNTROWS(" + Dax.QTable(t.Name) + ")" };
        var usable = cols.Where(c => !c.IsBinary).ToList();
        for (int i = 0; i < usable.Count; i++)
        {
            var c = usable[i];
            string idx = i.ToString(CultureInfo.InvariantCulture);
            parts.Add("\"b" + idx + "\""); parts.Add("CALCULATE(COUNTROWS(" + Dax.QTable(t.Name) + "), " + c.BlankPredicate + ")");
            parts.Add("\"d" + idx + "\""); parts.Add("DISTINCTCOUNTNOBLANK(" + c.Ref + ")");
            if (c.IsNumeric) { parts.Add("\"n" + idx + "\""); parts.Add("IF(MIN(" + c.Ref + ") < 0, 1, 0)"); }
            if (c.IsDate)
            {
                parts.Add("\"f" + idx + "\""); parts.Add("IF(MAX(" + c.Ref + ") > NOW(), 1, 0)");
                parts.Add("\"y" + idx + "\""); parts.Add("YEAR(MIN(" + c.Ref + "))");
                parts.Add("\"z" + idx + "\""); parts.Add("YEAR(MAX(" + c.Ref + "))");
            }
        }
        var (names, rows) = conn.Table("EVALUATE ROW(" + string.Join(", ", parts) + ")", 1);
        if (rows.Count == 0) throw new EngineException(ErrorClass.OTHER, "stats query returned no row");
        var row = rows[0];
        var at = new Dictionary<string, object?>(StringComparer.Ordinal);
        for (int i = 0; i < names.Count; i++) at[Dax.ResultName(names[i])] = row[i];
        // E08-1: validate the aggregate row before any conversion. Every emitted alias must be
        // present, and a non-null value must be a type L accepts as numeric; a missing or
        // wrong-typed value is a malformed row, never a silent zero.
        var aliases = new List<string> { "r" };
        for (int i = 0; i < usable.Count; i++)
        {
            var c = usable[i];
            string idx = i.ToString(CultureInfo.InvariantCulture);
            aliases.Add("b" + idx);
            aliases.Add("d" + idx);
            if (c.IsNumeric) aliases.Add("n" + idx);
            if (c.IsDate) { aliases.Add("f" + idx); aliases.Add("y" + idx); aliases.Add("z" + idx); }
        }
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
/// v1.1: name-like text columns also get word_hmacs (every word of every distinct value).
/// </summary>
public static class ValueIndex
{
    static readonly Regex NameLikeColumn = new(
        @"(?i)(name|owner|manager|\bpm\b|leader|lead|supervisor|resource|person|employee|staff|member|assignee|requester|approver|sponsor|contact|user)",
        RegexOptions.Compiled);

    public static JsonObject Run(Req req, Ctx ctx)
    {
        int port = req.Port();
        int? requested = req.Int("category_max");
        if (requested is int asked && (asked < 0 || asked > 100000))
            throw new BadRequestException("category_max out of range");
        // Policy owns the class boundary. A lower request value must not move it.
        int categoryMax = PolicyFile.CategoryMax(ctx.RequirePrivateDir());
        int valueCap = req.Int("value_cap") ?? 50000;
        if (valueCap < 1 || valueCap > 5000000) throw new BadRequestException("value_cap out of range");
        string pd = ctx.RequirePrivateDir();
        var vault = Vault.Open(pd);
        using var conn = Conn.Open(ctx, port);
        string stampBefore = IndexFile.ModelStamp(conn);

        var indexCols = new JsonObject();
        var categories = new SortedDictionary<string, List<string>>(StringComparer.Ordinal);
        var outTables = new JsonArray();
        foreach (var t in conn.Meta.UserTables)
        {
            var cols = t.Columns.ToList();
            var (rows, stats) = ColumnStats.Compute(conn, t, cols);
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
                    if (cls == "category")
                    {
                        values = DistinctText(conn, c, categoryMax);
                        categories[c.Key] = values;
                    }
                    else if (cls == "high")
                    {
                        values = DistinctText(conn, c, valueCap);
                        var hmacs = values.Select(v => vault.Hmac(v)).Distinct().OrderBy(h => h, StringComparer.Ordinal).ToList();
                        entry["hmacs"] = ToArr(hmacs);
                        if (s.Distinct > valueCap) entry["capped"] = true;
                    }
                    if (values != null && NameLikeColumn.IsMatch(c.Name))
                    {
                        var (wordHmacs, wordCapped) = CollectWords(values, valueCap, vault.Hmac,
                            cls == "high" && s.Distinct > valueCap);
                        entry["word_hmacs"] = ToArr(wordHmacs);
                        if (wordCapped) entry["word_capped"] = true;
                    }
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

    /// <summary>Distinct non-blank text values, ascending, at most <paramref name="cap"/> (values stay in-process).</summary>
    static List<string> DistinctText(Conn conn, ColumnMeta c, int cap)
    {
        if (cap <= 0) return new List<string>();
        string q = "EVALUATE TOPN(" + cap.ToString(CultureInfo.InvariantCulture) + ", FILTER(DISTINCT(" + c.Ref + "), NOT ISBLANK(" + c.Ref + ")), " + c.Ref + ", 1)";
        var rows = conn.Rows(q, cap);
        var list = new List<string>(rows.Count);
        foreach (var r in rows)
            if (r[0] is string s) list.Add(s);
            else if (r[0] != null) list.Add(Convert.ToString(r[0], CultureInfo.InvariantCulture) ?? "");
        list.Sort(StringComparer.Ordinal);
        return list;
    }

    /// <summary>Word HMACs for one column's values, capped at cap distinct words. A word
    /// already collected is never a cap event: the cap trips only when a genuinely new
    /// word arrives at a full set. sourceTruncated marks that the value list itself was
    /// truncated upstream, so words from unvisited values are missing even when the
    /// visited words fit. Returns the ordinally sorted HMACs and the capped flag.</summary>
    internal static (List<string> Hmacs, bool Capped) CollectWords(
        IEnumerable<string> values, int cap, Func<string, string> hmac, bool sourceTruncated)
    {
        var words = new HashSet<string>(StringComparer.Ordinal);
        bool refused = false;
        foreach (var v in values)
        {
            foreach (var w in Words(v))
            {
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
            text = File.ReadAllText(path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return (Snapshot.Absent, null);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (Snapshot.Invalid, null);
        }
        if (text.Length > 1_000_000) return (Snapshot.Invalid, null);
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

    public static JsonObject? TryLoad(string privateDir, Conn conn)
    {
        try
        {
            // Only the Python publisher can mark a hardened generation complete. Legacy and
            // staging files are never consulted. Read the manifest once to pin this generation.
            string current = Path.Combine(privateDir, "index-current.json");
            LinkGuard.Refuse(current);
            var manifest = JsonNode.Parse(File.ReadAllText(current)) as JsonObject;
            if (manifest?["complete"]?.GetValue<bool>() != true) return null;
            string? generation = J.Str(manifest, "generation");
            if (generation == null || !Regex.IsMatch(generation, @"^index-[0-9a-f]{32}$")) return null;
            string directory = Path.Combine(privateDir, generation);
            LinkGuard.Refuse(directory);
            if (manifest["sha256"] is not JsonObject hashes) return null;
            var blobs = new Dictionary<string, byte[]>();
            foreach (string name in new[] { "index.json", "categories.bin", "index-summary.json" })
            {
                string path = Path.Combine(directory, name);
                LinkGuard.Refuse(path);
                byte[] raw = File.ReadAllBytes(path);
                string hash = Convert.ToHexString(SHA256.HashData(raw)).ToLowerInvariant();
                if (hash != J.Str(hashes, name)) return null;
                blobs[name] = raw;
            }
            var index = JsonNode.Parse(Encoding.UTF8.GetString(blobs["index.json"])) as JsonObject;
            // Bind to the actual connection identity, live structure and refresh time.
            if (index == null || J.Str(index, "database_id") != conn.Meta.DatabaseId
                || J.Int(index, "port") != conn.Port) return null;
            if (J.Str(index, "model_stamp") != ModelStamp(conn)) return null;
            index["categories"] = JsonNode.Parse(Encoding.UTF8.GetString(Dpapi.Unprotect(blobs["categories.bin"])));
            return index;
        }
        catch
        {
            return null;
        }
    }
}
