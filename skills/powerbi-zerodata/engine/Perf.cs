using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using TOM = Microsoft.AnalysisServices.Tabular;

namespace PbzEngine;

/// <summary>
/// perf: cold-run a guarded DAX query, discard every result row, and release only closed bands.
/// Durations, plan text and storage-engine text stay in this process. A trace that cannot start
/// still returns a valid response with trace UNAVAILABLE. A guard refusal is an error.
/// ExecutionMetrics is service-only and is not required.
/// </summary>
public static class Perf
{
    const double Ratio = 1.25;

    static readonly string[] Events =
    {
        "QueryEnd", "VertiPaqSEQueryEnd", "VertiPaqSEQueryCacheMatch",
        "DirectQueryEnd", "AggregateTableRewriteQuery", "DAXQueryPlan",
    };

    static readonly Regex RecordsRx = new(@"#Records\s*=\s*(\d+)", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    sealed class Sample
    {
        public bool HasEnd;
        public double Ms;
        public double SeMs;
        public int Se;
        public int Dq;
        public int Cache;
        public bool Callback;
        public string Agg = "NONE";
        public bool HasPlan;
        public int CallbackOps;
        public int SpoolOps;
        public int CrossOps;
        public int LargeOps;
    }

    public static JsonObject Run(Req req, Ctx ctx)
    {
        int port = req.Port();
        string dax = req.Str("dax") ?? throw new BadRequestException("dax is required");
        if (string.IsNullOrWhiteSpace(dax)) throw new BadRequestException("dax is required");
        Dax.GuardQuery(dax, "dax");
        int runs = req.Int("runs") ?? throw new BadRequestException("runs is required");
        if (runs < 1 || runs > 20) throw new BadRequestException("runs must be from 1 to 20");
        string? action = req.Str("action");
        if (action != null && action is not ("save" or "compare"))
            throw new BadRequestException("action must be save or compare");
        string? baseline = req.Str("baseline");
        // Report a missing baseline before parsing project_identity.
        if (action != null && string.IsNullOrWhiteSpace(baseline))
            throw new BadRequestException("baseline name is not allowed");

        // Desktop database-name stability cannot be assumed. Bind to the caller's project instead.
        string? project = req.Str("project_identity");
        if (action != null) ValidateBaselineIdentity(project, baseline);
        string workload = Hash(NormalizeQuery(dax));
        string key = BaselineKey(project, baseline, workload);
        using var conn = Conn.Open(ctx, port);
        string databaseId = conn.Meta.DatabaseId;
        var server = new TOM.Server();
        EngineTrace? trace = null;
        try
        {
            ctx.Guard(() =>
            {
                server.Connect("Data Source=localhost:" + port.ToString(CultureInfo.InvariantCulture) + ";");
                return 0;
            }, Math.Min(ctx.TimeoutSec, 60));
            trace = EngineTrace.TryStart(server, Events, ctx);

            var samples = new List<Sample>(runs);
            string needle = NormalizeQuery(dax);
            bool collected = trace != null && trace.Started;
            for (int i = 0; i < runs; i++)
            {
                ctx.Guard(() => { ClearCache(server, databaseId); return 0; });
                trace?.Arm();
                conn.Drain(dax);
                List<EngineTrace.Hit> hits;
                try
                {
                    hits = trace == null
                        ? new List<EngineTrace.Hit>()
                        : trace.Collect(1500, h => IsCompletion(h, needle));
                }
                catch (Exception ex)
                {
                    ctx.LogText("trace collect failed " + Errors.Classify(ex));
                    collected = false;
                    hits = new List<EngineTrace.Hit>();
                }
                bool sawEnd = false;
                foreach (var h in hits)
                    if (IsCompletion(h, needle))
                    {
                        sawEnd = true;
                        break;
                    }
                if (trace != null && !sawEnd)
                    collected = false;
                samples.Add(Interpret(hits, dax));
                foreach (var h in hits) h.Text = "";
            }
            return Finish(ctx, samples, collected, action, key, workload);
        }
        finally
        {
            Bounded.Cleanup(
                () => trace?.Dispose(),
                () => { if (server.Connected) server.Disconnect(); },
                () => server.Dispose());
        }
    }

    internal static void ValidateBaselineIdentity(string? project, string? baseline)
    {
        if (string.IsNullOrWhiteSpace(baseline) || baseline.Contains('\r') || baseline.Contains('\n'))
            throw new BadRequestException("baseline name is not allowed");
        if (string.IsNullOrWhiteSpace(project) || project.Contains('\r') || project.Contains('\n'))
            throw new BadRequestException("project identity is required");
    }

    internal static string BaselineKey(string? project, string? baseline, string workload)
        => Hash(project + "\n" + baseline + "\n" + workload);

    /// <summary>Same rule as pbz/perf.py (RATIO 1.25). The three numbers never leave this process.</summary>
    public static string Verdict(double oldMs, double newMs, double spread)
    {
        if (!double.IsFinite(oldMs) || oldMs <= 0 || !double.IsFinite(newMs) || newMs < 0
            || !double.IsFinite(spread) || spread < 0) return "NOISY";
        double ratio = newMs / oldMs;
        double delta = Math.Abs(newMs - oldMs);
        if (ratio > Ratio || ratio < 1.0 / Ratio)
        {
            if (delta <= spread) return "NOISY";
            return ratio > Ratio ? "SLOWER" : "FASTER";
        }
        return "SAME";
    }

    static JsonObject Finish(Ctx ctx, List<Sample> samples, bool captured, string? action, string? baseline, string workload)
    {
        var timed = new List<double>();
        foreach (var s in samples)
            if (s.HasEnd && double.IsFinite(s.Ms) && s.Ms >= 0) timed.Add(s.Ms);
        timed.Sort();

        bool complete = captured && timed.Count == samples.Count;
        bool banded = timed.Count > 0;
        double median = 0;
        double spread = 0;
        Sample? rep = null;
        if (banded)
        {
            median = timed.Count % 2 == 1
                ? timed[timed.Count / 2]
                : (timed[timed.Count / 2 - 1] + timed[timed.Count / 2]) / 2.0;
            spread = timed[timed.Count - 1] - timed[0];
            if (spread < 0 || !double.IsFinite(spread)) spread = 0;
            double best = double.MaxValue;
            foreach (var s in samples)
            {
                if (!s.HasEnd) continue;
                double dist = Math.Abs(s.Ms - median);
                if (rep == null || dist < best)
                {
                    rep = s;
                    best = dist;
                }
            }
        }

        var fields = new JsonObject
        {
            ["timing"] = banded ? "BANDED" : "UNAVAILABLE",
            ["trace"] = captured ? "CAPTURED" : "UNAVAILABLE",
        };
        if (banded)
            fields["duration_band"] = TraceBands.Duration(median);
        if (rep != null)
        {
            fields["fe_share"] = Share(rep);
            fields["se_queries"] = TraceBands.Events(rep.Se);
            fields["dq_events"] = TraceBands.Events(rep.Dq);
            fields["cache_hit"] = rep.Cache <= 0 ? "NONE" : rep.Cache > rep.Se ? "MOST" : "SOME";
            fields["callback"] = rep.Callback;
            fields["agg_rewrite"] = rep.Agg;
            if (rep.HasPlan)
            {
                fields["plan"] = new JsonObject
                {
                    ["CallbackDataID"] = TraceBands.Plan(rep.CallbackOps),
                    ["Spool_Iterator"] = TraceBands.Plan(rep.SpoolOps),
                    ["CrossApply"] = TraceBands.Plan(rep.CrossOps),
                    ["LargeMaterialization"] = TraceBands.Plan(rep.LargeOps),
                };
            }
        }

        if (action == "save")
        {
            if (complete && banded && median > 0 && baseline != null)
            {
                SaveBaseline(ctx.RequirePrivateDir(), baseline, workload, median, spread);
                fields["baseline"] = "SAVED";
            }
        }
        else if (action == "compare" && baseline != null)
        {
            if (!TryReadBaseline(ctx.RequirePrivateDir(), baseline, workload, out double old, out double oldSpread))
                fields["baseline"] = "MISSING";
            else if (complete && banded)
            {
                fields["verdict"] = Verdict(old, median, oldSpread);
                fields["ratio_verdict"] = median > old * Ratio ? "OVER_LIMIT" : "WITHIN_LIMIT";
            }
            else fields["baseline"] = "MISSING";
        }
        return Ctx.Ok("perf", fields);
    }

    static string Share(Sample s)
    {
        double fe = s.Ms - s.SeMs;
        if (fe < 0 || !double.IsFinite(fe)) fe = 0;
        double share = s.Ms <= 0 ? 0 : fe / s.Ms;
        if (share < 0.25) return "LOW";
        if (share > 0.75) return "HIGH";
        return "MID";
    }

    // E06-5: the rewrite outcome is read from a parsed field assignment, never from
    // a substring. Conservative recognition rule (see CONTRACT.md; not a verified
    // Desktop payload grammar): the scan respects double-quoted spans (backslash
    // escapes; an unterminated quote swallows the rest of the text), and an
    // assignment counts only in field position - a bare field name outside any
    // quoted string, or a quoted string whose entire content is the name -
    // followed (after optional whitespace) by ':' or '='. `matchFound` takes a
    // boolean literal value (bare or quoted); `matchingResult` is true iff its
    // whole value is `matchFound`. Conflicting parsed outcomes within one event
    // fail closed to MISS. Returns null when no assignment is recognized.
    static bool? RewriteOutcome(string text)
    {
        bool? outcome = null;
        bool conflict = false;
        void Record(bool value)
        {
            if (outcome == null) outcome = value;
            else if (outcome.Value != value) conflict = true;
        }
        bool IdentChar(char c) => char.IsLetterOrDigit(c) || c == '_';
        // Parses a quoted span starting at i (text[i] == '"'). On success returns
        // the content and the index just past the closing quote; an unterminated
        // span consumes the rest of the text and reports no content.
        static int HexVal(char c) => c switch
        {
            >= '0' and <= '9' => c - '0',
            >= 'a' and <= 'f' => c - 'a' + 10,
            _ => c - 'A' + 10,
        };
        (string? Content, int Next) Span(int i)
        {
            var sb = new System.Text.StringBuilder();
            int j = i + 1;
            while (j < text.Length)
            {
                char c = text[j];
                if (c == '\\' && j + 1 < text.Length)
                {
                    // JSON escape semantics: the decoded character is appended, so
                    // "\true" decodes to a tab plus "rue" and never equals "true".
                    // A \u escape decodes only when all four following characters
                    // are ASCII hex digits (checked directly, never via a numeric
                    // parser, whose whitespace and NUL tolerances would admit
                    // malformed escapes). Any other escape keeps its backslash,
                    // which no field name or literal can contain, so it never matches.
                    char e = text[j + 1];
                    switch (e)
                    {
                        case '"': sb.Append('"'); j += 2; continue;
                        case '\\': sb.Append('\\'); j += 2; continue;
                        case '/': sb.Append('/'); j += 2; continue;
                        case 'b': sb.Append('\b'); j += 2; continue;
                        case 'f': sb.Append('\f'); j += 2; continue;
                        case 'n': sb.Append('\n'); j += 2; continue;
                        case 'r': sb.Append('\r'); j += 2; continue;
                        case 't': sb.Append('\t'); j += 2; continue;
                        case 'u' when j + 5 < text.Length
                                && char.IsAsciiHexDigit(text[j + 2]) && char.IsAsciiHexDigit(text[j + 3])
                                && char.IsAsciiHexDigit(text[j + 4]) && char.IsAsciiHexDigit(text[j + 5]):
                            sb.Append((char)((HexVal(text[j + 2]) << 12) | (HexVal(text[j + 3]) << 8)
                                | (HexVal(text[j + 4]) << 4) | HexVal(text[j + 5])));
                            j += 6; continue;
                        default: sb.Append('\\'); sb.Append(e); j += 2; continue;
                    }
                }
                if (c == '"') return (sb.ToString(), j + 1);
                sb.Append(c);
                j++;
            }
            return (null, text.Length);
        }
        int SkipWs(int i) { while (i < text.Length && char.IsWhiteSpace(text[i])) i++; return i; }
        // After a field name ending at i: optional whitespace, ':' or '=', optional
        // whitespace, then the value. Returns the parsed value (or null when the
        // shape is not an assignment) and the index to continue from.
        (string? Value, int Next) Value(int i, bool bareToken)
        {
            int j = SkipWs(i);
            if (j >= text.Length || (text[j] != ':' && text[j] != '=')) return (null, i);
            j = SkipWs(j + 1);
            if (j >= text.Length) return (null, text.Length);
            if (text[j] == '"')
            {
                var (content, next) = Span(j);
                return content == null ? (null, text.Length) : (content, next);
            }
            if (!bareToken && !IdentChar(text[j])) return (null, j);
            int k = j;
            while (k < text.Length && IdentChar(text[k])) k++;
            return k == j ? (null, j) : (text.Substring(j, k - j), k);
        }
        void Assignment(string name, string? value)
        {
            if (value == null) return;
            if (name.Equals("matchFound", StringComparison.OrdinalIgnoreCase))
            {
                if (value.Equals("true", StringComparison.OrdinalIgnoreCase)) Record(true);
                else if (value.Equals("false", StringComparison.OrdinalIgnoreCase)) Record(false);
            }
            else if (name.Equals("matchingResult", StringComparison.OrdinalIgnoreCase))
            {
                Record(value.Equals("matchFound", StringComparison.OrdinalIgnoreCase));
            }
        }
        int i = 0;
        while (i < text.Length)
        {
            if (text[i] == '"')
            {
                var (content, next) = Span(i);
                if (content == null) break;
                if (content.Equals("matchFound", StringComparison.OrdinalIgnoreCase)
                    || content.Equals("matchingResult", StringComparison.OrdinalIgnoreCase))
                {
                    var (value, after) = Value(next, bareToken: true);
                    Assignment(content, value);
                    i = Math.Max(after, next);
                }
                else i = next;
                continue;
            }
            bool matched = false;
            foreach (string name in new[] { "matchingResult", "matchFound" })
            {
                if (i + name.Length <= text.Length
                    && string.Compare(text, i, name, 0, name.Length, StringComparison.OrdinalIgnoreCase) == 0
                    && (i == 0 || !IdentChar(text[i - 1]))
                    && (i + name.Length >= text.Length || !IdentChar(text[i + name.Length])))
                {
                    var (value, after) = Value(i + name.Length, bareToken: true);
                    Assignment(name, value);
                    i = Math.Max(after, i + name.Length);
                    matched = true;
                    break;
                }
            }
            if (!matched) i++;
        }
        return conflict ? false : outcome;
    }

    static Sample Interpret(List<EngineTrace.Hit> hits, string dax)
    {
        var sample = new Sample();
        string needle = NormalizeQuery(dax);
        EngineTrace.Hit? end = null;
        foreach (var h in hits)
        {
            if (IsCompletion(h, needle) && (end == null || h.Duration > end.Duration)) end = h;
        }
        if (end == null)
        {
            foreach (var h in hits) h.Text = "";
            return sample;
        }
        sample.HasEnd = true;
        sample.Ms = end.Duration;
        string session = end.Session;
        foreach (var h in hits)
        {
            if (!SameSession(h.Session, session)) continue;
            if (h.Subclass.Contains("ScanInternal", StringComparison.OrdinalIgnoreCase)) continue;
            switch (h.Class)
            {
                case "VertiPaqSEQueryEnd":
                    sample.Se++;
                    if (h.Duration != EngineTrace.Hit.MissingDuration)
                        sample.SeMs += h.Duration;
                    if (HasCallback(h.Text)) sample.Callback = true;
                    break;
                case "VertiPaqSEQueryCacheMatch":
                    sample.Cache++;
                    if (HasCallback(h.Text)) sample.Callback = true;
                    break;
                case "DirectQueryEnd":
                    sample.Dq++;
                    break;
                case "AggregateTableRewriteQuery":
                    if (sample.Agg != "HIT")
                        sample.Agg = RewriteOutcome(h.Text) == true ? "HIT" : "MISS";
                    break;
            }
        }
        string? physical = null;
        string? any = null;
        foreach (var h in hits)
        {
            if (h.Class != "DAXQueryPlan" || h.Text.Length == 0 || !SameSession(h.Session, session)) continue;
            if (any == null || h.Text.Length > any.Length) any = h.Text;
            if (h.Subclass.Contains("Physical", StringComparison.OrdinalIgnoreCase)
                && (physical == null || h.Text.Length > physical.Length))
                physical = h.Text;
        }
        string? plan = physical ?? any;
        if (plan != null)
        {
            sample.HasPlan = true;
            sample.CallbackOps = CountToken(plan, "CallbackDataID");
            sample.SpoolOps = CountToken(plan, "Spool_Iterator");
            sample.CrossOps = CountToken(plan, "CrossApply");
            sample.LargeOps = LargeSpools(plan);
        }
        foreach (var h in hits) h.Text = "";
        return sample;
    }

    static bool SameSession(string eventSession, string querySession)
    {
        string a = NormalizeSession(eventSession).Trim();
        string b = NormalizeSession(querySession).Trim();
        if (a.Length == 0 || b.Length == 0) return false;
        return string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
    }

    static bool IsCompletion(EngineTrace.Hit hit, string needle) =>
        hit.Class == "QueryEnd"
        && hit.Duration != EngineTrace.Hit.MissingDuration
        && QueryTextMatches(hit.Text, needle);

    static string NormalizeSession(string s) => s.Trim().Trim('{', '}');

    static bool QueryTextMatches(string text, string needle)
    {
        if (needle.Length == 0) return false;
        return string.Equals(NormalizeQuery(text), needle, StringComparison.Ordinal);
    }

    // Keep literal and comment boundaries while normalizing formatting whitespace.
    static string NormalizeQuery(string text)
    {
        var tokens = new List<string>();
        int i = 0;
        while (i < text.Length)
        {
            if (char.IsWhiteSpace(text[i])) { i++; continue; }
            int start = i;
            bool comment = false;
            if (i + 1 < text.Length && ((text[i] == '/' && text[i + 1] == '/')
                || (text[i] == '-' && text[i + 1] == '-')))
            {
                comment = true;
                i += 2;
                while (i < text.Length && text[i] != '\r' && text[i] != '\n') i++;
            }
            else if (i + 1 < text.Length && text[i] == '/' && text[i + 1] == '*')
            {
                comment = true;
                i += 2;
                while (i + 1 < text.Length && !(text[i] == '*' && text[i + 1] == '/')) i++;
                i = Math.Min(text.Length, i + 2);
            }
            else if (text[i] == '"' || text[i] == '\'' || text[i] == '[')
            {
                char close = text[i] == '[' ? ']' : text[i];
                i++;
                while (i < text.Length)
                {
                    if (text[i++] != close) continue;
                    if (i < text.Length && text[i] == close) { i++; continue; }
                    break;
                }
            }
            else if ("+-*/^&=<>(),{}.:;!|".Contains(text[i]))
            {
                i++;
            }
            else
            {
                i++;
                while (i < text.Length && !char.IsWhiteSpace(text[i])
                    && !"+-*/^&=<>(),{}.:;!|".Contains(text[i])
                    && text[i] != '"' && text[i] != '\'' && text[i] != '['
                    && !(i + 1 < text.Length && text[i] == '/' && (text[i + 1] == '/' || text[i + 1] == '*'))) i++;
            }
            string token = text.Substring(start, i - start);
            tokens.Add(comment ? Regex.Replace(token, @"\s+", " ", RegexOptions.CultureInvariant) : token);
        }
        return string.Join("\u001f", tokens);
    }

    static string Hash(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    static bool HasCallback(string text)
        => text.Contains("CallbackDataID", StringComparison.OrdinalIgnoreCase)
           || text.Contains("EncodeCallback", StringComparison.OrdinalIgnoreCase);

    static int CountToken(string text, string token)
        => Regex.Matches(text, Regex.Escape(token), RegexOptions.IgnoreCase | RegexOptions.CultureInvariant).Count;

    /// <summary>A spool is large when <see cref="Buckets.Count"/> of its record count is 1k-9k or 10k+. The count is not emitted.</summary>
    static int LargeSpools(string text)
    {
        int n = 0;
        foreach (var line in text.Split('\n'))
        {
            if (line.IndexOf("Spool", StringComparison.OrdinalIgnoreCase) < 0) continue;
            bool large = false;
            foreach (Match m in RecordsRx.Matches(line))
            {
                if (!long.TryParse(m.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out long records)) continue;
                string band = Buckets.Count(records);
                if (band is "1k-9k" or "10k+") large = true;
            }
            if (large) n++;
        }
        return n;
    }

    static void ClearCache(TOM.Server server, string databaseId)
    {
        string id = System.Security.SecurityElement.Escape(databaseId) ?? "";
        string xmla = "<ClearCache xmlns=\"http://schemas.microsoft.com/analysisservices/2003/engine\"><Object><DatabaseID>"
            + id + "</DatabaseID></Object></ClearCache>";
        try
        {
            var results = server.Execute(xmla);
            if (results != null && results.ContainsErrors)
                throw new EngineException(ErrorClass.OTHER, "clear cache failed");
        }
        catch (EngineException) { throw; }
        catch (Exception ex)
        {
            var cls = Errors.Classify(ex);
            throw new EngineException(cls == ErrorClass.TIMEOUT ? ErrorClass.TIMEOUT : ErrorClass.OTHER, "clear cache failed");
        }
    }

    static string BaselinePath(string privateDir, string name)
    {
        string dir = Path.Combine(privateDir, "perf");
        Directory.CreateDirectory(dir);
        string path = Path.GetFullPath(Path.Combine(dir, Hash(name) + ".bin"));
        string root = Path.GetFullPath(dir + Path.DirectorySeparatorChar);
        if (!path.StartsWith(root, StringComparison.OrdinalIgnoreCase))
            throw new BadRequestException("baseline name is not allowed");
        RefuseLink(dir);
        RefuseLink(path);
        return path;
    }

    static void RefuseLink(string path)
    {
        try
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new EngineException(ErrorClass.OTHER, "refusing to read through a link");
        }
        catch (EngineException)
        {
            throw;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
        }
    }

    static void SaveBaseline(string privateDir, string name, string workload, double median, double spread)
    {
        var body = new JsonObject { ["version"] = 2, ["workload"] = workload, ["median"] = median, ["spread"] = spread };
        Vault.WriteProtected(BaselinePath(privateDir, name), body.ToJsonString());
    }

    static bool TryReadBaseline(string privateDir, string name, string workload, out double median, out double spread)
    {
        median = 0;
        spread = 0;
        try
        {
            string path = BaselinePath(privateDir, name);
            if (!File.Exists(path)) return false;
            string text = Encoding.UTF8.GetString(Dpapi.Unprotect(File.ReadAllBytes(path)));
            if (JsonNode.Parse(text) is not JsonObject o) return false;
            if (o["version"]?.GetValue<int>() != 2 || o["workload"]?.GetValue<string>() != workload) return false;
            if (!TryDouble(o["median"], out median) || median <= 0) return false;
            // E06-2: SaveBaseline always writes a numeric spread, so a missing,
            // non-numeric, non-finite or negative spread is a malformed baseline.
            if (!TryDouble(o["spread"], out spread) || spread < 0 || !double.IsFinite(spread)) return false;
            return true;
        }
        catch (EngineException)
        {
            throw;
        }
        catch
        {
            return false;
        }
    }

    static bool TryDouble(JsonNode? n, out double d)
    {
        d = 0;
        if (n is not JsonValue v) return false;
        if (v.TryGetValue<double>(out d)) return double.IsFinite(d);
        if (v.TryGetValue<long>(out long l)) { d = l; return true; }
        if (v.TryGetValue<int>(out int i)) { d = i; return true; }
        return false;
    }
}
