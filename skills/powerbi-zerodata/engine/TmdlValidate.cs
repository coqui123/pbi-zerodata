using System.Collections.Concurrent;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.AnalysisServices.Tabular;
using Microsoft.AnalysisServices.Tabular.Tmdl;

namespace PbzEngine;

/// <summary>
/// tmdl-validate: TmdlSerializer.DeserializeDatabaseFromFolder plus a ref/file inventory of a private snapshot copy. No connection.
/// Never echoes line text; messages are rebuilt without the Document/Line parts and scrubbed.
/// </summary>
public static class TmdlValidate
{
    internal static Action? CollectNamesForTests;
    internal static Func<Exception?>? CollectNamesFaultForTests;
    internal static Action<string>? AttributeWriteForTests;
    internal static Action? BeforeInventoryForTests;
    internal static Func<double>? ElapsedSecondsForTests;
    internal static Action<string>? AfterCopyFileForTests;
    internal static Action<string>? DuringCopyFileForTests;
    internal static (int Entries, int Files, long Bytes, int Depth)? CopyLimitsForTests;
    internal static Action<string>? AfterSnapshotCleanupForTests;
    internal static Action<string>? DuringSnapshotCleanupForTests;

    /// <summary>
    /// One absolute work budget for a whole validation run (E05-4): every phase
    /// (name collection, the deserialize, the inventory and its directory
    /// indexing) draws on the same elapsed clock that starts when the run starts.
    /// Guard's +10 seconds remains only the outer wait bound inside a Guard call,
    /// never fresh budget to start more work. Expiry throws TimeoutException with
    /// Guard's exact message, so classification and the response envelope are
    /// unchanged.
    /// </summary>
    internal sealed class Budget
    {
        readonly System.Diagnostics.Stopwatch _clock = System.Diagnostics.Stopwatch.StartNew();
        readonly double _timeoutSec;

        internal Budget(double timeoutSec) => _timeoutSec = timeoutSec;

        internal double Elapsed => ElapsedSecondsForTests?.Invoke() ?? _clock.Elapsed.TotalSeconds;

        internal double Remaining => _timeoutSec - Elapsed;

        internal void ThrowIfExpired()
        {
            if (Remaining <= 0) throw new TimeoutException("engine operation exceeded its deadline");
        }
    }

    static readonly ConcurrentDictionary<string, byte> ActiveSnapshots = new(StringComparer.OrdinalIgnoreCase);

    static readonly Dictionary<string, string> RefDirs = new(StringComparer.Ordinal)
    {
        ["table"] = "tables",
        ["role"] = "roles",
        ["perspective"] = "perspectives",
        ["cultureInfo"] = "cultures",
    };

    static readonly Regex RefRx = new(
        @"^\s*ref\s+(?<kind>[A-Za-z]+)\s+(?<name>'(?:[^']|'')+'|[^\s]+)\s*$",
        RegexOptions.Compiled);
    static readonly Regex DeclRx = new(
        @"^\s*(?:table|column|measure|hierarchy|level|partition|role|perspective|cultureInfo|expression|calculationItem|tablePermission)\s+(?<name>'(?:[^']|'')+'|[^\s=]+)",
        RegexOptions.Compiled);

    public static JsonObject Run(Req req, Ctx ctx)
    {
        var budget = new Budget(ctx.TimeoutSec);
        string folder = J.ReqStr(req.Obj, "folder");
        if (!Path.IsPathFullyQualified(folder)) throw new BadRequestException("folder must be an absolute path");
        folder = Path.GetFullPath(folder);
        LinkGuard.Refuse(folder);
        if (!Directory.Exists(folder)) throw new BadRequestException("folder not found");

        string privateDir = ctx.RequirePrivateDir();
        string snapshot = Path.Combine(privateDir, "tmdl-validate-" + Guid.NewGuid().ToString("N"));
        if (IsInsideFolder(snapshot, folder))
            throw new BadRequestException("validation scratch directory must be outside the candidate folder");
        LinkGuard.Refuse(snapshot);
        SweepSnapshots(privateDir, folder);
        // A fresh GUID collision is unsafe: CreateNew must fail rather than overwrite
        // or remove an existing owner's marker. Publish ownership before copying.
        var lease = new FileStream(snapshot + ".pbz-owner", FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
        ActiveSnapshots.TryAdd(snapshot, 0);
        var cancellation = new CancellationTokenSource();
        Task? copy = null;
        try
        {
            copy = Task.Run(() => CopyTree(folder, snapshot, cancellation.Token));
            // Match Guard's deadline and exception semantics, but retain the worker for cleanup.
            // The outer wait bound is computed from the run's shared start (E05-4):
            // TimeoutSec + 10 minus the elapsed already spent, never a fresh window.
            try
            {
                double waitSec = ctx.TimeoutSec + 10 - budget.Elapsed;
                if (waitSec <= 0 || !copy.Wait(TimeSpan.FromSeconds(waitSec)))
                    throw new TimeoutException("engine operation exceeded its deadline");
            }
            catch (AggregateException ae) when (ae.InnerException != null)
            {
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(ae.InnerException).Throw();
            }
            return RunSnapshot(req, ctx, snapshot, budget);
        }
        finally
        {
            cancellation.Cancel();
            if (copy == null || copy.IsCompleted)
            {
                _ = copy?.Exception;
                CleanupSnapshot(snapshot, lease);
                cancellation.Dispose();
            }
            else
            {
                // A timed-out worker retains ownership until it has stopped writing. If the
                // process exits first, a later sweep recovers only marked snapshots whose
                // exclusive cross-process lease can be acquired.
                _ = copy.ContinueWith(completed =>
                {
                    _ = completed.Exception; // Observe any failure after the caller timed out.
                    CleanupSnapshot(snapshot, lease);
                    cancellation.Dispose();
                }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
        }
    }

    static void SweepSnapshots(string privateDir, string folder)
    {
        try
        {
            foreach (var stale in Directory.EnumerateDirectories(privateDir, "tmdl-validate-*"))
            {
                if (string.Equals(Path.TrimEndingDirectorySeparator(stale), Path.TrimEndingDirectorySeparator(folder),
                        StringComparison.OrdinalIgnoreCase)
                    || IsInsideFolder(stale, folder) || IsInsideFolder(folder, stale)) continue;
                FileStream lease;
                try
                {
                    // Missing markers are unowned; an exclusive-open failure leaves a
                    // live owner's tree alone, including owners in another process.
                    lease = new FileStream(stale + ".pbz-owner", FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                }
                catch (IOException) { continue; }
                catch (UnauthorizedAccessException) { continue; }
                // Claim stale paths too, so concurrent sweeps cannot traverse the same tree.
                // The lease stays open through cleanup: CleanupSnapshot's finally disposes
                // it after tree deletion and before marker deletion. A failed claim leaves
                // the existing claim untouched and releases the just-acquired lease here.
                if (!ActiveSnapshots.TryAdd(stale, 0)) { lease.Dispose(); continue; }
                CleanupSnapshot(stale, lease);
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    static void CleanupSnapshot(string snapshot, FileStream? lease = null)
    {
        // Best effort: a leftover scratch directory must not fail a completed validation.
        try
        {
            DuringSnapshotCleanupForTests?.Invoke(snapshot);
            if (!LinkGuard.IsLink(snapshot) && Directory.Exists(snapshot) && !TreeContainsLink(snapshot))
            {
                ClearReadOnly(snapshot);
                Directory.Delete(snapshot, recursive: true);
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        finally
        {
            // Hold ownership through the directory cleanup, then release before removing
            // the sibling marker (Windows disallows deleting an exclusively held file).
            lease?.Dispose();
            try
            {
                // Retain proof of ownership when best-effort tree deletion failed.
                if (!Directory.Exists(snapshot)) File.Delete(snapshot + ".pbz-owner");
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            ActiveSnapshots.TryRemove(snapshot, out _);
        }
        AfterSnapshotCleanupForTests?.Invoke(snapshot);
    }

    internal static bool IsInsideFolder(string candidate, string folder)
    {
        candidate = Path.GetFullPath(candidate);
        folder = Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder));
        string prefix = Path.EndsInDirectorySeparator(folder) ? folder : folder + Path.DirectorySeparatorChar;
        return !string.Equals(Path.TrimEndingDirectorySeparator(candidate), folder, StringComparison.OrdinalIgnoreCase)
            && candidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }

    // Any descendant link refuses the whole cleanup (D1): the scan never follows a
    // linked directory. Classification reads attributes directly, so an entry whose
    // attributes cannot be read (including one that vanished mid-scan) throws into
    // CleanupSnapshot's catches instead of being skipped: a scan failure aborts
    // cleanup before any attribute or deletion work.
    static bool TreeContainsLink(string root)
    {
        foreach (var entry in Directory.EnumerateFileSystemEntries(root))
        {
            var attributes = File.GetAttributes(entry);
            if (attributes.HasFlag(FileAttributes.ReparsePoint)) return true;
            if (attributes.HasFlag(FileAttributes.Directory) && TreeContainsLink(entry)) return true;
        }
        return false;
    }

    static void ClearReadOnly(string path)
    {
        if (LinkGuard.IsLink(path)) return;
        var attributes = File.GetAttributes(path);
        if (attributes.HasFlag(FileAttributes.ReadOnly))
        {
            AttributeWriteForTests?.Invoke(path);
            File.SetAttributes(path, attributes & ~FileAttributes.ReadOnly);
        }
        if (attributes.HasFlag(FileAttributes.Directory))
            foreach (var entry in Directory.EnumerateFileSystemEntries(path)) ClearReadOnly(entry);
    }

    // Copy failures propagate: no validation or signing may fall back to the live folder.
    static void CopyTree(string source, string destination, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        LinkGuard.Refuse(source);
        var limits = CopyLimitsForTests ?? (Entries: 200_000, Files: 50_000, Bytes: (long)(512 * 1024 * 1024), Depth: 64);
        int entries = 0, files = 0;
        long bytes = 0;
        var buffer = new byte[64 * 1024];
        CopyDirectory(source, destination, 0);

        void CopyDirectory(string from, string to, int depth)
        {
            if (depth > limits.Depth) RefuseBudget();
            Directory.CreateDirectory(to);
            foreach (var entry in Directory.EnumerateFileSystemEntries(from))
            {
                cancellation.ThrowIfCancellationRequested();
                LinkGuard.Refuse(entry);
                if (++entries > limits.Entries) RefuseBudget();
                string target = Path.Combine(to, Path.GetFileName(entry));
                var attributes = File.GetAttributes(entry);
                if (attributes.HasFlag(FileAttributes.Directory))
                    CopyDirectory(entry, target, depth + 1);
                else if (string.Equals(Path.GetExtension(entry), ".tmdl", StringComparison.OrdinalIgnoreCase))
                {
                    if (++files > limits.Files || new FileInfo(entry).Length > limits.Bytes - bytes)
                        RefuseBudget();
                    using (var input = new FileStream(entry, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    using (var output = new FileStream(target, FileMode.CreateNew, FileAccess.Write))
                    {
                        while (true)
                        {
                            cancellation.ThrowIfCancellationRequested();
                            int read = input.Read(buffer, 0, buffer.Length);
                            if (read == 0) break;
                            if (read > limits.Bytes - bytes) RefuseBudget();
                            bytes += read;
                            output.Write(buffer, 0, read);
                            DuringCopyFileForTests?.Invoke(entry);
                        }
                    }
                    File.SetLastWriteTimeUtc(target, File.GetLastWriteTimeUtc(entry));
                    if (attributes.HasFlag(FileAttributes.ReadOnly))
                        File.SetAttributes(target, File.GetAttributes(target) | FileAttributes.ReadOnly);
                    AfterCopyFileForTests?.Invoke(target);
                }
            }
        }

        static void RefuseBudget() => throw new BadRequestException("candidate folder exceeds snapshot budget");
    }

    static JsonObject RunSnapshot(Req req, Ctx ctx, string folder, Budget budget)
    {
        budget.ThrowIfExpired();
        Lazy<Scrubber> scrub = new(() => new Scrubber(CollectNames(folder, budget)));
        var errors = new JsonArray();
        Database? db = null;
        int? resolutionTotal = null;
        bool resolutionTruncated = false;
        try
        {
            // One captured reading decides and sizes the Guard call, so a
            // non-positive remainder is never passed to Guard (E05-4).
            double remaining = budget.Remaining;
            if (remaining <= 0) throw new TimeoutException("engine operation exceeded its deadline");
            db = ctx.Guard(() => TmdlSerializer.DeserializeDatabaseFromFolder(folder),
                (int)Math.Ceiling(remaining));
        }
        catch (TmdlFormatException fe)
        {
            ctx.Log(fe, "tmdl");
            errors.Add(Entry(fe.HasDocumentSourceInfo ? fe.Document : null, fe.HasDocumentSourceInfo ? fe.Line : 0,
                ErrorClass.SYNTAX, MessageProjection.Project(scrub.Value, fe.Message, fe.HasDocumentSourceInfo ? fe.LineText : null)));
        }
        catch (TmdlDeserializationWithReferenceErrorsException re)
        {
            ctx.Log(re, "tmdl");
            int total = re.ResolutionErrors.Count;
            var projection = re.ResolutionErrors.Select(e => Entry(FileOfObjectPath(e.SourceObject?.ToString()), 0, ErrorClass.UNKNOWN_OBJECT, MessageProjection.Project(scrub.Value, e.Error, null)));
            var (entries, truncated) = CapEntries(projection, total);
            foreach (var entry in entries) errors.Add(entry);
            if (total == 0) errors.Add(Entry(null, 0, ErrorClass.UNKNOWN_OBJECT, MessageProjection.Project(scrub.Value, re.Message, null)));
            resolutionTotal = total;
            resolutionTruncated = truncated;
        }
        catch (TmdlSerializationException se)
        {
            ctx.Log(se, "tmdl");
            var cls = Errors.ClassifyMessage(se.Message);
            if (cls == ErrorClass.OTHER) cls = ErrorClass.SYNTAX;
            errors.Add(Entry(se.HasDocumentSourceInfo ? se.Document : null, se.HasDocumentSourceInfo ? se.Line : 0, cls,
                MessageProjection.Project(scrub.Value, se.Message, null)));
        }
        catch (Exception ex) when (ex is not TimeoutException)
        {
            ctx.Log(ex, "tmdl");
            errors.Add(Entry(null, 0, Errors.Classify(ex), MessageProjection.Project(scrub.Value, ex.Message, null)));
        }

        BeforeInventoryForTests?.Invoke();
        var (missing, orphans) = Inventory(folder, budget);
        var missingArr = new JsonArray();
        foreach (var m in missing) missingArr.Add(m);
        var orphanArr = new JsonArray();
        foreach (var o in orphans) orphanArr.Add(o);
        if (errors.Count == 0 && missing.Count == 0 && req.Str("synthetic_marker") is string marker)
        {
            if (db!.Model.Annotations.Find("PBZ_SYNTHETIC")?.Value != marker)
                throw new BadRequestException("SYNTH_MARKER_MISMATCH: candidate marker differs");
            SyntheticProvenance.Save(ctx, marker, SyntheticProvenance.Definition(db.Model));
        }
        var resp = new JsonObject
        {
            ["valid"] = errors.Count == 0 && missing.Count == 0,
            ["errors"] = errors,
            ["missing_refs"] = missingArr,
            ["orphan_files"] = orphanArr,
        };
        if (resolutionTotal is int rt)
        {
            resp["resolution_errors_total"] = rt;
            resp["resolution_errors_truncated"] = resolutionTruncated;
        }
        return Ctx.Ok("tmdl-validate", resp);
    }

    /// <summary>Caps a lazily projected entry stream at the first 50 entries, enumerating at most
    /// 50 from the source; Truncated reports whether the reported total exceeds the cap.</summary>
    internal static (List<JsonObject> Entries, bool Truncated) CapEntries(IEnumerable<JsonObject> entries, int total)
    {
        var list = new List<JsonObject>();
        foreach (var e in entries)
        {
            list.Add(e);
            if (list.Count >= 50) break;
        }
        return (list, total > 50);
    }

    static JsonObject Entry(string? document, int line, ErrorClass cls, string message)
    {
        var o = new JsonObject();
        o["file"] = DocToFile(document);
        if (line > 0) o["line"] = line;
        o["class"] = cls.ToString();
        o["message"] = message;
        return o;
    }

    /// <summary>"./tables/Person" -> "tables/Person.tmdl".</summary>
    static string DocToFile(string? doc)
    {
        if (string.IsNullOrWhiteSpace(doc)) return "";
        string d = doc.Replace('\\', '/').Trim();
        while (d.StartsWith("./", StringComparison.Ordinal)) d = d.Substring(2);
        d = d.TrimStart('/');
        if (!d.EndsWith(".tmdl", StringComparison.OrdinalIgnoreCase)) d += ".tmdl";
        return Dax.Cap(d, 260);
    }

    /// <summary>"{ Relationship: 'x' }" -> relationships.tmdl; "{ Table: 'T', ... }" -> tables/T.tmdl.</summary>
    static string FileOfObjectPath(string? path)
    {
        if (string.IsNullOrEmpty(path)) return "";
        var m = Regex.Match(path, @"Table:\s*'((?:[^']|'')*)'");
        if (m.Success) return "tables/" + EncodeName(m.Groups[1].Value.Replace("''", "'")) + ".tmdl";
        if (path.Contains("Relationship", StringComparison.Ordinal)) return "relationships.tmdl";
        m = Regex.Match(path, @"Role:\s*'((?:[^']|'')*)'");
        if (m.Success) return "roles/" + EncodeName(m.Groups[1].Value.Replace("''", "'")) + ".tmdl";
        m = Regex.Match(path, @"Perspective:\s*'((?:[^']|'')*)'");
        if (m.Success) return "perspectives/" + EncodeName(m.Groups[1].Value.Replace("''", "'")) + ".tmdl";
        if (path.Contains("Expression", StringComparison.Ordinal)) return "expressions.tmdl";
        if (path.Contains("DataSource", StringComparison.Ordinal)) return "dataSources.tmdl";
        return "model.tmdl";
    }

    /// <summary>Object names declared in the TMDL (role members excluded: they are data).</summary>
    static IEnumerable<string> CollectNames(string folder) => CollectNames(folder, null);

    static IEnumerable<string> CollectNames(string folder, Budget? budget)
    {
        CollectNamesForTests?.Invoke();
        if (CollectNamesFaultForTests?.Invoke() is Exception fault) throw fault;
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in TmdlFiles(folder, budget))
        {
            budget?.ThrowIfExpired();
            int lines = 0;
            foreach (var line in File.ReadLines(f))
            {
                if (++lines % 1024 == 0) budget?.ThrowIfExpired();
                var m = DeclRx.Match(line);
                if (m.Success) names.Add(Unquote(m.Groups["name"].Value));
            }
        }
        return names;
    }

    static string Unquote(string n)
    {
        n = n.Trim();
        if (n.Length >= 2 && n[0] == '\'' && n[^1] == '\'') return n.Substring(1, n.Length - 2).Replace("''", "'");
        return n;
    }

    static (List<string> Missing, List<string> Orphans) Inventory(string folder) => Inventory(folder, null);

    static (List<string> Missing, List<string> Orphans) Inventory(string folder, Budget? budget)
    {
        budget?.ThrowIfExpired();
        var refs = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        foreach (var k in RefDirs.Keys) refs[k] = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var indexes = new Dictionary<string, TmdlDirIndex>(StringComparer.Ordinal);
        TmdlDirIndex IndexFor(string dir)
        {
            if (!indexes.TryGetValue(dir, out var index))
            {
                budget?.ThrowIfExpired();
                index = TmdlDirIndex.Build(Path.Combine(folder, dir),
                    p => budget == null
                        ? Directory.EnumerateFiles(p, "*.tmdl")
                        : EnumerateWithBudget(q => Directory.EnumerateFiles(q, "*.tmdl"), p, budget),
                    LinkGuard.Refuse, Directory.Exists);
                indexes.Add(dir, index);
            }
            return index;
        }
        var missing = new List<string>();
        foreach (var top in new[] { "model.tmdl", "database.tmdl" })
        {
            string p = Path.Combine(folder, top);
            LinkGuard.Refuse(p);
            if (!File.Exists(p)) continue;
            bool inMultiline = false;
            foreach (var line in File.ReadLines(p))
            {
                budget?.ThrowIfExpired();
                if (!inMultiline)
                {
                    var m = RefRx.Match(line);
                    if (m.Success)
                    {
                        string kind = m.Groups["kind"].Value;
                        string name = Unquote(m.Groups["name"].Value);
                        if (kind == "model")
                        {
                            if (!File.Exists(Path.Combine(folder, "model.tmdl"))) missing.Add("model.tmdl");
                        }
                        else if (RefDirs.TryGetValue(kind, out var dir))
                        {
                            refs[kind].Add(name);
                            if (IndexFor(dir).Find(name) == null) missing.Add(dir + "/" + EncodeName(name) + ".tmdl");
                        }
                    }
                }
                inMultiline = MultilineStateAfter(line, inMultiline);
            }
        }
        var orphans = new List<string>();
        foreach (var (kind, dir) in RefDirs)
        {
            foreach (var f in IndexFor(dir).Entries.OrderBy(x => x, StringComparer.Ordinal))
            {
                budget?.ThrowIfExpired();
                string objName = DecodeName(Path.GetFileNameWithoutExtension(f));
                if (!refs[kind].Contains(objName)) orphans.Add(dir + "/" + Path.GetFileName(f));
            }
        }
        return (missing.Distinct().ToList(), orphans);
    }

    /// <summary>Advances the multiline-string state over one line of a scanned file.
    /// A triple double quote opens or closes a TMDL multiline string only outside
    /// single-quoted names, normal double-quoted strings, and // comments, so
    /// delimiter-shaped text in those contexts never changes the state. A quoted
    /// span left open at end of line ends there.</summary>
    static bool MultilineStateAfter(string line, bool inMultiline)
    {
        int i = 0;
        while (i < line.Length)
        {
            if (inMultiline)
            {
                int close = line.IndexOf("\"\"\"", i, StringComparison.Ordinal);
                if (close < 0) return true;
                i = close + 3;
                inMultiline = false;
                continue;
            }
            char c = line[i];
            if (c == '\'')
            {
                int end = SkipQuoted(line, i, '\'');
                i = end < 0 ? line.Length : end;
                continue;
            }
            if (c == '"')
            {
                if (i + 2 < line.Length && line[i + 1] == '"' && line[i + 2] == '"')
                {
                    inMultiline = true;
                    i += 3;
                    continue;
                }
                int end = SkipQuoted(line, i, '"');
                i = end < 0 ? line.Length : end;
                continue;
            }
            if (c == '/' && i + 1 < line.Length && line[i + 1] == '/') return inMultiline;
            i++;
        }
        return inMultiline;
    }

    static int SkipQuoted(string s, int start, char quote)
    {
        int j = start + 1;
        while (j < s.Length)
        {
            if (s[j] == quote)
            {
                if (j + 1 < s.Length && s[j + 1] == quote) { j += 2; continue; }
                return j + 1;
            }
            j++;
        }
        return -1;
    }

    /// <summary>Wraps a directory enumeration with a budget check before each
    /// entry is yielded, so indexing a large directory stays interruptible while
    /// TmdlDirIndex.Build consumes the enumerator (E05-4).</summary>
    internal static IEnumerable<string> EnumerateWithBudget(
        Func<string, IEnumerable<string>> source, string dir, Budget budget)
    {
        foreach (var f in source(dir))
        {
            budget.ThrowIfExpired();
            yield return f;
        }
    }

    static IEnumerable<string> TmdlFiles(string folder) => TmdlFiles(folder, null);

    static IEnumerable<string> TmdlFiles(string folder, Budget? budget)
    {
        LinkGuard.Refuse(folder);
        foreach (var entry in Directory.EnumerateFileSystemEntries(folder))
        {
            budget?.ThrowIfExpired();
            LinkGuard.Refuse(entry);
            if (File.GetAttributes(entry).HasFlag(FileAttributes.Directory))
            {
                foreach (var child in TmdlFiles(entry, budget)) yield return child;
            }
            else if (entry.EndsWith(".tmdl", StringComparison.OrdinalIgnoreCase))
            {
                yield return entry;
            }
        }
    }

    /// <summary>TMDL file naming: characters invalid in file names (and '%') become %XX.</summary>
    public static string EncodeName(string name) => TmdlNameCodec.EncodeName(name);

    public static string DecodeName(string fileName) => TmdlNameCodec.DecodeName(fileName);
}
