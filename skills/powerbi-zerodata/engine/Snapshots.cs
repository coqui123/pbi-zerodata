using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace PbzEngine;

/// <summary>
/// snapshot-save / snapshot-compare. A snapshot stores, per query, keyed row-tuple HMACs (or a multiset of row
/// HMACs when there are no keys) plus the latest partition RefreshedTime. Only HMACs and column names are stored;
/// only SAME/DIFF/NEW/MISSING/STALE_DATA, column names and mismatch classes are printed.
/// </summary>
public static class Snapshots
{
    static readonly Regex NameRx = new(@"^[A-Za-z0-9._\-]{1,64}$", RegexOptions.Compiled);
    static readonly Regex ProjectIdRx = new(@"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z", RegexOptions.Compiled);

    static string FilePath(string pd, string name, string projectId) => Path.Combine(pd, "snapshots", "projects", projectId, "results", name + ".json");

    static string Name(Req req)
    {
        string name = J.ReqStr(req.Obj, "name");
        if (!NameRx.IsMatch(name)) throw new BadRequestException("snapshot name must match [A-Za-z0-9._-]{1,64}");
        return name;
    }

    static string ProjectId(Req req)
    {
        string? id = req.Str("project_id");
        if (id == null) throw new BadRequestException("project_id is required");
        if (!ProjectIdRx.IsMatch(id)) throw new BadRequestException("project_id must be a canonical UUID");
        return id;
    }

    static List<(string Id, string Dax, List<string> Keys)> Queries(Req req, bool allowEmpty = false)
    {
        var arr = req.Arr("queries") ?? throw new BadRequestException("queries is required");
        if (arr.Count == 0 && !allowEmpty) throw new BadRequestException("queries must not be empty");
        var list = new List<(string, string, List<string>)>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var n in arr)
        {
            if (n is not JsonObject q) throw new BadRequestException("queries must be objects");
            string id = J.Id(q);
            if (!seen.Add(id)) throw new BadRequestException("duplicate query id");
            string dax = J.ReqStr(q, "dax");
            Dax.GuardQuery(dax, "dax");
            list.Add((id, dax, J.StrList(q, "keys") ?? new List<string>()));
        }
        return list;
    }

    static SnapshotCore.Result RunQuery(Conn conn, Vault vault, string dax, List<string> keys)
    {
        var (cols, rows) = conn.Table(dax);
        return SnapshotCore.Build(cols, rows, keys, vault);
    }

    public static JsonObject Save(Req req, Ctx ctx)
    {
        int port = req.Port();
        string name = Name(req);
        string projectId = ProjectId(req);
        var queries = Queries(req);
        string pd = ctx.RequirePrivateDir();
        var vault = Vault.Open(pd);
        using var conn = Conn.Open(ctx, port);
        string stampBefore = conn.LatestRefresh();
        var stored = new JsonObject();
        var outArr = new JsonArray();
        foreach (var (id, dax, keys) in queries)
        {
            var o = new JsonObject { ["id"] = id };
            try
            {
                stored[id] = SnapshotCore.ToJson(RunQuery(conn, vault, dax, keys));
                o["result"] = "SAVED";
            }
            catch (Exception ex)
            {
                var cls = Errors.Classify(ex, new[] { dax });
                o["result"] = "ERROR";
                o["class"] = cls.ToString();
                var logId = ctx.Log(ex, id);
                if (logId != null) o["log_id"] = logId;
                if (cls == ErrorClass.TIMEOUT) { try { conn.Reset(); } catch { } }
            }
            outArr.Add(o);
        }
        if (stored.Count == 0)
        {
            // No query succeeded (stored is populated only in the SAVED
            // branch above): leave any existing baseline result untouched
            // and create nothing on a first-ever all-failed save.
            return Ctx.Ok("snapshot-save", new JsonObject { ["name"] = name, ["project_id"] = projectId, ["snapshot_layout"] = "project-v1", ["queries"] = outArr });
        }
        string stampAfter = conn.LatestRefresh();
        if (!SnapshotCore.ShouldPublish(stored.Count, SnapshotCore.RefreshMoved(stampBefore, stampAfter)))
        {
            // The model refreshed during the batch: publish nothing, and report the queries that
            // would have been saved as failed, in the existing per-query failure shape.
            var movedError = new InvalidOperationException("snapshot refresh stamp changed during save");
            foreach (var node in outArr)
            {
                var entry = (JsonObject)node!;
                if (entry["result"]?.GetValue<string>() != "SAVED") continue;
                entry["result"] = "ERROR";
                entry["class"] = ErrorClass.OTHER.ToString();
                var logId = ctx.Log(movedError, entry["id"]!.GetValue<string>());
                if (logId != null) entry["log_id"] = logId;
            }
            return Ctx.Ok("snapshot-save", new JsonObject { ["name"] = name, ["project_id"] = projectId, ["snapshot_layout"] = "project-v1", ["queries"] = outArr });
        }
        var doc = new JsonObject
        {
            ["version"] = 1,
            ["name"] = name,
            ["project_id"] = projectId,
            ["refreshed"] = stampAfter,
            ["queries"] = stored,
        };
        string projectsDir = Path.Combine(pd, "snapshots", "projects");
        string projectDir = Path.Combine(projectsDir, projectId);
        string dir = Path.Combine(projectDir, "results");
        LinkGuard.Refuse(Path.Combine(pd, "snapshots"));
        LinkGuard.Refuse(projectsDir);
        LinkGuard.Refuse(projectDir);
        LinkGuard.Refuse(dir);
        Directory.CreateDirectory(dir);
        Vault.WriteAtomic(FilePath(pd, name, projectId), doc.ToJsonString());
        return Ctx.Ok("snapshot-save", new JsonObject { ["name"] = name, ["project_id"] = projectId, ["snapshot_layout"] = "project-v1", ["queries"] = outArr });
    }

    public static JsonObject Compare(Req req, Ctx ctx)
    {
        int port = req.Port();
        string name = Name(req);
        string projectId = ProjectId(req);
        var queries = Queries(req, allowEmpty: true);
        string pd = ctx.RequirePrivateDir();
        var vault = Vault.Open(pd);
        using var conn = Conn.Open(ctx, port);
        JsonObject? saved = null;
        string projectsDir = Path.Combine(pd, "snapshots", "projects");
        string projectDir = Path.Combine(projectsDir, projectId);
        string resultsDir = Path.Combine(projectDir, "results");
        string path = FilePath(pd, name, projectId);
        LinkGuard.Refuse(Path.Combine(pd, "snapshots"));
        LinkGuard.Refuse(projectsDir);
        LinkGuard.Refuse(projectDir);
        LinkGuard.Refuse(resultsDir);
        LinkGuard.Refuse(path);
        if (File.Exists(path))
        {
            try { saved = JsonNode.Parse(File.ReadAllText(path, Encoding.UTF8)) as JsonObject; }
            catch (JsonException) { throw new BadRequestException("snapshot baseline is malformed"); }
            if (saved == null) throw new BadRequestException("snapshot baseline is malformed");
            string? stamp = saved["project_id"] is JsonValue jv && jv.TryGetValue<string>(out var s) ? s : null;
            if (!string.Equals(stamp, projectId, StringComparison.Ordinal))
                throw new BadRequestException("snapshot baseline project_id does not match the request");
        }
        Dictionary<string, SnapshotCore.Result>? storedQueries = null;
        bool stale = false;
        string? stampBefore = null;
        if (saved != null)
        {
            SnapshotCore.ValidateDocument(saved);
            storedQueries = SnapshotCore.LoadQueries(saved);
            stampBefore = conn.LatestRefresh();
            stale = !string.Equals(saved["refreshed"]!.GetValue<string>(), stampBefore, StringComparison.Ordinal);
        }
        var outArr = new JsonArray();
        var requested = new HashSet<string>(StringComparer.Ordinal);
        var pending = new List<(JsonObject Obj, string Outcome, List<string> Columns, long Groups)>();
        foreach (var (id, dax, keys) in queries)
        {
            requested.Add(id);
            var o = new JsonObject { ["id"] = id };
            if (storedQueries == null || !storedQueries.TryGetValue(id, out var before))
            {
                o["result"] = "NEW";
                outArr.Add(o);
                continue;
            }
            try
            {
                var now = RunQuery(conn, vault, dax, keys);
                var (same, columns, groups) = SnapshotCore.Diff(before, now);
                pending.Add((o, same ? "SAME" : "DIFF", columns, groups));
            }
            catch (Exception ex)
            {
                var cls = Errors.Classify(ex, new[] { dax });
                o.Clear();
                o["id"] = id;
                o["result"] = "ERROR";
                o["class"] = cls.ToString();
                var logId = ctx.Log(ex, id);
                if (logId != null) o["log_id"] = logId;
                if (cls == ErrorClass.TIMEOUT) { try { conn.Reset(); } catch { } }
            }
            outArr.Add(o);
        }
        bool moved = saved != null && SnapshotCore.RefreshMoved(stampBefore, conn.LatestRefresh());
        foreach (var (o, outcome, columns, groups) in pending)
        {
            string final = outcome == "DIFF" && stale ? "STALE_DATA" : outcome;
            final = SnapshotCore.GuardedResult(final, moved);
            if (final == "SAME") o["result"] = "SAME";
            else if (final == "STALE_DATA") o["result"] = "STALE_DATA";
            else
            {
                o["result"] = "DIFF";
                o["columns"] = new JsonArray(columns.Select(c => (JsonNode)c).ToArray());
                o["mismatch"] = Buckets.Mismatch(groups);
            }
        }
        if (storedQueries != null)
            foreach (var kv in storedQueries.OrderBy(k => k.Key, StringComparer.Ordinal))
                if (!requested.Contains(kv.Key) && J.IsSafeId(kv.Key))
                    outArr.Add(new JsonObject { ["id"] = kv.Key, ["result"] = "MISSING" });
        return Ctx.Ok("snapshot-compare", new JsonObject { ["name"] = name, ["project_id"] = projectId, ["snapshot_layout"] = "project-v1", ["queries"] = outArr });
    }
}
