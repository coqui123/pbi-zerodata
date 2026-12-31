using System.Text.Json.Nodes;

namespace PbzEngine;

/// <summary>smoke: runs one caller-built query per visual; reports OK (rows), EMPTY, UNSUPPORTED (no query) or ERROR class.</summary>
public static class Smoke
{
    /// <summary>
    /// E15-4: validate the whole batch (each element an object with a safe id
    /// and a string-or-absent dax) before any connection is opened, so a
    /// malformed later element cannot discard earlier results. Order and
    /// empty-dax entries are preserved for the execution pass.
    /// </summary>
    internal static List<(string Id, string? Dax)> ValidateBatch(JsonArray visuals)
    {
        var batch = new List<(string Id, string? Dax)>();
        foreach (var n in visuals)
        {
            if (n is not JsonObject v) throw new BadRequestException("visuals must be objects");
            batch.Add((J.Id(v), J.Str(v, "dax")));
        }
        return batch;
    }

    internal static bool IsExecutable(string? dax) => !string.IsNullOrWhiteSpace(dax);

    internal static bool NeedsConnection(IReadOnlyList<(string Id, string? Dax)> batch)
        => batch.Any(x => IsExecutable(x.Dax));

    public static JsonObject Run(Req req, Ctx ctx)
    {
        int port = req.Port();
        var visuals = req.Arr("visuals") ?? throw new BadRequestException("visuals is required");
        var batch = ValidateBatch(visuals);
        Conn? conn = null;
        var outArr = new JsonArray();
        try
        {
            foreach (var (id, dax) in batch)
            {
                var o = new JsonObject { ["id"] = id };
                if (!IsExecutable(dax))
                {
                    o["status"] = "UNSUPPORTED";
                    outArr.Add(o);
                    continue;
                }
                try
                {
                    Dax.GuardQuery(dax!, "dax");
                }
                catch (Exception ex)
                {
                    var cls = Errors.Classify(ex, new[] { dax! });
                    o["status"] = "ERROR";
                    o["class"] = cls.ToString();
                    var logId = ctx.Log(ex, id);
                    if (logId != null) o["log_id"] = logId;
                    if (cls == ErrorClass.TIMEOUT) { try { conn?.Reset(); } catch { } }
                    outArr.Add(o);
                    continue;
                }
                conn ??= Conn.Open(ctx, port);
                try
                {
                    var rows = conn.Rows(dax!, 1);
                    o["status"] = rows.Count > 0 ? "OK" : "EMPTY";
                }
                catch (Exception ex)
                {
                    var cls = Errors.Classify(ex, new[] { dax! });
                    o["status"] = "ERROR";
                    o["class"] = cls.ToString();
                    var logId = ctx.Log(ex, id);
                    if (logId != null) o["log_id"] = logId;
                    if (cls == ErrorClass.TIMEOUT) { try { conn.Reset(); } catch { } }
                }
                outArr.Add(o);
            }
            return Ctx.Ok("smoke", new JsonObject { ["visuals"] = outArr });
        }
        finally
        {
            conn?.Dispose();
        }
    }
}
