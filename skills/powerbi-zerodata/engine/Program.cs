using System.Buffers;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace PbzEngine;

/// <summary>
/// pbz-engine entry point. Reads one JSON request on stdin, writes one JSON response on stdout.
/// stdout is a closed vocabulary (see CONTRACT.md); stderr is never used.
/// </summary>
public static class Program
{
    public const string ContractVersion = "1";

    static readonly object EmitLock = new();
    static bool _emitted;
    static bool _emitClaimed;
    static Stream? _stdout;

    public static int Main(string[] args)
    {
        // Nothing may reach stderr or stdout except the single response we build ourselves.
        _stdout = Console.OpenStandardOutput();
        Console.SetError(TextWriter.Null);
        Console.SetOut(TextWriter.Null);

        string verb = args.Length > 0 ? args[0].Trim() : "";
        // the verb is echoed in the envelope, so anything outside the safe charset is replaced
        if (!IsSafeVerb(verb)) verb = "invalid";
        var ctx = new Ctx(verb);
        JsonObject response;
        try
        {
            // E01-1: an unknown verb is refused before Init creates anything,
            // so the rejection carries no log_id and leaves no directories.
            if (!IsKnownVerb(verb)) throw new BadRequestException("unknown verb");
            string input;
            using (var sr = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false)))
                input = sr.ReadToEnd();
            var req = Req.Parse(input);
            ctx.Init(req);
            response = Dispatch(verb, req, ctx);
        }
        catch (Exception ex)
        {
            response = ctx.Fail(ex);
        }
        int rc = Emit(response) ? 0 : 1;
        // abandoned work (a timed-out command still waiting on the engine) must not keep the process alive
        Environment.Exit(rc);
        return rc;
    }

    static readonly System.Text.RegularExpressions.Regex SafeVerbRx = new(
        @"\A[A-Za-z0-9_\-]{0,64}\z", System.Text.RegularExpressions.RegexOptions.Compiled);

    /// <summary>E01-6: the verb charset, anchored with \A/\z so a trailing newline
    /// is not safe (the old ^...$ form matched before a final newline).</summary>
    internal static bool IsSafeVerb(string verb) => SafeVerbRx.IsMatch(verb);

    internal static bool IsKnownVerb(string verb) => verb is
        "ping" or "connect" or "health" or "provenance" or "tmdl-validate" or "refresh"
        or "compiles" or "index" or "check" or "probe" or "snapshot-save" or "snapshot-compare"
        or "smoke" or "deps" or "synth-bind" or "synth-query" or "memory" or "perf";

    static JsonObject Dispatch(string verb, Req req, Ctx ctx) => verb switch
    {
        "ping" => Ctx.Ok("ping", new JsonObject { ["version"] = ContractVersion, ["snapshot_layout"] = "project-v1" }),
        "connect" => ConnectVerb.Run(req, ctx),
        "health" => Health.Run(req, ctx),
        "provenance" => Provenance.Run(req, ctx),
        "tmdl-validate" => TmdlValidate.Run(req, ctx),
        "refresh" => Refresh.Run(req, ctx),
        "compiles" => Compiles.Run(req, ctx),
        "index" => ValueIndex.Run(req, ctx),
        "check" => Checks.Run(req, ctx),
        "probe" => Probe.Run(req, ctx),
        "snapshot-save" => Snapshots.Save(req, ctx),
        "snapshot-compare" => Snapshots.Compare(req, ctx),
        "smoke" => Smoke.Run(req, ctx),
        "deps" => Deps.Run(req, ctx),
        "synth-bind" => SyntheticProvenance.Bind(req, ctx),
        "synth-query" => SynthQuery.Run(req, ctx),
        "memory" => Memory.Run(req, ctx),
        "perf" => Perf.Run(req, ctx),
        _ => throw new BadRequestException("unknown verb"),
    };

    static readonly JsonSerializerOptions OutOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false,
    };

    /// <summary>Writes the response exactly once. Emission is terminal: the first
    /// caller claims it before serializing, and every later call writes nothing
    /// and returns the first attempt's outcome, whether it succeeded or failed.</summary>
    public static bool Emit(JsonObject response)
    {
        lock (EmitLock)
        {
            if (_emitClaimed) return _emitted;
            _emitClaimed = true;
            try
            {
                var buffer = new ArrayBufferWriter<byte>();
                using var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions
                {
                    Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
                    Indented = false,
                    MaxDepth = 64
                });
                response.WriteTo(writer, OutOptions);
                writer.Flush();
                _stdout ??= Console.OpenStandardOutput();
                _stdout.Write(buffer.WrittenSpan);
                _stdout.Flush();
                _emitted = true;
                return true;
            }
            catch
            {
                return false;
            }
        }
    }
}

/// <summary>Per-invocation context: verb, private dir, tier, timeouts, error envelope.</summary>
public sealed class Ctx
{
    public string Verb { get; }
    public string? PrivateDir { get; private set; }
    public int TimeoutSec { get; private set; } = 60;
    public bool Strict { get; private set; }

    public Ctx(string verb) { Verb = verb; }

    public void Init(Req req)
    {
        // E01-1: validate everything before creating anything, in precedence
        // order private_dir, LinkGuard on the subpaths, timeout_s, disclosure.
        // Directories are created last and PrivateDir is set only after
        // creation, so a rejected request creates no directories and its
        // failure envelope carries no log_id (Fail cannot log without it).
        string? pd = req.Str("private_dir");
        string? logs = null, snaps = null, results = null;
        if (pd == null)
        {
            if (Verb != "ping") throw new BadRequestException("private_dir is required");
        }
        else
        {
            if (!Path.IsPathFullyQualified(pd)) throw new BadRequestException("private_dir must be an absolute path");
            pd = Path.GetFullPath(pd);
            logs = Path.Combine(pd, "logs");
            snaps = Path.Combine(pd, "snapshots");
            results = Path.Combine(snaps, "results");
            LinkGuard.Refuse(logs);
            LinkGuard.Refuse(snaps);
            LinkGuard.Refuse(results);
        }
        int? t = req.Int("timeout_s");
        if (t != null)
        {
            if (t < 1 || t > 3600) throw new BadRequestException("timeout_s out of range");
            TimeoutSec = t.Value;
        }
        string disclosure = req.Str("disclosure") ?? "shape";
        Strict = disclosure switch
        {
            "shape" => false,
            "strict" => true,
            _ => throw new BadRequestException("disclosure must be shape or strict"),
        };
        if (pd != null)
        {
            Directory.CreateDirectory(pd);
            Directory.CreateDirectory(logs!);
            Directory.CreateDirectory(snaps!);
            Directory.CreateDirectory(results!);
            PrivateDir = pd;
        }
    }

    public string RequirePrivateDir() => PrivateDir ?? throw new BadRequestException("private_dir is required");

    public static JsonObject Ok(string verb, JsonObject fields)
    {
        // E01-5: a payload field may never overwrite the envelope keys.
        if (fields.ContainsKey("ok") || fields.ContainsKey("verb"))
            throw new InvalidOperationException("payload must not contain ok or verb");
        var o = new JsonObject { ["ok"] = true, ["verb"] = verb };
        foreach (var kv in fields.ToList())
        {
            fields.Remove(kv.Key);
            o[kv.Key] = kv.Value;
        }
        return o;
    }

    /// <summary>Error envelope: class, log id and optional closed synth reason. Raw text goes to the DPAPI log.</summary>
    public JsonObject Fail(Exception ex)
    {
        var cls = Errors.Classify(ex);
        var o = new JsonObject { ["ok"] = false, ["verb"] = Verb, ["class"] = cls.ToString() };
        if (ex is BadRequestException && SyntheticProvenance.Reasons.Contains(ex.Message.Split(':')[0]))
            o["reason"] = ex.Message.Split(':')[0];
        string? id = Log(ex, null);
        if (id != null) o["log_id"] = id;
        return o;
    }

    public string? Log(Exception ex, string? item)
    {
        var sb = new StringBuilder();
        sb.Append("verb=").Append(Verb);
        if (item != null) sb.Append(" item=").Append(item);
        sb.Append('\n').Append(ex.ToString());
        return EngineLog.Write(PrivateDir, sb.ToString());
    }

    public string? LogText(string text) => EngineLog.Write(PrivateDir, "verb=" + Verb + "\n" + text);

    /// <summary>Runs work with a hard deadline. On expiry throws TimeoutException (the abandoned work dies with the process).</summary>
    public T Guard<T>(Func<T> work, int? seconds = null)
    {
        int limit = (seconds ?? TimeoutSec) + 10;
        var task = Task.Run(work);
        try
        {
            if (!task.Wait(TimeSpan.FromSeconds(limit))) throw new TimeoutException("engine operation exceeded its deadline");
        }
        catch (AggregateException ae) when (ae.InnerException != null)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(ae.InnerException).Throw();
        }
        return task.Result;
    }
}
