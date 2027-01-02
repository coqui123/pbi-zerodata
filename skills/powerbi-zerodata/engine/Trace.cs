using System.Globalization;
using System.Reflection;
#if !BOUNDARY_TESTS
using AMO = Microsoft.AnalysisServices;
#endif

namespace PbzEngine;

/// <summary>
/// Closed bands for trace durations and counts. Raw milliseconds and raw counts stay in the process.
/// </summary>
public static class TraceBands
{
    /// <summary>
    /// Duration band for <paramref name="ms"/> milliseconds. NaN, negative infinity, negatives, zero,
    /// and values below 100 map to <c>LT_100MS</c>; [100, 500) maps to <c>100_500MS</c>;
    /// [500, 2000) maps to <c>500MS_2S</c>; [2000, 10000) maps to <c>2_10S</c>; 10000 and above,
    /// including exactly 10000 and positive infinity, maps to <c>GT_10S</c>. The <c>GT_10S</c>
    /// label is historical: its boundary is greater-than-or-equal, not strictly greater.
    /// </summary>
    public static string Duration(double ms)
    {
        if (double.IsNaN(ms) || ms < 100) return "LT_100MS";
        if (ms < 500) return "100_500MS";
        if (ms < 2000) return "500MS_2S";
        if (ms < 10000) return "2_10S";
        return "GT_10S";
    }

    /// <summary>
    /// Storage-engine and DirectQuery event counts. Zero and negatives map to <c>0</c>;
    /// 1-5 map to <c>1_5</c>; 6-20 map to <c>6_20</c>; 21-100 map to <c>21_100</c>;
    /// above 100 maps to <c>GT_100</c>.
    /// </summary>
    public static string Events(int n)
    {
        if (n <= 0) return "0";
        if (n <= 5) return "1_5";
        if (n <= 20) return "6_20";
        if (n <= 100) return "21_100";
        return "GT_100";
    }

    /// <summary>
    /// Query-plan operator counts. Zero and negatives map to <c>0</c>; 1 maps to <c>1</c>;
    /// 2-5 map to <c>2_5</c>; 6-20 map to <c>6_20</c>; above 20 maps to <c>GT_20</c>.
    /// </summary>
    public static string Plan(int n)
    {
        if (n <= 0) return "0";
        if (n == 1) return "1";
        if (n <= 5) return "2_5";
        if (n <= 20) return "6_20";
        return "GT_20";
    }
}

/// <summary>
/// AMO trace opened by reflection. Event class and column names are resolved with
/// <see cref="Enum.TryParse(Type, string, bool, out object?)"/>; unknown names are skipped.
/// <c>Traces</c> is not assumed to exist. Event text never leaves this object.
/// </summary>
public sealed class EngineTrace : IDisposable
{
    public sealed class Hit
    {
        public string Class = "";
        public string Subclass = "";

        /// <summary>
        /// Duration column could not be read. This is not zero milliseconds and must not become a duration band.
        /// A duration that was read, including a negative value clamped to zero, is never this sentinel.
        /// </summary>
        public const long MissingDuration = -1;

        public long Duration = MissingDuration;
        public string ObjectName = "";
        public string Session = "";
        public string Text = "";
        public bool Clipped;
    }

    internal const int MaxHits = 10_000;
    internal const int MaxRetainedChars = 4_000_000;
    const int MaxFieldChars = 4096;

    readonly int _maxHits;
    readonly int _maxRetainedChars;
    int _retainedChars;
    readonly object _gate = new();
    readonly List<Hit> _hits = new();
    object? _server;
    object? _trace;
    EventInfo? _onEvent;
    Delegate? _handler;
    volatile bool _accept;
    bool _disposed;
    int _generation;

    /// <summary>Whether the trace is currently started.</summary>
    public bool Started { get; private set; }
    internal bool CaptureIncomplete { get; private set; }
    internal bool OperationIncomplete { get; private set; }

    public EngineTrace() : this(MaxHits, MaxRetainedChars) { }

    internal EngineTrace(int maxHits, int maxRetainedChars)
    {
        _maxHits = maxHits;
        _maxRetainedChars = maxRetainedChars;
    }

    internal void ResetOperationLatch()
    {
        lock (_gate) OperationIncomplete = false;
    }

#if !BOUNDARY_TESTS
    /// <summary>Starts a trace, or returns null when setup fails. The caller still completes the verb.</summary>
    public static EngineTrace? TryStart(object server, IReadOnlyList<string> eventNames, Ctx ctx)
    {
        var trace = new EngineTrace();
        try
        {
            if (!trace.Attach(server, eventNames))
            {
                trace.Dispose();
                ctx.LogText("trace unavailable");
                return null;
            }
            return trace;
        }
        catch (Exception ex)
        {
            trace.Dispose();
            ctx.LogText("trace unavailable " + Errors.Classify(ex));
            return null;
        }
    }
#endif

    public void Arm()
    {
        lock (_gate)
        {
            if (_disposed) throw new ObjectDisposedException(nameof(EngineTrace));
            _hits.Clear();
            _retainedChars = 0;
            CaptureIncomplete = false;
            _generation++;
            _accept = true;
        }
    }

    /// <summary>
    /// Copies events captured since <see cref="Arm"/>. When <paramref name="ready"/> is set, waits up to
    /// <paramref name="waitMs"/> for it to match, then a short beat for events that arrive with QueryEnd.
    /// The predicate must be stable for each admitted hit during collection.
    /// </summary>
    public List<Hit> Collect(int waitMs, Func<Hit, bool>? ready) =>
        CollectCore(waitMs, ready, requireComplete: false).hits;

    internal (List<Hit> hits, bool incomplete) CollectComplete(int waitMs, Func<Hit, bool>? ready) =>
        CollectCore(waitMs, ready, requireComplete: true);

    (List<Hit> hits, bool incomplete) CollectCore(int waitMs, Func<Hit, bool>? ready, bool requireComplete)
    {
        lock (_gate)
            if (_disposed) throw new ObjectDisposedException(nameof(EngineTrace));
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var cursor = new ReadinessCursor<Hit>();
        while (ready != null && sw.ElapsedMilliseconds < waitMs)
        {
            int generation;
            IReadOnlyList<Hit> tail;
            lock (_gate)
            {
                generation = _generation;
                int offset = cursor.GetOffset(generation);
                tail = offset == _hits.Count ? Array.Empty<Hit>() : _hits.GetRange(offset, _hits.Count - offset);
            }
            bool done = cursor.Poll(generation, tail, ready);
            lock (_gate)
                if (done && generation == _generation) break;
            Thread.Sleep(40);
        }
        if (waitMs > 0) Thread.Sleep(ready == null ? Math.Min(waitMs, 250) : 80);
        lock (_gate)
        {
            if (_disposed) throw new ObjectDisposedException(nameof(EngineTrace));
            _accept = false;
            _generation++;
            bool incomplete = CaptureIncomplete;
            OperationIncomplete |= incomplete;
            var copy = requireComplete && incomplete ? new List<Hit>() : FilterCollected(_hits);
            _hits.Clear();
            _retainedChars = 0;
            return (copy, incomplete);
        }
    }

    internal static List<Hit> FilterCollected(IEnumerable<Hit> hits)
    {
        var copy = new List<Hit>(hits.TryGetNonEnumeratedCount(out int count) ? count : 0);
        foreach (var hit in hits)
        {
            // Refresh treats every negative duration as zero and then emits a band.
            // Plan text on other classes stays in the process; raw milliseconds are not emitted.
            if (hit.Duration == Hit.MissingDuration && hit.Class == "ProgressReportEnd")
                continue;
            copy.Add(hit);
        }
        return copy;
    }

    public void Dispose()
    {
        object? trace, server;
        EventInfo? onEvent;
        Delegate? handler;
        lock (_gate)
        {
            _accept = false;
            _disposed = true;
            _generation++;
            _hits.Clear();
            _retainedChars = 0;
            Started = false;
            trace = _trace;
            server = _server;
            onEvent = _onEvent;
            handler = _handler;
            _trace = null;
            _server = null;
            _onEvent = null;
            _handler = null;
        }
        if (trace != null)
        {
            try { onEvent?.RemoveEventHandler(trace, handler); } catch { }
            try { trace.GetType().GetMethod("Stop", Type.EmptyTypes)?.Invoke(trace, null); } catch { }
            bool dropped = false;
            try
            {
                var drop = trace.GetType().GetMethod("Drop", Type.EmptyTypes);
                if (drop != null)
                {
                    drop.Invoke(trace, null);
                    dropped = true;
                }
            }
            catch { }
            if (!dropped && server != null)
            {
                try
                {
                    var traces = server.GetType().GetProperty("Traces")?.GetValue(server);
                    var remove = traces?.GetType().GetMethods().FirstOrDefault(method =>
                        method.Name == "Remove" && method.GetParameters() is [var parameter] &&
                        parameter.ParameterType.IsInstanceOfType(trace));
                    remove?.Invoke(traces, new[] { trace });
                }
                catch { }
            }
        }
    }

#if !BOUNDARY_TESTS
    bool Attach(object server, IReadOnlyList<string> eventNames)
    {
        lock (_gate)
            if (_disposed) return false;
        _server = server;
        var traces = server.GetType().GetProperty("Traces")?.GetValue(server);
        if (traces == null) return false;
        var add = traces.GetType().GetMethod("Add", new[] { typeof(string) });
        if (add == null) return false;
        var trace = add.Invoke(traces, new object[] { "pbz" + Guid.NewGuid().ToString("N") });
        if (trace == null) return false;
        _trace = trace;

        var log = trace.GetType().GetProperty("LogFileName");
        if (log != null && log.CanWrite && log.PropertyType == typeof(string))
            log.SetValue(trace, "");

        var events = trace.GetType().GetProperty("Events")?.GetValue(trace);
        if (events == null) return false;
        var eventEnum = typeof(AMO.Server).Assembly.GetType("Microsoft.AnalysisServices.TraceEventClass");
        var columnEnum = typeof(AMO.Server).Assembly.GetType("Microsoft.AnalysisServices.TraceColumn");
        if (eventEnum == null) return false;

        int subscribed = 0;
        foreach (var name in eventNames)
        {
            if (!Enum.TryParse(eventEnum, name, false, out object? id) || id == null) continue;
            try
            {
                var te = InvokeAdd(events, id);
                if (te == null) continue;
                if (columnEnum != null)
                {
                    var cols = te.GetType().GetProperty("Columns")?.GetValue(te);
                    if (cols != null)
                    {
                        foreach (var col in new[] { "Duration", "TextData", "ObjectName", "EventSubclass", "IntegerData", "SessionID" })
                        {
                            if (!Enum.TryParse(columnEnum, col, false, out object? cv) || cv == null) continue;
                            try { InvokeAdd(cols, cv); } catch { }
                        }
                    }
                }
                subscribed++;
            }
            catch
            {
                // this event is not usable here; the others still subscribe
            }
        }
        if (subscribed == 0) return false;

        trace.GetType().GetMethod("Update", Type.EmptyTypes)?.Invoke(trace, null);

        var onEvent = trace.GetType().GetEvent("OnEvent");
        var method = typeof(EngineTrace).GetMethod(nameof(Handle), BindingFlags.Instance | BindingFlags.NonPublic);
        if (onEvent?.EventHandlerType == null || method == null) return false;
        _handler = Delegate.CreateDelegate(onEvent.EventHandlerType, this, method);
        onEvent.AddEventHandler(trace, _handler);
        _onEvent = onEvent;

        var start = trace.GetType().GetMethod("Start", Type.EmptyTypes);
        if (start == null) return false;
        start.Invoke(trace, null);
        Started = true;
        return true;
    }
#endif

    static object? InvokeAdd(object collection, object value)
    {
        var method = collection.GetType().GetMethod("Add", new[] { value.GetType() });
        if (method == null)
        {
            method = collection.GetType().GetMethods()
                .FirstOrDefault(m => m.Name == "Add" && m.GetParameters().Length == 1
                    && m.GetParameters()[0].ParameterType.IsInstanceOfType(value));
        }
        return method?.Invoke(collection, new[] { value });
    }

#if !BOUNDARY_TESTS
    void Handle(object sender, AMO.TraceEventArgs args)
    {
        int token = CaptureToken();
        if (token < 0 || args == null) return;
        try
        {
            var hit = ReadHit(args);
            if (hit == null) return;
            Admit(hit, token);
        }
        catch
        {
            // a bad event must not tear the trace down
        }
    }
#endif

    internal int CaptureToken()
    {
        lock (_gate) return _accept ? _generation : -1;
    }

    internal bool Admit(Hit hit, int token)
    {
        lock (_gate)
        {
            if (!_accept || token != _generation) return false;
            long chars = (long)hit.Class.Length + hit.Subclass.Length + hit.ObjectName.Length
                + hit.Session.Length + hit.Text.Length;
            if (_hits.Count >= _maxHits || chars > _maxRetainedChars - _retainedChars)
            {
                CaptureIncomplete = true;
                return false;
            }
            _hits.Add(hit);
            _retainedChars += (int)chars;
            CaptureIncomplete |= hit.Clipped;
            return true;
        }
    }

#if !BOUNDARY_TESTS
    /// <summary>
    /// Each of <c>EventSubclass</c>, <c>Duration</c>, <c>ObjectName</c>, <c>SessionID</c> and
    /// <c>TextData</c> is read in its own guard. One missing column must not discard the rest.
    /// Plan text stays on the hit. It is not written anywhere.
    /// </summary>
    static Hit? ReadHit(AMO.TraceEventArgs args) =>
        ReadHitFields(
            () => args.EventClass.ToString(),
            () => args.EventSubclass.ToString(),
            () => args.Duration,
            () => args.ObjectName,
            () => args.SessionID,
            () => args.TextData);
#endif

    internal static Hit? ReadHitFields(
        Func<string> readClass, Func<string> readSubclass, Func<long> readDuration,
        Func<string?> readObjectName, Func<string?> readSessionId, Func<string?> readTextData)
    {
        string cls;
        try { cls = readClass(); }
        catch { return null; }

        string subclass = "";
        try { subclass = readSubclass(); }
        catch { }

        long duration = Hit.MissingDuration;
        try
        {
            long raw = readDuration();
            duration = raw < 0 ? 0 : raw;
        }
        catch { }

        string objectName = "";
        try { objectName = readObjectName() ?? ""; }
        catch { }

        string session = "";
        try { session = readSessionId() ?? ""; }
        catch { }

        bool clipped = false;
        string text = "";
        int textLimit = cls == "DAXQueryPlan" ? 1_000_000 : 128_000;
        try { text = Clip(readTextData() ?? "", textLimit, ref clipped); }
        catch { }

        return new Hit
        {
            Class = Clip(cls, MaxFieldChars, ref clipped),
            Subclass = Clip(subclass, MaxFieldChars, ref clipped),
            Duration = duration,
            ObjectName = Clip(objectName, MaxFieldChars, ref clipped),
            Session = Clip(session, MaxFieldChars, ref clipped),
            Text = text,
            Clipped = clipped,
        };
    }

    static string Clip(string text, int max, ref bool clipped)
    {
        if (text.Length <= max) return text;
        clipped = true;
        return text.Substring(0, max);
    }
}
