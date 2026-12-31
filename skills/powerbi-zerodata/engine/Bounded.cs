namespace PbzEngine;

/// <summary>Cleanup that can never hang the response (a stuck session must not block the JSON on stdout).</summary>
public static class Bounded
{
    /// <summary>Runs non-null cleanup stages in order, with an independent time bound for each stage.</summary>
    public static void Cleanup(params Action?[] stages)
    {
        foreach (var stage in stages)
        {
            if (stage != null)
                Run(stage);
        }
    }

    public static void Run(Action action, int milliseconds = 3000)
    {
        try
        {
            var t = Task.Run(() => { try { action(); } catch { } });
            t.Wait(milliseconds);
        }
        catch
        {
        }
    }
}
