namespace PbzEngine;

/// <summary>Cleanup that can never hang the response (a stuck session must not block the JSON on stdout).</summary>
public static class Bounded
{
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
