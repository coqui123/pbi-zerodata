namespace PbzEngine;

internal sealed class CompileCache
{
    readonly HashSet<string> _successes = new(StringComparer.Ordinal);

    public void Bind(string query, Action bind)
    {
        if (_successes.Contains(query)) return;
        bind();
        _successes.Add(query);
    }

    public void Clear() => _successes.Clear();
}
