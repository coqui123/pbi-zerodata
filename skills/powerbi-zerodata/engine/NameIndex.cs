namespace PbzEngine;

internal sealed class NameIndex<T> where T : class
{
    readonly List<T> _items;
    readonly Func<T, string?> _select;
    readonly int _count;
    readonly Dictionary<string, T> _exact = new(StringComparer.Ordinal);
    readonly Dictionary<string, T> _ignoreCase = new(StringComparer.OrdinalIgnoreCase);
    readonly bool _hasNull;

    public NameIndex(List<T> items, Func<T, string?> select)
    {
        _items = items;
        _select = select;
        _count = items.Count;
        foreach (var item in items)
        {
            var name = select(item);
            if (name == null) _hasNull = true;
            else
            {
                _exact.TryAdd(name, item);
                _ignoreCase.TryAdd(name, item);
            }
        }
    }

    public static T? FindLinear(List<T> items, Func<T, string?> select, string? name)
        => items.FirstOrDefault(item => string.Equals(select(item), name, StringComparison.Ordinal))
           ?? items.FirstOrDefault(item => string.Equals(select(item), name, StringComparison.OrdinalIgnoreCase));

    public T? Find(string? name)
    {
        if (name == null || _hasNull || _items.Count != _count) return FindLinear(_items, _select, name);
        return _exact.TryGetValue(name, out var exact) ? exact
            : _ignoreCase.TryGetValue(name, out var match) ? match : null;
    }
}
