namespace PbzEngine;

internal sealed class ReadinessCursor<T>
{
    int _generation;
    int _offset;

    public int GetOffset(int generation) => generation == _generation ? _offset : 0;

    public bool Poll(int generation, IReadOnlyList<T> tail, Func<T, bool> ready)
    {
        _offset = GetOffset(generation);
        _generation = generation;
        for (int i = 0; i < tail.Count; i++)
        {
            bool match = ready(tail[i]);
            _offset++;
            if (match) return true;
        }
        return false;
    }
}
