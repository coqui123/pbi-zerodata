namespace PbzEngine;

/// <summary>Refuse a symlink or any other reparse point before it is opened.</summary>
static class LinkGuard
{
    public static bool IsLink(string path)
    {
        try
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return false;
        }
    }

    public static void Refuse(string path)
    {
        if (IsLink(path))
            throw new EngineException(ErrorClass.OTHER, "refusing to read through a link");
    }

    /// <summary>True when the path itself or any ancestor directory is a reparse point. A path
    /// that cannot be normalized or inspected counts as a link (fail closed); only a missing
    /// final component keeps the shallow semantics (not a link by itself, ancestors still
    /// inspected, so a missing target beneath a linked ancestor is refused).</summary>
    public static bool IsLinkDeep(string path)
    {
        string full;
        try
        {
            full = Path.GetFullPath(path);
        }
        catch (Exception)
        {
            return true;
        }
        string root = Path.GetPathRoot(full) ?? "";
        string current = full;
        bool final = true;
        while (true)
        {
            try
            {
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    return true;
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
                if (!final) return true;
            }
            catch (Exception)
            {
                return true;
            }
            if (current == root) break;
            string? parent = Path.GetDirectoryName(current);
            if (parent == null) break;
            current = parent;
            final = false;
        }
        return false;
    }

    public static void RefuseDeep(string path)
    {
        if (IsLinkDeep(path))
            throw new EngineException(ErrorClass.OTHER, "refusing to read through a link");
    }
}
