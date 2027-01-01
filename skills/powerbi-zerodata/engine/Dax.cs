using System.Text;
using System.Text.RegularExpressions;

namespace PbzEngine;

/// <summary>DAX quoting, column-reference parsing and the expression guard.</summary>
public static class Dax
{
    public static string QTable(string table) => "'" + table.Replace("'", "''") + "'";

    public static string QCol(string table, string column) => QTable(table) + "[" + column.Replace("]", "]]") + "]";

    public static string QStr(string s) => "\"" + s.Replace("\"", "\"\"") + "\"";

    static readonly Regex ColRefRx = new(
        @"^\s*(?:'(?<qt>(?:[^']|'')+)'|(?<t>[^\[\]']*?))\s*\[(?<c>(?:[^\]]|\]\])+)\]\s*$",
        RegexOptions.Compiled);

    /// <summary>Parses "'Table'[Column]" or "Table[Column]". Returns null when the text is not a column reference.</summary>
    public static (string Table, string Column)? ParseColRef(string text)
    {
        var m = ColRefRx.Match(text);
        if (!m.Success) return null;
        bool quoted = m.Groups["qt"].Success;
        string table = quoted ? m.Groups["qt"].Value.Replace("''", "'") : m.Groups["t"].Value.Trim();
        string column = m.Groups["c"].Value.Replace("]]", "]");
        if (table.Length == 0 || column.Length == 0) return null;
        // E12-2: an unquoted table carrying expression characters is expression
        // text, not a column reference ("1 + Sales[Amount]"). The quoted form
        // stays fully permissive. Bounded denylist, not a DAX grammar.
        if (!quoted && table.Any(ch => char.IsControl(ch) || "+-*/=<>(){},;&|!%^~\"`".Contains(ch)))
            return null;
        return (table, column);
    }

    /// <summary>
    /// Expressions are spliced into engine-built queries, so they may not contain the query-level keywords
    /// EVALUATE or DEFINE outside strings, quoted names and comments (that would let a caller run arbitrary
    /// statements inside a bind-only check).
    /// </summary>
    public static void Guard(string expr, string field)
    {
        string? error = null;
        foreach (var word in Scan(expr, field + " contains an unclosed delimiter"))
        {
            if (error != null) continue;
            if (IsQueryKeyword(word))
                error = " contains a query keyword";
            else if (IsForbiddenFunction(word))
                error = " uses a function that is not allowed";
        }
        if (error != null) throw new BadRequestException(field + error);
    }

    /// <summary>
    /// Caller-written queries (snapshot, smoke) must be DAX: the first token is DEFINE or EVALUATE, so the text can
    /// never be TMSL, MDX or a $SYSTEM DMV statement. INFO.* functions (DMV equivalents, including storage DMVs that
    /// expose counts) and EVALUATEANDLOG are refused everywhere.
    /// </summary>
    public static void GuardQuery(string query, string field)
    {
        int start = 0;
        while (start < query.Length && (char.IsWhiteSpace(query[start]) || query[start] == '\uFEFF')) start++;
        string? first = null;
        bool forbidden = false;
        foreach (var word in Scan(query, field + " contains an unclosed delimiter", start: start))
        {
            first ??= word;
            forbidden |= IsForbiddenFunction(word);
        }
        if (first == null || !IsQueryKeyword(first))
            throw new BadRequestException(field + " must be a DAX query (DEFINE or EVALUATE first)");
        if (query[start] is '{' or '<' or '$')
            throw new BadRequestException(field + " must be a DAX query");
        if (forbidden)
            throw new BadRequestException(field + " uses a function that is not allowed");
    }

    static bool IsQueryKeyword(string word) =>
        word.Equals("EVALUATE", StringComparison.OrdinalIgnoreCase) || word.Equals("DEFINE", StringComparison.OrdinalIgnoreCase);

    static bool IsForbiddenFunction(string word) =>
        word.StartsWith("INFO.", StringComparison.OrdinalIgnoreCase) || word.Equals("EVALUATEANDLOG", StringComparison.OrdinalIgnoreCase);

    /// <summary>Bare identifiers/keywords of a DAX text (skips "strings", 'names', [names] and comments).</summary>
    public static IEnumerable<string> BareWords(string s) => Scan(s);

    /// <summary>Bracketed identifiers of a DAX text, unescaped. Skips strings, quoted names and comments.</summary>
    public static IEnumerable<string> BracketedNames(string s) => Scan(s, bracketed: true);

    public static void RequireClosed(string s, string field)
    {
        foreach (var _ in Scan(s, field + " contains an unclosed delimiter", emitWords: false)) { }
    }

    static IEnumerable<string> Scan(string s, string? unclosedMessage = null, int start = 0,
                                    bool bracketed = false, bool emitWords = true)
    {
        int i = start;
        while (i < s.Length)
        {
            char c = s[i];
            if ((c == '/' || c == '-') && i + 1 < s.Length && s[i + 1] == c)
            {
                i = SkipLine(s, i);
                continue;
            }
            if (c is '"' or '\'' or '[')
            {
                int end = SkipDelimited(s, i, c == '[' ? ']' : c);
                if (end < 0)
                {
                    if (unclosedMessage != null) throw new BadRequestException(unclosedMessage);
                    yield break;
                }
                if (bracketed && c == '[')
                    yield return s.Substring(i + 1, end - i - 2).Replace("]]", "]");
                i = end;
                continue;
            }
            if (c == '/' && i + 1 < s.Length && s[i + 1] == '*')
            {
                int end = s.IndexOf("*/", i + 2, StringComparison.Ordinal);
                if (end < 0)
                {
                    if (unclosedMessage != null) throw new BadRequestException(unclosedMessage);
                    yield break;
                }
                i = end + 2;
                continue;
            }
            if (emitWords && !bracketed && (char.IsLetter(c) || c == '_'))
            {
                int j = i + 1;
                while (j < s.Length && (char.IsLetterOrDigit(s[j]) || s[j] == '_' || s[j] == '.')) j++;
                yield return s.Substring(i, j - i);
                i = j;
                continue;
            }
            i++;
        }
    }

    static int SkipDelimited(string s, int start, char close)
    {
        int j = start + 1;
        while (j < s.Length)
        {
            if (s[j] == close)
            {
                if (j + 1 < s.Length && s[j + 1] == close) { j += 2; continue; }
                return j + 1;
            }
            j++;
        }
        return -1;
    }

    static int SkipLine(string s, int start)
    {
        int i = start;
        while (i < s.Length && s[i] != '\n' && s[i] != '\r') i++;
        if (i < s.Length && s[i] == '\r') i++;
        if (i < s.Length && s[i] == '\n') i++;
        return i;
    }

    /// <summary>Wraps a scalar expression with CALCULATE over the 'where' predicates.</summary>
    public static string Calc(string expr, IReadOnlyList<string> where)
        => where.Count == 0 ? expr : "CALCULATE(" + expr + ", " + string.Join(", ", where) + ")";

    /// <summary>Wraps a table expression with CALCULATETABLE over the 'where' predicates.</summary>
    public static string CalcTable(string tableExpr, IReadOnlyList<string> where)
        => where.Count == 0 ? tableExpr : "CALCULATETABLE(" + tableExpr + ", " + string.Join(", ", where) + ")";

    /// <summary>Normalizes a result-set column name ("'T'[C]" -> "T[C]", "[m]" -> "m").</summary>
    public static string ResultName(string raw)
    {
        string s = raw.Trim();
        var cr = ParseColRef(s);
        if (cr != null) return cr.Value.Table + "[" + cr.Value.Column + "]";
        if (s.StartsWith('[') && s.EndsWith(']') && s.Length > 2) return s.Substring(1, s.Length - 2).Replace("]]", "]");
        return s;
    }

    public static string Cap(string s, int max = 128)
    {
        if (max <= 0) return "";
        var sb = new StringBuilder();
        foreach (char ch in s)
        {
            if (char.IsControl(ch)) continue;
            sb.Append(ch);
            if (sb.Length >= max) break;
        }
        return sb.ToString();
    }
}
