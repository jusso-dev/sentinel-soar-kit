namespace Soar.Core.Guards;

/// <summary>Case-insensitive glob match supporting <c>*</c> (any run) and <c>?</c> (one character).</summary>
public static class Glob
{
    public static bool IsMatch(string input, string pattern)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (string.IsNullOrEmpty(pattern))
        {
            return false;
        }

        int i = 0, p = 0, star = -1, mark = 0;
        while (i < input.Length)
        {
            if (p < pattern.Length && (pattern[p] == '?' || char.ToUpperInvariant(pattern[p]) == char.ToUpperInvariant(input[i])))
            {
                i++;
                p++;
            }
            else if (p < pattern.Length && pattern[p] == '*')
            {
                star = p++;
                mark = i;
            }
            else if (star >= 0)
            {
                p = star + 1;
                i = ++mark;
            }
            else
            {
                return false;
            }
        }

        while (p < pattern.Length && pattern[p] == '*')
        {
            p++;
        }

        return p == pattern.Length;
    }
}
