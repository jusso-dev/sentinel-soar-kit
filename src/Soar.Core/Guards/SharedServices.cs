namespace Soar.Core.Guards;

/// <summary>
/// Microsoft addresses that everybody in the organisation needs. A block applies to every device for weeks, a file or URL is
/// blocked without asking anyone, and phishing uses real Microsoft links, so they do turn up in threat intelligence.
///
/// Only what would take out the service is refused. One page on a shared host, or one tenant's own name such as
/// <c>evil.sharepoint.com</c>, is a normal thing to block.
/// </summary>
internal static class SharedServices
{
    /// <summary>
    /// No address on these, or on a name below them, is blocked. What tells one address from another is in the query, and if
    /// Defender leaves that out, one malicious app's sign-in link is everybody's, and one Safe Links click is every click.
    /// </summary>
    private static readonly string[] AnyAddress =
    [
        "login.microsoftonline.com", "login.microsoft.com", "login.windows.net", "login.live.com", "sts.windows.net", "microsoftazuread-sso.com",
        "msauth.net", "msftauth.net", "accounts.google.com", "safelinks.protection.outlook.com",
    ];

    /// <summary>
    /// Every name below these is the company's own, so none is blocked as a whole. A page on one can be: a form, a shared file, a
    /// repository. Nobody but Microsoft can have a name under cloud.microsoft
    /// (https://learn.microsoft.com/microsoft-365/networking/cloud-microsoft-domain).
    /// </summary>
    private static readonly string[] Owned =
    [
        "microsoft.com", "cloud.microsoft", "microsoftonline.com", "office.com", "office365.com", "office.net", "microsoft365.com", "outlook.com",
        "live.com", "windowsupdate.com", "github.com", "githubusercontent.com", "google.com",
    ];

    /// <summary>Not blocked themselves. Below them, each customer has a name of its own, and those can be blocked.</summary>
    private static readonly string[] Exact =
    [
        "sharepoint.com", "blob.core.windows.net", "azurewebsites.net", "portal.azure.com", "management.azure.com", "aka.ms",
        "storage.googleapis.com", "fonts.googleapis.com", "ajax.googleapis.com",
    ];

    /// <summary>Whether blocking this whole domain would block one of them. That includes the domains above them.</summary>
    public static bool Covers(string domain)
    {
        var d = Normal(domain);
        return d.Length > 0
            && (IsOrIsBelow(d, AnyAddress) || IsOrIsBelow(d, Owned)
                || AnyAddress.Concat(Owned).Concat(Exact).Any(h => h.Equals(d, StringComparison.OrdinalIgnoreCase) || h.EndsWith("." + d, StringComparison.OrdinalIgnoreCase)));
    }

    /// <summary>The same for a URL: one without a path is the whole host.</summary>
    public static bool Covers(Uri url) =>
        IsOrIsBelow(Normal(url.IdnHost), AnyAddress) || (url.AbsolutePath.Trim('/').Length == 0 && Covers(url.IdnHost));

    private static bool IsOrIsBelow(string host, string[] names) =>
        names.Any(n => host.Equals(n, StringComparison.OrdinalIgnoreCase) || host.EndsWith("." + n, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// The hash of a file with nothing in it. It gets into threat feeds because malware leaves empty files behind, and a block
    /// would go for every empty file on every device.
    /// </summary>
    public static bool IsEmptyFile(string hash) => EmptyFile.Contains(hash, StringComparer.OrdinalIgnoreCase);

    private static readonly string[] EmptyFile =
    [
        "d41d8cd98f00b204e9800998ecf8427e", "da39a3ee5e6b4b0d3255bfef95601890afd80709", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ];

    private static string Normal(string host) => host.Trim().Trim('.');
}
