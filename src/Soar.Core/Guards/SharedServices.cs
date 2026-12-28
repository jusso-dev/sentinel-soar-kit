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
    /// <summary>No address here is blocked, whatever the path: Defender may leave out the query, and then every sign-in matches.</summary>
    private static readonly string[] SignIn =
    [
        "login.microsoftonline.com", "login.microsoft.com", "login.windows.net", "login.live.com", "sts.windows.net",
        "device.login.microsoftonline.com", "aadcdn.msauth.net", "aadcdn.msftauth.net", "logincdn.msftauth.net",
    ];

    /// <summary>Not blocked as a whole. A page on one can be.</summary>
    private static readonly string[] Hosts =
    [
        .. SignIn,
        "www.microsoft.com", "office.com", "www.office.com", "outlook.office.com", "outlook.office365.com", "outlook.live.com", "teams.microsoft.com",
        "sharepoint.com", "onedrive.live.com", "forms.office.com", "graph.microsoft.com", "management.azure.com", "portal.azure.com",
        "security.microsoft.com", "admin.microsoft.com", "entra.microsoft.com", "intune.microsoft.com", "windowsupdate.com", "update.microsoft.com",
        "blob.core.windows.net", "azurewebsites.net", "github.com", "google.com", "www.google.com",
    ];

    /// <summary>Whether blocking this whole domain would block one of them. That includes the domains above them.</summary>
    public static bool Covers(string domain)
    {
        var d = Normal(domain);
        return d.Length > 0 && Hosts.Any(h => h.Equals(d, StringComparison.OrdinalIgnoreCase) || h.EndsWith("." + d, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The same for a URL: one without a path is the whole host.</summary>
    public static bool Covers(Uri url) =>
        SignIn.Contains(Normal(url.Host), StringComparer.OrdinalIgnoreCase)
        || (url.AbsolutePath.Trim('/').Length == 0 && Covers(url.Host));

    private static string Normal(string host) => host.Trim().Trim('.');
}
