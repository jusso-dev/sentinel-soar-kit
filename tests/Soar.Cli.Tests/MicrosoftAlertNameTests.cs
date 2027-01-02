using Soar.Core.Model;
using Soar.Core.Playbooks;
using Soar.Core.Workflow;

namespace Soar.Cli.Tests;

/// <summary>
/// Alert names as Microsoft writes them, and the playbook each one is for. A playbook that looks for the wrong words never
/// runs, and nothing says so. Sources, December 2026: learn.microsoft.com/entra/id-protection/concept-identity-protection-risks,
/// learn.microsoft.com/defender-xdr/alert-policies, learn.microsoft.com/defender-cloud-apps/investigate-anomaly-alerts and
/// anomaly-detection-policy, and the Microsoft Security blog for the ransomware ones.
/// </summary>
public class MicrosoftAlertNameTests
{
    [Theory]
    [InlineData("token-theft", "Anomalous Token")]
    [InlineData("token-theft", "Attacker in the Middle")]
    [InlineData("token-theft", "Token issuer anomaly")]
    [InlineData("token-theft", "Possible attempt to access Primary Refresh Token (PRT)")]
    [InlineData("password-spray", "Password spray")]
    [InlineData("password-spray", "Activity from a password-spray associated IP address")]
    [InlineData("mfa-fatigue", "User reported suspicious activity")]
    [InlineData("mfa-fatigue", "Suspicious MFA authentication approval")]
    [InlineData("leaked-credentials", "Leaked credentials")]
    [InlineData("data-exfiltration", "Mass Access to Sensitive Files")]
    [InlineData("data-exfiltration", "Unusual file download (by user)")]
    [InlineData("data-exfiltration", "Unusual file access (by user)")]
    [InlineData("data-exfiltration", "Unusual file share activity (by user)")]
    [InlineData("data-exfiltration", "Unusual multiple file download activities")]
    [InlineData("data-exfiltration", "Unusual volume of external file sharing")]
    [InlineData("compromised-sender", "User restricted from sending email")]
    [InlineData("compromised-sender", "Suspicious email sending patterns detected")]
    [InlineData("ransomware", "Possible ransomware activity")]
    [InlineData("ransomware", "File backups were deleted")]
    [InlineData("defender-tampering", "Tampering with Microsoft Defender Antivirus")]
    [InlineData("defender-tampering", "Defender antivirus disabled")]
    [InlineData("mfa-method-tampering", "Suspicious addition of MFA method")]
    [InlineData("mfa-method-tampering", "Suspicious security info registration")]
    [InlineData("anonymous-ip-signin", "Anonymous IP address")]
    [InlineData("anonymous-ip-signin", "Activity from anonymous IP addresses")]
    [InlineData("impossible-travel", "Impossible travel activity")]
    [InlineData("impossible-travel", "Atypical travel")]
    public void The_library_playbook_for_it_looks_for_it(string playbook, string alert)
    {
        var read = PlaybookReader.Read(File.ReadAllText(Path.Combine(RepoRoot(), "playbooks", $"{playbook}.json")));
        Assert.Empty(read.Errors);
        Assert.Contains(read.Playbook!.Trigger.AlertNameContains, new IncidentAlert("a", alert).NameContains);
    }

    [Theory]
    [InlineData(PlaybookTypes.RespondEmail, "Microsoft Defender for Office 365", "Email reported by user as malware or phish", true)]
    [InlineData(PlaybookTypes.RespondEmail, "Microsoft Defender for Office 365", "Email messages removed after delivery", true)]
    [InlineData(PlaybookTypes.RespondEmail, "Microsoft Defender for Office 365", "Messages containing malicious entity not removed after delivery", true)]
    [InlineData(PlaybookTypes.RespondEmail, "Microsoft Defender for Office 365", "A user clicked through to a potentially malicious URL", true)]
    [InlineData(PlaybookTypes.RespondEmail, "Microsoft Defender for Office 365", "Messages have been delayed", false)]
    [InlineData(PlaybookTypes.RespondInboxRule, "Microsoft Defender for Office 365", "Creation of forwarding/redirect rule", true)]
    [InlineData(PlaybookTypes.RespondInboxRule, "Microsoft Defender for Office 365", "Suspicious email forwarding activity", true)]
    [InlineData(PlaybookTypes.RespondInboxRule, "Microsoft Defender for Cloud Apps", "Suspicious email forwarding rule created by third-party app", true)]
    [InlineData(PlaybookTypes.RespondInboxRule, "Microsoft Defender for Cloud Apps", "Suspicious inbox manipulation rule", true)]
    [InlineData(PlaybookTypes.RespondOAuthConsent, "Microsoft Defender for Cloud Apps", "Misleading OAuth app name", true)]
    [InlineData(PlaybookTypes.RespondOAuthConsent, "Microsoft Defender for Cloud Apps", "OAuth application activity from an unknown ISP", true)]
    [InlineData(PlaybookTypes.RespondOAuthConsent, "Microsoft Defender for Cloud Apps", "Impossible travel", false)]
    public void The_built_in_playbook_for_it_takes_it(string playbook, string product, string alert, bool takes)
    {
        var incident = new IncidentContext { IncidentArmId = "/i", Alerts = [new("a", alert, ProductName: product)], ProductNames = [product] };
        Assert.Equal(takes, AlertRouting.ForBuiltIn(playbook, incident).Applies);
    }

    private static string RepoRoot()
    {
        var dir = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(dir, "SentinelSoarKit.slnx")))
        {
            dir = Path.GetDirectoryName(dir) ?? throw new InvalidOperationException("Repository root not found.");
        }

        return dir;
    }
}
