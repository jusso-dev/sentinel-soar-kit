using Soar.Core.Actions.Indicators;
using Soar.Core.Model;
using Soar.Testing;

namespace Soar.Core.Tests.Guards;

/// <summary>A URL that threat intelligence knows is blocked on every device without asking anyone.</summary>
public class SharedServicesTests
{
    private readonly Kit _kit = new();

    [Theory]
    [InlineData(IndicatorType.Url, "https://login.microsoftonline.com/", false)]
    [InlineData(IndicatorType.Url, "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=evil", false)]
    [InlineData(IndicatorType.Url, "https://LOGIN.microsoftonline.com./common", false)]
    [InlineData(IndicatorType.Url, "https://outlook.office.com", false)]
    [InlineData(IndicatorType.Url, "https://github.com/", false)]
    [InlineData(IndicatorType.DomainName, "microsoftonline.com", false)]
    [InlineData(IndicatorType.DomainName, "microsoft.com", false)]
    [InlineData(IndicatorType.DomainName, "sharepoint.com", false)]
    [InlineData(IndicatorType.Url, "https://outlook.com/", false)]
    [InlineData(IndicatorType.Url, "https://teams.cloud.microsoft/", false)]
    [InlineData(IndicatorType.Url, "https://autologon.microsoftazuread-sso.com/", false)]
    [InlineData(IndicatorType.Url, "https://drive.google.com/", false)]
    [InlineData(IndicatorType.Url, "https://aus01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%2F&data=1", false)]
    [InlineData(IndicatorType.Url, "https://login。microsoftonline。com/x", false)]
    [InlineData(IndicatorType.DomainName, "cloud.microsoft", false)]
    [InlineData(IndicatorType.DomainName, "googleapis.com", false)]
    // One page, or one tenant's own name, is what phishing uses these hosts for.
    [InlineData(IndicatorType.Url, "https://evil.sharepoint.com/", true)]
    [InlineData(IndicatorType.Url, "https://forms.office.com/r/abc123", true)]
    [InlineData(IndicatorType.Url, "https://github.com/evil/payload/raw/main/a.exe", true)]
    [InlineData(IndicatorType.Url, "https://evil.blob.core.windows.net/", true)]
    [InlineData(IndicatorType.DomainName, "evil.sharepoint.com", true)]
    [InlineData(IndicatorType.Url, "https://drive.google.com/file/d/abc/view", true)]
    [InlineData(IndicatorType.Url, "https://raw.githubusercontent.com/evil/x/main/a.ps1", true)]
    [InlineData(IndicatorType.DomainName, "evil.github.io", true)]
    [InlineData(IndicatorType.DomainName, "evil.storage.googleapis.com", true)]
    [InlineData(IndicatorType.DomainName, "evil.web.core.windows.net", true)]
    // The hash of an empty file.
    [InlineData(IndicatorType.FileSha1, "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709", false)]
    [InlineData(IndicatorType.FileSha256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", false)]
    [InlineData(IndicatorType.FileMd5, "d41d8cd98f00b204e9800998ecf8427e", false)]
    // Names that only look like them.
    [InlineData(IndicatorType.Url, "https://login.microsoftonline.com.evil.example/", true)]
    [InlineData(IndicatorType.DomainName, "login-microsoftonline.com", true)]
    [InlineData(IndicatorType.DomainName, "online.com", true)]
    public async Task What_everybody_needs_is_never_blocked(IndicatorType type, string value, bool blocks)
    {
        _kit.Config.Allowlist = new(); // or the client's own list would refuse some of them first
        var request = Kit.Request(value, Kit.ApproverUpn, new Dictionary<string, string> { [BlockIndicatorAction.IndicatorTypeParameter] = type.ToString() });
        var result = await _kit.Actions.Find(ActionNames.BlockIndicator).ExecuteAsync(request, default);

        Assert.Equal(blocks ? ActionStatus.Succeeded : ActionStatus.Skipped, result.Status);
        Assert.Equal(blocks ? null : type is IndicatorType.Url or IndicatorType.DomainName ? GuardCodes.SharedService : GuardCodes.Allowlisted, result.ErrorCode);
        Assert.Equal(blocks ? 1 : 0, _kit.Defender.Indicators.Count);
    }
}
