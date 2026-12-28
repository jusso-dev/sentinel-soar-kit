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
    // One page, or one tenant's own name, is what phishing uses these hosts for.
    [InlineData(IndicatorType.Url, "https://evil.sharepoint.com/", true)]
    [InlineData(IndicatorType.Url, "https://forms.office.com/r/abc123", true)]
    [InlineData(IndicatorType.Url, "https://github.com/evil/payload/raw/main/a.exe", true)]
    [InlineData(IndicatorType.Url, "https://evil.blob.core.windows.net/", true)]
    [InlineData(IndicatorType.DomainName, "evil.sharepoint.com", true)]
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
        var request = Kit.Request(value, Kit.ApproverUpn, new Dictionary<string, string> { [BlockIndicatorAction.IndicatorTypeParameter] = type.ToString() });
        var result = await _kit.Actions.Find(ActionNames.BlockIndicator).ExecuteAsync(request, default);

        Assert.Equal(blocks ? ActionStatus.Succeeded : ActionStatus.Skipped, result.Status);
        Assert.Equal(blocks ? null : GuardCodes.Allowlisted, result.ErrorCode);
        Assert.Equal(blocks ? 1 : 0, _kit.Defender.Indicators.Count);
    }
}
