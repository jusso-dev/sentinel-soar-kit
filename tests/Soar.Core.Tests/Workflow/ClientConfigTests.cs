using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Soar.Core.Model;
using Soar.Core.Options;

namespace Soar.Core.Tests.Workflow;

/// <summary>
/// The client config template must bind onto SoarOptions, so a value set in soar.config.json actually
/// reaches the responder. Full schema validation runs in CI (scripts/Test-ClientConfig.ps1).
/// </summary>
public class ClientConfigTests
{
    private static string RepoFile(params string[] parts)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SentinelSoarKit.slnx")))
        {
            dir = dir.Parent;
        }

        return Path.Combine([dir!.FullName, .. parts]);
    }

    [Fact]
    public void Template_binds_onto_options()
    {
        var config = new ConfigurationBuilder().AddJsonFile(RepoFile("clients", "_template", "soar.config.json")).Build();
        var options = new SoarOptions();
        config.Bind(options);

        Assert.Equal(SoarMode.DryRun, options.Mode);
        Assert.Equal(["breakglass*@*", "*-admin@*"], options.ProtectedIdentities.UpnPatterns);
        Assert.Equal(TimeSpan.FromMinutes(30), options.Approvals.HighSeverityTimeout);
        Assert.Equal(TimeSpan.FromHours(4), options.Approvals.DefaultTimeout);
        Assert.Contains("Domain Controllers", options.ProtectedDevices.DeviceGroups);
        Assert.True(options.IsActionEnabled(ActionNames.IsolateDevice));
        Assert.Equal(20, options.FanOut.MaxIndicators);

        Assert.All(QuickWins.All, k => Assert.True(options.IsQuickWinEnabled(k), k));
        Assert.Equal(QuickWins.All.Order(), options.QuickWins.Keys.Order());
        Assert.Equal("AUS Eastern Standard Time", options.BusinessHours.TimeZone);
        Assert.Equal(TimeSpan.FromHours(8), options.BusinessHours.Start);
        Assert.Equal(5, options.BusinessHours.Days.Count);
        Assert.Equal(12, options.ProtectedIdentities.RoleTemplateIds.Count);
        var rule = Assert.Single(options.NoiseReduction.KnownBenign);
        Assert.Equal(("Nessus scan from *", "secops@example.com"), (rule.AlertNamePattern, rule.Owner));
        Assert.NotNull(rule.ReviewBy);
        Assert.Equal(TimeSpan.FromDays(14), options.NoiseReduction.DefaultDryRunPeriod);
        Assert.Equal(TimeSpan.FromDays(1), options.NoiseReduction.DuplicateWindow);
        Assert.False(options.Phishing.ForcePasswordChangeWithoutRiskPolicy);
        Assert.Equal(TimeSpan.FromDays(7), options.Phishing.CopySearchWindow);
        Assert.Equal("EntraIdSignInEvents", options.Enrichment.SignInTable);
        Assert.Equal("0 0 22 * * 0", options.Report.Schedule);
        Assert.Equal(2, options.Licences.DefenderForOffice365Plan);
    }

    [Fact]
    public void Template_business_hours_time_zone_exists_on_this_platform() =>
        Assert.True(TimeZoneInfo.TryFindSystemTimeZoneById(new ConfigurationBuilder().AddJsonFile(RepoFile("clients", "_template", "soar.config.json")).Build()["businessHours:timeZone"]!, out _));

    [Fact]
    public void Schema_quick_win_keys_match_the_code()
    {
        var schema = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(RepoFile("schemas", "soar.config.schema.json")))!;
        var keys = schema["properties"]!["quickWins"]!["properties"]!.AsObject().Select(p => p.Key);
        Assert.Equal(QuickWins.All.Order(), keys.Order());
    }

    [Fact]
    public void Template_starts_in_dry_run()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(RepoFile("clients", "_template", "soar.config.json")));
        Assert.Equal("DryRun", doc.RootElement.GetProperty("mode").GetString());
    }

    [Fact]
    public void Schema_action_keys_match_the_code()
    {
        var schema = File.ReadAllText(RepoFile("schemas", "soar.config.schema.json"));
        Assert.All(ActionNames.All, n => Assert.Contains(ActionNames.ToConfigKey(n), schema, StringComparison.Ordinal));
    }
}

public class BusinessHoursTests
{
    private static readonly DateTimeOffset SaturdayNoonUtc = new(2026, 11, 21, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Empty_days_means_weekdays() => Assert.False(new BusinessHoursOptions().IsWithin(SaturdayNoonUtc));

    [Fact]
    public void Days_can_be_narrowed_or_widened_from_config()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["BusinessHours:Days:0"] = "Saturday",
        }).Build();
        var options = new SoarOptions();
        config.Bind(options);

        Assert.Equal([DayOfWeek.Saturday], options.BusinessHours.Days);
        Assert.True(options.BusinessHours.IsWithin(SaturdayNoonUtc));
        Assert.False(options.BusinessHours.IsWithin(SaturdayNoonUtc.AddDays(2)));
    }

    [Fact]
    public void End_is_exclusive()
    {
        var hours = new BusinessHoursOptions { Start = TimeSpan.FromHours(8), End = TimeSpan.FromHours(18) };
        var monday = new DateTimeOffset(2026, 11, 16, 0, 0, 0, TimeSpan.Zero);
        Assert.True(hours.IsWithin(monday.AddHours(8)));
        Assert.False(hours.IsWithin(monday.AddHours(18)));
    }
}
