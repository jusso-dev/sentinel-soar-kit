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

    /// <summary>
    /// A setting that validates and does nothing is worse than a missing one: "pilot" was in the schema, and clients would
    /// have believed it limited what the kit does.
    /// </summary>
    [Fact]
    public void Every_setting_the_schema_allows_is_one_the_responder_reads()
    {
        // Read by the deployment, the scripts or the soar tool instead (ConvertTo-AppSettings.ps1 leaves these out).
        string[] elsewhere = ["$schema", "client", "network", "deployment", "playbooks"];
        using var schema = JsonDocument.Parse(File.ReadAllText(RepoFile("schemas", "soar.config.schema.json")));
        var unread = new List<string>();
        Compare(schema.RootElement, typeof(SoarOptions), "");
        Assert.Empty(unread);

        void Compare(JsonElement node, Type type, string path)
        {
            if (node.TryGetProperty("$ref", out var reference))
            {
                node = reference.GetString()!.Split('/').Skip(1).Aggregate(schema.RootElement, (n, part) => n.GetProperty(part));
            }

            if (node.TryGetProperty("items", out var items) && type.IsGenericType)
            {
                Compare(items, type.GetGenericArguments()[^1], path + "[]");
            }

            // A dictionary takes any name; what matters is the shape of its values.
            if (type.IsGenericType && type.GetGenericTypeDefinition() == typeof(Dictionary<,>))
            {
                foreach (var value in node.TryGetProperty("properties", out var named) ? named.EnumerateObject().Select(p => p.Value) : [])
                {
                    Compare(value, type.GetGenericArguments()[1], path + "{}");
                }

                return;
            }

            foreach (var property in node.TryGetProperty("properties", out var properties) ? properties.EnumerateObject() : default)
            {
                if (path.Length == 0 && elsewhere.Contains(property.Name))
                {
                    continue;
                }

                var target = type.GetProperty(property.Name, System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.IgnoreCase);
                if (target is null)
                {
                    unread.Add($"{path}{property.Name}");
                    continue;
                }

                Compare(property.Value, target.PropertyType, $"{path}{property.Name}.");
            }
        }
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

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Empty_or_null_time_zone_counts_as_inside_business_hours(string? timeZone)
    {
        var hours = new BusinessHoursOptions { TimeZone = timeZone! };
        Assert.True(hours.IsWithin(SaturdayNoonUtc));
    }

    [Theory]
    [InlineData(18, 8)]
    [InlineData(8, 8)]
    [InlineData(-1, 18)]
    [InlineData(8, 25)]
    public void Invalid_start_or_end_window_counts_as_inside_business_hours(int startHour, int endHour)
    {
        var hours = new BusinessHoursOptions
        {
            Start = TimeSpan.FromHours(startHour),
            End = TimeSpan.FromHours(endHour),
        };
        Assert.True(hours.IsWithin(SaturdayNoonUtc));
    }

    [Fact]
    public void Full_day_window_and_null_days_work_on_weekdays_only()
    {
        var hours = new BusinessHoursOptions { Start = TimeSpan.Zero, End = TimeSpan.FromHours(24), Days = null! };
        var monday = new DateTimeOffset(2026, 11, 16, 23, 59, 0, TimeSpan.Zero);
        Assert.True(hours.IsWithin(monday));
        Assert.False(hours.IsWithin(SaturdayNoonUtc));
    }

    [Fact]
    public void Option_bounds_clamp_invalid_values_defensively()
    {
        var fanOut = new FanOutOptions { MaxUsers = -5, MaxDevices = -1, MaxIndicators = -100 };
        Assert.Equal((0, 0, 0), (fanOut.MaxUsers, fanOut.MaxDevices, fanOut.MaxIndicators));

        var phishing = new PhishingOptions { MaxCopies = -10 };
        Assert.Equal(0, phishing.MaxCopies);
        phishing.MaxCopies = int.MaxValue;
        Assert.Equal(10_000, phishing.MaxCopies);

        var indicators = new IndicatorOptions { ExpiryDays = 0 };
        Assert.Equal(1, indicators.ExpiryDays);
        indicators.ExpiryDays = 5000;
        Assert.Equal(365, indicators.ExpiryDays);

        var enrichment = new EnrichmentOptions { MaxEntities = -5 };
        Assert.Equal(1, enrichment.MaxEntities);
        enrichment.MaxEntities = 9999;
        Assert.Equal(500, enrichment.MaxEntities);

        var approvals = new ApprovalOptions { HighSeverityTimeout = TimeSpan.Zero, DefaultTimeout = TimeSpan.FromMinutes(-5) };
        Assert.Equal(TimeSpan.FromMinutes(30), approvals.TimeoutFor(IncidentSeverity.High));
        Assert.Equal(TimeSpan.FromHours(4), approvals.TimeoutFor(IncidentSeverity.Medium));
    }

    [Fact]
    public void Known_benign_dry_run_and_soar_options_handle_edge_values()
    {
        var now = new DateTimeOffset(2026, 11, 16, 9, 0, 0, TimeSpan.Zero);
        var rule = new KnownBenignRule { AlertNamePattern = "Test*", AddedOn = now.AddDays(1) };
        Assert.True(rule.IsInDryRun(now, TimeSpan.FromDays(-10)));

        var maxRule = new KnownBenignRule { AlertNamePattern = "Test*", AddedOn = DateTimeOffset.MaxValue.AddDays(-1) };
        Assert.True(maxRule.IsInDryRun(now, TimeSpan.FromDays(14)));

        var nullTitle = new IncidentContext { IncidentArmId = "x", Title = null!, Alerts = [], AlertCount = 0 };
        Assert.False(rule.Explains(nullTitle));

        var options = new SoarOptions { Actions = null!, QuickWins = null! };
        Assert.True(options.IsActionEnabled(ActionNames.DisableUser));
        Assert.True(options.IsQuickWinEnabled(QuickWins.Phishing));
        Assert.True(options.IsActionEnabled(""));
        Assert.True(options.IsQuickWinEnabled(""));
    }
}
