using System.Globalization;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Kusto.Language;
using Soar.Core.Audit;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Queries;

namespace Soar.Cli.Tests;

/// <summary>
/// Drift-prevention contracts between C# definitions (<see cref="ActionNames"/>, <see cref="GuardCodes"/>,
/// <see cref="QuickWins"/>, <see cref="SoarOptions"/>, <see cref="AuditRecord"/>) and the repository's
/// infrastructure artifacts (workbooks, Logic App workflows, Bicep templates, GitHub workflows, issue forms,
/// and PowerShell scripts).
/// </summary>
public sealed partial class InfraContractTests
{
    private static readonly HashSet<string> SensitiveOperationTypes = new(StringComparer.Ordinal)
    {
        "Request",
        "Http",
        "ApiConnection",
        "ApiConnectionWebhook",
    };

    private static readonly string[] UntrustedExpressions =
    [
        "github.event.issue.body",
        "github.event.issue.title",
        "github.event.pull_request.body",
        "github.event.pull_request.title",
        "github.event.comment.body",
        "github.head_ref",
    ];

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SentinelSoarKit.slnx")))
        {
            dir = dir.Parent;
        }

        return dir!.FullName;
    }

    private static string ReadRepoFile(params string[] segments) =>
        File.ReadAllText(Path.Combine([RepoRoot(), .. segments]));

    private static HashSet<string> AllGuardCodes() =>
        typeof(GuardCodes)
            .GetFields(BindingFlags.Public | BindingFlags.Static | BindingFlags.FlattenHierarchy)
            .Where(f => f.IsLiteral && !f.IsInitOnly && f.FieldType == typeof(string))
            .Select(f => (string)f.GetRawConstantValue()!)
            .ToHashSet(StringComparer.Ordinal);

    // ----- Workbook contracts -----

    [Fact]
    public void Workbook_all_queries_including_parameters_parse_cleanly()
    {
        var workbook = JsonNode.Parse(ReadRepoFile("infra", "workbooks", "soar-operations.json"))!;
        var items = workbook["items"]!.AsArray();

        var itemQueries = items
            .Select(i => (Name: (string?)i?["name"] ?? "?", Query: (string?)i?["content"]?["query"]))
            .Where(x => x.Query is not null)
            .ToList();

        var paramQueries = items
            .SelectMany(i => i?["content"]?["parameters"]?.AsArray() ?? [])
            .Select(p => (Name: $"param:{(string?)p?["name"] ?? "?"}", Query: (string?)p?["query"]))
            .Where(x => x.Query is not null)
            .ToList();

        Assert.Equal(8, itemQueries.Count);
        Assert.Single(paramQueries);

        foreach (var (name, rawQuery) in itemQueries.Concat(paramQueries))
        {
            foreach (var sample in new[] { "'*'", "'respond-user','respond-device'" })
            {
                var query = rawQuery!.Replace("{Playbook}", sample, StringComparison.Ordinal);
                var errors = KustoCode.Parse(query).GetDiagnostics()
                    .Where(d => string.Equals(d.Severity, "Error", StringComparison.Ordinal))
                    .ToList();
                Assert.True(errors.Count == 0, $"{name} ({sample}): {string.Join("; ", errors.Select(e => e.Message))}\n{query}");
            }
        }
    }

    [Fact]
    public void Workbook_does_not_count_an_action_Defender_never_applied()
    {
        var workbook = JsonNode.Parse(ReadRepoFile("infra", "workbooks", "soar-operations.json"))!;
        var counting = workbook["items"]!.AsArray()
            .Select(i => (Name: (string?)i?["name"] ?? "?", Query: (string?)i?["content"]?["query"]))
            .Where(x => x.Query?.Contains("Result == \"Succeeded\"", StringComparison.Ordinal) == true)
            .ToList();

        Assert.Equal(5, counting.Count);
        Assert.All(counting, x => Assert.Contains("| join kind=leftanti notApplied on CorrelationId, IdempotencyKey, Result", x.Query, StringComparison.Ordinal));
    }

    [Fact]
    public void Workbook_not_a_response_action_filters_match_ActionNames()
    {
        var workbook = JsonNode.Parse(ReadRepoFile("infra", "workbooks", "soar-operations.json"))!;
        var queries = workbook["items"]!.AsArray()
            .Select(i => (Name: (string?)i?["name"] ?? "?", Query: (string?)i?["content"]?["query"]))
            .Where(x => x.Query is not null)
            .ToList();

        var expected = ActionNames.NotAResponse.ToHashSet(StringComparer.Ordinal);
        var matchedQueries = 0;

        foreach (var (name, query) in queries)
        {
            var matches = NotInActionRx().Matches(query!);
            foreach (Match match in matches)
            {
                matchedQueries++;
                var actions = QuotedStringRx().Matches(match.Groups[1].Value)
                    .Select(m => m.Groups[1].Value)
                    .ToHashSet(StringComparer.Ordinal);
                Assert.True(expected.SetEquals(actions),
                    $"Workbook item '{name}' Action !in list [{string.Join(", ", actions.Order(StringComparer.Ordinal))}] " +
                    $"drifted from ActionNames.NotAResponse [{string.Join(", ", expected.Order(StringComparer.Ordinal))}].");
            }
        }

        Assert.Equal(5, matchedQueries);
    }

    [Fact]
    public void Workbook_and_analytics_rules_error_codes_match_GuardCodes()
    {
        var guardCodes = AllGuardCodes();
        Assert.NotEmpty(guardCodes);

        var workbook = JsonNode.Parse(ReadRepoFile("infra", "workbooks", "soar-operations.json"))!;
        var itemMap = workbook["items"]!.AsArray()
            .Where(i => i?["name"] is not null && i["content"]?["query"] is not null)
            .ToDictionary(i => (string)i!["name"]!, i => (string)i!["content"]!["query"]!, StringComparer.Ordinal);

        var analyticsBicep = ReadRepoFile("infra", "modules", "sentinelAnalyticsRules.bicep");
        var sources = itemMap
            .Select(kv => (Source: $"soar-operations.json:{kv.Key}", Text: kv.Value))
            .Append(("sentinelAnalyticsRules.bicep", analyticsBicep))
            .ToList();

        var totalCodesChecked = 0;
        foreach (var (source, text) in sources)
        {
            foreach (Match eq in ErrorCodeEqualsRx().Matches(text))
            {
                totalCodesChecked++;
                var code = eq.Groups[1].Value;
                Assert.True(guardCodes.Contains(code), $"{source} references unknown GuardCode '{code}'.");
            }

            foreach (Match list in ErrorCodeInRx().Matches(text))
            {
                foreach (Match item in QuotedStringRx().Matches(list.Groups[1].Value))
                {
                    totalCodesChecked++;
                    var code = item.Groups[1].Value;
                    Assert.True(guardCodes.Contains(code), $"{source} references unknown GuardCode '{code}'.");
                }
            }
        }

        Assert.True(totalCodesChecked >= 10, $"Expected at least 10 ErrorCode references across workbook and analytics rules, found {totalCodesChecked}.");

        // An audit row can arrive twice. Whatever counts actions says so in the same words, or two places give two numbers.
        Assert.Contains(SentinelQueries.OncePerAction, SentinelQueries.AuditSummary(TimeSpan.FromDays(7)), StringComparison.Ordinal);
        var counting = itemMap.Where(i => i.Value.Contains("countif(Result == \"Succeeded\"", StringComparison.Ordinal) || i.Value.Contains("Actions = count()", StringComparison.Ordinal)).ToList();
        Assert.Equal(4, counting.Count);
        Assert.All(counting, i => Assert.Contains(SentinelQueries.OncePerAction, i.Value, StringComparison.Ordinal));

        // Ensure Denied counts in the workbook stay aligned with SentinelQueries.AuditSummary.
        foreach (var itemName in new[] { "summary", "by-playbook" })
        {
            var query = itemMap[itemName];
            Assert.Contains(
                $"ErrorCode in (\"{GuardCodes.Denied}\", \"{GuardCodes.NotApprover}\", \"{GuardCodes.SelfApproval}\")",
                query,
                StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Workbook_every_action_table_shows_incident_number_and_title()
    {
        var workbook = JsonNode.Parse(ReadRepoFile("infra", "workbooks", "soar-operations.json"))!;
        var all = workbook["items"]!.AsArray()
            .Single(i => string.Equals((string?)i?["name"], "all", StringComparison.Ordinal))!;
        var query = (string)all["content"]!["query"]!;

        Assert.Contains("SecurityIncident", query, StringComparison.Ordinal);
        Assert.Contains("IncidentNumber", query, StringComparison.Ordinal);
        Assert.Contains("Title", query, StringComparison.Ordinal);
    }

    /// <summary>
    /// An address the config check takes and the responder can't read is left out, and then nobody is emailed about a break-glass sign-in.
    /// </summary>
    [Theory]
    [InlineData("soc@acme.example")]
    [InlineData("o'neil+soc@mail.acme-group.com.au")]
    [InlineData("<soc@acme.example>")]
    [InlineData("soc@acme.example.")]
    [InlineData("soc;boss@acme.example")]
    [InlineData("soc@acme")]
    [InlineData("soc@acme_group.example")]
    [InlineData("soc@-acme.example")]
    [InlineData("jürgen@acme.example")]
    [InlineData("soc@bücher.example")]
    [InlineData("a@b@acme.example")]
    [InlineData("@acme.example")]
    [InlineData("soc @acme.example")]
    [InlineData("")]
    public void The_config_check_takes_the_addresses_the_responder_can_read(string address)
    {
        var script = ReadRepoFile("scripts", "Test-ClientConfig.ps1");
        var pattern = EmailPatternRx().Match(script).Groups[1].Value.Replace("''", "'", StringComparison.Ordinal);
        Assert.NotEmpty(pattern);
        Assert.Equal(Soar.Core.Validation.EntityValidator.IsEmailAddress(address), Regex.IsMatch(address, pattern, RegexOptions.IgnoreCase));
    }

    // ----- Bicep schema and default contracts -----

    [Fact]
    public void Audit_table_bicep_columns_match_AuditRecord()
    {
        var bicep = ReadRepoFile("infra", "modules", "auditTable.bicep");
        var block = AuditColumnsRx().Match(bicep);
        Assert.True(block.Success, "Could not locate var columns block in infra/modules/auditTable.bicep.");

        var bicepColumns = AuditColumnEntryRx().Matches(block.Groups[1].Value)
            .ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value, StringComparer.Ordinal);

        var expectedColumns = typeof(AuditRecord)
            .GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .ToDictionary(
                p => p.Name,
                p => p.PropertyType == typeof(DateTimeOffset) ? "datetime"
                    : p.PropertyType == typeof(long) ? "long"
                    : "string",
                StringComparer.Ordinal);

        Assert.Equal(expectedColumns.Count, bicepColumns.Count);
        foreach (var (name, expectedType) in expectedColumns)
        {
            Assert.True(bicepColumns.TryGetValue(name, out var actualType), $"auditTable.bicep is missing AuditRecord column '{name}'.");
            Assert.Equal(expectedType, actualType);
        }
    }

    [Fact]
    public void Main_bicep_protected_role_defaults_match_DefaultProtectedRoles()
    {
        var bicep = ReadRepoFile("infra", "main.bicep");
        var block = ProtectedRoleIdsRx().Match(bicep);
        Assert.True(block.Success, "Could not locate param protectedRoleIds in infra/main.bicep.");

        var bicepRoles = SingleQuotedStringRx().Matches(block.Groups[1].Value)
            .Select(m => m.Groups[1].Value)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var expectedRoles = DefaultProtectedRoles.All.ToHashSet(StringComparer.OrdinalIgnoreCase);
        Assert.True(expectedRoles.SetEquals(bicepRoles),
            $"infra/main.bicep protectedRoleIds drifted from DefaultProtectedRoles.All.");
    }

    [Fact]
    public void Main_bicep_app_settings_match_SoarOptions_ClientOptions_and_ResponderHost()
    {
        var mainBicep = ReadRepoFile("infra", "main.bicep").Replace("\r\n", "\n", StringComparison.Ordinal);
        var clientOptionsCs = ReadRepoFile("src", "Soar.Clients", "ClientOptions.cs");
        var responderHostCs = ReadRepoFile("src", "Soar.Responder", "ResponderHost.cs");

        var clientProps = PublicPropertyRx().Matches(clientOptionsCs)
            .Select(m => m.Groups[1].Value)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        Assert.NotEmpty(clientProps);

        var mainSettings = MainBicepSoarSettingRx().Matches(mainBicep)
            .Select(m => m.Groups[1].Value)
            .Distinct(StringComparer.Ordinal)
            .ToList();
        Assert.True(mainSettings.Count >= 14, $"Expected at least 14 Soar__* settings in infra/main.bicep, found {mainSettings.Count}.");

        foreach (var setting in mainSettings)
        {
            var segments = setting.Split("__", StringSplitOptions.None);
            Assert.Equal(SoarOptions.SectionName, segments[0]);
            Assert.True(segments.Length >= 2, $"Setting '{setting}' in infra/main.bicep has no property path.");

            if (string.Equals(segments[1], "Clients", StringComparison.OrdinalIgnoreCase))
            {
                Assert.True(segments.Length == 3, $"Setting '{setting}' under Soar__Clients must map to a direct ClientOptions property.");
                Assert.True(clientProps.Contains(segments[2]),
                    $"infra/main.bicep sets '{setting}', which has no matching property on ClientOptions.");
            }
            else if (string.Equals(segments[1], "GitSha", StringComparison.OrdinalIgnoreCase))
            {
                Assert.Equal(2, segments.Length);
                Assert.Contains("\"Soar:GitSha\"", responderHostCs, StringComparison.Ordinal);
            }
            else
            {
                AssertSoarOptionPathExists(setting, segments);
            }
        }

        // Default report schedule in main.bicep stays aligned with ReportOptions.Schedule.
        var scheduleMatch = DefaultReportScheduleRx().Match(mainBicep);
        Assert.True(scheduleMatch.Success, "Could not locate Soar__Report__Schedule default in infra/main.bicep.");
        Assert.Equal(new ReportOptions().Schedule, scheduleMatch.Groups[1].Value);

        // Every quickWinOn(quickWins, '...') key in main.bicep must exist in QuickWins.All.
        var mainQuickWins = MainQuickWinOnRx().Matches(mainBicep)
            .Select(m => m.Groups[1].Value)
            .ToList();
        Assert.NotEmpty(mainQuickWins);
        var validQuickWins = QuickWins.All.ToHashSet(StringComparer.Ordinal);
        foreach (var key in mainQuickWins)
        {
            Assert.True(validQuickWins.Contains(key), $"infra/main.bicep checks unknown quick win '{key}'.");
        }

        // schemas/soar.config.schema.json top-level and nested option keys stay in sync with
        // ConvertTo-AppSettings.ps1 $Exclude and SoarOptions.
        var convertScript = ReadRepoFile("scripts", "ConvertTo-AppSettings.ps1");
        var excludeMatch = ConvertExcludeRx().Match(convertScript);
        Assert.True(excludeMatch.Success, "Could not locate $Exclude list in scripts/ConvertTo-AppSettings.ps1.");
        var excluded = SingleQuotedStringRx().Matches(excludeMatch.Groups[1].Value)
            .Select(m => m.Groups[1].Value)
            .ToHashSet(StringComparer.Ordinal);

        var schema = JsonNode.Parse(ReadRepoFile("schemas", "soar.config.schema.json"))!;
        var schemaProps = schema["properties"]!.AsObject();
        var soarProps = typeof(SoarOptions)
            .GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Where(p => p.CanWrite)
            .ToDictionary(p => p.Name, StringComparer.OrdinalIgnoreCase);

        var boundSchemaKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, propSchema) in schemaProps)
        {
            if (excluded.Contains(key))
            {
                continue;
            }

            boundSchemaKeys.Add(key);
            Assert.True(soarProps.TryGetValue(key, out var prop),
                $"schemas/soar.config.schema.json property '{key}' is neither excluded by ConvertTo-AppSettings.ps1 nor bound on SoarOptions.");

            if (propSchema?["properties"] is JsonObject nestedSchemaProps
                && !string.Equals(key, "quickWins", StringComparison.OrdinalIgnoreCase))
            {
                var childProps = prop!.PropertyType
                    .GetProperties(BindingFlags.Public | BindingFlags.Instance)
                    .Where(p => p.CanWrite)
                    .Select(p => p.Name)
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);

                foreach (var (childKey, _) in nestedSchemaProps)
                {
                    Assert.True(childProps.Contains(childKey),
                        $"schemas/soar.config.schema.json '{key}.{childKey}' has no matching writable property on {prop.PropertyType.Name}.");
                }
            }
        }

        foreach (var propName in soarProps.Keys)
        {
            Assert.True(boundSchemaKeys.Contains(propName),
                $"SoarOptions.{propName} is missing from schemas/soar.config.schema.json.");
        }
    }

    /// <summary>A press can hold on for an hour while a deployment runs. The next, stricter one mustn't queue behind it.</summary>
    [Fact]
    public void A_second_press_of_the_kill_switch_doesnt_wait_for_the_first() =>
        Assert.Contains("cancel-in-progress: true", ReadRepoFile(".github", "workflows", "kill-switch.yml"), StringComparison.Ordinal);

    /// <summary>PrivateOnly reaches nothing outside the scope, so it only goes with the Sentinel workspace in it.</summary>
    [Fact]
    public void The_responder_can_query_the_sentinel_workspace_when_its_left_out_of_the_private_link()
    {
        var ampls = ReadRepoFile("infra", "modules", "ampls.bicep");
        Assert.Contains("queryAccessMode: empty(sentinelWorkspaceId) ? 'Open' : 'PrivateOnly'", ampls, StringComparison.Ordinal);
        Assert.Contains("ingestionAccessMode: 'PrivateOnly'", ampls, StringComparison.Ordinal);
    }

    /// <summary>Cards go out in DryRun too, and the smoke test's fixture is a High incident.</summary>
    [Fact]
    public void The_deployment_smoke_test_cant_send_the_soc_a_card()
    {
        var steps = ReadRepoFile(".github", "workflows", "deploy-client.yml");
        var smoke = steps[steps.IndexOf("- name: Smoke test", StringComparison.Ordinal)..];
        Assert.Contains("severity=\"Informational\"", smoke, StringComparison.Ordinal);
        Assert.Contains("/api/incidents/notify\"", smoke, StringComparison.Ordinal);
    }

    [Fact]
    public void Sentinel_analytics_rules_and_dev_test_incidents_match_code()
    {
        var analyticsBicep = ReadRepoFile("infra", "modules", "sentinelAnalyticsRules.bicep")
            .Replace("\r\n", "\n", StringComparison.Ordinal);

        Assert.Contains("var uncorrelated = '#DONT_CORR# '", analyticsBicep, StringComparison.Ordinal);

        var rules = AlertRuleBlockRx().Matches(analyticsBicep)
            .ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value, StringComparer.Ordinal);
        Assert.Equal(6, rules.Count);

        var expectedAuditRules = new HashSet<string>(StringComparer.Ordinal)
        {
            "auditProtected",
            "auditRunaway",
            "auditFailures",
        };

        foreach (var (resourceName, body) in rules)
        {
            Assert.True(UncorrelatedDescriptionRx().IsMatch(body),
                $"sentinelAnalyticsRules.bicep rule '{resourceName}' description must start with ${{uncorrelated}} (#DONT_CORR#).");

            var displayMatch = RuleDisplayNameRx().Match(body);
            Assert.True(displayMatch.Success, $"Could not extract displayName for analytics rule '{resourceName}'.");

            var alert = new IncidentAlert("alert-1", "test", $"SOAR: {displayMatch.Groups[1].Value}");
            var expectedIsKitAudit = expectedAuditRules.Contains(resourceName);
            Assert.True(KitAuditRules.Raised(alert) == expectedIsKitAudit,
                $"Analytics rule '{resourceName}' displayName '{displayMatch.Groups[1].Value}' disagreed with KitAuditRules.Raised (expected {expectedIsKitAudit}).");
        }

        // Runaway automation: the last hour as it is now, disables and isolations together, seen within 15 minutes and raised once.
        var runaway = rules["auditRunaway"];
        Assert.Contains("queryFrequency: 'PT15M'", runaway, StringComparison.Ordinal);
        Assert.Contains("Arrived > ago(1h)", runaway, StringComparison.Ordinal);
        Assert.Contains("LastArrived > ago(15m)", runaway, StringComparison.Ordinal);
        Assert.Contains("by Mode\n", runaway, StringComparison.Ordinal);

        // Action names in audit queries must exist in ActionNames.All.
        var validActions = ActionNames.All.ToHashSet(StringComparer.Ordinal);
        var checkedActions = 0;
        foreach (Match list in ActionInRx().Matches(analyticsBicep))
        {
            foreach (Match item in QuotedStringRx().Matches(list.Groups[1].Value))
            {
                checkedActions++;
                var action = item.Groups[1].Value;
                Assert.True(validActions.Contains(action), $"sentinelAnalyticsRules.bicep references unknown Action '{action}'.");
            }
        }

        Assert.True(checkedActions >= 2, $"Expected at least 2 Action references in sentinelAnalyticsRules.bicep, found {checkedActions}.");

        // SoarAudit_CL Result values must exist in ActionStatus.
        var validStatuses = Enum.GetNames<ActionStatus>().ToHashSet(StringComparer.Ordinal);
        var checkedStatuses = 0;
        foreach (Match eq in ResultEqualsRx().Matches(analyticsBicep))
        {
            checkedStatuses++;
            var status = eq.Groups[1].Value;
            Assert.True(validStatuses.Contains(status), $"sentinelAnalyticsRules.bicep references unknown ActionStatus '{status}'.");
        }

        foreach (Match list in ResultInRx().Matches(analyticsBicep))
        {
            foreach (Match item in QuotedStringRx().Matches(list.Groups[1].Value))
            {
                checkedStatuses++;
                var status = item.Groups[1].Value;
                Assert.True(validStatuses.Contains(status), $"sentinelAnalyticsRules.bicep references unknown ActionStatus '{status}'.");
            }
        }

        Assert.True(checkedStatuses >= 3, $"Expected at least 3 ActionStatus references in sentinelAnalyticsRules.bicep, found {checkedStatuses}.");

        // Dev testIncidents.bicep SoarTest_CL schema and routing stay aligned with Send-SoarTestIncident.ps1.
        var testIncidentsBicep = ReadRepoFile("infra", "dev", "testIncidents.bicep")
            .Replace("\r\n", "\n", StringComparison.Ordinal);
        var sendTestScript = ReadRepoFile("scripts", "dev", "Send-SoarTestIncident.ps1")
            .Replace("\r\n", "\n", StringComparison.Ordinal);

        Assert.Contains("description: '#DONT_CORR# ", testIncidentsBicep, StringComparison.Ordinal);

        var colBlock = AuditColumnsRx().Match(testIncidentsBicep);
        Assert.True(colBlock.Success, "Could not locate var columns in infra/dev/testIncidents.bicep.");
        var tableColumns = AuditColumnEntryRx().Matches(colBlock.Groups[1].Value)
            .Select(m => m.Groups[1].Value)
            .ToHashSet(StringComparer.Ordinal);

        var rowBlock = TestIncidentRowRx().Match(sendTestScript);
        Assert.True(rowBlock.Success, "Could not locate $row hashtable in scripts/dev/Send-SoarTestIncident.ps1.");
        var scriptColumns = RowKeyRx().Matches(rowBlock.Groups[1].Value)
            .Select(m => m.Groups[1].Value)
            .ToHashSet(StringComparer.Ordinal);

        Assert.True(tableColumns.SetEquals(scriptColumns),
            $"Send-SoarTestIncident.ps1 $row keys [{string.Join(", ", scriptColumns.Order(StringComparer.Ordinal))}] " +
            $"drifted from testIncidents.bicep SoarTest_CL columns [{string.Join(", ", tableColumns.Order(StringComparer.Ordinal))}].");

        var labelRoutesBlock = LabelRoutesRx().Match(testIncidentsBicep);
        Assert.True(labelRoutesBlock.Success, "Could not locate var labelRoutes in infra/dev/testIncidents.bicep.");
        var devLabelRoutes = LabelRouteEntryRx().Matches(labelRoutesBlock.Groups[1].Value)
            .ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value, StringComparer.Ordinal);
        Assert.Equal(3, devLabelRoutes.Count);

        var validInputLabels = new HashSet<string>(StringComparer.Ordinal)
        {
            IncidentLabels.BreakGlass,
            IncidentLabels.PrivilegedRole,
            IncidentLabels.OAuthConsent,
        };
        Assert.True(validInputLabels.SetEquals(devLabelRoutes.Values),
            "infra/dev/testIncidents.bicep labelRoutes labels drifted from IncidentLabels.");

        var playbookRoutesBlock = PlaybookRoutesRx().Match(testIncidentsBicep);
        Assert.True(playbookRoutesBlock.Success, "Could not locate var playbookRoutes in infra/dev/testIncidents.bicep.");
        var devPlaybookRoutes = SingleQuotedStringRx().Matches(playbookRoutesBlock.Groups[1].Value)
            .Select(m => m.Groups[1].Value)
            .ToHashSet(StringComparer.Ordinal);
        Assert.NotEmpty(devPlaybookRoutes);
        foreach (var pb in devPlaybookRoutes)
        {
            Assert.True(PlaybookTypes.All.Contains(pb), $"testIncidents.bicep playbookRoutes references unknown playbook '{pb}'.");
        }

        var knownDevTags = devLabelRoutes.Keys
            .Concat(devPlaybookRoutes.Select(p => $"[{p}]"))
            .Append($"[{PlaybookTypes.RespondIoc}]")
            .ToHashSet(StringComparer.Ordinal);
        var scriptTags = ScenarioTagRx().Matches(sendTestScript)
            .Select(m => m.Groups[1].Value)
            .Where(t => !string.IsNullOrEmpty(t))
            .ToHashSet(StringComparer.Ordinal);
        Assert.True(knownDevTags.SetEquals(scriptTags),
            $"Send-SoarTestIncident.ps1 routing tags [{string.Join(", ", scriptTags.Order(StringComparer.Ordinal))}] " +
            $"drifted from testIncidents.bicep routes [{string.Join(", ", knownDevTags.Order(StringComparer.Ordinal))}].");
    }

    [Fact]
    public void Sentinel_automation_rules_match_IncidentLabels_PlaybookTypes_and_QuickWins()
    {
        var autoBicep = ReadRepoFile("infra", "modules", "sentinelAutomationRules.bicep")
            .Replace("\r\n", "\n", StringComparison.Ordinal);

        // 1. Order-1 soar-* labels match IncidentLabels input/audit labels.
        var bicepLabels = SoarLabelCallRx().Matches(autoBicep)
            .Select(m => m.Groups[1].Value)
            .ToHashSet(StringComparer.Ordinal);
        var expectedLabels = new HashSet<string>(StringComparer.Ordinal)
        {
            IncidentLabels.BreakGlass,
            IncidentLabels.PrivilegedRole,
            IncidentLabels.OAuthConsent,
            IncidentLabels.RaisedByKit,
        };
        Assert.True(expectedLabels.SetEquals(bicepLabels),
            $"sentinelAutomationRules.bicep soar-* labels [{string.Join(", ", bicepLabels.Order(StringComparer.Ordinal))}] " +
            $"drifted from IncidentLabels [{string.Join(", ", expectedLabels.Order(StringComparer.Ordinal))}].");

        // 2. Playbook targets match PlaybookTypes.All + RespondPlaybooks (and never RespondUndo).
        var bicepPlaybooks = PlaybookCallRx().Matches(autoBicep)
            .Select(m => m.Groups[1].Value)
            .ToHashSet(StringComparer.Ordinal);
        var expectedPlaybooks = PlaybookTypes.All
            .Append(PlaybookTypes.RespondPlaybooks)
            .ToHashSet(StringComparer.Ordinal);
        Assert.True(expectedPlaybooks.SetEquals(bicepPlaybooks),
            $"sentinelAutomationRules.bicep playbook targets [{string.Join(", ", bicepPlaybooks.Order(StringComparer.Ordinal))}] " +
            $"drifted from expected [{string.Join(", ", expectedPlaybooks.Order(StringComparer.Ordinal))}].");
        Assert.DoesNotContain(PlaybookTypes.RespondUndo, bicepPlaybooks);

        // An incident that turns High after it was created may not have had a card yet (DESIGN.md 7.3).
        Assert.Contains("'notify'", autoBicep[autoBicep.IndexOf("resource raisedToHigh", StringComparison.Ordinal)..], StringComparison.Ordinal);

        // 3. Every qw(quickWins, '...') key exists in QuickWins.All.
        var validQuickWins = QuickWins.All.ToHashSet(StringComparer.Ordinal);
        var qwKeys = QwCallRx().Matches(autoBicep).Select(m => m.Groups[1].Value).ToList();
        Assert.NotEmpty(qwKeys);
        foreach (var key in qwKeys)
        {
            Assert.True(validQuickWins.Contains(key), $"sentinelAutomationRules.bicep references unknown quick win '{key}'.");
        }

        // 4. Every respondRules entry's quick-win gate matches QuickWins.ForPlaybook.
        var respondBlock = RespondRulesArrayRx().Match(autoBicep);
        Assert.True(respondBlock.Success, "Could not locate var respondRules in infra/modules/sentinelAutomationRules.bicep.");
        var ruleItems = IndentedObjectBlockRx().Matches(respondBlock.Groups[1].Value);
        // Notify has a rule of its own. Every other playbook is in this list.
        Assert.Equal(
            expectedPlaybooks.Except([PlaybookTypes.Notify]).Order(StringComparer.Ordinal),
            ruleItems.Select(item => RulePropStringRx("name").Match(item.Groups[1].Value).Groups[1].Value).Order(StringComparer.Ordinal));

        foreach (Match item in ruleItems)
        {
            var body = item.Groups[1].Value;
            var name = RulePropStringRx("name").Match(body).Groups[1].Value;
            var enabledExpr = RuleEnabledRx().Match(body).Groups[1].Value.Trim();
            var playbookTarget = PlaybookCallRx().Match(body).Groups[1].Value;

            Assert.Equal(playbookTarget, name);
            var expectedQw = QuickWins.ForPlaybook(playbookTarget);
            if (expectedQw is null)
            {
                Assert.Equal("true", enabledExpr);
            }
            else
            {
                Assert.Equal($"qw(quickWins, '{expectedQw}')", enabledExpr);
            }
        }
    }

    [Fact]
    public void Runner_cloud_init_bicep_version_matches_GitHub_workflows()
    {
        var files = new[]
        {
            ("infra/modules/runner.cloud-init.yaml", ReadRepoFile("infra", "modules", "runner.cloud-init.yaml")),
            (".github/workflows/ci.yml", ReadRepoFile(".github", "workflows", "ci.yml")),
            (".github/workflows/deploy-client.yml", ReadRepoFile(".github", "workflows", "deploy-client.yml")),
            (".github/workflows/release.yml", ReadRepoFile(".github", "workflows", "release.yml")),
        };

        var versions = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (label, content) in files)
        {
            var matches = BicepInstallVersionRx().Matches(content)
                .Select(m => m.Groups[1].Value)
                .Distinct(StringComparer.Ordinal)
                .ToList();
            var version = Assert.Single(matches);
            versions[label] = version;
        }

        var distinctVersions = versions.Values.Distinct(StringComparer.Ordinal).ToList();
        Assert.True(distinctVersions.Count == 1,
            $"Pinned Bicep CLI versions drifted across runner and workflows: {string.Join(", ", versions.Select(kv => $"{kv.Key}={kv.Value}"))}.");

        // Runner bootstrap hardening invariants.
        var cloudInit = files[0].Item2;
        Assert.Contains("--proto '=https' --tlsv1.2", cloudInit, StringComparison.Ordinal);
        Assert.Contains("sha256sum -c -", cloudInit, StringComparison.Ordinal);
        Assert.Contains("shred -u", cloudInit, StringComparison.Ordinal);
    }

    // ----- Issue template, PowerShell scripts, and config schema contracts -----

    [Fact]
    public void Change_request_issue_template_matches_scripts_and_SoarMode()
    {
        var template = ReadRepoFile(".github", "ISSUE_TEMPLATE", "soar-change.yml");
        var readScript = ReadRepoFile("scripts", "Read-ChangeRequest.ps1");
        var setScript = ReadRepoFile("scripts", "Set-SoarConfig.ps1");
        var changeWorkflow = ReadRepoFile(".github", "workflows", "change-request.yml");

        // 1. Labels match change-request.yml filter.
        Assert.Contains("labels: [\"soar-change\"]", template, StringComparison.Ordinal);
        Assert.Contains("'soar-change'", changeWorkflow, StringComparison.Ordinal);

        // 2. Every Get-Answer question in Read-ChangeRequest.ps1 exists as a field label in soar-change.yml.
        var templateLabels = YamlLabelRx().Matches(template)
            .Select(m => UnquoteYaml(m.Groups[1].Value))
            .ToHashSet(StringComparer.Ordinal);
        var scriptQuestions = GetAnswerRx().Matches(readScript)
            .Select(m => m.Groups[1].Value)
            .ToHashSet(StringComparer.Ordinal);
        Assert.NotEmpty(scriptQuestions);
        foreach (var question in scriptQuestions)
        {
            Assert.True(templateLabels.Contains(question),
                $"Read-ChangeRequest.ps1 asks for '{question}', which is missing from .github/ISSUE_TEMPLATE/soar-change.yml.");
        }

        // 3. Change dropdown options in soar-change.yml match Read-ChangeRequest.ps1 $changes keys exactly.
        var changeOptions = ExtractDropdownOptions(template, "change");
        var changesBlock = ChangesHashtableRx().Match(readScript);
        Assert.True(changesBlock.Success, "Could not find $changes hashtable in scripts/Read-ChangeRequest.ps1.");

        var scriptChangeMap = ChangesEntryRx().Matches(changesBlock.Groups[1].Value)
            .ToDictionary(
                m => m.Groups[1].Value.Replace("''", "'", StringComparison.Ordinal),
                m => m.Groups[2].Value,
                StringComparer.Ordinal);

        Assert.True(changeOptions.ToHashSet(StringComparer.Ordinal).SetEquals(scriptChangeMap.Keys),
            "Dropdown options in soar-change.yml (id: change) drifted from $changes keys in Read-ChangeRequest.ps1.");

        // 4. Mapped change identifiers in Read-ChangeRequest.ps1 match Set-SoarConfig.ps1 [ValidateSet] on $Change.
        var setChangeValues = ExtractValidateSetValues(setScript, "Change");
        Assert.True(scriptChangeMap.Values.ToHashSet(StringComparer.Ordinal).SetEquals(setChangeValues),
            "Mapped change values in Read-ChangeRequest.ps1 drifted from Set-SoarConfig.ps1 -Change ValidateSet.");

        // 5. Mode options in soar-change.yml match Set-SoarConfig.ps1 -Mode ValidateSet and C# SoarMode enum.
        var modeOptions = ExtractDropdownOptions(template, "mode");
        Assert.Contains("Not needed", modeOptions);

        var templateModes = modeOptions
            .Where(o => !string.Equals(o, "Not needed", StringComparison.Ordinal))
            .Select(o =>
            {
                var colon = o.IndexOf(':', StringComparison.Ordinal);
                Assert.True(colon > 0, $"Mode option '{o}' in soar-change.yml must start with '<Mode>:'.");
                return o[..colon].Trim();
            })
            .ToHashSet(StringComparer.Ordinal);

        var setModeValues = ExtractValidateSetValues(setScript, "Mode");
        var csharpModes = Enum.GetNames<SoarMode>().ToHashSet(StringComparer.Ordinal);

        Assert.True(csharpModes.SetEquals(templateModes), "Mode dropdown in soar-change.yml drifted from SoarMode.");
        Assert.True(csharpModes.SetEquals(setModeValues), "Set-SoarConfig.ps1 -Mode ValidateSet drifted from SoarMode.");
    }

    [Fact]
    public void Permission_map_and_config_schema_match_ActionNames_QuickWins_and_SoarOptions()
    {
        var psd1 = ReadRepoFile("scripts", "SoarPermissionMap.psd1");

        var quickWinBlock = PsdSectionRx("QuickWins").Match(psd1);
        Assert.True(quickWinBlock.Success, "Could not locate QuickWins block in SoarPermissionMap.psd1.");
        var psdQuickWins = PsdKeyRx().Matches(quickWinBlock.Groups[1].Value)
            .Select(m => m.Groups[1].Value)
            .ToHashSet(StringComparer.Ordinal);
        Assert.True(QuickWins.All.ToHashSet(StringComparer.Ordinal).SetEquals(psdQuickWins),
            "scripts/SoarPermissionMap.psd1 QuickWins keys drifted from QuickWins.All.");

        var actionsBlock = PsdSectionRx("Actions").Match(psd1);
        Assert.True(actionsBlock.Success, "Could not locate Actions block in SoarPermissionMap.psd1.");
        var psdActions = PsdQuotedKeyRx().Matches(actionsBlock.Groups[1].Value)
            .Select(m => m.Groups[1].Value)
            .ToHashSet(StringComparer.Ordinal);
        Assert.True(ActionNames.All.ToHashSet(StringComparer.Ordinal).SetEquals(psdActions),
            "scripts/SoarPermissionMap.psd1 Actions keys drifted from ActionNames.All.");

        var expectedInvokeRole = new CallerOptions().RequiredRole;
        Assert.Contains($"InvokeRole = '{expectedInvokeRole}'", psd1, StringComparison.Ordinal);

        // Verify schemas/soar.config.schema.json stays in sync with SoarMode, QuickWins.All, and ActionNames.All.
        var schema = JsonNode.Parse(ReadRepoFile("schemas", "soar.config.schema.json"))!;
        var schemaModes = schema["properties"]!["mode"]!["enum"]!.AsArray()
            .Select(n => (string)n!)
            .ToHashSet(StringComparer.Ordinal);
        Assert.True(Enum.GetNames<SoarMode>().ToHashSet(StringComparer.Ordinal).SetEquals(schemaModes),
            "schemas/soar.config.schema.json mode.enum drifted from SoarMode.");

        var schemaQuickWins = schema["properties"]!["quickWins"]!["properties"]!.AsObject()
            .Select(kv => kv.Key)
            .ToHashSet(StringComparer.Ordinal);
        Assert.True(QuickWins.All.ToHashSet(StringComparer.Ordinal).SetEquals(schemaQuickWins),
            "schemas/soar.config.schema.json quickWins.properties drifted from QuickWins.All.");

        var patternKey = Assert.Single(schema["properties"]!["actions"]!["patternProperties"]!.AsObject().Select(kv => kv.Key));
        var actionPattern = new Regex(patternKey, RegexOptions.CultureInvariant);
        foreach (var actionName in ActionNames.All)
        {
            var configKey = ActionNames.ToConfigKey(actionName);
            Assert.True(actionPattern.IsMatch(configKey),
                $"Action '{actionName}' (config key '{configKey}') is rejected by schemas/soar.config.schema.json actions.patternProperties.");
        }
    }

    // ----- Logic App workflow contracts -----

    [Fact]
    public void Logic_app_workflows_are_valid_match_routes_and_protect_sensitive_data()
    {
        var workflowsDir = Path.Combine(RepoRoot(), "infra", "workflows");
        Assert.True(Directory.Exists(workflowsDir), "infra/workflows directory not found.");

        // 1. Every JSON file under infra/workflows parses cleanly.
        var allJsonFiles = Directory.GetFiles(workflowsDir, "*.json", SearchOption.AllDirectories)
            .Order(StringComparer.Ordinal)
            .ToList();
        Assert.NotEmpty(allJsonFiles);

        var parsed = new Dictionary<string, JsonNode>(StringComparer.Ordinal);
        foreach (var file in allJsonFiles)
        {
            var rawJson = File.ReadAllText(file);
            using var doc = JsonDocument.Parse(rawJson);
            Assert.Equal(JsonValueKind.Object, doc.RootElement.ValueKind);
            parsed[file] = JsonNode.Parse(rawJson)!;
        }

        // 2. Connections and parameters align with infra/modules/logicAppStandard.bicep.
        var connectionsNode = parsed[Path.Combine(workflowsDir, "connections.json")];
        var connectionNames = connectionsNode.AsObject()
            .SelectMany(section => section.Value is JsonObject obj ? obj.Select(kv => kv.Key) : [])
            .ToHashSet(StringComparer.Ordinal);
        Assert.NotEmpty(connectionNames);

        var parametersNode = parsed[Path.Combine(workflowsDir, "parameters.json")];
        var parameterNames = parametersNode.AsObject().Select(kv => kv.Key).ToHashSet(StringComparer.Ordinal);
        Assert.NotEmpty(parameterNames);

        var logicBicep = ReadRepoFile("infra", "modules", "logicAppStandard.bicep");
        foreach (var configFile in new[] { "connections.json", "parameters.json" })
        {
            var raw = File.ReadAllText(Path.Combine(workflowsDir, configFile));
            foreach (Match m in AppSettingRx().Matches(raw))
            {
                var setting = m.Groups[1].Value;
                Assert.True(
                    Regex.IsMatch(logicBicep, $@"\b{Regex.Escape(setting)}\s*:", RegexOptions.CultureInvariant),
                    $"infra/workflows/{configFile} references @appsetting('{setting}') which isn't configured in logicAppStandard.bicep.");
            }
        }

        // 3. Expected workflow folders match C# PlaybookTypes plus approval and post-card.
        var workflowFiles = allJsonFiles
            .Where(f => string.Equals(Path.GetFileName(f), "workflow.json", StringComparison.Ordinal))
            .ToList();

        var expectedTriggerPlaybooks = PlaybookTypes.All
            .Append(PlaybookTypes.RespondPlaybooks)
            .Append(PlaybookTypes.RespondUndo)
            .ToHashSet(StringComparer.Ordinal);

        var actualFolders = workflowFiles
            .Select(f => Path.GetFileName(Path.GetDirectoryName(f)!)!)
            .ToHashSet(StringComparer.Ordinal);

        var expectedAllFolders = expectedTriggerPlaybooks
            .Append("approval")
            .Append("post-card")
            .ToHashSet(StringComparer.Ordinal);

        Assert.True(expectedAllFolders.SetEquals(actualFolders),
            $"Workflow folders [{string.Join(", ", actualFolders.Order(StringComparer.Ordinal))}] " +
            $"drifted from expected [{string.Join(", ", expectedAllFolders.Order(StringComparer.Ordinal))}].");

        // 4. Inspect each workflow for routes, secureData, timeouts, retries, connections, and parameters.
        foreach (var file in workflowFiles)
        {
            var folder = Path.GetFileName(Path.GetDirectoryName(file)!)!;
            var raw = File.ReadAllText(file);
            var root = parsed[file];
            var def = root["definition"]?.AsObject();
            Assert.NotNull(def);
            Assert.Equal("Stateful", (string?)root["kind"]);

            var triggers = def["triggers"]?.AsObject();
            var actions = def["actions"]?.AsObject();
            Assert.NotNull(triggers);
            Assert.NotEmpty(triggers);
            Assert.NotNull(actions);
            Assert.NotEmpty(actions);

            // Every referenced parameter must exist in parameters.json.
            foreach (Match m in ParameterRefRx().Matches(raw))
            {
                var paramName = m.Groups[1].Value;
                Assert.True(parameterNames.Contains(paramName), $"{folder}/workflow.json uses undefined parameter '{paramName}'.");
            }

            // Every connection referenceName must exist in connections.json.
            foreach (var refName in FindReferenceNames(root))
            {
                Assert.True(connectionNames.Contains(refName), $"{folder}/workflow.json uses undefined connection '{refName}'.");
            }

            // Every sensitive trigger/action must hide inputs and outputs in run history.
            foreach (var (opName, opObj) in EnumerateOperations(triggers).Concat(EnumerateOperations(actions)))
            {
                var opType = (string?)opObj["type"];
                if (opType is not null && SensitiveOperationTypes.Contains(opType))
                {
                    var secureProps = opObj["runtimeConfiguration"]?["secureData"]?["properties"]?.AsArray()
                        .Select(n => (string?)n)
                        .OfType<string>()
                        .ToHashSet(StringComparer.Ordinal) ?? [];
                    Assert.True(
                        secureProps.Contains("inputs") && secureProps.Contains("outputs"),
                        $"{folder}/workflow.json operation '{opName}' ({opType}) must set runtimeConfiguration.secureData.properties to include both inputs and outputs.");
                }

                if (opType is "Http" or "ApiConnection")
                {
                    var timeout = (string?)opObj["limit"]?["timeout"];
                    Assert.True(!string.IsNullOrWhiteSpace(timeout),
                        $"{folder}/workflow.json action '{opName}' ({opType}) must declare an explicit limit.timeout.");

                    var retryType = (string?)opObj["inputs"]?["retryPolicy"]?["type"];
                    Assert.True(!string.IsNullOrWhiteSpace(retryType),
                        $"{folder}/workflow.json action '{opName}' ({opType}) must declare an explicit inputs.retryPolicy.");
                }
            }

            if (expectedTriggerPlaybooks.Contains(folder))
            {
                var call = actions["Call_responder"]?.AsObject();
                Assert.NotNull(call);
                Assert.Equal("POST", (string?)call["inputs"]?["method"]);
                Assert.Equal($"@{{parameters('responderBaseUrl')}}/api/incidents/{folder}", (string?)call["inputs"]?["uri"]);
                Assert.Equal("ManagedServiceIdentity", (string?)call["inputs"]?["authentication"]?["type"]);
                Assert.Equal("@parameters('responderAudience')", (string?)call["inputs"]?["authentication"]?["audience"]);
            }
            else if (string.Equals(folder, "approval", StringComparison.Ordinal))
            {
                var callback = actions["Send_decision_to_responder"]?.AsObject();
                Assert.NotNull(callback);
                Assert.Equal("POST", (string?)callback["inputs"]?["method"]);
                Assert.Equal(
                    "@{parameters('responderBaseUrl')}/api/approvals/@{encodeUriComponent(triggerBody()?['instanceId'])}",
                    (string?)callback["inputs"]?["uri"]);
                Assert.Equal("ManagedServiceIdentity", (string?)callback["inputs"]?["authentication"]?["type"]);
                Assert.Equal("@parameters('responderAudience')", (string?)callback["inputs"]?["authentication"]?["audience"]);

                // The responder would wait for hours for an answer to a card nobody saw.
                var notPosted = actions["Tell_responder_not_posted"]?.AsObject();
                Assert.NotNull(notPosted);
                Assert.Equal("Failed", (string?)notPosted["runAfter"]?["Post_adaptive_card_and_wait_for_a_response"]?.AsArray().Single());
                Assert.Equal(callback["inputs"]?["uri"]?.ToString(), notPosted["inputs"]?["uri"]?.ToString());
                Assert.Equal(callback["inputs"]?["authentication"]?.ToJsonString(), notPosted["inputs"]?["authentication"]?.ToJsonString());
                Assert.Equal(["notPosted", "cardId"], notPosted["inputs"]!["body"]!.AsObject().Select(p => p.Key));

                var waitAction = actions["Post_adaptive_card_and_wait_for_a_response"]?.AsObject();
                Assert.NotNull(waitAction);
                var waitTimeout = (string?)waitAction["limit"]?["timeout"] ?? "";
                Assert.Contains("coalesce(triggerBody()?['timeoutMinutes']", waitTimeout, StringComparison.Ordinal);

                var schemaProps = triggers["manual"]?["inputs"]?["schema"]?["properties"]?.AsObject();
                Assert.NotNull(schemaProps);
                Assert.True(schemaProps.ContainsKey("playbook"), "approval trigger schema should declare 'playbook' matching ApprovalWorkflowClient.");
                Assert.True(schemaProps.ContainsKey("cardId"), "approval trigger schema should declare 'cardId' matching ApprovalWorkflowClient.");
                // Without it, an answer that arrives twice could approve the next card.
                Assert.Equal("@triggerBody()?['cardId']", (string?)callback["inputs"]?["body"]?["cardId"]);
                Assert.Equal(1, (int?)schemaProps["timeoutMinutes"]?["minimum"]);
            }
            else if (string.Equals(folder, "post-card", StringComparison.Ordinal))
            {
                var emailIf = actions["Send_email_if_requested"]?.AsObject();
                Assert.NotNull(emailIf);
                var exprJson = emailIf["expression"]!.ToJsonString();
                Assert.Contains("email", exprJson, StringComparison.Ordinal);
                Assert.Contains("length(", exprJson, StringComparison.Ordinal);
            }
        }
    }

    // ----- GitHub Actions workflow hardening contracts -----

    [Fact]
    public void GitHub_workflows_pin_actions_declare_permissions_timeouts_and_avoid_expression_injection()
    {
        var workflowsDir = Path.Combine(RepoRoot(), ".github", "workflows");
        var files = Directory.GetFiles(workflowsDir, "*.yml", SearchOption.TopDirectoryOnly)
            .Order(StringComparer.Ordinal)
            .ToList();
        Assert.NotEmpty(files);

        foreach (var file in files)
        {
            var name = Path.GetFileName(file);
            var text = File.ReadAllText(file);
            var lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');

            // 1. Explicit top-level permissions block.
            Assert.True(lines.Any(l => l.StartsWith("permissions:", StringComparison.Ordinal)),
                $".github/workflows/{name} must declare top-level permissions.");

            // 2. Every external uses: must pin a 40-char lowercase hex commit SHA.
            foreach (Match m in UsesActionRx().Matches(text))
            {
                var target = m.Groups[1].Value.Trim().Trim('\'', '"');
                if (target.StartsWith("./", StringComparison.Ordinal))
                {
                    continue;
                }

                Assert.True(PinnedShaRx().IsMatch(target),
                    $".github/workflows/{name} uses unpinned action '{target}'. Pin to a 40-char commit SHA.");
            }

            // 3. Every non-reusable job must declare timeout-minutes.
            var jobsIdx = Array.FindIndex(lines, l => string.Equals(l.TrimEnd(), "jobs:", StringComparison.Ordinal));
            Assert.True(jobsIdx >= 0, $".github/workflows/{name} has no jobs: section.");

            var jobBlocks = new List<(string JobName, List<string> Lines)>();
            for (var i = jobsIdx + 1; i < lines.Length; i++)
            {
                var line = lines[i];
                if (line.Length > 0 && !char.IsWhiteSpace(line[0]) && !line.StartsWith('#'))
                {
                    break;
                }

                var jobMatch = TopLevelJobRx().Match(line);
                if (jobMatch.Success)
                {
                    jobBlocks.Add((jobMatch.Groups[1].Value, []));
                }
                else if (jobBlocks.Count > 0)
                {
                    jobBlocks[^1].Lines.Add(line);
                }
            }

            Assert.NotEmpty(jobBlocks);
            foreach (var (jobName, jobLines) in jobBlocks)
            {
                var isReusableCall = jobLines.Any(l => l.StartsWith("    uses:", StringComparison.Ordinal));
                if (isReusableCall)
                {
                    continue;
                }

                Assert.True(jobLines.Any(l => l.StartsWith("    timeout-minutes:", StringComparison.Ordinal)),
                    $".github/workflows/{name} job '{jobName}' must set timeout-minutes.");
            }

            // 4. No untrusted GitHub event fields interpolated directly into run: scripts.
            for (var i = 0; i < lines.Length; i++)
            {
                var line = lines[i];
                var runMatch = RunLineRx().Match(line);
                if (!runMatch.Success)
                {
                    continue;
                }

                var indent = runMatch.Groups[1].Value.Length;
                var runContent = new List<string> { runMatch.Groups[2].Value };
                if (runMatch.Groups[2].Value.Trim() is "|" or "|-" or ">" or ">-")
                {
                    for (var j = i + 1; j < lines.Length; j++)
                    {
                        var next = lines[j];
                        if (string.IsNullOrWhiteSpace(next))
                        {
                            continue;
                        }

                        var nextIndent = next.Length - next.TrimStart(' ').Length;
                        if (nextIndent <= indent)
                        {
                            break;
                        }

                        runContent.Add(next);
                        i = j;
                    }
                }

                var scriptBody = string.Join('\n', runContent);
                foreach (var expr in UntrustedExpressions)
                {
                    Assert.False(
                        scriptBody.Contains("${{", StringComparison.Ordinal) && scriptBody.Contains(expr, StringComparison.Ordinal),
                        $".github/workflows/{name} interpolates untrusted '{expr}' directly inside a run: block. Pass it via env: instead.");
                }
            }
        }
    }

    // ----- Helpers -----

    private static void AssertSoarOptionPathExists(string setting, string[] segments)
    {
        var current = typeof(SoarOptions);
        for (var i = 1; i < segments.Length; i++)
        {
            var segment = segments[i];
            if (current.IsGenericType && current.GetGenericTypeDefinition() == typeof(Dictionary<,>))
            {
                if (i == 2 && string.Equals(segments[1], "quickWins", StringComparison.OrdinalIgnoreCase))
                {
                    Assert.True(QuickWins.All.Contains(segment, StringComparer.Ordinal),
                        $"infra/main.bicep setting '{setting}' references unknown quick win '{segment}'.");
                }

                current = current.GetGenericArguments()[1];
                continue;
            }

            if (current.IsGenericType && current.GetGenericTypeDefinition() == typeof(List<>))
            {
                Assert.True(int.TryParse(segment, NumberStyles.None, CultureInfo.InvariantCulture, out _),
                    $"infra/main.bicep setting '{setting}' uses non-numeric list index '{segment}'.");
                current = current.GetGenericArguments()[0];
                continue;
            }

            var prop = current.GetProperty(segment, BindingFlags.Public | BindingFlags.Instance | BindingFlags.IgnoreCase);
            Assert.True(prop is not null && prop.CanWrite,
                $"infra/main.bicep setting '{setting}' segment '{segment}' does not match a writable property on {current.Name}.");
            current = prop!.PropertyType;
        }
    }

    private static Regex RulePropStringRx(string propName) =>
        new($@"(?m)^\s+{Regex.Escape(propName)}:\s*'([^']+)'", RegexOptions.CultureInvariant);

    private static List<string> ExtractDropdownOptions(string yaml, string fieldId)
    {
        var lines = yaml.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        var idIdx = Array.FindIndex(lines, l => string.Equals(l.Trim(), $"id: {fieldId}", StringComparison.Ordinal));
        Assert.True(idIdx >= 0, $"Field id '{fieldId}' not found in soar-change.yml.");

        var optionsIdx = -1;
        for (var i = idIdx + 1; i < lines.Length; i++)
        {
            if (lines[i].TrimStart().StartsWith("- type:", StringComparison.Ordinal))
            {
                break;
            }

            if (string.Equals(lines[i].Trim(), "options:", StringComparison.Ordinal))
            {
                optionsIdx = i;
                break;
            }
        }

        Assert.True(optionsIdx >= 0, $"options: not found under id '{fieldId}' in soar-change.yml.");
        var baseIndent = lines[optionsIdx].Length - lines[optionsIdx].TrimStart(' ').Length;

        var results = new List<string>();
        for (var i = optionsIdx + 1; i < lines.Length; i++)
        {
            var line = lines[i];
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            var indent = line.Length - line.TrimStart(' ').Length;
            if (indent <= baseIndent)
            {
                break;
            }

            var trimmed = line.Trim();
            if (trimmed.StartsWith("- ", StringComparison.Ordinal))
            {
                results.Add(UnquoteYaml(trimmed[2..].Trim()));
            }
        }

        Assert.NotEmpty(results);
        return results;
    }

    private static string UnquoteYaml(string value)
    {
        if (value.Length >= 2 && value[0] == '"' && value[^1] == '"')
        {
            return value[1..^1].Replace("\\\"", "\"", StringComparison.Ordinal);
        }

        if (value.Length >= 2 && value[0] == '\'' && value[^1] == '\'')
        {
            return value[1..^1].Replace("''", "'", StringComparison.Ordinal);
        }

        return value;
    }

    private static HashSet<string> ExtractValidateSetValues(string ps1, string paramName)
    {
        var rx = new Regex(
            $@"\[ValidateSet\(([^)]+)\)\]\s*(?:\[[^\]]+\]\s*)*\${Regex.Escape(paramName)}\b",
            RegexOptions.Singleline | RegexOptions.CultureInvariant);
        var match = rx.Match(ps1);
        Assert.True(match.Success, $"Could not find [ValidateSet(...)] for ${paramName}.");
        return SingleQuotedStringRx().Matches(match.Groups[1].Value)
            .Select(m => m.Groups[1].Value)
            .ToHashSet(StringComparer.Ordinal);
    }

    private static Regex PsdSectionRx(string sectionName) =>
        new($@"(?m)^    {Regex.Escape(sectionName)}\s*=\s*@\{{\r?\n(.*?)\r?\n    \}}",
            RegexOptions.Singleline | RegexOptions.CultureInvariant);

    private static IEnumerable<string> FindReferenceNames(JsonNode? node)
    {
        if (node is JsonObject obj)
        {
            foreach (var (key, value) in obj)
            {
                if (string.Equals(key, "referenceName", StringComparison.Ordinal) && value is JsonValue v && v.TryGetValue<string>(out var s))
                {
                    yield return s;
                }
                else
                {
                    foreach (var nested in FindReferenceNames(value))
                    {
                        yield return nested;
                    }
                }
            }
        }
        else if (node is JsonArray arr)
        {
            foreach (var item in arr)
            {
                foreach (var nested in FindReferenceNames(item))
                {
                    yield return nested;
                }
            }
        }
    }

    private static IEnumerable<(string Name, JsonObject Definition)> EnumerateOperations(JsonObject? container)
    {
        if (container is null)
        {
            yield break;
        }

        foreach (var (name, node) in container)
        {
            if (node is not JsonObject op)
            {
                continue;
            }

            yield return (name, op);
            if (op["actions"] is JsonObject nested)
            {
                foreach (var child in EnumerateOperations(nested))
                {
                    yield return child;
                }
            }

            if (op["else"] is JsonObject elseObj && elseObj["actions"] is JsonObject elseActions)
            {
                foreach (var child in EnumerateOperations(elseActions))
                {
                    yield return child;
                }
            }
        }
    }

    [GeneratedRegex(@"^\$emailPattern = '(.+)'\r?$", RegexOptions.Multiline)]
    private static partial Regex EmailPatternRx();

    [GeneratedRegex(@"Action\s+!in\s+\(([^)]+)\)", RegexOptions.CultureInvariant)]
    private static partial Regex NotInActionRx();

    [GeneratedRegex(@"""([^""]+)""", RegexOptions.CultureInvariant)]
    private static partial Regex QuotedStringRx();

    [GeneratedRegex(@"'([^']+)'", RegexOptions.CultureInvariant)]
    private static partial Regex SingleQuotedStringRx();

    [GeneratedRegex(@"ErrorCode\s*==\s*""([^""]+)""", RegexOptions.CultureInvariant)]
    private static partial Regex ErrorCodeEqualsRx();

    [GeneratedRegex(@"ErrorCode\s+in\s+\(([^)]+)\)", RegexOptions.CultureInvariant)]
    private static partial Regex ErrorCodeInRx();

    [GeneratedRegex(@"var columns = \[(.*?)\]", RegexOptions.Singleline | RegexOptions.CultureInvariant)]
    private static partial Regex AuditColumnsRx();

    [GeneratedRegex(@"\{\s*name:\s*'([^']+)',\s*type:\s*'([^']+)'\s*\}", RegexOptions.CultureInvariant)]
    private static partial Regex AuditColumnEntryRx();

    [GeneratedRegex(@"param protectedRoleIds array = \[(.*?)\]", RegexOptions.Singleline | RegexOptions.CultureInvariant)]
    private static partial Regex ProtectedRoleIdsRx();

    [GeneratedRegex(@"(?m)^\s+label:\s*(.+)$", RegexOptions.CultureInvariant)]
    private static partial Regex YamlLabelRx();

    [GeneratedRegex(@"Get-Answer\s+'([^']+)'", RegexOptions.CultureInvariant)]
    private static partial Regex GetAnswerRx();

    [GeneratedRegex(@"\$changes\s*=\s*@\{(.*?)\}", RegexOptions.Singleline | RegexOptions.CultureInvariant)]
    private static partial Regex ChangesHashtableRx();

    [GeneratedRegex(@"(?m)^\s+'((?:[^']|'')+)'\s*=\s*'([a-z-]+)'", RegexOptions.CultureInvariant)]
    private static partial Regex ChangesEntryRx();

    [GeneratedRegex(@"(?m)^        ([A-Za-z][A-Za-z0-9]*)\s*=\s*@\{", RegexOptions.CultureInvariant)]
    private static partial Regex PsdKeyRx();

    [GeneratedRegex(@"(?m)^        '([a-z0-9-]+)'\s*=\s*@\{", RegexOptions.CultureInvariant)]
    private static partial Regex PsdQuotedKeyRx();

    [GeneratedRegex(@"@appsetting\('([^']+)'\)", RegexOptions.CultureInvariant)]
    private static partial Regex AppSettingRx();

    [GeneratedRegex(@"parameters\('([^']+)'\)", RegexOptions.CultureInvariant)]
    private static partial Regex ParameterRefRx();

    [GeneratedRegex(@"(?m)^\s*(?:-\s*)?uses:\s*([^\s#]+)", RegexOptions.CultureInvariant)]
    private static partial Regex UsesActionRx();

    [GeneratedRegex(@"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$", RegexOptions.CultureInvariant)]
    private static partial Regex PinnedShaRx();

    [GeneratedRegex(@"^  ([A-Za-z0-9_-]+):\s*$")]
    private static partial Regex TopLevelJobRx();

    [GeneratedRegex(@"^(\s*)(?:-\s*)?run:\s*(.*)$")]
    private static partial Regex RunLineRx();

    [GeneratedRegex(@"public\s+[\w?<>]+\s+(\w+)\s*\{\s*get;\s*set;\s*\}", RegexOptions.CultureInvariant)]
    private static partial Regex PublicPropertyRx();

    [GeneratedRegex(@"(?m)(?:^|[{,])\s*(Soar__[A-Za-z0-9_]+)\s*:", RegexOptions.CultureInvariant)]
    private static partial Regex MainBicepSoarSettingRx();

    [GeneratedRegex(@"Soar__Report__Schedule:\s*'([^']+)'", RegexOptions.CultureInvariant)]
    private static partial Regex DefaultReportScheduleRx();

    [GeneratedRegex(@"quickWinOn\(quickWins,\s*'([^']+)'\)", RegexOptions.CultureInvariant)]
    private static partial Regex MainQuickWinOnRx();

    [GeneratedRegex(@"\$Exclude\s*=\s*@\(([^)]+)\)", RegexOptions.CultureInvariant)]
    private static partial Regex ConvertExcludeRx();

    [GeneratedRegex(@"(?ms)^resource (\w+) 'Microsoft\.SecurityInsights/alertRules@[^']+' = \{(.*?)\n\}", RegexOptions.CultureInvariant)]
    private static partial Regex AlertRuleBlockRx();

    [GeneratedRegex(@"(?m)^\s+description:\s*'\$\{uncorrelated\}", RegexOptions.CultureInvariant)]
    private static partial Regex UncorrelatedDescriptionRx();

    [GeneratedRegex(@"(?m)^\s+displayName:\s*'\$\{displayPrefix\}:\s*([^']+)'", RegexOptions.CultureInvariant)]
    private static partial Regex RuleDisplayNameRx();

    [GeneratedRegex(@"Action\s+in\s+\(([^)]+)\)", RegexOptions.CultureInvariant)]
    private static partial Regex ActionInRx();

    [GeneratedRegex(@"Result\s*==\s*""([^""]+)""", RegexOptions.CultureInvariant)]
    private static partial Regex ResultEqualsRx();

    [GeneratedRegex(@"Result\s+in\s+\(([^)]+)\)", RegexOptions.CultureInvariant)]
    private static partial Regex ResultInRx();

    [GeneratedRegex(@"\$row\s*=\s*\[ordered\]@\{(.*?)\n\}", RegexOptions.Singleline | RegexOptions.CultureInvariant)]
    private static partial Regex TestIncidentRowRx();

    [GeneratedRegex(@"(?m)^\s+([A-Za-z][A-Za-z0-9]*)\s*=", RegexOptions.CultureInvariant)]
    private static partial Regex RowKeyRx();

    [GeneratedRegex(@"var labelRoutes = \[(.*?)\n\]", RegexOptions.Singleline | RegexOptions.CultureInvariant)]
    private static partial Regex LabelRoutesRx();

    [GeneratedRegex(@"\{\s*tag:\s*'([^']+)',\s*label:\s*'([^']+)'\s*\}", RegexOptions.CultureInvariant)]
    private static partial Regex LabelRouteEntryRx();

    [GeneratedRegex(@"var playbookRoutes = \[([^\]]+)\]", RegexOptions.CultureInvariant)]
    private static partial Regex PlaybookRoutesRx();

    [GeneratedRegex(@"Tag\s*=\s*'([^']*)'", RegexOptions.CultureInvariant)]
    private static partial Regex ScenarioTagRx();

    [GeneratedRegex(@"label\(\d+,\s*'(soar-[^']+)'\)", RegexOptions.CultureInvariant)]
    private static partial Regex SoarLabelCallRx();

    [GeneratedRegex(@"playbook\([^,]+,\s*[^,]+,\s*'([^']+)'\)", RegexOptions.CultureInvariant)]
    private static partial Regex PlaybookCallRx();

    [GeneratedRegex(@"qw\(quickWins,\s*'([^']+)'\)", RegexOptions.CultureInvariant)]
    private static partial Regex QwCallRx();

    [GeneratedRegex(@"var respondRules = \[(.*?)\n\]", RegexOptions.Singleline | RegexOptions.CultureInvariant)]
    private static partial Regex RespondRulesArrayRx();

    [GeneratedRegex(@"(?ms)^  \{(.*?)^  \}", RegexOptions.CultureInvariant)]
    private static partial Regex IndentedObjectBlockRx();

    [GeneratedRegex(@"(?m)^\s+enabled:\s*([^\n]+)", RegexOptions.CultureInvariant)]
    private static partial Regex RuleEnabledRx();

    [GeneratedRegex(@"az bicep install --version (v\d+\.\d+\.\d+)", RegexOptions.CultureInvariant)]
    private static partial Regex BicepInstallVersionRx();
}
