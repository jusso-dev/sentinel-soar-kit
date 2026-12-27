using System.Globalization;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Kusto.Language;
using Soar.Core.Audit;
using Soar.Core.Model;
using Soar.Core.Options;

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

                var waitAction = actions["Post_adaptive_card_and_wait_for_a_response"]?.AsObject();
                Assert.NotNull(waitAction);
                var waitTimeout = (string?)waitAction["limit"]?["timeout"] ?? "";
                Assert.Contains("coalesce(triggerBody()?['timeoutMinutes']", waitTimeout, StringComparison.Ordinal);

                var schemaProps = triggers["manual"]?["inputs"]?["schema"]?["properties"]?.AsObject();
                Assert.NotNull(schemaProps);
                Assert.True(schemaProps.ContainsKey("playbook"), "approval trigger schema should declare 'playbook' matching ApprovalWorkflowClient.");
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
}
