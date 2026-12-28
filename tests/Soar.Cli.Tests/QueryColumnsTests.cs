using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Kusto.Language;
using Kusto.Language.Symbols;
using Soar.Core.Queries;

namespace Soar.Cli.Tests;

/// <summary>
/// Every query the kit sends or deploys, checked by Microsoft's parser against the columns and types Microsoft documents for
/// each table (learn.microsoft.com/defender-xdr/advanced-hunting-schema-tables and
/// learn.microsoft.com/azure/azure-monitor/reference/tables-category). A wrong column otherwise only shows in a tenant.
/// Only the columns that are useful here are listed.
/// </summary>
public sealed partial class QueryColumnsTests
{
    private static readonly GlobalState Hunting = Tables(
        ("EmailEvents", "Timestamp:datetime, NetworkMessageId:string, InternetMessageId:string, SenderMailFromAddress:string, SenderFromAddress:string, SenderFromDomain:string, SenderIPv4:string, SenderIPv6:string, RecipientEmailAddress:string, RecipientObjectId:string, Subject:string, EmailDirection:string, DeliveryAction:string, DeliveryLocation:string, ThreatTypes:string, ThreatNames:string, DetectionMethods:string, ConfidenceLevel:string, AuthenticationDetails:string, AttachmentCount:int, UrlCount:int, LatestDeliveryLocation:string, LatestDeliveryAction:string, ReportId:string"),
        ("EmailPostDeliveryEvents", "Timestamp:datetime, NetworkMessageId:string, InternetMessageId:string, Action:string, ActionType:string, ActionTrigger:string, ActionResult:string, RecipientEmailAddress:string, DeliveryLocation:string, ThreatTypes:string, DetectionMethods:string, ReportId:string"),
        ("EmailUrlInfo", "Timestamp:datetime, NetworkMessageId:string, Url:string, UrlDomain:string, UrlLocation:string, ReportId:string"),
        ("EmailAttachmentInfo", "Timestamp:datetime, NetworkMessageId:string, SenderFromAddress:string, RecipientEmailAddress:string, FileName:string, FileType:string, SHA256:string, FileSize:long, ThreatTypes:string, ThreatNames:string, DetectionMethods:string, ReportId:string"),
        ("UrlClickEvents", "Timestamp:datetime, Url:string, ActionType:string, AccountUpn:string, Workload:string, NetworkMessageId:string, ThreatTypes:string, DetectionMethods:string, IPAddress:string, IsClickedThrough:bool, UrlChain:string, ReportId:string"),
        ("EntraIdSignInEvents", "Timestamp:datetime, Application:string, ApplicationId:string, LogonType:string, ErrorCode:int, CorrelationId:string, AccountDisplayName:string, AccountObjectId:string, AccountUpn:string, DeviceName:string, IPAddress:string, Country:string, State:string, City:string, RiskLevelDuringSignIn:int, ReportId:string"),
        ("DeviceFileEvents", "Timestamp:datetime, DeviceId:string, DeviceName:string, ActionType:string, FileName:string, FolderPath:string, SHA1:string, SHA256:string, MD5:string, InitiatingProcessAccountUpn:string, InitiatingProcessFileName:string, ReportId:long"),
        ("DeviceProcessEvents", "Timestamp:datetime, DeviceId:string, DeviceName:string, ActionType:string, FileName:string, FolderPath:string, SHA1:string, SHA256:string, MD5:string, AccountName:string, AccountUpn:string, InitiatingProcessAccountUpn:string, ReportId:long"));

    private static readonly GlobalState Sentinel = Tables(
        ("SecurityIncident", "TimeGenerated:datetime, IncidentName:string, IncidentNumber:int, Title:string, Description:string, Severity:string, Status:string, Classification:string, ClassificationComment:string, ClassificationReason:string, Owner:dynamic, ProviderName:string, ProviderIncidentId:string, FirstActivityTime:datetime, LastActivityTime:datetime, FirstModifiedTime:datetime, LastModifiedTime:datetime, CreatedTime:datetime, ClosedTime:datetime, AlertIds:dynamic, Comments:dynamic, Labels:dynamic, IncidentUrl:string, AdditionalData:dynamic, ModifiedBy:string"),
        ("SecurityAlert", "TimeGenerated:datetime, DisplayName:string, AlertName:string, AlertSeverity:string, Description:string, ProviderName:string, VendorName:string, VendorOriginalId:string, SystemAlertId:string, AlertType:string, StartTime:datetime, EndTime:datetime, ExtendedProperties:string, Entities:string, ProductName:string, Status:string, CompromisedEntity:string, Tactics:string, Techniques:string"),
        ("SentinelHealth", "TimeGenerated:datetime, OperationName:string, SentinelResourceId:string, SentinelResourceName:string, SentinelResourceType:string, SentinelResourceKind:string, Status:string, Description:string, Reason:string, ExtendedProperties:dynamic"),
        ("SigninLogs", "TimeGenerated:datetime, UserPrincipalName:string, UserId:string, UserDisplayName:string, IPAddress:string, AppDisplayName:string, AppId:string, ResultType:string, ResultDescription:string, Location:string, LocationDetails:dynamic, CorrelationId:string, RiskLevelDuringSignIn:string"),
        ("AADNonInteractiveUserSignInLogs", "TimeGenerated:datetime, UserPrincipalName:string, UserId:string, UserDisplayName:string, IPAddress:string, AppDisplayName:string, AppId:string, ResultType:string, ResultDescription:string, Location:string, LocationDetails:string, CorrelationId:string"),
        ("AuditLogs", "TimeGenerated:datetime, OperationName:string, Category:string, Result:string, ResultReason:string, InitiatedBy:dynamic, TargetResources:dynamic, AdditionalDetails:dynamic, CorrelationId:string, ActivityDateTime:datetime, ActivityDisplayName:string"),
        ("FunctionAppLogs", "TimeGenerated:datetime, AppName:string, Category:string, FunctionName:string, FunctionInvocationId:string, HostInstanceId:string, HostVersion:string, Level:string, LevelId:int, Message:string, ExceptionType:string, ExceptionMessage:string, ExceptionDetails:string"),
        ("ThreatIntelIndicators", "TimeGenerated:datetime, Id:string, IsActive:bool, IsDeleted:bool, Revoked:bool, ValidFrom:datetime, ValidUntil:datetime, ObservableKey:string, ObservableValue:string, Confidence:int, Pattern:string"),
        ("SoarAudit_CL", AuditColumns()));

    public static TheoryData<string, string> Responder()
    {
        var day = TimeSpan.FromDays(1);
        return new()
        {
            { "sign-ins", HuntingQueries.SignIns(new Soar.Core.Options.EnrichmentOptions().SignInTable, ["a@contoso.com"], day) },
            { "file prevalence", HuntingQueries.FilePrevalence(["aa"], day) },
            { "email copies", HuntingQueries.EmailCopies(["id"], [("a@b.example", "s")], ["b.example"], ["aa"], day, 10) },
            { "artefacts", HuntingQueries.MessageArtefacts(["id"], day) },
            { "attachment opens", HuntingQueries.AttachmentOpens(["aa"], day) },
            { "clicks", HuntingQueries.UrlClicks(["id"], day) },
        };
    }

    public static TheoryData<string, string> Workspace()
    {
        var week = TimeSpan.FromDays(7);
        var data = new TheoryData<string, string>
        {
            { "related incidents", SentinelQueries.RelatedIncidents("i", ["k"], ["v"], week) },
            { "alert entities", SentinelQueries.AlertEntities(["id"], week) },
            { "audit summary", SentinelQueries.AuditSummary(week) },
            { "health", SentinelQueries.Health(week) },
            { "also relying", SentinelQueries.AlsoRelyingOn(["/i"], ["disable-user"], ["a@contoso.com"], week) },
            { "blocks ending", SentinelQueries.BlocksEnding(30) },
            { "incident summary", SentinelQueries.IncidentSummary(week) },
        };
        foreach (var file in new[] { "sentinelAnalyticsRules.bicep", "monitoringAlerts.bicep" })
        {
            var bicep = File.ReadAllText(Path.Combine(RepoRoot(), "infra", "modules", file));
            var found = BicepQuery().Matches(bicep);
            Assert.Equal(Regex.Count(bicep, @"^\s*query:", RegexOptions.Multiline), found.Count);
            foreach (Match m in found)
            {
                data.Add($"{file} line {bicep[..m.Index].Count(c => c == '\n') + 1}", m.Groups[1].Value
                    .Replace("__THRESHOLD__", "5", StringComparison.Ordinal)
                    .Replace("__APP_NAME__", "app", StringComparison.Ordinal)
                    .Replace("__ACCOUNTS__", "[\"a\"]", StringComparison.Ordinal)
                    .Replace("__ROLES__", "[\"a\"]", StringComparison.Ordinal)
                    .Replace("__SCOPES__", "[\"a\"]", StringComparison.Ordinal));
            }
        }

        foreach (var item in JsonNode.Parse(File.ReadAllText(Path.Combine(RepoRoot(), "infra", "workbooks", "soar-operations.json")))!["items"]!.AsArray())
        {
            if ((string?)item?["content"]?["query"] is { } query)
            {
                data.Add($"workbook: {item["name"]}", query.Replace("{Playbook}", "'*'", StringComparison.Ordinal));
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Responder))]
    public void Hunting_queries_use_columns_that_exist(string name, string query) => AssertFits(Hunting, name, query);

    [Theory]
    [MemberData(nameof(Workspace))]
    public void Workspace_queries_use_columns_that_exist(string name, string query) => AssertFits(Sentinel, name, query);

    [Fact]
    public void A_wrong_column_is_noticed() =>
        Assert.Contains(Problems(Hunting, "EmailEvents | where Recipient == 'a'"), p => p.Contains("Recipient", StringComparison.Ordinal));

    /// <summary>An alert that looks for a function or a log line by name goes quiet when somebody renames it.</summary>
    [Fact]
    public void Alerts_look_for_names_the_responder_uses()
    {
        var alerts = File.ReadAllText(Path.Combine(RepoRoot(), "infra", "modules", "monitoringAlerts.bicep"));
        var source = string.Concat(new[] { "Soar.Responder", "Soar.Clients" }
            .SelectMany(p => Directory.EnumerateFiles(Path.Combine(RepoRoot(), "src", p), "*.cs", SearchOption.AllDirectories)).Select(File.ReadAllText));
        var functions = Regex.Matches(alerts, @"FunctionName == ""(\w+)""").Select(m => $"[Function(\"{m.Groups[1].Value}\")]");
        var messages = Regex.Matches(alerts, @"Message has ""([^""]+)""").Select(m => $"\"{m.Groups[1].Value}");
        string[] names = [.. functions, .. messages];
        Assert.Equal(4, names.Length);
        Assert.All(names, n => Assert.Contains(n, source, StringComparison.Ordinal));
    }

    private static void AssertFits(GlobalState tables, string name, string query)
    {
        var problems = Problems(tables, query);
        Assert.True(problems.Count == 0, $"{name}: {string.Join("; ", problems)}\n{query}");
    }

    private static List<string> Problems(GlobalState tables, string query) =>
        [.. KustoCode.ParseAndAnalyze(query, tables).GetDiagnostics().Where(d => d.Severity == "Error").Select(d => $"{d.Message} at '{query.Substring(d.Start, Math.Min(40, query.Length - d.Start))}'")];

    private static GlobalState Tables(params (string Name, string Columns)[] tables) =>
        GlobalState.Default.WithDatabase(new DatabaseSymbol("db", [.. tables.Select(t => new TableSymbol(t.Name, $"({t.Columns})"))]));

    /// <summary>The kit's own table, from the Bicep that creates it.</summary>
    private static string AuditColumns()
    {
        var bicep = File.ReadAllText(Path.Combine(RepoRoot(), "infra", "modules", "auditTable.bicep"));
        var columns = AuditColumn().Matches(bicep).Select(m => $"{m.Groups[1].Value}:{m.Groups[2].Value.ToLowerInvariant()}").Distinct().ToList();
        Assert.InRange(columns.Count, 10, 40);
        return string.Join(", ", columns);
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

    [GeneratedRegex(@"^\s*query:\s*(?:replace\()?'''\r?\n(.*?)'''", RegexOptions.Multiline | RegexOptions.Singleline)]
    private static partial Regex BicepQuery();

    [GeneratedRegex(@"name:\s*'(\w+)',?\s*type:\s*'(\w+)'")]
    private static partial Regex AuditColumn();
}
