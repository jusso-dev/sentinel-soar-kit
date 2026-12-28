using System.Text.Json.Nodes;
using Soar.Core.Model;
using Soar.Core.Parsing;
using Soar.Core.Workflow;
using Soar.Testing;

namespace Soar.Core.Tests.Parsing;

/// <summary>A mailbox on an alert is the suspect's or a victim's, and only the alert's name says which.</summary>
public class MailboxOwnerTests
{
    private readonly Kit _kit = new();

    private static JsonObject Mailbox(string? upn, string? objectId = null, string? address = null) => new()
    {
        ["kind"] = "Mailbox",
        ["properties"] = new JsonObject { ["upn"] = upn, ["externalDirectoryObjectId"] = objectId, ["mailboxPrimaryAddress"] = address },
    };

    private static IncidentContext Incident(string[] alerts, params JsonObject[] entities)
    {
        var json = JsonNode.Parse(Fixtures.Json("inbox-rule"))!;
        var properties = json["object"]!["properties"]!;
        var template = properties["alerts"]![0]!;
        properties["relatedEntities"] = new JsonArray([.. entities]);
        properties["additionalData"]!["alertsCount"] = alerts.Length;
        properties["alerts"] = new JsonArray([.. alerts.Select((name, i) =>
        {
            var alert = template.DeepClone();
            alert["properties"]!["alertDisplayName"] = name;
            alert["properties"]!["systemAlertId"] = $"d0d0d0d0-0110-4000-8000-00000000011{i}";
            return alert;
        })]);
        Assert.True(SentinelIncidentParser.TryParse(json.ToJsonString(), out var incident, out var error), error);
        return incident!;
    }

    [Theory]
    [InlineData("Suspicious email forwarding activity", true)]
    [InlineData("Creation of forwarding/redirect rule", true)]
    [InlineData("Suspicious inbox manipulation rule", true)]
    [InlineData("User restricted from sending email", true)]
    [InlineData("Suspicious email sending patterns detected", true)]
    [InlineData("Email messages containing malicious URL removed after delivery", false)]
    [InlineData("A user clicked through to a potentially malicious URL", false)]
    [InlineData("Tenant restricted from sending email", false)]
    public void The_owner_is_the_account_only_when_the_alert_is_about_what_the_mailbox_does(string alert, bool account)
    {
        var incident = Incident([alert], Mailbox(Kit.AliceUpn, Kit.AliceId));
        Assert.Equal(account ? [new AccountEntity(Kit.AliceUpn, Kit.AliceId)] : [], incident.Accounts);
        Assert.Equal([new AccountEntity(Kit.AliceUpn, Kit.AliceId)], incident.Mailboxes);
    }

    [Fact]
    public void The_same_person_as_account_and_mailbox_is_one_account()
    {
        var account = new JsonObject { ["kind"] = "Account", ["properties"] = new JsonObject { ["accountName"] = "alice", ["upnSuffix"] = "contoso.com" } };
        Assert.Equal([new AccountEntity(Kit.AliceUpn, Kit.AliceId)], Incident(["Suspicious email forwarding activity"], account, Mailbox(Kit.AliceUpn, Kit.AliceId)).Accounts);
    }

    /// <summary>A mailbox's address can differ from its owner's sign-in name, and be somebody else's.</summary>
    [Fact]
    public void An_address_alone_names_nobody() =>
        Assert.Empty(Incident(["Suspicious email forwarding activity"], Mailbox(null, "00000000-0000-0000-0000-000000000000", Kit.AliceUpn)).Accounts);

    [Fact]
    public async Task On_a_mixed_incident_only_the_forwarding_alerts_owner_counts()
    {
        var incident = Incident(["Email messages containing malware removed after delivery", "Suspicious email forwarding activity"],
            Mailbox(Kit.BobUpn, Kit.BobId), Mailbox(Kit.AliceUpn, Kit.AliceId));
        Assert.Empty(incident.Accounts);
        var forwarding = incident.Alerts[1].Id;
        _kit.SentinelLogs.Respond = _ => [new() { ["SystemAlertId"] = forwarding, ["Entities"] = $$"""[{"Type":"mailbox","Upn":"{{Kit.AliceUpn}}"}]""" }];
        _kit.MailboxRules.Rules[Kit.AliceId] = [FakeMailboxRules.Rule("AQAAAJ5dZp8=", "..", forwardTo: ["x@evil.example"])];

        var plan = await _kit.Workflow.PlanAsync(new WorkflowInput(incident, PlaybookTypes.RespondInboxRule, "c") { AlertIds = [forwarding] }, default);

        Assert.Equal((ActionNames.DeleteInboxRule, Kit.AliceId), Assert.Single(plan.Plan.Steps.Where(s => s.ActionName == ActionNames.DeleteInboxRule).Select(s => (s.ActionName, s.TargetId))));
        Assert.DoesNotContain(plan.Plan.Steps, s => s.TargetId == Kit.BobId);
    }
}
