using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Playbooks;
using Soar.Testing;

namespace Soar.Core.Tests.Playbooks.Json;

/// <summary>The rules a JSON playbook can't loosen, however it's written.</summary>
public class PlaybookPlannerTests
{
    private readonly Kit _kit = new();

    private ResponsePlan Plan(string steps, IncidentContext incident, params (string Fact, FactValue Value)[] given)
    {
        var read = PlaybookReader.Read($$"""{ "id": "p-p", "name": "P", "description": "d", "owner": "o", "trigger": { "everyIncident": true }, "steps": [ {{steps}} ] }""");
        Assert.Empty(read.Errors);
        return _kit.Planner.Plan(read.Playbook!, incident, new PlanOptions(Given: given.ToDictionary(g => g.Fact, g => g.Value)));
    }

    private static IncidentContext With(string fixture, Func<IncidentEnrichment, IncidentEnrichment>? change = null)
    {
        var e = new IncidentEnrichment { EnrichedAt = new DateTimeOffset(2026, 11, 17, 1, 0, 0, TimeSpan.Zero) };
        return Fixtures.Incident(fixture) with { Enrichment = change is null ? e : change(e) };
    }

    [Theory]
    [InlineData(IndicatorType.FileSha256, true, ActionMode.Auto)]
    [InlineData(IndicatorType.Url, true, ActionMode.Auto)]
    [InlineData(IndicatorType.IpAddress, true, ActionMode.RequiresApproval)]
    [InlineData(IndicatorType.DomainName, true, ActionMode.RequiresApproval)]
    [InlineData(IndicatorType.FileSha256, false, ActionMode.RequiresApproval)]
    public void Blocking_is_automatic_only_for_a_known_bad_file_or_url(IndicatorType type, bool match, ActionMode expected)
    {
        var incident = With("ioc-mixed", e => e with { Sources = ["threat intel"] }) with { Indicators = [new(type, "value", match)] };
        Assert.Equal(expected, Assert.Single(Plan("""{ "do": "block-indicator", "approval": "automatic" }""", incident).Steps).Mode);
    }

    [Theory]
    [InlineData("phish-malicious", ActionMode.Auto)]
    [InlineData("phish-user-reported", ActionMode.RequiresApproval)]
    public void Email_is_removed_automatically_only_when_defender_says_its_malicious(string fixture, ActionMode expected) =>
        Assert.All(Plan("""{ "do": "soft-delete-email", "approval": "automatic" }""", With(fixture)).Steps, s => Assert.Equal(expected, s.Mode));

    [Fact]
    public void Another_email_on_the_incident_doesnt_inherit_the_verdict()
    {
        const string Ordinary = "99999999-58d8-43d0-a890-08dc18c52e6d";
        var incident = With("phish-malicious");
        incident = incident with { MailMessages = [.. incident.MailMessages, new(Ordinary, "bob@contoso.com", "news@partner.example", "Minutes", [], null)] };

        var steps = Plan("""{ "do": "soft-delete-email", "approval": "automatic" }""", incident).Steps;

        Assert.Equal(ActionMode.RequiresApproval, steps.Single(s => s.TargetId == Ordinary).Mode);
        Assert.All(steps.Where(s => s.TargetId != Ordinary), s => Assert.Equal(ActionMode.Auto, s.Mode));
    }

    [Fact]
    public void Too_many_mailboxes_needs_a_person()
    {
        _kit.Config.Phishing.MaxCopies = 1;
        Assert.All(Plan("""{ "do": "soft-delete-email" }""", With("phish-malicious")).Steps, s => Assert.Equal(ActionMode.RequiresApproval, s.Mode));
    }

    [Theory]
    [InlineData(true, false, 1)]
    [InlineData(true, true, 0)]
    [InlineData(false, false, 0)]
    public void Never_closes_an_incident_with_a_protected_identity_or_an_unfinished_check(bool ran, bool isProtected, int closes)
    {
        var incident = With("identity-high", e => e with { Sources = ran ? ["protected identities"] : [], ProtectedAccounts = isProtected ? ["alice (protected)"] : [] });
        Assert.Equal(closes, Plan("""{ "do": "close-incident", "with": { "classification": "BenignPositive", "comment": "x" } }""", incident).Steps.Count);
    }

    [Fact]
    public void Closing_needs_every_user_to_match_not_just_one()
    {
        var incident = With("oauth-consent", e => e with { Sources = ["protected identities", "users"] });
        Assert.Equal(2, incident.Accounts.Count);
        incident = incident with
        {
            Enrichment = incident.Enrichment! with
            {
                Users = [.. incident.Accounts.Select((a, i) => new UserEnrichment(a.TargetId, $"u{i}@contoso.com", null, null, null, true, i == 0 ? "none" : "high", []))],
            },
        };
        Assert.Empty(Plan("""{ "do": "close-incident", "when": { "fact": "user.riskLevel", "is": "none" }, "with": { "classification": "BenignPositive", "comment": "x" } }""", incident).Steps);
        Assert.Single(Plan("""{ "do": "tag-incident", "when": { "fact": "user.riskLevel", "is": "none" }, "with": { "tags": ["x"] } }""", incident).Steps);
    }

    [Fact]
    public void Fan_out_caps_apply()
    {
        _kit.Config.FanOut.MaxUsers = 1;
        var plan = Plan("""{ "do": "revoke-sessions" }""", With("oauth-consent"));
        Assert.All(plan.Steps, s => Assert.Equal(ActionMode.RequiresApproval, s.Mode));
        Assert.Contains(plan.Notes, n => n.Contains("over the cap", StringComparison.Ordinal));
    }

    [Fact]
    public void The_first_matching_step_for_a_target_wins()
    {
        const string steps = """
            { "do": "revoke-sessions", "when": { "fact": "user.riskLevel", "is": "high" } },
            { "do": "revoke-sessions", "approval": "required" }
            """;
        Assert.Equal(ActionMode.Auto, Assert.Single(Plan(steps, With("identity-high"), ("user.riskLevel", FactValue.Text("high"))).Steps).Mode);
        Assert.Equal(ActionMode.RequiresApproval, Assert.Single(Plan(steps, With("identity-high"), ("user.riskLevel", FactValue.Text("low"))).Steps).Mode);
    }

    [Fact]
    public void Licences_are_respected()
    {
        _kit.Config.Licences.EntraIdP2 = false;
        _kit.Config.Licences.DefenderForEndpointPlan = 0;
        Assert.Empty(Plan("""{ "do": "confirm-compromised" }""", With("identity-high")).Steps);
        var plan = Plan("""{ "do": "run-av-scan" }""", With("device-malware"));
        Assert.Empty(plan.Steps);
        Assert.Contains(plan.Notes, n => n.Contains("Defender for Endpoint", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Quarantine_targets_each_sha1_on_each_device_and_respects_the_allowlist()
    {
        const string sha1 = "87662bc3d60e4200ceaf7aae249d1c343f4b83c9";
        var incident = With("device-malware") with { Hosts = [new(Kit.Workstation, "ws-0042")], Indicators = [new(IndicatorType.FileSha1, sha1), new(IndicatorType.FileSha256, new string('a', 64))] };
        var step = Assert.Single(Plan("""{ "do": "quarantine-file" }""", incident).Steps);
        Assert.Equal((Kit.Workstation, sha1, ActionMode.RequiresApproval), (step.TargetId, step.Parameters!["sha1"], step.Mode));

        var action = _kit.Actions.Find(ActionNames.QuarantineFile);
        Assert.Equal(ActionStatus.Succeeded, (await action.ExecuteAsync(Kit.Request(Kit.Workstation, Kit.ApproverUpn, step.Parameters), default)).Status);
        Assert.Equal([$"quarantine:{sha1}:{Kit.Workstation}"], _kit.Defender.Calls);

        _kit.Config.Allowlist.FileHashes.Add(sha1);
        Assert.Equal(GuardCodes.Allowlisted, (await action.CheckGuardsAsync(Kit.Request(Kit.Workstation, Kit.ApproverUpn, step.Parameters), default)).Code);
        Assert.Equal(GuardCodes.Protected, (await _kit.Actions.Find(ActionNames.RestrictAppExecution).ExecuteAsync(Kit.Request(Kit.DomainController, Kit.ApproverUpn), default)).ErrorCode);
    }

    [Fact]
    public void Inbox_rules_and_app_consents_carry_what_the_actions_need()
    {
        var incident = With("identity-high", e => e with
        {
            Sources = ["inbox rules", "oauth grants"],
            InboxRules = [new(Kit.AliceId, "r1", "..", true, true, ["x"], "forward out"), new(Kit.AliceId, "r2", "News", true, false, [], "")],
            OAuthGrants = [new("grant-abcdefgh", "app", "Mailer", null, "sp", "graph", "Principal", Kit.AliceId, Kit.AliceUpn, ["Mail.Read"], ["Mail.Read"]),
                new("grant-tenantwide", "app", "Mailer", null, "sp", "graph", "AllPrincipals", null, null, ["Mail.Read"], ["Mail.Read"])],
        });
        var plan = Plan("""{ "do": "delete-inbox-rule" }, { "do": "revoke-oauth-grant" }""", incident);
        Assert.Equal(["r1"], plan.Steps.Where(s => s.ActionName == ActionNames.DeleteInboxRule).Select(s => s.Parameters!["ruleId"]));
        Assert.Equal(["grant-abcdefgh"], plan.Steps.Where(s => s.ActionName == ActionNames.RevokeOAuthGrant).Select(s => s.TargetId));
    }

    [Theory]
    [InlineData(true, 1)]
    [InlineData(false, 0)]
    public void Users_who_clicked_are_only_those_who_reached_the_link_and_only_if_checked(bool isChecked, int users)
    {
        var at = new DateTimeOffset(2026, 11, 17, 1, 0, 0, TimeSpan.Zero);
        var incident = With("phish-malicious", e => e with
        {
            Email = new EmailEnrichment { ClicksChecked = isChecked, Clicks = [new(Kit.BobUpn, "u", "ClickAllowed", [], at, null), new(Kit.BobUpn, "u2", "ClickedThrough", [], at, null), new(Kit.AliceUpn, "u", "ClickBlocked", [], at, null)] },
        });
        var plan = Plan("""{ "do": "revoke-sessions", "to": "usersWhoClicked" }""", incident);
        Assert.Equal(users, plan.Steps.Count);
        Assert.All(plan.Steps, s => Assert.Equal(Kit.BobUpn, s.TargetId));
        Assert.Equal(!isChecked, plan.Notes.Any(n => n.Contains("couldn't be checked", StringComparison.Ordinal)));
    }

    [Theory]
    [InlineData(true, "bob", "bob@contoso.com", "1")]
    [InlineData(true, "", "", "0")]
    [InlineData(true, "nobody named", "", null)]
    [InlineData(false, "", "", null)]
    public void Users_who_opened_a_flagged_attachment_are_a_target_and_nobody_is_only_known_when_checked(bool isChecked, string opened, string targets, string? count)
    {
        var incident = With("phish-malicious", e => e with
        {
            Email = new EmailEnrichment { OpensChecked = isChecked, Opened = opened.Length == 0 ? [] : [new(opened == "bob" ? Kit.BobUpn : null, "ws-1", null), new(opened == "bob" ? Kit.BobUpn : null, "ws-2", null)] },
        });
        var plan = Plan("""{ "do": "revoke-sessions", "to": "usersWhoOpened" }""", incident);
        Assert.Equal(targets, string.Join(',', plan.Steps.Select(s => s.TargetId)));
        Assert.Equal(!isChecked, plan.Notes.Any(n => n.Contains("couldn't be checked", StringComparison.Ordinal)));
        var value = PlaybookFacts.Read("incident.usersWhoOpenedCount", new FactContext(incident, new Soar.Core.Options.SoarOptions()));
        Assert.Equal(count, value.Known ? Assert.Single(value.Items) : null);
    }

    [Theory]
    [InlineData(false, 0, "0")]
    [InlineData(false, 1, null)]
    [InlineData(true, 1, "1")]
    public void Nobody_clicked_is_only_known_when_every_click_says_who(bool bobClicked, int unattributed, string? expected)
    {
        var at = new DateTimeOffset(2026, 11, 17, 1, 0, 0, TimeSpan.Zero);
        var incident = With("phish-malicious", e => e with
        {
            Email = new EmailEnrichment { ClicksChecked = true, UnattributedClicks = unattributed, Clicks = bobClicked ? [new(Kit.BobUpn, "u", "ClickAllowed", [], at, null)] : [] },
        });

        var value = PlaybookFacts.Read("incident.usersWhoClickedCount", new FactContext(incident, new Soar.Core.Options.SoarOptions()));
        Assert.Equal(expected, value.Known ? Assert.Single(value.Items) : null);
    }

    [Theory]
    [InlineData("delete-inbox-rule", "Inbox rules couldn't be listed")]
    [InlineData("revoke-oauth-grant", "App consents couldn't be listed")]
    [InlineData("quarantine-file", "No file SHA-1")]
    public void Says_so_when_there_is_nothing_to_act_on(string action, string note)
    {
        var plan = Plan($$"""{ "do": "{{action}}" }""", With("device-malware") with { Indicators = [] });
        Assert.Empty(plan.Steps);
        Assert.Contains(plan.Notes, n => n.Contains(note, StringComparison.Ordinal));
        Assert.False(plan.Quiet);
    }

    [Fact]
    public void A_device_defender_doesnt_know_is_noted_not_acted_on()
    {
        var plan = Plan("""{ "do": "isolate-device" }""", With("device-malware") with { Hosts = [new(null, "printer-1")] });
        Assert.Empty(plan.Steps);
        Assert.Contains(plan.Notes, n => n.StartsWith("printer-1 has no Defender machine ID", StringComparison.Ordinal));
    }

    [Fact]
    public void Incident_text_in_a_message_stays_plain_text()
    {
        var incident = With("identity-high") with { Title = "{{user.name}} [click](https://evil.example)" };
        var step = Assert.Single(Plan("""{ "do": "notify-teams", "with": { "message": "About: {{incident.title}}" } }""", incident).Steps);
        // The title isn't expanded a second time.
        Assert.Equal("About: {{user.name}} [click](https://evil.example)", step.Parameters!["message"]);
        var card = Soar.Core.Cards.SoarCards.Notify(incident, Soar.Core.Cards.NotifyKind.Playbook, [], step.Parameters["message"], "p-p").ToJsonString();
        Assert.DoesNotContain("{{", card, StringComparison.Ordinal);
    }
}

public class PlaybookBundleTests
{
    private static string Bundle(string playbooks, string tenant = Kit.TenantId, int version = 1) =>
        $$"""{ "formatVersion": {{version}}, "client": "acme", "tenantId": "{{tenant}}", "commit": "abc", "playbooks": [ {{playbooks}} ] }""";

    private static string Entry(string id, string mode = "DryRun", string step = """{ "do": "revoke-sessions" }""") =>
        $$"""{ "mode": "{{mode}}", "definition": { "id": "{{id}}", "name": "N", "description": "D", "owner": "O", "trigger": { "everyIncident": true }, "steps": [ {{step}} ] } }""";

    [Theory]
    [InlineData("domain", IndicatorType.DomainName)]
    [InlineData("ip", IndicatorType.IpAddress)]
    [InlineData("url", IndicatorType.Url)]
    [InlineData("file", IndicatorType.FileMd5)]
    public void Must_have_checks_for_that_kind_of_thing(string name, IndicatorType type)
    {
        var trigger = new PlaybookTrigger { MustHave = [name] };
        Assert.True(trigger.Matches(new IncidentContext { IncidentArmId = "x", Indicators = [new(type, "v")] }));
        Assert.False(trigger.Matches(new IncidentContext { IncidentArmId = "x" }));
    }

    [Fact]
    public void One_bad_playbook_doesnt_stop_the_others()
    {
        var set = PlaybookBundle.Read(Bundle(string.Join(',', Entry("good-one"), Entry("bad-one", step: """{ "do": "from-the-future" }"""), Entry("off-one", "Off"), Entry("good-one"), Entry("odd-one", "Maybe"))), Kit.TenantId, out var error);
        Assert.Null(error);
        Assert.Equal(["good-one"], set!.Playbooks.Select(p => p.Definition.Id));
        Assert.Equal(3, set.Rejected.Count);
        Assert.Contains(set.Rejected, r => r.StartsWith("bad-one:", StringComparison.Ordinal) && r.Contains("update this client", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("other tenant")]
    [InlineData("no tenant configured")]
    [InlineData("newer format")]
    [InlineData("not json")]
    public void A_bundle_that_isnt_ours_is_refused_whole(string problem)
    {
        var (json, tenant) = problem switch
        {
            "other tenant" => (Bundle(Entry("a-a"), "99999999-aaaa-bbbb-cccc-1234567890ab"), Kit.TenantId),
            "no tenant configured" => (Bundle(Entry("a-a"), ""), ""),
            "newer format" => (Bundle(Entry("a-a"), version: 2), Kit.TenantId),
            _ => ("<html>", Kit.TenantId),
        };
        Assert.Null(PlaybookBundle.Read(json, tenant, out var error));
        Assert.NotNull(error);
    }
}
