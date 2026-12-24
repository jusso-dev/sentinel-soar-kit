using Soar.Core.Model;
using Soar.Core.State;
using Soar.Core.Workflow;
using Soar.Testing;

namespace Soar.Core.Tests.Workflow;

/// <summary>Which alerts a playbook is for, and which still need a run (DESIGN.md 5.7).</summary>
public class AlertRoutingTests
{
    private const string Mdo = "Microsoft Defender for Office 365";
    private const string Mdca = "Microsoft Defender for Cloud Apps";
    private const string Sentinel = "Microsoft Sentinel";

    private static IncidentContext Incident(params IncidentAlert[] alerts) => new()
    {
        IncidentArmId = Kit.IncidentArmId,
        Title = "Multi-stage incident",
        Alerts = alerts,
        AlertCount = alerts.Length,
    };

    private static IncidentAlert Alert(string id, string name, string? product, string? rule = null) => new(id, name, rule, product);

    private static string Matched(string playbook, params IncidentAlert[] alerts)
    {
        var match = AlertRouting.ForBuiltIn(playbook, Incident(alerts));
        return match.Applies ? string.Join(",", match.Alerts.Select(a => a.Id)) : "no";
    }

    [Theory]
    [InlineData("Email reported by user as malware or phish", Mdo, "a")]
    [InlineData("Email messages containing MALICIOUS URL removed after delivery", "Office 365 Advanced Threat Protection", "a")]
    [InlineData("User restricted from sending email", Mdo, "no")]
    public void Phishing_needs_a_phishing_alert_from_defender_for_office(string name, string product, string expected) =>
        Assert.Equal(expected, Matched(PlaybookTypes.RespondEmail, Alert("a", name, product)));

    [Fact]
    public void Name_and_product_must_be_on_the_same_alert() =>
        Assert.Equal("no", Matched(PlaybookTypes.RespondEmail, Alert("a", "User restricted from sending email", Mdo), Alert("b", "Malware was detected on a device", "Microsoft Defender for Endpoint")));

    [Fact]
    public void Each_playbook_takes_only_its_own_alerts_from_a_merged_incident()
    {
        var merged = Fixtures.Incident("merged");
        string Names(string playbook) => string.Join(",", AlertRouting.ForBuiltIn(playbook, merged).Alerts.Select(a => a.Name.Split(' ')[0]));
        Assert.Equal(("Anomalous", "Malware", "Email"), (Names(PlaybookTypes.RespondUser), Names(PlaybookTypes.RespondDevice), Names(PlaybookTypes.RespondEmail)));
        Assert.False(AlertRouting.ForBuiltIn(PlaybookTypes.RespondInboxRule, merged).Applies);
        Assert.Equal(3, AlertRouting.ForBuiltIn(PlaybookTypes.RespondIoc, merged).Alerts.Count);
    }

    [Fact]
    public void The_kits_own_consent_rule_counts_even_next_to_an_unrelated_cloud_apps_alert() =>
        Assert.Equal("b", Matched(PlaybookTypes.RespondOAuthConsent,
            Alert("a", "Mass download", Mdca), Alert("b", "Mail Helper for alice@contoso.com", Sentinel, "SOAR: risky OAuth app consent")));

    /// <summary>By hand, or from a client's own automation rule: none of the products are ones the kit's rule fires on.</summary>
    [Theory]
    [InlineData(PlaybookTypes.RespondUser)]
    [InlineData(PlaybookTypes.RespondEmail)]
    [InlineData(PlaybookTypes.RespondOAuthConsent)]
    public void Pointed_at_another_kind_of_incident_it_takes_the_whole_incident(string playbook) =>
        Assert.Equal("a,b", Matched(playbook, Alert("a", "Our own rule", Sentinel, "Our own rule"), Alert("b", "Another", Sentinel, "Another")));

    /// <summary>
    /// An alert that doesn't name its product could be this playbook's or not. Taking the whole incident as if someone had
    /// pointed at it would act on people who are only on the other alerts.
    /// </summary>
    [Theory]
    [InlineData(null, "Microsoft Defender for Identity|Microsoft Defender for Endpoint", true)]
    [InlineData(null, "Microsoft Defender for Identity", false)]
    [InlineData(Sentinel, "Microsoft Sentinel", false)]
    public void Not_knowing_which_product_an_alert_is_from_is_said(string? product, string onIncident, bool unsure)
    {
        var incident = Incident(Alert("a", "One", product), Alert("b", "Two", product)) with { ProductNames = onIncident.Split('|') };
        var match = AlertRouting.ForBuiltIn(PlaybookTypes.RespondUser, incident);
        Assert.Equal((true, 2, unsure), (match.Applies, match.Alerts.Count, match.Unsure));
    }

    [Fact]
    public void Alerts_that_are_counted_but_not_listed_start_a_run_when_there_are_more_of_them()
    {
        string Instance(string playbook, int count) => Assert.Single(AlertRouting.Plan(Incident() with { AlertCount = count }, playbook, [], [])).InstanceId;
        Assert.Equal(Instance(PlaybookTypes.RespondUser, 2), Instance(PlaybookTypes.RespondUser, 2));
        Assert.NotEqual(Instance(PlaybookTypes.RespondUser, 2), Instance(PlaybookTypes.RespondUser, 3));
        Assert.Equal(Instance(PlaybookTypes.Notify, 2), Instance(PlaybookTypes.Notify, 3));
    }

    [Fact]
    public void An_incident_with_no_alerts_is_one_run_for_the_whole_incident()
    {
        var incident = Incident();
        Assert.True(AlertRouting.ForBuiltIn(PlaybookTypes.RespondEmail, incident).Applies);
        var run = Assert.Single(AlertRouting.Plan(incident, PlaybookTypes.RespondEmail, [], []));
        Assert.Equal((IncidentWorkflow.InstanceIdFor(Kit.IncidentArmId, PlaybookTypes.RespondEmail), null, false, true), (run.InstanceId, run.AlertIds, run.FollowUp, run.IsNew));
    }

    private static readonly IncidentAlert A = Alert("a", "A", null);
    private static readonly IncidentAlert B = Alert("b", "B", null);

    private static HandledAlert Handled(string alert, string instance, string playbook = "p", string correlation = "c") => new(alert, playbook, Kit.IncidentArmId, instance, correlation);

    [Fact]
    public void First_run_covers_every_matching_alert_and_the_same_trigger_gives_the_same_run()
    {
        var first = Assert.Single(AlertRouting.Plan(Incident(A, B), "p", [A, B], []));
        Assert.Equal(["a", "b"], first.AlertIds!);
        Assert.False(first.FollowUp);
        Assert.Equal(first.InstanceId, Assert.Single(AlertRouting.Plan(Incident(B, A), "p", [B, A], [])).InstanceId);
    }

    [Fact]
    public void A_new_alert_gets_a_run_of_its_own()
    {
        var runs = AlertRouting.Plan(Incident(A, B), "p", [A, B], [Handled("a", "first"), Handled("b", "other", playbook: "q")]);
        Assert.Equal(("first", false), (runs[0].InstanceId, runs[0].IsNew));
        Assert.Equal((true, true), (runs[1].FollowUp, runs[1].IsNew));
        Assert.Equal(["b"], runs[1].AlertIds!);
        Assert.NotEqual("first", runs[1].InstanceId);
    }

    /// <summary>The alert's ID is what counts, so one that moved here when Defender merged incidents isn't handled twice.</summary>
    [Fact]
    public void Alerts_handled_on_another_incident_are_not_new_here()
    {
        var moved = Handled("a", "first") with { IncidentArmId = Kit.IncidentArmId[..^1] + "9" };
        Assert.All(AlertRouting.Plan(Incident(A), "p", [A], [moved]), r => Assert.False(r.IsNew));
    }

    [Fact]
    public void A_run_that_started_twice_after_failing_is_still_one_run() =>
        Assert.Equal(["a", "b"], Assert.Single(AlertRouting.Plan(Incident(A, B), "p", [A, B],
            [Handled("a", "i"), Handled("b", "i"), Handled("a", "i", correlation: "again"), Handled("b", "i", correlation: "again")])).AlertIds!.Order());
}
