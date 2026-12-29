using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Testing;

namespace Soar.Core.Tests.Playbooks;


/// <summary>Decision rules for the notify playbook (7.3, 7.7, 7.8, 7.10), phishing (7.1), inbox rules (7.6) and consent (7.9).</summary>
public class NotifyDecisionTests
{
    private readonly Kit _kit = new();
    private static readonly DateTimeOffset MondayMorningUtc = new(2026, 11, 16, 9, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset SundayNightUtc = new(2026, 11, 15, 22, 0, 0, TimeSpan.Zero);

    private Soar.Core.Decisions.ResponsePlan Plan(string fixture, DateTimeOffset? now = null, Func<IncidentContext, IncidentContext>? change = null, IncidentEnrichment? enrichment = null)
    {
        var incident = Fixtures.Incident(fixture) with
        {
            Enrichment = (enrichment ?? new IncidentEnrichment()) with { EnrichedAt = now ?? MondayMorningUtc, Sources = enrichment?.Sources ?? ["protected identities"] },
        };
        return _kit.Decisions.Plan(change?.Invoke(incident) ?? incident, PlaybookTypes.Notify);
    }

    private static string? Kind(Soar.Core.Decisions.ResponsePlan plan) =>
        plan.Steps.SingleOrDefault(s => s.ActionName == ActionNames.NotifyTeams)?.Parameters?["kind"];

    [Fact]
    public void High_gets_a_card_any_time() => Assert.Equal("Severity", Kind(Plan("identity-high", SundayNightUtc)));

    [Fact]
    public void Medium_gets_a_card_only_in_business_hours()
    {
        Assert.Equal("Severity", Kind(Plan("identity-medium", MondayMorningUtc)));
        var night = Plan("identity-medium", SundayNightUtc);
        Assert.Null(Kind(night));
        Assert.Contains(night.Notes, n => n.Contains("outside business hours", StringComparison.Ordinal));
    }

    [Fact]
    public void Business_hours_use_the_configured_time_zone()
    {
        // 22:00 UTC Sunday is 09:00 Monday in Sydney (AEDT, UTC+11).
        _kit.Config.BusinessHours.TimeZone = "Australia/Sydney";
        Assert.Equal("Severity", Kind(Plan("identity-medium", SundayNightUtc)));
        Assert.Null(Kind(Plan("identity-medium", MondayMorningUtc)));
    }

    [Fact]
    public void Windows_time_zone_ids_work_too()
    {
        _kit.Config.BusinessHours.TimeZone = "AUS Eastern Standard Time";
        Assert.Equal("Severity", Kind(Plan("identity-medium", SundayNightUtc)));
    }

    [Fact]
    public void Unknown_time_zone_sends_the_card_rather_than_hiding_it()
    {
        _kit.Config.BusinessHours.TimeZone = "Mars/Olympus_Mons";
        Assert.Equal("Severity", Kind(Plan("identity-medium", SundayNightUtc)));
    }

    [Theory]
    [InlineData("device-low")]
    [InlineData("known-benign")]
    public void Low_and_informational_get_no_card(string fixture) => Assert.Null(Kind(Plan(fixture)));

    [Fact]
    public void Break_glass_label_gets_a_priority_card_and_no_action()
    {
        var plan = Plan("breakglass-signin");
        var step = Assert.Single(plan.Steps);
        Assert.Equal(("BreakGlass", "true"), (step.Parameters!["kind"], step.Parameters["priority"]));
        Assert.Equal(ActionMode.Notify, step.Mode);
    }

    [Fact]
    public void Privileged_role_label_gets_a_priority_card() => Assert.Equal("PrivilegedRole", Kind(Plan("privileged-role")));

    [Fact]
    public void Priority_quick_win_off_falls_back_to_the_severity_card()
    {
        _kit.Config.QuickWins[Soar.Core.Model.QuickWins.BreakGlassPage] = false;
        Assert.Equal("Severity", Kind(Plan("breakglass-signin")));
    }

    [Fact]
    public void Severity_notify_off_means_no_card()
    {
        _kit.Config.QuickWins[Soar.Core.Model.QuickWins.SeverityNotify] = false;
        Assert.Empty(Plan("identity-high").Steps);
    }

    private KnownBenignRule Nessus(Action<KnownBenignRule>? change = null)
    {
        var rule = new KnownBenignRule
        {
            Name = "Nessus", AlertNamePattern = "Nessus scan from *", Owner = "secops@contoso.com",
            AddedOn = MondayMorningUtc.AddDays(-30), ReviewBy = MondayMorningUtc.AddDays(60),
        };
        change?.Invoke(rule);
        _kit.Config.NoiseReduction.KnownBenign.Add(rule);
        return rule;
    }

    [Fact]
    public void Known_benign_match_closes_as_benign_positive()
    {
        Nessus();
        var step = Assert.Single(Plan("known-benign").Steps);
        Assert.Equal(ActionNames.CloseIncident, step.ActionName);
        Assert.Equal("BenignPositive", step.Parameters!["classification"]);
        Assert.Equal(ActionMode.Auto, step.Mode);
    }

    private static readonly IncidentAlert Scan = new("a", "Nessus scan from 10.0.0.50");

    /// <summary>Defender can put a real alert on a noisy incident. Closing it would close the real one too.</summary>
    [Fact]
    public void Known_benign_must_explain_every_alert()
    {
        Nessus();
        Assert.Single(Plan("known-benign", change: i => i with { Alerts = [Scan, Scan with { Id = "b" }], AlertCount = 2 }).Steps, s => s.ActionName == ActionNames.CloseIncident);
        Assert.Empty(Plan("known-benign", change: i => i with { Alerts = [Scan, new("b", "Ransomware behaviour detected")], AlertCount = 2 }).Steps);
    }

    [Theory]
    [InlineData(2)]
    [InlineData(null)]
    public void Alerts_that_arent_listed_keep_the_incident_open(int? count)
    {
        Nessus();
        Assert.Empty(Plan("known-benign", change: i => i with { Alerts = count is null ? [] : [Scan], AlertCount = count }).Steps);
    }

    [Fact]
    public void Known_benign_ignores_the_incidents_title()
    {
        Nessus();
        Assert.Single(Plan("known-benign", change: i => i with { Title = "Discovery incident on one endpoint" }).Steps);
        Assert.Empty(Plan("known-benign", change: i => i with { Alerts = [new("a", "Ransomware behaviour detected")] }).Steps);
        // With no alerts at all, somebody made the incident and its title is the name they gave it.
        Assert.Single(Plan("known-benign", change: i => i with { Alerts = [], AlertCount = 0 }).Steps);
    }

    [Fact]
    public void Known_benign_matches_the_rules_name_and_reads_the_old_setting()
    {
        Nessus(r => (r.AlertNamePattern, r.TitlePattern) = ("", "Vulnerability scanner*"));
        Assert.Single(Plan("known-benign", change: i => i with { Alerts = [new("a", "Nessus scan from 10.0.0.50", "Vulnerability scanner activity")] }).Steps);
    }

    [Fact]
    public void New_rule_only_says_would_have_closed_for_14_days()
    {
        Nessus(r => r.AddedOn = MondayMorningUtc.AddDays(-3));
        var plan = Plan("known-benign");
        Assert.Empty(plan.Steps);
        Assert.Contains(IncidentLabels.WouldClose, plan.Labels);
        Assert.Contains(plan.Notes, n => n.StartsWith("Would have closed", StringComparison.Ordinal));
    }

    [Fact]
    public void Explicit_dry_run_until_overrides_the_default()
    {
        Nessus(r => r.DryRunUntil = MondayMorningUtc.AddDays(1));
        Assert.Contains(IncidentLabels.WouldClose, Plan("known-benign").Labels);
    }

    [Fact]
    public void Expired_rule_does_not_close()
    {
        Nessus(r => r.ReviewBy = MondayMorningUtc.AddDays(-1));
        var plan = Plan("known-benign");
        Assert.Empty(plan.Steps);
        Assert.Contains(plan.Notes, n => n.Contains("expired", StringComparison.Ordinal));
    }

    [Fact]
    public void Rule_without_review_date_does_not_close()
    {
        Nessus(r => r.ReviewBy = null);
        Assert.Empty(Plan("known-benign").Steps);
    }

    [Fact]
    public void Protected_identity_incident_is_never_closed()
    {
        Nessus(r => r.AlertNamePattern = "*");
        var plan = Plan("identity-high", enrichment: new IncidentEnrichment { ProtectedAccounts = ["breakglass01 (protected)"], Sources = ["protected identities"] });
        Assert.DoesNotContain(plan.Steps, s => s.ActionName == ActionNames.CloseIncident);
        Assert.Contains(plan.Notes, n => n.Contains("Never auto-closed", StringComparison.Ordinal));
    }

    [Fact]
    public void Unchecked_accounts_count_as_protected()
    {
        Nessus(r => r.AlertNamePattern = "*");
        var plan = Plan("identity-high", enrichment: new IncidentEnrichment { Sources = [] });
        Assert.DoesNotContain(plan.Steps, s => s.ActionName == ActionNames.CloseIncident);
    }

    [Fact]
    public void Priority_labels_are_never_closed_as_noise()
    {
        Nessus(r => r.AlertNamePattern = "*");
        Assert.Equal("BreakGlass", Kind(Plan("breakglass-signin")));
    }

    [Fact]
    public void Noise_reduction_off_ignores_known_benign()
    {
        Nessus();
        _kit.Config.QuickWins[Soar.Core.Model.QuickWins.NoiseReduction] = false;
        Assert.DoesNotContain(Plan("known-benign").Steps, s => s.ActionName == ActionNames.CloseIncident);
    }

    private static IncidentEnrichment Related(TimeSpan ago, bool sameAlerts = true, string[]? shared = null) => new()
    {
        Sources = ["protected identities"],
        RelatedIncidents = [new RelatedIncident("orig", 50, "Impossible travel activity", "High", "Active", MondayMorningUtc - ago, "https://security.microsoft.com/incidents/50", sameAlerts, shared ?? [Kit.AliceUpn])],
    };

    [Fact]
    public void Duplicate_within_window_comments_and_sends_no_card()
    {
        var plan = Plan("identity-high", enrichment: Related(TimeSpan.FromHours(3)));
        Assert.Empty(plan.Steps);
        Assert.Contains(IncidentLabels.Duplicate, plan.Labels);
        Assert.Contains(plan.Notes, n => n.Contains("duplicate of incident #50", StringComparison.Ordinal));
    }

    /// <summary>It's 09:00 on Monday, and business hours start at 08:00.</summary>
    [Theory]
    [InlineData("identity-medium", "Medium", 30, null)]
    [InlineData("identity-medium", "Medium", 180, "Severity")]
    [InlineData("identity-medium", "High", 180, null)]
    [InlineData("identity-high", "Medium", 30, "Severity")]
    [InlineData("identity-high", null, 30, "Severity")]
    public void A_duplicate_still_gets_a_card_when_nobody_was_told_about_the_first(string fixture, string? firstSeverity, int minutesAgo, string? card)
    {
        var related = Related(TimeSpan.FromMinutes(minutesAgo));
        var plan = Plan(fixture, enrichment: related with { RelatedIncidents = [related.RelatedIncidents[0] with { Severity = firstSeverity }] });

        Assert.Equal(card, Kind(plan));
        Assert.Contains(IncidentLabels.Duplicate, plan.Labels);
    }

    [Theory]
    [InlineData(30, true)]
    [InlineData(3, false)]
    public void Not_a_duplicate_when_old_or_different(int hoursAgo, bool sameAlerts)
    {
        var plan = Plan("identity-high", enrichment: Related(TimeSpan.FromHours(hoursAgo), sameAlerts));
        Assert.Equal("Severity", Kind(plan));
    }

    [Fact]
    public void Incidents_in_a_burst_do_not_both_count_as_duplicates()
    {
        // The related incident was created after this one, so this one is the original and still gets its card.
        var created = MondayMorningUtc - TimeSpan.FromMinutes(10);
        var plan = Plan("identity-high", enrichment: Related(TimeSpan.FromMinutes(5)), change: i => i with { CreatedTime = created });
        Assert.Equal("Severity", Kind(plan));
        Assert.DoesNotContain(IncidentLabels.Duplicate, plan.Labels);
    }

    [Fact]
    public void Priority_label_in_another_case_is_never_closed_as_noise()
    {
        Nessus();
        var plan = Plan("known-benign", change: i => i with { Labels = ["SOAR-BreakGlass"] });
        Assert.DoesNotContain(plan.Steps, s => s.ActionName == ActionNames.CloseIncident);
        Assert.Equal("BreakGlass", Kind(plan));
    }

    [Fact]
    public void Same_title_without_a_shared_entity_is_not_a_duplicate() =>
        Assert.Equal("Severity", Kind(Plan("identity-high", enrichment: Related(TimeSpan.FromHours(1), shared: []))));

    [Fact]
    public void Simultaneous_incidents_without_numbers_tie_break_deterministically_by_name()
    {
        var created = MondayMorningUtc - TimeSpan.FromMinutes(10);
        const string firstName = "11111111-0001-4000-8000-000000000001";
        const string secondName = "22222222-0002-4000-8000-000000000002";
        const string prefix = "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-sentinel/providers/Microsoft.SecurityInsights/Incidents/";

        IncidentEnrichment WithRelated(string otherName) => new()
        {
            Sources = ["protected identities"],
            RelatedIncidents = [new RelatedIncident(otherName, null, "Impossible travel activity", "High", "Active", created, null, true, [Kit.AliceUpn])],
        };

        var firstPlan = Plan("identity-high", enrichment: WithRelated(secondName),
            change: i => i with { IncidentArmId = prefix + firstName, IncidentNumber = null, CreatedTime = created });
        var secondPlan = Plan("identity-high", enrichment: WithRelated(firstName),
            change: i => i with { IncidentArmId = prefix + secondName, IncidentNumber = null, CreatedTime = created });

        Assert.Equal("Severity", Kind(firstPlan));
        Assert.DoesNotContain(IncidentLabels.Duplicate, firstPlan.Labels);

        Assert.Null(Kind(secondPlan));
        Assert.Contains(IncidentLabels.Duplicate, secondPlan.Labels);
        Assert.Contains(secondPlan.Notes, n => n.Contains(firstName, StringComparison.Ordinal));
    }

    [Fact]
    public void Duplicate_detection_ignores_self_non_positive_window_and_min_created_time()
    {
        var selfName = "a1b2c3d4-0001-4000-8000-000000000001";
        var selfRelated = new IncidentEnrichment
        {
            Sources = ["protected identities"],
            RelatedIncidents = [new RelatedIncident(selfName, 50, "Impossible travel activity", "High", "Active", MondayMorningUtc - TimeSpan.FromMinutes(5), null, true, [Kit.AliceUpn])],
        };
        Assert.Equal("Severity", Kind(Plan("identity-high", enrichment: selfRelated)));

        // MinValue CreatedTime must not throw DateTimeOffset underflow.
        var minPlan = Plan("identity-high", enrichment: Related(TimeSpan.FromHours(1)), change: i => i with { CreatedTime = DateTimeOffset.MinValue });
        Assert.Equal("Severity", Kind(minPlan));

        _kit.Config.NoiseReduction.DuplicateWindow = TimeSpan.Zero;
        Assert.Equal("Severity", Kind(Plan("identity-high", enrichment: Related(TimeSpan.FromHours(1)))));
    }

    [Fact]
    public void Simultaneous_incidents_with_numbers_tie_break_by_lower_number()
    {
        var created = MondayMorningUtc - TimeSpan.FromMinutes(10);
        var lower = new IncidentEnrichment
        {
            Sources = ["protected identities"],
            RelatedIncidents = [new RelatedIncident("other", 100, "Impossible travel activity", "High", "Active", created, null, true, [Kit.AliceUpn])],
        };
        var higher = new IncidentEnrichment
        {
            Sources = ["protected identities"],
            RelatedIncidents = [new RelatedIncident("other", 102, "Impossible travel activity", "High", "Active", created, null, true, [Kit.AliceUpn])],
        };

        Assert.Contains(IncidentLabels.Duplicate, Plan("identity-high", enrichment: lower, change: i => i with { IncidentNumber = 101, CreatedTime = created }).Labels);
        Assert.DoesNotContain(IncidentLabels.Duplicate, Plan("identity-high", enrichment: higher, change: i => i with { IncidentNumber = 101, CreatedTime = created }).Labels);
    }
}

public class QuickWinToggleTests
{
    private readonly Kit _kit = new();

    [Theory]
    [InlineData(Soar.Core.Model.QuickWins.RiskySignIn, "identity-high", PlaybookTypes.RespondUser)]
    [InlineData(Soar.Core.Model.QuickWins.DeviceMalware, "device-malware", PlaybookTypes.RespondDevice)]
    [InlineData(Soar.Core.Model.QuickWins.Phishing, "phish-malicious", PlaybookTypes.RespondEmail)]
    [InlineData(Soar.Core.Model.QuickWins.InboxRules, "inbox-rule", PlaybookTypes.RespondInboxRule)]
    [InlineData(Soar.Core.Model.QuickWins.RiskyOAuthConsent, "oauth-consent", PlaybookTypes.RespondOAuthConsent)]
    public void A_switched_off_quick_win_plans_nothing_and_says_so(string key, string fixture, string playbook)
    {
        _kit.Config.QuickWins[key] = false;
        var plan = _kit.Decisions.Plan(Fixtures.Incident(fixture), playbook);
        Assert.Empty(plan.Steps);
        Assert.Contains(plan.Notes, n => n.Contains(key, StringComparison.Ordinal));
    }

    [Fact]
    public void Missing_toggle_means_on() => Assert.True(new SoarOptions().IsQuickWinEnabled(Soar.Core.Model.QuickWins.Phishing));

    [Fact]
    public void Device_playbook_also_blocks_malicious_hashes()
    {
        var incident = Fixtures.Incident("device-malware");
        incident = incident with { Indicators = [.. incident.Indicators.Select(i => i with { ThreatIntelMatch = true })] };
        var plan = _kit.Decisions.Plan(incident, PlaybookTypes.RespondDevice);
        Assert.Contains(plan.Steps, s => s.ActionName == ActionNames.BlockIndicator && s.Mode == ActionMode.Auto);
    }

    [Fact]
    public void No_defender_for_endpoint_skips_device_actions()
    {
        _kit.Config.Licences.DefenderForEndpointPlan = 0;
        var plan = _kit.Decisions.Plan(Fixtures.Incident("device-malware"), PlaybookTypes.RespondDevice);
        Assert.DoesNotContain(plan.Steps, s => s.TargetKind == TargetKind.Device);
        Assert.Contains(plan.Notes, n => n.Contains("needs Defender for Endpoint", StringComparison.Ordinal));
    }

    [Fact]
    public void No_entra_p2_skips_confirm_compromised()
    {
        _kit.Config.Licences.EntraIdP2 = false;
        var plan = _kit.Decisions.Plan(Fixtures.Incident("identity-high"), PlaybookTypes.RespondUser);
        Assert.DoesNotContain(plan.Steps, s => s.ActionName == ActionNames.ConfirmCompromised);
    }
}

public class PhishingDecisionTests
{
    private readonly Kit _kit = new();
    private const string Reported = "5f1c0e2a-7b3d-4c8e-9a10-2b3c4d5e6f70";
    private static readonly EmailAuthResult Pass = new("pass", "pass", "pass", "pass");
    private static readonly EmailAuthResult Fail = new("fail", "pass", "fail", "fail");

    private Soar.Core.Decisions.ResponsePlan Plan(string fixture, EmailEnrichment email, IReadOnlyList<string>? tiSenders = null, bool tiRan = true) =>
        _kit.Decisions.Plan(Fixtures.Incident(fixture) with
        {
            Enrichment = new IncidentEnrichment
            {
                EnrichedAt = DateTimeOffset.UnixEpoch, Email = email, ThreatIntelMatches = tiSenders ?? [],
                Sources = tiRan ? ["threat intel", "email"] : ["email"],
            },
        }, PlaybookTypes.RespondEmail);

    private static EmailCopy Copy(string id, string recipient, EmailAuthResult auth, bool near = false, params string[] threats) =>
        new(id, recipient, "newsletter@marketing.example", "Your account", threats, "Inbox", auth, null, near);

    /// <summary>
    /// The phish Defender missed, which is why somebody reported it: a new domain that looks like a supplier's, set up properly, so
    /// it passes every authentication check, and that no threat intelligence knows yet. Finding nothing isn't a clean verdict.
    /// </summary>
    [Fact]
    public void A_reported_phish_that_nothing_knows_yet_isnt_closed()
    {
        var plan = Plan("phish-user-reported", new EmailEnrichment { Copies = [Copy(Reported, "carol@contoso.com", Pass)], ClicksChecked = true });

        Assert.DoesNotContain(plan.Steps, s => s.ActionName == ActionNames.CloseIncident);
        Assert.Contains(plan.Notes, n => n.Contains("isn't proof", StringComparison.Ordinal));
    }

    [Fact]
    public void A_client_can_choose_to_have_clean_reports_closed()
    {
        _kit.Config.Phishing.CloseClean = true;
        var plan = Plan("phish-user-reported", new EmailEnrichment { Copies = [Copy(Reported, "carol@contoso.com", Pass)], ClicksChecked = true });

        var step = Assert.Single(plan.Steps);
        Assert.Equal((ActionNames.CloseIncident, "FalsePositive", ActionMode.Auto), (step.ActionName, step.Parameters!["classification"], step.Mode));
        Assert.Contains(IncidentLabels.Clean, plan.Labels);
    }

    [Fact]
    public void A_clean_report_that_stays_open_is_tagged_and_nothing_else()
    {
        var plan = Plan("phish-user-reported", new EmailEnrichment { Copies = [Copy(Reported, "carol@contoso.com", Pass)], ClicksChecked = true });
        Assert.Empty(plan.Steps);
        Assert.Contains(IncidentLabels.Clean, plan.Labels);
    }

    [Fact]
    public void Truncated_copy_search_is_never_auto_closed_as_clean()
    {
        var plan = Plan("phish-user-reported", new EmailEnrichment { Copies = [Copy(Reported, "carol@contoso.com", Pass)], ClicksChecked = true, CopiesTruncated = true });
        Assert.DoesNotContain(IncidentLabels.Clean, plan.Labels);
        Assert.DoesNotContain(plan.Steps, s => s.ActionName == ActionNames.CloseIncident);
        Assert.Contains(plan.Steps, s => s.ActionName == ActionNames.SoftDeleteEmail && s.Mode == ActionMode.RequiresApproval);
    }

    [Fact]
    public void Clean_close_requires_authentication_evidence_for_every_reported_message()
    {
        var secondId = "6f1c0e2a-7b3d-4c8e-9a10-2b3c4d5e6f71";
        var incident = Fixtures.Incident("phish-user-reported");
        incident = incident with
        {
            MailMessages = [.. incident.MailMessages, new MailMessageEntity(secondId, "bob@contoso.com", "a@b.example", "Sub", [], null)],
            Enrichment = new IncidentEnrichment
            {
                EnrichedAt = DateTimeOffset.UnixEpoch,
                Email = new EmailEnrichment { Copies = [Copy(Reported, "carol@contoso.com", Pass)], ClicksChecked = true },
                Sources = ["threat intel", "email"],
            },
        };

        var plan = _kit.Decisions.Plan(incident, PlaybookTypes.RespondEmail);
        Assert.DoesNotContain(IncidentLabels.Clean, plan.Labels);
        Assert.DoesNotContain(plan.Steps, s => s.ActionName == ActionNames.CloseIncident);
    }

    [Fact]
    public void Not_clean_when_threat_intel_did_not_run()
    {
        var plan = Plan("phish-user-reported", new EmailEnrichment { Copies = [Copy(Reported, "carol@contoso.com", Pass)], ClicksChecked = true }, tiRan: false);

        Assert.DoesNotContain(plan.Steps, s => s.ActionName == ActionNames.CloseIncident);
        Assert.DoesNotContain(IncidentLabels.Clean, plan.Labels);
        Assert.Contains(plan.Notes, n => n.Contains("Threat intel lookup didn't run", StringComparison.Ordinal));
    }

    [Fact]
    public void Truncated_copy_search_needs_approval_even_under_the_cap()
    {
        var plan = Plan("phish-malicious", new EmailEnrichment
        {
            Copies = [Copy("73ca4154-58d8-43d0-a890-08dc18c52e6d", "a@contoso.com", Fail)],
            ClicksChecked = true,
            CopiesTruncated = true,
        });
        Assert.All(plan.Steps.Where(s => s.ActionName == ActionNames.SoftDeleteEmail), s => Assert.Equal(ActionMode.RequiresApproval, s.Mode));
    }

    [Theory]
    [InlineData("auth-fail")]
    [InlineData("sender-ti")]
    [InlineData("clicks-unknown")]
    [InlineData("clicker-unknown")]
    [InlineData("too-many-clicks")]
    [InlineData("too-many-links")]
    [InlineData("unread-copy")]
    [InlineData("flagged-attachment")]
    [InlineData("no-copy-data")]
    public void Not_clean_without_full_evidence(string variant)
    {
        var email = variant switch
        {
            "auth-fail" => new EmailEnrichment { Copies = [Copy(Reported, "carol@contoso.com", Fail)], ClicksChecked = true },
            "clicks-unknown" => new EmailEnrichment { Copies = [Copy(Reported, "carol@contoso.com", Pass)], ClicksChecked = false },
            "clicker-unknown" => new EmailEnrichment { Copies = [Copy(Reported, "carol@contoso.com", Pass)], ClicksChecked = true, UnattributedClicks = 1 },
            "too-many-clicks" => new EmailEnrichment { Copies = [Copy(Reported, "carol@contoso.com", Pass)], ClicksChecked = true, ClicksTruncated = true },
            "flagged-attachment" => new EmailEnrichment { Copies = [Copy(Reported, "carol@contoso.com", Pass)], ClicksChecked = true, FlaggedAttachments = 1 },
            "too-many-links" => new EmailEnrichment { Copies = [Copy(Reported, "carol@contoso.com", Pass)], ClicksChecked = true, ArtefactsTruncated = true },
            "unread-copy" => new EmailEnrichment { Copies = [Copy(Reported, "carol@contoso.com", Pass)], ClicksChecked = true, UnreadCopies = 1 },
            "no-copy-data" => new EmailEnrichment { ClicksChecked = true },
            _ => new EmailEnrichment { Copies = [Copy(Reported, "carol@contoso.com", Pass)], ClicksChecked = true },
        };
        var plan = Plan("phish-user-reported", email, variant == "sender-ti" ? ["marketing.example"] : null);

        Assert.DoesNotContain(plan.Steps, s => s.ActionName == ActionNames.CloseIncident);
        Assert.Contains(plan.Steps, s => s.ActionName == ActionNames.SoftDeleteEmail && s.Mode == ActionMode.RequiresApproval);
        if (variant is "clicks-unknown" or "clicker-unknown" or "too-many-clicks")
        {
            Assert.DoesNotContain(plan.Notes, n => n.StartsWith("Nobody reached", StringComparison.Ordinal));
        }
    }

    [Fact]
    public void Whoever_opened_a_flagged_attachment_is_escalated_once_and_the_devices_are_named()
    {
        var at = new DateTimeOffset(2026, 11, 17, 1, 0, 0, TimeSpan.Zero);
        var plan = Plan("phish-malicious", new EmailEnrichment
        {
            ClicksChecked = true,
            FlaggedAttachments = 1,
            Clicks = [new("dave@contoso.com", "https://bad.example", "ClickAllowed", ["Phish"], at, null)],
            Opened = [new("Dave@contoso.com", "ws-1", at), new("carol@contoso.com", "ws-7", at), new("carol@contoso.com", "ws-8", at), new(null, "ws-9", at)],
        });

        var revokes = plan.Steps.Where(s => s.ActionName == ActionNames.RevokeSessions).ToList();
        Assert.Equal([("dave@contoso.com", "Clicked a link in a phishing message and opened its attachment"), ("carol@contoso.com", "Opened a flagged attachment")],
            revokes.Select(s => (s.TargetId, s.Reason)));
        Assert.All(revokes, s => Assert.Equal(ActionMode.RequiresApproval, s.Mode));
        Assert.Contains(plan.Notes, n => n.Contains("on 4 device(s): ws-1, ws-7, ws-8, ws-9 (user not known)", StringComparison.Ordinal));
    }

    [Fact]
    public void Malicious_verdict_soft_deletes_every_copy_automatically()
    {
        var plan = Plan("phish-malicious", new EmailEnrichment
        {
            Copies =
            [
                Copy("73ca4154-58d8-43d0-a890-08dc18c52e6d", "hannah.jarvis@contoso.com", Fail),
                Copy("73ca4154-58d8-43d0-a890-08dc18c52e6d", "zed@contoso.com", Fail),
                Copy("99999999-58d8-43d0-a890-08dc18c52e6d", "carol@contoso.com", Fail, near: true) with { SameSenderAndSubject = true },
            ],
            ClicksChecked = true,
        });

        var deletes = plan.Steps.Where(s => s.ActionName == ActionNames.SoftDeleteEmail).ToList();
        Assert.All(deletes, d => Assert.Equal(ActionMode.Auto, d.Mode));

        // Preston reported it, but the search didn't list that copy. It's still deleted, in a step that says the folder isn't known.
        Assert.Equal(
            [
                "carol@contoso.com from ",
                "hannah.jarvis@contoso.com,zed@contoso.com from ",
                "preston.morales@contoso.com from Unknown",
            ],
            deletes.Select(d => $"{d.Parameters!["recipients"]} from {d.Parameters!.GetValueOrDefault("from")}").Order(StringComparer.Ordinal));
        Assert.EndsWith("(near copy)", Assert.Single(deletes, d => d.Parameters!["recipients"] == "carol@contoso.com").Reason, StringComparison.Ordinal);
    }

    /// <summary>
    /// A phish that also links to a well-known site shares that link domain with ordinary mail. The attacker picks the link,
    /// so it can't decide whose mail is deleted.
    /// </summary>
    [Fact]
    public void Mail_that_only_shares_a_link_or_attachment_with_a_phish_isnt_deleted_without_asking()
    {
        const string Newsletter = "99999999-58d8-43d0-a890-08dc18c52e6d";
        const string AlsoMalicious = "88888888-58d8-43d0-a890-08dc18c52e6d";
        var plan = Plan("phish-malicious", new EmailEnrichment
        {
            Copies =
            [
                Copy(Newsletter, "carol@contoso.com", Pass, near: true),
                Copy(AlsoMalicious, "dave@contoso.com", Pass, near: true) with { Threats = ["Phish"] },
            ],
            ClicksChecked = true,
        });

        ActionMode ModeOf(string message) => plan.Steps.Single(s => s.ActionName == ActionNames.SoftDeleteEmail && s.TargetId == message).Mode;
        Assert.Equal(ActionMode.RequiresApproval, ModeOf(Newsletter));
        Assert.Equal(ActionMode.Auto, ModeOf(AlsoMalicious));
        Assert.Equal(ActionMode.Auto, ModeOf("73ca4154-58d8-43d0-a890-08dc18c52e6d"));
    }

    /// <summary>Defender can put a phish and an unrelated message on one incident. The verdict is about the phish.</summary>
    [Fact]
    public void A_phish_doesnt_get_other_mail_on_the_incident_deleted_without_asking()
    {
        const string Ordinary = "99999999-58d8-43d0-a890-08dc18c52e6d";
        const string OrdinaryCopy = "88888888-58d8-43d0-a890-08dc18c52e6d";
        const string SameCampaign = "77777777-58d8-43d0-a890-08dc18c52e6d";
        const string CampaignCopy = "66666666-58d8-43d0-a890-08dc18c52e6d";
        var incident = Fixtures.Incident("phish-malicious");
        var phish = incident.MailMessages[0] with { Sender = "billing@bad.example", Subject = "Overdue" };
        EmailCopy Near(string id, string sender, string subject) =>
            Copy(id, "carol@contoso.com", Pass, near: true) with { Sender = sender, Subject = subject, SameSenderAndSubject = true };
        incident = incident with
        {
            MailMessages =
            [
                phish,
                new(Ordinary, "bob@contoso.com", "news@partner.example", "Minutes", [], null),
                new(SameCampaign, "dave@contoso.com", "Billing@bad.example", "Overdue", [], null),
            ],
            Enrichment = new IncidentEnrichment
            {
                EnrichedAt = DateTimeOffset.UnixEpoch,
                Email = new EmailEnrichment
                {
                    Copies = [Near(OrdinaryCopy, "news@partner.example", "Minutes"), Near(CampaignCopy, "billing@bad.example", "Overdue")],
                    ClicksChecked = true,
                },
                Sources = ["threat intel", "email"],
            },
        };

        var deletes = _kit.Decisions.Plan(incident, PlaybookTypes.RespondEmail).Steps.Where(s => s.ActionName == ActionNames.SoftDeleteEmail).ToDictionary(s => s.TargetId);

        Assert.Equal(
            [CampaignCopy, phish.NetworkMessageId, SameCampaign],
            deletes.Values.Where(s => s.Mode == ActionMode.Auto).Select(s => s.TargetId).Order(StringComparer.Ordinal));
        Assert.Equal([OrdinaryCopy, Ordinary], deletes.Values.Where(s => s.Mode == ActionMode.RequiresApproval).Select(s => s.TargetId).Order(StringComparer.Ordinal));
        Assert.Contains("another message", deletes[Ordinary].Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Too_many_copies_need_approval()
    {
        _kit.Config.Phishing.MaxCopies = 2;
        var plan = Plan("phish-malicious", new EmailEnrichment
        {
            Copies = [Copy("73ca4154-58d8-43d0-a890-08dc18c52e6d", "a@contoso.com", Fail), Copy("73ca4154-58d8-43d0-a890-08dc18c52e6d", "b@contoso.com", Fail)],
            ClicksChecked = true,
        });
        Assert.All(plan.Steps.Where(s => s.ActionName == ActionNames.SoftDeleteEmail), s => Assert.Equal(ActionMode.RequiresApproval, s.Mode));
        Assert.Contains(plan.Notes, n => n.Contains("over the cap", StringComparison.Ordinal));
    }

    private static readonly EmailEnrichment WithClicks = new()
    {
        Copies = [],
        Clicks =
        [
            new UrlClick("carol@contoso.com", "https://evil-invoices.example/pay", "ClickAllowed", ["Phish"], DateTimeOffset.UnixEpoch, null),
            new UrlClick("dave@contoso.com", "https://evil-invoices.example/pay", "ClickBlocked", ["Phish"], DateTimeOffset.UnixEpoch, null),
        ],
        ClicksChecked = true,
    };

    [Fact]
    public void Users_who_reached_the_url_are_escalated_with_approval()
    {
        var plan = Plan("phish-malicious", WithClicks);
        var userSteps = plan.Steps.Where(s => s.TargetKind == TargetKind.User).ToList();

        Assert.Equal(["carol@contoso.com"], userSteps.Select(s => s.TargetId).Distinct());
        Assert.Equal([ActionNames.RevokeSessions, ActionNames.ConfirmCompromised], userSteps.Select(s => s.ActionName));
        Assert.All(userSteps, s => Assert.Equal(ActionMode.RequiresApproval, s.Mode));
    }

    [Fact]
    public void Force_password_change_is_planned_when_configured()
    {
        _kit.Config.Phishing.ForcePasswordChangeWithoutRiskPolicy = true;
        var plan = Plan("phish-malicious", WithClicks);
        Assert.Contains(plan.Steps, s => s.ActionName == ActionNames.ForcePasswordChange && s.TargetId == "carol@contoso.com" && s.Mode == ActionMode.RequiresApproval);
    }

    [Fact]
    public void Invalid_clicker_upns_and_invalid_copies_are_skipped_safely()
    {
        var plan = Plan("phish-malicious", new EmailEnrichment
        {
            Copies = [Copy("not-a-guid", "bad-recipient", Fail)],
            Clicks =
            [
                new UrlClick("not-a-upn", "https://evil-invoices.example/pay", "ClickAllowed", ["Phish"], DateTimeOffset.UnixEpoch, null),
                new UrlClick("x' or 1==1", "https://evil-invoices.example/pay", "ClickedThrough", ["Phish"], DateTimeOffset.UnixEpoch, null),
            ],
            ClicksChecked = true,
        });

        Assert.DoesNotContain(plan.Steps, s => s.TargetKind == TargetKind.User);
        Assert.Single(plan.Steps, s => s.ActionName == ActionNames.SoftDeleteEmail);
        Assert.Contains(plan.Notes, n => n.Contains("invalid user UPN", StringComparison.Ordinal));
        Assert.DoesNotContain(plan.Notes, n => n.Contains("Nobody reached a URL", StringComparison.Ordinal));
    }
}

public class InboxRuleAndConsentDecisionTests
{
    private readonly Kit _kit = new();

    [Fact]
    public void Suspicious_rules_are_deleted_on_approval_and_forwarding_stays_manual()
    {
        var incident = Fixtures.Incident("inbox-rule") with
        {
            Enrichment = new IncidentEnrichment
            {
                Sources = ["inbox rules"],
                InboxRules =
                [
                    new InboxRuleFinding(Kit.AliceId, "AQAAAJ5dZp8=", "..", true, true, ["forwards to external address x@evil.example"], "forward to x@evil.example"),
                    new InboxRuleFinding(Kit.AliceId, "AQAAAJ5dZqA=", "Newsletters", true, false, [], "move to Newsletters"),
                ],
            },
        };

        var plan = _kit.Decisions.Plan(incident, PlaybookTypes.RespondInboxRule);

        var step = Assert.Single(plan.Steps);
        Assert.Equal((ActionNames.DeleteInboxRule, Kit.AliceId, "AQAAAJ5dZp8=", ActionMode.RequiresApproval),
            (step.ActionName, step.TargetId, step.Parameters!["ruleId"], step.Mode));
        Assert.Contains(plan.Notes, n => n.Contains("Set-Mailbox -Identity 'alice@contoso.com' -ForwardingSmtpAddress $null", StringComparison.Ordinal));
    }

    [Fact]
    public void Rules_that_could_not_be_listed_are_noted()
    {
        var plan = _kit.Decisions.Plan(Fixtures.Incident("inbox-rule"), PlaybookTypes.RespondInboxRule);
        Assert.Contains(plan.Notes, n => n.Contains("couldn't be listed", StringComparison.Ordinal));
    }

    [Fact]
    public void Inbox_rule_forwarding_note_uses_enriched_upn_for_object_id_only_accounts()
    {
        var incident = Fixtures.Incident("inbox-rule") with
        {
            Accounts = [new(null, Kit.AliceId)],
            Enrichment = new IncidentEnrichment
            {
                Sources = ["users", "inbox rules"],
                Users = [new UserEnrichment(Kit.AliceId, Kit.AliceUpn, "Alice", "Finance", "Analyst", true, "low", [])],
            },
        };

        var plan = _kit.Decisions.Plan(incident, PlaybookTypes.RespondInboxRule);
        Assert.Contains(plan.Notes, n => n.Contains("Set-Mailbox -Identity 'alice@contoso.com'", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Weekly_report_ignores_non_finite_kql_numbers()
    {
        _kit.SentinelLogs.Respond = q =>
        [
            new System.Text.Json.Nodes.JsonObject
            {
                ["Incidents"] = "NaN",
                ["High"] = "Infinity",
                ["MeanMinutesToContain"] = "NaN",
                ["Actions"] = 5,
            },
        ];

        var report = await _kit.Reports.BuildAsync(default);
        Assert.Equal(0, report.Incidents);
        Assert.Equal(0, report.High);
        Assert.Null(report.MeanMinutesToContain);
        Assert.Equal(5, report.ActionsTaken);
    }

    private static OAuthGrantFinding Grant(string id, string principal, params string[] risky) =>
        new(id, "7a7a7a7a-1111-2222-3333-444444444444", "Mail Helper Pro", "Unverified", "sp-client", "sp-graph", "Principal", principal, principal + "@contoso.com",
            ["User.Read", .. risky], risky);

    [Fact]
    public void High_risk_grants_are_revoked_with_sessions_on_approval()
    {
        var incident = Fixtures.Incident("oauth-consent") with
        {
            Enrichment = new IncidentEnrichment { Sources = ["oauth grants"], OAuthGrants = [Grant("grantAliceAbcdef", Kit.AliceId, "Mail.ReadWrite"), Grant("grantDaveAbcdefg", "dddddddd-1111-2222-3333-444444444444")] },
        };

        var plan = _kit.Decisions.Plan(incident, PlaybookTypes.RespondOAuthConsent);

        Assert.Equal(
        [
            $"{ActionNames.RevokeOAuthGrant}:grantAliceAbcdef",
            $"{ActionNames.RevokeSessions}:{Kit.AliceId}",
        ], plan.Steps.Select(s => $"{s.ActionName}:{s.TargetId}"));
        Assert.All(plan.Steps, s => Assert.Equal(ActionMode.RequiresApproval, s.Mode));
        Assert.Equal("User.Read Mail.ReadWrite", plan.Steps[0].Parameters!["scope"]);
        Assert.Contains(plan.Notes, n => n.Contains("no high-risk scopes", StringComparison.Ordinal));
    }

    [Fact]
    public void Blank_machine_id_and_blank_grant_ids_are_skipped()
    {
        var deviceIncident = Fixtures.Incident("device-malware") with { Hosts = [new HostEntity("  ", "ws-no-id")] };
        var devicePlan = _kit.Decisions.Plan(deviceIncident, PlaybookTypes.RespondDevice);
        Assert.DoesNotContain(devicePlan.Steps, s => s.TargetKind == TargetKind.Device);
        Assert.Contains(devicePlan.Notes, n => n.Contains("ws-no-id has no Defender machine ID", StringComparison.Ordinal));

        var grantIncident = Fixtures.Incident("oauth-consent") with
        {
            Enrichment = new IncidentEnrichment
            {
                Sources = ["oauth grants"],
                OAuthGrants = [Grant("  ", Kit.AliceId, "Mail.ReadWrite"), Grant("grant-valid", "  ", "Mail.ReadWrite")],
            },
        };
        Assert.Empty(_kit.Decisions.Plan(grantIncident, PlaybookTypes.RespondOAuthConsent).Steps);
    }
}
