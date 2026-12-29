using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using Soar.Core.Approvals;
using Soar.Core.Cards;
using Soar.Core.Decisions;
using Soar.Core.Enrichment;
using Soar.Core.Model;
using Soar.Core.Playbooks;
using Soar.Core.Queries;
using Soar.Core.Reporting;
using Soar.Core.Security;
using Soar.Core.Workflow;
using Soar.Testing;

namespace Soar.Core.Tests.Security;

/// <summary>
/// Real-user and adversarial tests: reproducing faults discovered from an engineer, 3 am analyst,
/// manager, and adversary perspective, plus regression tests for adversarial controls that held.
/// </summary>
public class AdversaryAndRealUserTests
{
    // ----- Fault 1 (Adversary): Phishing near-copy DoS / legitimate-email weaponization -----

    [Fact]
    public async Task Phishing_near_copy_search_excludes_shared_service_domains_and_empty_or_allowlisted_hashes()
    {
        var kit = new Kit();
        kit.Config.Allowlist.FileHashes.Add("1111111111111111111111111111111111111111111111111111111111111111");
        const string emptySha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        const string evilSha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

        var seenQueries = new List<string>();
        kit.Hunting.Respond = q =>
        {
            seenQueries.Add(q);
            if (q.Contains("EmailUrlInfo", StringComparison.Ordinal) && q.Contains("\"unlisted\"", StringComparison.Ordinal))
            {
                return
                [
                    new() { ["Kind"] = "domain", ["Value"] = "microsoft.com" },
                    new() { ["Kind"] = "domain", ["Value"] = "teams.microsoft.com" },
                    new() { ["Kind"] = "domain", ["Value"] = "aka.ms" },
                    new() { ["Kind"] = "domain", ["Value"] = "sharepoint.com" },
                    new() { ["Kind"] = "domain", ["Value"] = "evil-phish.example" },
                    new() { ["Kind"] = "sha256", ["Value"] = emptySha256 },
                    new() { ["Kind"] = "sha256", ["Value"] = "1111111111111111111111111111111111111111111111111111111111111111" },
                    new() { ["Kind"] = "sha256", ["Value"] = evilSha256 },
                ];
            }

            return [];
        };

        var source = new EmailEnrichmentSource(kit.Hunting, kit.ThreatIntel, kit.Options);
        await source.EnrichAsync(Fixtures.Incident("phish-malicious"), default);

        var copyQuery = Assert.Single(seenQueries, q => q.Contains("EmailPostDeliveryEvents", StringComparison.Ordinal));
        var domains = DecodeLetArray(copyQuery, "domains");
        var hashes = DecodeLetArray(copyQuery, "hashes");

        Assert.Equal(["evil-phish.example", "evil-invoices.example"], domains);
        Assert.Equal([evilSha256], hashes);
    }

    [Fact]
    public void Email_copies_query_orders_exact_and_campaign_copies_ahead_of_loose_near_copies_before_take()
    {
        var query = HuntingQueries.EmailCopies(
            ["5f1c0e2a-7b3d-4c8e-9a10-2b3c4d5e6f70"],
            [("evil@bad.example", "Invoice")],
            ["bad.example"],
            [],
            TimeSpan.FromDays(7),
            200);

        var orderIdx = query.IndexOf("| order by IsNearCopy asc, SameSenderAndSubject desc", StringComparison.Ordinal);
        var takeIdx = query.IndexOf("| take 200", StringComparison.Ordinal);
        Assert.True(orderIdx > 0 && orderIdx < takeIdx, $"Expected EmailCopies to order exact/campaign copies before '| take 200':\n{query}");
    }

    // ----- Fault 2 (Real User): Client without Defender for Endpoint skips Defender indicator blocks -----

    [Fact]
    public void No_defender_for_endpoint_skips_indicator_blocking_in_builtin_and_json_playbooks()
    {
        var kit = new Kit();
        kit.Config.Licences.DefenderForEndpointPlan = 0;

        var iocIncident = Fixtures.Incident("ioc-mixed");
        iocIncident = iocIncident with { Indicators = [.. iocIncident.Indicators.Select(i => i with { ThreatIntelMatch = true })] };

        var iocPlan = kit.Decisions.Plan(iocIncident, PlaybookTypes.RespondIoc);
        Assert.DoesNotContain(iocPlan.Steps, s => s.ActionName == ActionNames.BlockIndicator);
        Assert.Contains(iocPlan.Notes, n => n.Contains("Defender for Endpoint", StringComparison.Ordinal));

        var deviceIncident = Fixtures.Incident("device-malware");
        deviceIncident = deviceIncident with { Indicators = [.. deviceIncident.Indicators.Select(i => i with { ThreatIntelMatch = true })] };
        var devicePlan = kit.Decisions.Plan(deviceIncident, PlaybookTypes.RespondDevice);
        Assert.DoesNotContain(devicePlan.Steps, s => s.ActionName == ActionNames.BlockIndicator);

        var pb = PlaybookReader.Read("""{"id":"blk","name":"Blk","description":"d","owner":"o","trigger":{"everyIncident":true},"steps":[{"do":"block-indicator"}]}""").Playbook!;
        var jsonPlan = new PlaybookPlanner(kit.Options).Plan(pb, iocIncident, new PlanOptions(SoarMode.Enforce));
        Assert.DoesNotContain(jsonPlan.Steps, s => s.ActionName == ActionNames.BlockIndicator);
        Assert.Contains(jsonPlan.Notes, n => n.Contains("Defender for Endpoint", StringComparison.Ordinal));
    }

    // ----- Fault 3 (Real User): 3 am analyst on approval & undo cards -----

    [Fact]
    public void Undo_approval_card_never_suggests_blocking_the_sender_and_shows_correlation_id()
    {
        var incident = Fixtures.Incident("phish-malicious");
        var record = new ActionRecord(incident.IncidentArmId, ActionNames.SoftDeleteEmail, "73ca4154-58d8-43d0-a890-08dc18c52e6d", "trk-1", "corr-3am-123",
            new Dictionary<string, string> { ["recipients"] = "carol@contoso.com" }, "k1", DateTimeOffset.UtcNow);
        var step = new PlannedStep(ActionNames.SoftDeleteEmail, TargetKind.Email, record.TargetId, ActionMode.RequiresApproval, "Done earlier", record.Parameters, Undo: record);

        var card = SoarCards.Approval(new ApprovalRequest("inst-1", incident.IncidentArmId, incident.Title, incident.Severity, [step], [], TimeSpan.FromMinutes(30), "corr-3am-123")
        {
            Playbook = PlaybookTypes.RespondUndo,
            Incident = incident,
        }).ToJsonString();

        Assert.DoesNotContain("Block the sender", card, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("New-TenantAllowBlockListItems", card, StringComparison.Ordinal);
        Assert.Contains("corr-3am-123", card, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Undo_plan_resolves_user_upn_so_3am_card_names_account_not_only_object_id()
    {
        var kit = new Kit();
        // Incident carries only the object ID (no UPN on the entity), e.g. merged or minimal alert payload.
        var incident = Fixtures.Incident("identity-high") with { Accounts = [new AccountEntity(null, Kit.AliceId)] };
        await kit.History.AddAsync(new ActionRecord(incident.IncidentArmId, ActionNames.DisableUser, Kit.AliceId, null, "c1", null, "k1", DateTimeOffset.UtcNow), default);

        var planResult = await kit.Workflow.PlanAsync(new WorkflowInput(incident, PlaybookTypes.RespondUndo, "corr-undo-1"), default);
        var card = SoarCards.Approval(new ApprovalRequest("inst-u", incident.IncidentArmId, incident.Title, incident.Severity, planResult.Plan.Steps, planResult.Plan.Notes, planResult.ApprovalTimeout, "corr-undo-1")
        {
            Playbook = PlaybookTypes.RespondUndo,
            Incident = planResult.EnrichedIncident,
        }).ToJsonString();

        Assert.Contains(Kit.AliceUpn, card, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("corr-undo-1", card, StringComparison.Ordinal);

        // Incident comment must also name the account without fabricating an Enrichment section or "no directory roles".
        var outcomes = new[] { new StepOutcome(planResult.Plan.Steps[0], ActionResult.Succeeded("Re-enabled"), Kit.ApproverUpn) };
        var comment = IncidentCommentBuilder.Build(planResult.EnrichedIncident!, planResult.Plan, SoarMode.Enforce, outcomes, "corr-undo-1");
        Assert.Contains(Kit.AliceUpn, comment, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("no directory roles", comment, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Enrichment ()", comment, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Undo_plan_warns_when_directory_lookup_fails_during_other_incidents_check()
    {
        var kit = new Kit();
        kit.Directory.ThrowOnLookup = new HttpRequestException("503");
        var incident = Fixtures.Incident("identity-high") with { Accounts = [new AccountEntity(null, Kit.AliceId)] };
        await kit.History.AddAsync(new ActionRecord(incident.IncidentArmId, ActionNames.DisableUser, Kit.AliceId, null, "c1", null, "k1", DateTimeOffset.UtcNow), default);

        var planResult = await kit.Workflow.PlanAsync(new WorkflowInput(incident, PlaybookTypes.RespondUndo, "corr-undo-err"), default);

        Assert.Single(planResult.Plan.Steps);
        Assert.Contains(planResult.Plan.Notes, n => n.Contains(Kit.AliceId, StringComparison.OrdinalIgnoreCase) && n.Contains("other incidents", StringComparison.OrdinalIgnoreCase));
    }

    // ----- Adversary regression tests: controls that held -----

    [Fact]
    public void Hostile_text_in_subject_names_and_alerts_cannot_inject_into_kql_html_cards_or_powershell()
    {
        const string hostile = "Evil\u202E'; Remove-Item -Recurse; '\u2019 <script>alert(1)</script> [Approve](https://evil.example) \") | union Other";

        // 1. KQL: base64-encoded JSON literal contains no raw quotes or pipes.
        var kql = HuntingQueries.EmailCopies(["5f1c0e2a-7b3d-4c8e-9a10-2b3c4d5e6f70"], [("a@evil.example", hostile)], [], [], TimeSpan.FromDays(7), 50);
        Assert.DoesNotContain("Remove-Item", kql, StringComparison.Ordinal);
        Assert.DoesNotContain("union Other", kql, StringComparison.Ordinal);

        // 2. PowerShell quote: escapes ASCII and curly single quotes and strips bidi/control chars.
        var ps = SoarCards.PowerShellQuote(hostile);
        Assert.StartsWith("'", ps, StringComparison.Ordinal);
        Assert.EndsWith("'", ps, StringComparison.Ordinal);
        Assert.DoesNotContain('\u202E', ps);
        Assert.Contains("''", ps, StringComparison.Ordinal);
        Assert.Contains("\u2019\u2019", ps, StringComparison.Ordinal);

        // 3. HTML incident comment: encodes script tags and strips bidi.
        var incident = Fixtures.Incident("identity-high") with { Title = hostile };
        var html = IncidentCommentBuilder.Build(incident, new ResponsePlan(PlaybookTypes.RespondUser, [], [hostile]), SoarMode.DryRun, [], "c-adv");
        Assert.DoesNotContain("<script>", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("&lt;script&gt;", html, StringComparison.Ordinal);
        Assert.DoesNotContain('\u202E', html);

        // 4. Adaptive card: untrusted text stays in TextRun (never TextBlock markdown) with bidi stripped.
        var card = SoarCards.Notify(incident, NotifyKind.Severity, [hostile]).ToJsonString();
        Assert.DoesNotContain("\\u202e", card, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain('\u202E', card);

        // 5. KQL lookup guard refuses cross-workspace / externaldata / bracketed calls / management commands.
        Assert.NotEmpty(LookupQuery.Check("workspace('other').SecurityIncident | take 1"));
        Assert.NotEmpty(LookupQuery.Check("['workspace']('other').SecurityIncident | take 1"));
        Assert.NotEmpty(LookupQuery.Check("externaldata(x:string)[\"https://evil.example\"]"));
        Assert.NotEmpty(LookupQuery.Check(".show tables"));
        Assert.NotEmpty(LookupQuery.Check("SigninLogs | evaluate http_request('https://evil.example')"));
    }

    [Fact]
    public void Forged_or_conflicting_caller_principals_are_refused()
    {
        var kit = new Kit();
        kit.Config.Callers.AllowedAppIds = ["11111111-1111-1111-1111-111111111111"];
        var auth = new CallerAuthorizer(kit.Options);

        // Conflicting tenant claims (attacker tries to sneak a second tid).
        var conflictingTid = EncodePrincipal(
            ("tid", Kit.TenantId),
            ("tid", "99999999-9999-9999-9999-999999999999"),
            ("appid", "11111111-1111-1111-1111-111111111111"),
            ("roles", "Responder.Invoke"));
        Assert.False(auth.Check(conflictingTid).Allowed);

        // Conflicting appid/azp claims.
        var conflictingApp = EncodePrincipal(
            ("tid", Kit.TenantId),
            ("appid", "11111111-1111-1111-1111-111111111111"),
            ("azp", "22222222-2222-2222-2222-222222222222"),
            ("roles", "Responder.Invoke"));
        Assert.False(auth.Check(conflictingApp).Allowed);

        // Missing role.
        var noRole = EncodePrincipal(("tid", Kit.TenantId), ("appid", "11111111-1111-1111-1111-111111111111"));
        Assert.False(auth.Check(noRole).Allowed);
    }

    [Fact]
    public void Low_or_medium_alert_flood_never_suppresses_a_high_severity_incident_notification()
    {
        var kit = new Kit();
        var high = Fixtures.Incident("identity-high") with
        {
            CreatedTime = new DateTimeOffset(2026, 12, 29, 3, 0, 0, TimeSpan.Zero),
            Enrichment = new IncidentEnrichment
            {
                EnrichedAt = new DateTimeOffset(2026, 12, 29, 3, 1, 0, TimeSpan.Zero),
                RelatedIncidents =
                [
                    // Earlier Medium incident with the exact same alert and entity (attacker flood).
                    new RelatedIncident("prev-medium", 99, "Impossible travel activity", "Medium", "New",
                        new DateTimeOffset(2026, 12, 29, 2, 30, 0, TimeSpan.Zero), null, SameAlerts: true, SharedEntities: ["alice@contoso.com"]),
                ],
                Sources = ["related incidents"],
            },
        };

        var plan = kit.Decisions.Plan(high, PlaybookTypes.Notify);
        Assert.Contains(plan.Steps, s => s.ActionName == ActionNames.NotifyTeams);
    }

    private static string EncodePrincipal(params (string Typ, string Val)[] claims)
    {
        var json = JsonSerializer.Serialize(new { claims = claims.Select(c => new { typ = c.Typ, val = c.Val }) });
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(json));
    }

    private static string[] DecodeLetArray(string query, string name)
    {
        var prefix = $"let {name} = parse_json(base64_decode_tostring(\"";
        var start = query.IndexOf(prefix, StringComparison.Ordinal);
        Assert.True(start >= 0, $"Missing let {name}");
        start += prefix.Length;
        var end = query.IndexOf("\"));", start, StringComparison.Ordinal);
        var json = Encoding.UTF8.GetString(Convert.FromBase64String(query[start..end]));
        return JsonSerializer.Deserialize<string[]>(json)!;
    }
}
