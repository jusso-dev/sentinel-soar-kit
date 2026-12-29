using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Text.Json;
using Soar.Core.Approvals;
using Soar.Core.Audit;
using Soar.Core.Model;
using Soar.Core.Playbooks;
using Soar.Core.State;
using Soar.Core.Workflow;
using Soar.Testing;

namespace Soar.Responder.Tests.EndToEnd;

/// <summary>
/// End-to-end production readiness scenarios against <see cref="FakeMicrosoft"/>:
/// onboarding from <c>clients/_template/soar.config.json</c>, phishing, account takeover, device isolation,
/// repeated and late approvals, mid-run kill switch, Teams outages with on-call email fallback,
/// Microsoft request limits (429), missing permissions (403), and undo.
/// </summary>
public class ProductionReadinessTests
{
    private static Dictionary<string, string?> OnboardedClientConfig(string mode)
    {
        var templatePath = Path.Combine(RepoRoot(), "clients", "_template", "soar.config.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(templatePath));
        var flat = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        Flatten(doc.RootElement, "Soar", flat, ["$schema", "client", "network", "deployment", "playbooks"]);

        flat["Soar:TenantId"] = Kit.TenantId;
        flat["Soar:Mode"] = mode;
        flat["Soar:ProtectedIdentities:GroupId"] = Kit.ProtectedGroupId;
        flat["Soar:Approvals:ApproverGroupId"] = Kit.ApproverGroupId;
        flat["Soar:Allowlist:Domains:0"] = "northwind.example";
        flat["Soar:Enrichment:VpnRanges:0"] = "10.99.0.0/16";
        flat["Soar:OnCall:EmailTo:0"] = "oncall@northwind.example";

        // Remove the template's example benign rule so noise reduction doesn't interfere.
        foreach (var k in flat.Keys.Where(k => k.StartsWith("Soar:noiseReduction:knownBenign:", StringComparison.OrdinalIgnoreCase)).ToList())
        {
            flat.Remove(k);
        }

        return flat;
    }

    private static string RepoRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "SentinelSoarKit.slnx")))
            {
                return dir.FullName;
            }
        }

        throw new InvalidOperationException("Repository root not found.");
    }

    private static void Flatten(JsonElement element, string prefix, Dictionary<string, string?> target, HashSet<string> exclude)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var prop in element.EnumerateObject())
                {
                    if (prefix == "Soar" && exclude.Contains(prop.Name))
                    {
                        continue;
                    }

                    Flatten(prop.Value, $"{prefix}:{prop.Name}", target, exclude);
                }

                break;
            case JsonValueKind.Array:
                var i = 0;
                foreach (var item in element.EnumerateArray())
                {
                    Flatten(item, $"{prefix}:{i++}", target, exclude);
                }

                break;
            case JsonValueKind.True:
                target[prefix] = "true";
                break;
            case JsonValueKind.False:
                target[prefix] = "false";
                break;
            case JsonValueKind.Number:
                target[prefix] = element.GetRawText();
                break;
            case JsonValueKind.String:
                target[prefix] = element.GetString();
                break;
        }
    }

    [Fact]
    public async Task Onboarded_template_starts_in_DryRun_and_makes_no_mutating_calls()
    {
        var config = OnboardedClientConfig("DryRun");
        using var world = new World(Trouble.None, config);

        foreach (var (fixture, playbook) in new[]
        {
            ("phish-malicious", PlaybookTypes.RespondEmail),
            ("identity-high", PlaybookTypes.RespondUser),
            ("device-malware", PlaybookTypes.RespondDevice),
            ("inbox-rule", PlaybookTypes.RespondInboxRule),
            ("oauth-consent-analytics", PlaybookTypes.RespondOAuthConsent),
        })
        {
            var reply = await world.PostAsync(fixture, playbook);
            Assert.Equal(202, reply.StatusCode);
        }

        var runs = await world.FinishedAsync();
        Assert.Equal(5, runs.Count);
        Assert.Empty(world.Microsoft.Changes);
        Assert.Empty(world.Microsoft.ApprovalCards);
        Assert.Contains("soar-dryrun", world.Microsoft.Labels);
        Assert.Equal(5, world.Microsoft.Comments.Count);
    }

    [Fact]
    public async Task Onboarded_client_in_Enforce_handles_phishing_ato_device_vpn_and_undo_under_throttling()
    {
        var config = OnboardedClientConfig("Enforce");
        using var world = new World(Trouble.Throttled, config);
        world.Microsoft.MachineIp = "10.99.4.12";

        // 1. Malicious phishing -> soft-deletes copies, blocks URL, revokes/confirms clicker.
        await world.PostAsync("phish-malicious", PlaybookTypes.RespondEmail);
        // 2. Account takeover -> revokes sessions, confirms compromised, disables user after approval.
        await world.PostAsync("identity-high", PlaybookTypes.RespondUser);
        // 3. Device malware on VPN -> AV scan, collect package, hash block, isolate with VPN warning, confirmed.
        await world.PostAsync("device-malware", PlaybookTypes.RespondDevice);

        var runs = await world.FinishedAsync();
        Assert.Equal(3, runs.Count);
        Assert.DoesNotContain(runs.SelectMany(r => r.Outcomes), o => o.Result.Status == ActionStatus.Failed);
        Assert.Contains(world.Microsoft.ApprovalCards, c => c.ToJsonString().Contains("VPN", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(world.Microsoft.Comments, c => c.Contains("take effect?", StringComparison.Ordinal));
        Assert.Contains("disable alice@contoso.com", world.Microsoft.Changes);
        Assert.Contains("isolate 0123", world.Microsoft.Changes);
        Assert.Contains("softDelete carol@contoso.com", world.Microsoft.Changes);

        // 4. Clean user-reported phishing (fresh lookalike domain) -> stays OPEN with soar-clean (default closeClean=false).
        world.Microsoft.CleanPhishReport = true;
        await world.PostAsync("phish-user-reported", PlaybookTypes.RespondEmail);
        var allRuns = await world.FinishedAsync();
        var cleanRun = Assert.Single(allRuns, r => r.Input.Incident.IncidentArmId.EndsWith("000000000006", StringComparison.Ordinal));
        Assert.DoesNotContain(cleanRun.Outcomes, o => o.Step.ActionName == ActionNames.CloseIncident);
        Assert.Contains("soar-clean", world.Microsoft.Labels);

        // 5. Undo reverses user disable and device isolation cleanly.
        await world.PostAsync("identity-high", PlaybookTypes.RespondUndo);
        await world.PostAsync("device-malware", PlaybookTypes.RespondUndo);
        await world.FinishedAsync();
        Assert.Contains("enable alice@contoso.com", world.Microsoft.Changes);
        Assert.Contains("unisolate 0123", world.Microsoft.Changes);
        Assert.Contains("soar-undone", world.Microsoft.Labels);
    }

    [Fact]
    public async Task Repeated_approval_for_card_1_never_auto_approves_card_2()
    {
        // Build an IOC incident with 22 IP indicators (> 20 per card -> splits into Card 1 of 2 and Card 2 of 2).
        var json = System.Text.Json.Nodes.JsonNode.Parse(Fixtures.Json("ioc-mixed"))!;
        var entities = new System.Text.Json.Nodes.JsonArray();
        for (var i = 1; i <= 22; i++)
        {
            entities.Add(new System.Text.Json.Nodes.JsonObject
            {
                ["id"] = $"/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-sentinel/providers/Microsoft.SecurityInsights/Incidents/x/Entities/ip-{i}",
                ["kind"] = "Ip",
                ["properties"] = new System.Text.Json.Nodes.JsonObject { ["address"] = $"203.0.113.{i}" },
            });
        }

        json["object"]!["properties"]!["relatedEntities"] = entities;

        var config = OnboardedClientConfig("ApprovalOnly");
        config["Soar:FanOut:MaxIndicators"] = "30";
        using var world = new World(Trouble.None, config);
        world.Microsoft.ExtraTiHits.AddRange(Enumerable.Range(1, 22).Select(i => $"203.0.113.{i}"));
        world.InteractiveApprovals = true;

        var postedCards = new List<string>();
        world.OnApprovalRequested = async req =>
        {
            postedCards.Add(req.CardId!);
            if (req.Card == 1)
            {
                // Duplicate callback for Card 1 arrives twice via real intake!
                var r1 = await world.PostApprovalAsync(req.InstanceId, new ApprovalDecision(true, Kit.ApproverUpn) { CardId = req.CardId });
                var r2 = await world.PostApprovalAsync(req.InstanceId, new ApprovalDecision(true, Kit.ApproverUpn) { CardId = req.CardId });
                Assert.Equal(202, r1.StatusCode);
                Assert.Equal(202, r2.StatusCode);
            }
            else if (req.Card == 2)
            {
                // Deny Card 2 to prove the repeated Card 1 approval did NOT auto-approve Card 2.
                var r3 = await world.PostApprovalAsync(req.InstanceId, new ApprovalDecision(false, Kit.ApproverUpn) { CardId = req.CardId });
                Assert.Equal(202, r3.StatusCode);
            }
        };

        await world.PostJsonAsync(json.ToJsonString(), PlaybookTypes.RespondIoc);
        var run = Assert.Single(await world.FinishedAsync());

        Assert.Equal(["1.1", "2.1"], postedCards);
        Assert.Equal(20, world.Microsoft.Blocks.Count);
        Assert.Equal(20, run.Outcomes.Count(o => o.Result.Status == ActionStatus.Succeeded));
        Assert.Equal(2, run.Outcomes.Count(o => o.Result.ErrorCode == GuardCodes.Denied));
    }

    [Fact]
    public async Task Late_approval_after_timeout_returns_404_and_takes_no_action()
    {
        var config = OnboardedClientConfig("Enforce");
        using var world = new World(Trouble.None, config);
        world.InteractiveApprovals = true;
        world.InteractiveTimeout = TimeSpan.FromMilliseconds(50);

        string? capturedInstance = null;
        string? capturedCardId = null;
        world.OnApprovalRequested = req =>
        {
            capturedInstance = req.InstanceId;
            capturedCardId = req.CardId;
            return Task.CompletedTask;
        };

        await world.PostAsync("identity-high", PlaybookTypes.RespondUser);
        var run = Assert.Single(await world.FinishedAsync());

        Assert.NotNull(capturedInstance);
        Assert.Contains("soar-skipped:timed-out", world.Microsoft.Labels);
        Assert.DoesNotContain("disable alice@contoso.com", world.Microsoft.Changes);

        // Late approval arrives after the run has already timed out and completed.
        var late = await world.PostApprovalAsync(capturedInstance!, new ApprovalDecision(true, Kit.ApproverUpn) { CardId = capturedCardId });
        Assert.Equal(404, late.StatusCode);
        Assert.DoesNotContain("disable alice@contoso.com", world.Microsoft.Changes);
    }

    [Fact]
    public async Task Non_approver_and_self_approver_repost_card_then_real_approver_succeeds()
    {
        var config = OnboardedClientConfig("Enforce");
        using var world = new World(Trouble.None, config);
        world.InteractiveApprovals = true;

        var rounds = new List<string>();
        world.OnApprovalRequested = async req =>
        {
            rounds.Add(req.CardId!);
            var decision = rounds.Count switch
            {
                1 => new ApprovalDecision(true, "carol@contoso.com") { CardId = req.CardId },
                2 => new ApprovalDecision(true, Kit.AliceUpn) { CardId = req.CardId },
                _ => new ApprovalDecision(true, Kit.ApproverUpn) { CardId = req.CardId },
            };
            var res = await world.PostApprovalAsync(req.InstanceId, decision);
            Assert.Equal(202, res.StatusCode);
        };

        await world.PostAsync("identity-high", PlaybookTypes.RespondUser);
        var run = Assert.Single(await world.FinishedAsync());

        Assert.Equal(["1.1", "1.2", "1.3"], rounds);
        Assert.Contains("disable alice@contoso.com", world.Microsoft.Changes);
        Assert.Single(run.Outcomes, o => o.Step.ActionName == ActionNames.DisableUser && o.Result.Status == ActionStatus.Succeeded);
    }

    [Theory]
    [InlineData("Soar:Mode", "Off", ActionStatus.Disabled)]
    [InlineData("Soar:Mode", "DryRun", ActionStatus.DryRun)]
    [InlineData("Soar:Actions:DisableUser:Enabled", "false", ActionStatus.Disabled)]
    public async Task Kill_switch_while_approval_card_is_open_stops_approved_action(string settingKey, string settingValue, ActionStatus expectedStatus)
    {
        var config = OnboardedClientConfig("Enforce");
        using var world = new World(Trouble.None, config);
        world.InteractiveApprovals = true;

        world.OnApprovalRequested = async req =>
        {
            // Operator presses kill switch before approver clicks Approve.
            world.SetSetting(settingKey, settingValue);
            var res = await world.PostApprovalAsync(req.InstanceId, new ApprovalDecision(true, Kit.ApproverUpn) { CardId = req.CardId });
            Assert.Equal(202, res.StatusCode);
        };

        await world.PostAsync("identity-high", PlaybookTypes.RespondUser);
        var run = Assert.Single(await world.FinishedAsync());

        Assert.DoesNotContain("disable alice@contoso.com", world.Microsoft.Changes);
        var disable = Assert.Single(run.Outcomes, o => o.Step.ActionName == ActionNames.DisableUser);
        Assert.Equal(expectedStatus, disable.Result.Status);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Teams_approval_down_stops_safely_emails_on_call_and_releases_asked_lease(bool viaNotPostedCallback)
    {
        var config = OnboardedClientConfig("Enforce");
        using var world = new World(Trouble.None, config);
        world.InteractiveApprovals = true;

        if (viaNotPostedCallback)
        {
            world.OnApprovalRequested = async req =>
            {
                // Logic App accepted the trigger, then Teams rejected the card and workflow called back NotPosted=true.
                var res = await world.PostApprovalAsync(req.InstanceId, new ApprovalDecision(false, "") { NotPosted = true, CardId = req.CardId });
                Assert.Equal(202, res.StatusCode);
            };
        }
        else
        {
            // Approval workflow endpoint itself is unavailable (503).
            world.Microsoft.Down = ("approval.logic.example", 1, HttpStatusCode.ServiceUnavailable);
        }

        await world.PostAsync("identity-high", PlaybookTypes.RespondUser);
        var run = Assert.Single(await world.FinishedAsync());

        // DisableUser was NOT executed, auto steps still ran, and priority card with on-call email went out.
        Assert.DoesNotContain("disable alice@contoso.com", world.Microsoft.Changes);
        Assert.Contains("revoke alice@contoso.com", world.Microsoft.Changes);
        var disable = Assert.Single(run.Outcomes, o => o.Step.ActionName == ActionNames.DisableUser);
        Assert.Equal(NotDoneCard.ApprovalRequestFailed, disable.Result.ErrorCode);
        Assert.Contains(world.Microsoft.Cards, c =>
            c["priority"]?.GetValue<bool>() == true
            && c["email"]?["to"]?.ToJsonString().Contains("oncall@northwind.example", StringComparison.Ordinal) == true);

        // Verify the asked-lease was released: once Teams recovers, a follow-up/retry can ask again (not blocked by an open lease).
        var key = IdempotencyKey.Compute(run.Input.Incident.IncidentArmId, ActionNames.DisableUser, Kit.AliceId);
        var lease = await world.Get<IAlertLedger>().TryAskAsync(key, new Lease("next-run", DateTimeOffset.UtcNow.AddMinutes(30)), DateTimeOffset.UtcNow, default);
        Assert.Null(lease);
    }

    [Fact]
    public async Task Teams_post_card_502_records_email_sent_and_avoids_duplicate_email_on_retry()
    {
        var config = OnboardedClientConfig("Enforce");
        using var world = new World(Trouble.None, config);
        world.Microsoft.TeamsPostCardFails = true;

        await world.PostAsync("breakglass-signin", PlaybookTypes.Notify);
        var run = Assert.Single(await world.FinishedAsync());

        // First attempt sent the card with email to onCall.emailTo, and Teams returned 502 TeamsPostFailed.
        Assert.Contains(run.Outcomes, o => o.Step.ActionName == ActionNames.NotifyTeams && o.Result.Status == ActionStatus.Failed);
        var firstPayload = Assert.Single(world.Microsoft.Cards);
        Assert.Contains("oncall@northwind.example", firstPayload["email"]?["to"]?.ToJsonString() ?? "", StringComparison.Ordinal);

        // A second attempt (e.g. alert added / retry) must NOT re-send the email (email is null), preventing on-call spam.
        world.Microsoft.TeamsPostCardFails = false;
        var services = world.Get<WorkflowServices>();
        var retryStep = Assert.Single(run.Outcomes, o => o.Step.ActionName == ActionNames.NotifyTeams).Step;
        var retryResult = await services.RunStepAsync(new(run.Input, retryStep, null), default);
        Assert.Equal(ActionStatus.Succeeded, retryResult.Status);
        var secondPayload = world.Microsoft.Cards.Last();
        Assert.Null(secondPayload["email"]);
    }

    /// <summary>
    /// Persistent missing permission (403 Forbidden on a specific Graph or Defender endpoint, matching an ungranted app role):
    /// guard endpoints fail closed with zero mutations; action endpoints fail cleanly without being marked unsure for undo.
    /// </summary>
    [Theory]
    [InlineData("identity-high", PlaybookTypes.RespondUser, "checkMemberGroups", true)]
    [InlineData("identity-high", PlaybookTypes.RespondUser, "transitiveMemberOf", true)]
    [InlineData("identity-high", PlaybookTypes.RespondUser, "roleEligibilitySchedules", true)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, "/api/machines/0123", true)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, "/isolate", false)]
    [InlineData("phish-malicious", PlaybookTypes.RespondEmail, "analyzedEmails/remediate", false)]
    public async Task Persistent_missing_permission_403_fails_closed_for_guards_and_reports_action_failures(
        string fixture, string playbook, string forbiddenPath, bool isGuard)
    {
        var config = OnboardedClientConfig("Enforce");
        using var world = new World(Trouble.None, config);
        world.Microsoft.ForbiddenPath = forbiddenPath;

        await world.PostAsync(fixture, playbook);
        var run = Assert.Single(await world.FinishedAsync());

        if (isGuard)
        {
            Assert.Contains("soar-skipped:guard-error", world.Microsoft.Labels);
            Assert.Contains(run.Outcomes, o => o.Result.ErrorCode == GuardCodes.GuardError);
            if (playbook == PlaybookTypes.RespondUser)
            {
                Assert.DoesNotContain(world.Microsoft.Changes, c => c.StartsWith("disable ", StringComparison.Ordinal)
                    || c.StartsWith("revoke ", StringComparison.Ordinal)
                    || c.StartsWith("confirm ", StringComparison.Ordinal));
            }
            else if (playbook == PlaybookTypes.RespondDevice)
            {
                Assert.DoesNotContain(world.Microsoft.Changes, c => c.StartsWith("isolate ", StringComparison.Ordinal)
                    || c.StartsWith("runAntiVirusScan ", StringComparison.Ordinal)
                    || c.StartsWith("collectInvestigationPackage ", StringComparison.Ordinal));
            }
        }
        else
        {
            Assert.Contains("soar-failed", world.Microsoft.Labels);
            Assert.Contains(run.Outcomes, o => o.Result.Status == ActionStatus.Failed);
            var undo = await world.Get<IActionHistory>().ListAsync(run.Input.Incident.IncidentArmId, default);
            Assert.DoesNotContain(undo, u => u.Unsure);
        }

        // NotDone card goes out, and on High incidents it is priority and emailed to on-call.
        Assert.NotEmpty(world.Microsoft.Cards);
        if (fixture == "identity-high")
        {
            Assert.Contains(world.Microsoft.Cards, c =>
                c["priority"]?.GetValue<bool>() == true
                && c["email"]?["to"]?.ToJsonString().Contains("oncall@northwind.example", StringComparison.Ordinal) == true);
        }
    }

    /// <summary>
    /// Transient 403 Forbidden on any single call across all six built-in playbooks:
    /// no duplicate mutations, reported counts match actual mutations, and refused calls are never marked unsure for undo.
    /// </summary>
    [Theory]
    [InlineData("identity-high", PlaybookTypes.RespondUser)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice)]
    [InlineData("phish-malicious", PlaybookTypes.RespondEmail)]
    [InlineData("inbox-rule", PlaybookTypes.RespondInboxRule)]
    [InlineData("oauth-consent-analytics", PlaybookTypes.RespondOAuthConsent)]
    [InlineData("ioc-mixed", PlaybookTypes.RespondIoc)]
    public async Task Missing_permission_403_on_any_call_fails_closed_and_never_acts_on_doubt(string fixture, string playbook)
    {
        int calls;
        using (var world = new World(Trouble.None, OnboardedClientConfig("Enforce")))
        {
            await world.RunAsync(fixture, playbook);
            calls = world.Microsoft.Calls;
        }

        Assert.InRange(calls, 8, 200);
        var problems = new ConcurrentQueue<string>();
        await Parallel.ForEachAsync(Enumerable.Range(1, calls), new ParallelOptions { MaxDegreeOfParallelism = 4 }, async (call, _) =>
        {
            using var world = new World(Trouble.None, OnboardedClientConfig("Enforce"));
            world.Microsoft.Fails = (call, HttpStatusCode.Forbidden);
            await world.PostAsync(fixture, playbook);
            var run = Assert.Single(await world.FinishedAsync());
            var why = $"call {call} ({world.Microsoft.Failed}) returned 403. Changes: {string.Join("; ", world.Microsoft.Changes)}. "
                + $"Outcomes: {string.Join("; ", run.Outcomes.Select(o => $"{o.Step.ActionName}={o.Result.Status}/{o.Result.ErrorCode}"))}";

            if (world.Microsoft.Changes.Distinct().Count() != world.Microsoft.Changes.Count)
            {
                problems.Enqueue("Duplicate mutation: " + why);
            }

            if (run.Outcomes.Count(o => o.Result.Status == ActionStatus.Succeeded) != world.Microsoft.Changes.Count)
            {
                problems.Enqueue("Mutation count mismatch: " + why);
            }

            // A 403 refusal means the API refused the action: never mark it as "unsure" in undo history.
            var undo = await world.Get<IActionHistory>().ListAsync(run.Input.Incident.IncidentArmId, default);
            if (undo.Any(u => u.Unsure))
            {
                problems.Enqueue("403 marked unsure for undo: " + why);
            }
        });

        Assert.True(problems.IsEmpty, $"{problems.Count} problems:\n{string.Join('\n', problems.Take(10))}");
    }

    [Fact]
    public async Task Missing_hunting_permission_403_never_marks_user_reported_phish_clean()
    {
        var config = OnboardedClientConfig("Enforce");
        config["Soar:Phishing:CloseClean"] = "true"; // Even with closeClean=true, a 403 must never mark clean!
        using var world = new World(Trouble.None, config);
        world.Microsoft.CleanPhishReport = true;
        world.Microsoft.Down = ("graph.microsoft.com", 1, HttpStatusCode.Forbidden);

        await world.PostAsync("phish-user-reported", PlaybookTypes.RespondEmail);
        var run = Assert.Single(await world.FinishedAsync());

        Assert.DoesNotContain("soar-clean", world.Microsoft.Labels);
        Assert.DoesNotContain(run.Outcomes, o => o.Step.ActionName == ActionNames.CloseIncident && o.Result.Status == ActionStatus.Succeeded);
    }
}
