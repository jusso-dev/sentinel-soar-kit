using System.Net;
using Soar.Core.Audit;
using Soar.Core.Model;
using Soar.Core.Playbooks;
using Soar.Core.State;
using Soar.Testing;

namespace Soar.Responder.Tests.EndToEnd;

/// <summary>
/// The whole responder, from the incident arriving to the last comment, wired as it is in Azure: the real API clients, retries,
/// tokens and paging, against a <see cref="FakeMicrosoft"/> that misbehaves. Only Durable is left out: its part is played by a
/// gateway that starts one run for each instance ID.
/// </summary>
public class EndToEndTests
{
    private const string Both = """
        {"id":"ID","name":"N","description":"d","owner":"o","trigger":{"everyIncident":true},"steps":[STEPS]}
        """;

    /// <summary>Two of the client's own playbooks that want what the built-in ones want, at the same moment.</summary>
    private static readonly string[] Overlapping =
    [
        Both.Replace("ID", "one", StringComparison.Ordinal).Replace("STEPS", """{"do":"revoke-sessions"},{"do":"disable-user"},{"do":"isolate-device"},{"do":"block-indicator"},{"do":"soft-delete-email"},{"do":"add-incident-task","with":{"title":"look"}}""", StringComparison.Ordinal),
        Both.Replace("ID", "two", StringComparison.Ordinal).Replace("STEPS", """{"do":"disable-user"},{"do":"revoke-sessions"},{"do":"run-av-scan"},{"do":"isolate-device"},{"do":"block-indicator"},{"do":"soft-delete-email"}""", StringComparison.Ordinal),
    ];

    public static TheoryData<string, string, Trouble, string[]> Incidents()
    {
        var data = new TheoryData<string, string, Trouble, string[]>();
        foreach (var trouble in new[] { Trouble.None, Trouble.Throttled, Trouble.Flaky, Trouble.Slow, Trouble.ShortTokens, Trouble.All })
        {
            data.Add("identity-high", PlaybookTypes.RespondUser, trouble, ["block 203.0.113.50", "confirm alice@contoso.com", "disable alice@contoso.com", "revoke alice@contoso.com", "task look"]);
            data.Add("device-malware", PlaybookTypes.RespondDevice, trouble,
                ["block 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "collectInvestigationPackage 0123", "isolate 0123", "runAntiVirusScan 0123", "task look"]);
            data.Add("phish-malicious", PlaybookTypes.RespondEmail, trouble,
            [
                "block https://evil-invoices.example/pay", "confirm carol@contoso.com", "revoke carol@contoso.com",
                "softDelete carol@contoso.com", "softDelete hannah.jarvis@contoso.com", "softDelete preston.morales@contoso.com", "task look",
            ]);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Incidents))]
    public async Task Everything_happens_once_and_nothing_is_left_half_done(string fixture, string playbook, Trouble trouble, string[] expected)
    {
        using var world = new World(trouble, Overlapping);

        // Sentinel can send the same incident more than once, and to both workflows at the same moment.
        var replies = await Task.WhenAll(Enumerable.Range(0, 6).Select(i => world.PostAsync(fixture, i % 2 == 0 ? playbook : PlaybookTypes.RespondPlaybooks)));
        Assert.All(replies, r => Assert.Equal(202, r.StatusCode));
        var runs = await world.FinishedAsync();

        Assert.Empty(world.Microsoft.Unexpected);
        Assert.Equal(0, world.Microsoft.Refused);
        var changes = world.Microsoft.Changes.Order(StringComparer.Ordinal).ToList();
        Assert.True(expected.SequenceEqual(changes), $"Did: {string.Join("; ", changes)}. Outcomes: "
            + string.Join("; ", runs.SelectMany(r => r.Outcomes.Select(o => $"{r.Input.Playbook} {o.Step.ActionName}={o.Result.Status} {o.Result.ErrorCode} {o.Result.Message}")))
            + ". Notes: " + string.Join(" ", world.Microsoft.Comments.SelectMany(c => c.Split("<li>")).Where(c => c.Contains("already", StringComparison.Ordinal))));

        // Three runs, each with a comment, and a second one from whichever isolated the device.
        Assert.Equal(["one", playbook, "two"], runs.Select(r => r.Input.Playbook).Order(StringComparer.Ordinal));
        Assert.Equal(3, world.Microsoft.Comments.Count(c => !c.Contains("take effect?", StringComparison.Ordinal)));
        Assert.DoesNotContain(runs.SelectMany(r => r.Outcomes), o => o.Result.Status == ActionStatus.Failed);
        Assert.Contains("soar-actioned", world.Microsoft.Labels);

        // Whatever a run did is on record once: in the audit table, and for undo.
        var audit = world.Get<InMemoryAuditSink>().Records.Where(r => r.Result == "Succeeded" && r.Decision == "execute").ToList();
        Assert.Equal(expected.Length, audit.Count);
        var undo = await world.Get<IActionHistory>().ListAsync(runs[0].Input.Incident.IncidentArmId, default);
        Assert.Equal(expected.Count(World.IsUndoable), undo.Count);
    }

    /// <summary>
    /// One attack often makes several incidents, and they arrive together. Each run finds what the other has just done or is
    /// doing. That's not a failure, and nobody should be paged for it.
    ///
    /// With slow answers, so that the runs overlap, but not with throttling. When Defender refuses the second action the kit
    /// looks why, and the fake can throttle that look past its last retry. "Failed" is then the honest answer.
    /// </summary>
    [Theory]
    [InlineData("identity-high", PlaybookTypes.RespondUser, Trouble.None)]
    [InlineData("identity-high", PlaybookTypes.RespondUser, Trouble.Slow)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, Trouble.None)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, Trouble.Slow)]
    [InlineData("phish-malicious", PlaybookTypes.RespondEmail, Trouble.None)]
    [InlineData("phish-malicious", PlaybookTypes.RespondEmail, Trouble.Slow)]
    public async Task Incidents_about_the_same_target_at_the_same_moment_all_end_well(string fixture, string playbook, Trouble trouble)
    {
        for (var round = 0; round < 5; round++)
        {
            using var world = new World(trouble);
            await Task.WhenAll(Enumerable.Range(0, 4).Select(i => world.PostJsonAsync(AnotherIncident(fixture, i), playbook)));
            var runs = await world.FinishedAsync();

            Assert.Equal(4, runs.Count);
            Assert.True(Failures(runs).Length == 0, Failures(runs));
            Assert.Empty(world.Microsoft.Cards);

            foreach (var run in runs)
            {
                await world.PostJsonAsync(AnotherIncident(fixture, int.Parse(run.Input.Incident.IncidentArmId[^1..], System.Globalization.CultureInfo.InvariantCulture)), PlaybookTypes.RespondUndo);
            }

            var undone = Failures(await world.FinishedAsync());
            Assert.True(undone.Length == 0, undone);
            Assert.Empty(world.Microsoft.Disabled);
            Assert.Empty(world.Microsoft.Blocks);
        }
    }

    private static string Failures(IEnumerable<Run> runs) =>
        string.Join("; ", runs.SelectMany(r => r.Outcomes).Where(o => o.Result.Status == ActionStatus.Failed).Select(o => $"{o.Step.Describe()}: {o.Result.Message}"));

    /// <summary>The same thing seen by another rule: other incident and alert IDs, the same people and devices.</summary>
    private static string AnotherIncident(string fixture, int number)
    {
        var json = System.Text.Json.Nodes.JsonNode.Parse(Fixtures.Json(fixture))!;
        var incident = json["object"]!;
        var name = $"b0b0b0b0-0000-4000-8000-00000000000{number}";
        incident["id"] = $"{incident["id"]!.ToString()[..^36]}{name}";
        incident["name"] = name;
        foreach (var alert in incident["properties"]!["alerts"]!.AsArray())
        {
            alert!["properties"]!["systemAlertId"] = $"{alert["properties"]!["systemAlertId"]!.ToString()[..^1]}{number}";
        }

        return json.ToJsonString();
    }

    /// <summary>
    /// The moment that's hardest to get right: Microsoft has done it and the kit doesn't know. Durable then runs the step
    /// again, and it finds the account disabled already. That's this run's own work, so it has to be reported and undoable.
    /// </summary>
    [Theory]
    [InlineData("identity-high", PlaybookTypes.RespondUser, "disable", ActionNames.DisableUser, true)]
    [InlineData("identity-high", PlaybookTypes.RespondUser, "disable", ActionNames.DisableUser, false)]
    [InlineData("identity-high", PlaybookTypes.RespondUser, "confirm", ActionNames.ConfirmCompromised, true)]
    [InlineData("identity-high", PlaybookTypes.RespondUser, "confirm", ActionNames.ConfirmCompromised, false)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, "isolate", ActionNames.IsolateDevice, true)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, "isolate", ActionNames.IsolateDevice, false)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, "block", ActionNames.BlockIndicator, true)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, "block", ActionNames.BlockIndicator, false)]
    [InlineData("oauth-consent-analytics", PlaybookTypes.RespondOAuthConsent, "ungrant", ActionNames.RevokeOAuthGrant, true)]
    [InlineData("oauth-consent-analytics", PlaybookTypes.RespondOAuthConsent, "ungrant", ActionNames.RevokeOAuthGrant, false)]
    public async Task What_was_done_just_before_the_answer_got_lost_still_counts(string fixture, string playbook, string change, string action, bool died)
    {
        using var world = new World(Trouble.None);
        if (died)
        {
            world.Microsoft.DieAfter = change;
        }
        else
        {
            world.Microsoft.LoseAnswerTo = change;
        }

        await world.PostAsync(fixture, playbook);
        var run = Assert.Single(await world.FinishedAsync());

        Assert.Single(world.Microsoft.Changes, c => c.StartsWith(change, StringComparison.Ordinal));
        Assert.Equal(ActionStatus.Succeeded, Assert.Single(run.Outcomes, o => o.Step.ActionName == action).Result.Status);
        Assert.Contains(await world.Get<IActionHistory>().ListAsync(run.Input.Incident.IncidentArmId, default), r => r.ActionName == action);
        Assert.Single(world.Get<InMemoryAuditSink>().Records, r => r.Action == action && r.Result == "Succeeded" && r.Decision == "execute");
    }

    /// <summary>The kit's result is the only copy of a deleted rule, and what an administrator recreates it from.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task What_a_deleted_inbox_rule_did_is_never_lost(bool died)
    {
        using var world = new World(Trouble.None);
        if (died)
        {
            world.Microsoft.DieAfter = "delete-rule";
        }
        else
        {
            world.Microsoft.LoseAnswerTo = "delete-rule";
        }

        await world.RunAsync("inbox-rule", PlaybookTypes.RespondInboxRule);

        Assert.Equal(["AQAAAJ5dZqA="], world.Microsoft.Rules.Keys);
        Assert.Contains(world.Microsoft.Comments, c => c.Contains("Inbox rule deleted", StringComparison.Ordinal) && c.Contains("x@evil.example", StringComparison.Ordinal));
    }

    /// <summary>
    /// Every call of a run fails once, one run for each. Whichever it is, nothing happens twice, whatever happened is reported as
    /// done, and the incident says how it ended.
    /// </summary>
    [Theory]
    [InlineData("identity-high", PlaybookTypes.RespondUser, HttpStatusCode.Unauthorized)]
    [InlineData("identity-high", PlaybookTypes.RespondUser, HttpStatusCode.InternalServerError)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, HttpStatusCode.Unauthorized)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, HttpStatusCode.InternalServerError)]
    [InlineData("phish-malicious", PlaybookTypes.RespondEmail, HttpStatusCode.Unauthorized)]
    [InlineData("phish-malicious", PlaybookTypes.RespondEmail, HttpStatusCode.InternalServerError)]
    [InlineData("inbox-rule", PlaybookTypes.RespondInboxRule, HttpStatusCode.Unauthorized)]
    [InlineData("inbox-rule", PlaybookTypes.RespondInboxRule, HttpStatusCode.InternalServerError)]
    [InlineData("oauth-consent-analytics", PlaybookTypes.RespondOAuthConsent, HttpStatusCode.Unauthorized)]
    [InlineData("oauth-consent-analytics", PlaybookTypes.RespondOAuthConsent, HttpStatusCode.InternalServerError)]
    [InlineData("ioc-mixed", PlaybookTypes.RespondIoc, HttpStatusCode.Unauthorized)]
    [InlineData("ioc-mixed", PlaybookTypes.RespondIoc, HttpStatusCode.InternalServerError)]
    public async Task Any_one_call_can_fail(string fixture, string playbook, HttpStatusCode status)
    {
        int calls;
        using (var world = new World(Trouble.None))
        {
            await world.PostAsync(fixture, playbook);
            await world.FinishedAsync();
            calls = world.Microsoft.Calls;
        }

        Assert.InRange(calls, 8, 200);
        await Parallel.ForEachAsync(Enumerable.Range(1, calls), new ParallelOptions { MaxDegreeOfParallelism = 4 }, async (call, _) =>
        {
            using var world = new World(Trouble.None);
            world.Microsoft.Fails = (call, status);
            await world.PostAsync(fixture, playbook);
            var run = Assert.Single(await world.FinishedAsync());
            var why = $"call {call} ({world.Microsoft.Failed}) failed with {(int)status}. Changes: {string.Join("; ", world.Microsoft.Changes)}. "
                + $"Outcomes: {string.Join("; ", run.Outcomes.Select(o => $"{o.Step.ActionName}={o.Result.Status} {o.Result.Message}"))}";

            Assert.True(world.Microsoft.Changes.Distinct().Count() == world.Microsoft.Changes.Count, "Twice: " + why);
            Assert.True(run.Outcomes.Count(o => o.Result.Status == ActionStatus.Succeeded) == world.Microsoft.Changes.Count, "Not reported: " + why);
            Assert.True(!world.Microsoft.Comments.IsEmpty, "No comment: " + why);
            var undo = await world.Get<IActionHistory>().ListAsync(run.Input.Incident.IncidentArmId, default);
            Assert.True(status == HttpStatusCode.InternalServerError || !undo.Any(u => u.Unsure), "Refused, so it wasn't done: " + why);
            Assert.True(undo.Count(u => !u.Unsure) == world.Microsoft.Changes.Count(World.IsUndoable), $"Undo has {string.Join(", ", undo.Select(u => u.ActionName))}: {why}");
        });
    }

    /// <summary>An account somebody else disabled is never called the kit's work, or undo would switch it on again.</summary>
    /// <summary>Nobody can tell whom they're disabling from an object ID, least of all with two people on the incident.</summary>
    [Theory]
    [InlineData("identity-high", PlaybookTypes.RespondUser, "disable-user on alice@contoso.com (aaaaaaaa-1111-2222-3333-444444444444)", "disable-user on <code>alice@contoso.com (aaaaaaaa-1111-2222-3333-444444444444)</code>")]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, "isolate-device on ws-0042.corp.contoso.com (0123456789abcdef", "isolate-device on <code>ws-0042.corp.contoso.com (0123456789abcdef")]
    [InlineData("phish-malicious", PlaybookTypes.RespondEmail, "revoke-sessions on carol@contoso.com.", "</code> for hannah.jarvis@contoso.com")]
    public async Task People_are_told_who_and_what_an_action_is_about(string fixture, string playbook, string card, string comment)
    {
        using var world = new World(Trouble.None);
        await world.RunAsync(fixture, playbook);
        Assert.Contains(card, System.Text.RegularExpressions.Regex.Unescape(Assert.Single(world.Microsoft.ApprovalCards).ToJsonString()), StringComparison.Ordinal);
        Assert.Contains(world.Microsoft.Comments, c => c.Contains(comment, StringComparison.Ordinal));
    }

    /// <summary>The approver sees the card, not that an analyst has closed the incident since.</summary>
    [Theory]
    [InlineData("FalsePositive", false)]
    [InlineData("BenignPositive", false)]
    [InlineData("TruePositive", true)]
    public async Task An_approval_after_the_incident_was_closed_as_harmless_does_nothing(string classification, bool acts)
    {
        using var world = new World(Trouble.None);
        world.Microsoft.ClosedAs = classification;
        await world.PostAsync("identity-high", PlaybookTypes.RespondUser);
        var disable = Assert.Single(Assert.Single(await world.FinishedAsync()).Outcomes, o => o.Step.ActionName == ActionNames.DisableUser);

        Assert.Equal(acts ? (ActionStatus.Succeeded, null) : (ActionStatus.Skipped, GuardCodes.IncidentClosed), (disable.Result.Status, disable.Result.ErrorCode));
        Assert.Equal(acts, world.Microsoft.Disabled.GetValueOrDefault(Kit.AliceId));
        Assert.Equal(!acts, world.Microsoft.Cards.Any(c => c.ToJsonString().Contains("closed as a false positive or benign", StringComparison.Ordinal)));
        Assert.Equal(!acts, world.Microsoft.Labels.Contains("soar-skipped:incident-closed"));
    }

    [Fact]
    public async Task What_somebody_else_did_is_never_claimed()
    {
        var looked = 0;
        await Parallel.ForEachAsync(Enumerable.Range(0, 60), new ParallelOptions { MaxDegreeOfParallelism = 4 }, async (call, _) =>
        {
            using var world = new World(Trouble.None);
            world.Microsoft.Disabled[Kit.AliceId] = true;
            world.Microsoft.RiskStates[Kit.AliceId] = "confirmedCompromised";
            world.Microsoft.Fails = (call, HttpStatusCode.Unauthorized);
            await world.PostAsync("identity-high", PlaybookTypes.RespondUser);
            var run = Assert.Single(await world.FinishedAsync());

            Assert.DoesNotContain(run.Outcomes, o => o.Step.ActionName == ActionNames.DisableUser && o.Result.Status == ActionStatus.Succeeded);
            Assert.DoesNotContain(await world.Get<IActionHistory>().ListAsync(run.Input.Incident.IncidentArmId, default), r => r.ActionName is ActionNames.DisableUser or ActionNames.ConfirmCompromised);
            if (run.Outcomes.Any(o => o.Step.ActionName == ActionNames.DisableUser && o.Result.Status == ActionStatus.Failed))
            {
                Interlocked.Increment(ref looked);
            }
        });
        Assert.NotEqual(0, looked); // one of those was the look itself
    }
}
