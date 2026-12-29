using System.Text.Json.Nodes;
using Soar.Core.Approvals;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Playbooks;
using Soar.Core.Reporting;
using Soar.Core.Workflow;
using Soar.Testing;

namespace Soar.Core.Tests.Playbooks.Json;

/// <summary>JSON playbooks through the real workflow, action pipeline and guards, over fakes.</summary>
public class JsonPlaybookRunTests
{
    private readonly Kit _kit = new();
    private static readonly ApprovalDecision Approved = new(true, Kit.ApproverUpn, "ok");

    private sealed class Operations(Kit kit, ApprovalDecision? decision) : IWorkflowOperations
    {
        public List<ApprovalRequest> Asked { get; } = [];
        public TimeSpan? WaitedFor { get; private set; }
        public Action? WhileWaiting { get; init; }
        public Task<PlanResult> PlanAsync(WorkflowInput input) => kit.Workflow.PlanAsync(input, default);
        public Task<ActionResult> RunStepAsync(RunStepInput input) => kit.Workflow.RunStepAsync(input, default);

        public Task RequestApprovalAsync(ApprovalRequest request)
        {
            Asked.Add(request);
            return Task.CompletedTask;
        }

        public Task<ApprovalDecision?> WaitForApprovalAsync(TimeSpan timeout)
        {
            WaitedFor = timeout;
            WhileWaiting?.Invoke();
            return Task.FromResult(decision);
        }

        public Task<ApprovalCheck> ValidateApprovalAsync(ValidateApprovalInput input) => kit.Approvals.ValidateAsync(input.Decision, input.Steps, default);
        public Task AuditNotRunAsync(WriteBackInput input) => kit.Workflow.AuditNotRunAsync(input, default);
        public Task WriteBackAsync(WriteBackInput input) => kit.Workflow.WriteBackAsync(input, default);
        public Task<IReadOnlyList<ActionResult?>> ConfirmAsync(ConfirmInput input) => kit.Workflow.ConfirmAsync(input, default);
        public Task WriteConfirmationAsync(WriteBackInput input) => kit.Workflow.WriteConfirmationAsync(input, default);
        public Task DelayAsync(TimeSpan delay)
        {
            kit.Time.Advance(delay);
            return Task.CompletedTask;
        }

        public DateTimeOffset UtcNow => kit.Time.GetUtcNow();
    }

    private async Task<(IReadOnlyList<StepOutcome> Outcomes, Operations Ops)> Run(string fixture, string playbook, ApprovalDecision? decision = null)
    {
        var ops = new Operations(_kit, decision);
        return (await IncidentWorkflow.RunAsync(new WorkflowInput(Fixtures.Incident(fixture), playbook, "corr"), "inst", ops), ops);
    }

    private static string Playbook(string steps, string extra = "", string trigger = """{ "alertNameContains": ["travel"] }""") => $$"""
        { "id": "travel", "name": "Travel", "description": "d", "owner": "SOC", "trigger": {{trigger}}, "steps": [ {{steps}} ]{{extra}} }
        """;

    private const string SignOutAndDisable = """{ "do": "revoke-sessions" }, { "do": "disable-user", "because": "Risky: {{user.name}}" }""";

    [Fact]
    public async Task Runs_automatic_steps_then_asks_for_the_rest()
    {
        _kit.Use(Playbook(SignOutAndDisable, """, "limits": { "approvalMinutes": 45 }"""));
        var (outcomes, ops) = await Run("identity-high", "travel", Approved);

        Assert.Equal([$"revoke:{Kit.AliceId}", $"enabled=False:{Kit.AliceId}"], _kit.Identity.Calls);
        Assert.All(outcomes, o => Assert.Equal(ActionStatus.Succeeded, o.Result.Status));
        Assert.Equal(TimeSpan.FromMinutes(45), ops.WaitedFor);
        Assert.Equal($"Risky: {Kit.AliceUpn}", Assert.Single(Assert.Single(ops.Asked).Steps).Reason);

        var comment = Assert.Single(_kit.Incidents.Comments).Message;
        Assert.Contains("Git commit 0123456", comment, StringComparison.Ordinal);
        Assert.All(_kit.Audit.Records, r => Assert.Equal("travel", r.Playbook));
    }

    /// <summary>The first card says what went wrong at once. What Defender reports minutes later is news.</summary>
    [Fact]
    public async Task What_fails_later_in_a_run_gets_a_card_even_if_something_failed_before()
    {
        _kit.Use(Playbook("""{ "do": "isolate-device" }, { "do": "restrict-app-execution" }""", trigger: """{ "everyIncident": true }"""));
        _kit.Defender.ThrowOnIsolate = new HttpRequestException("Defender said no.");
        _kit.Defender.StatusOnLook = _ => "Failed";
        await Run("device-malware", "travel", Approved);

        var cards = _kit.Notifications.Posted.Select(p => p.Card.ToJsonString()).ToList();
        Assert.Equal(2, cards.Count);
        Assert.Contains("isolate-device", cards[0], StringComparison.Ordinal);
        Assert.Contains("restrict-app-execution", cards[1], StringComparison.Ordinal);
        Assert.Contains("ended as Failed", cards[1], StringComparison.Ordinal);
    }

    /// <summary>
    /// "Off" is how one playbook is stopped (docs/runbook.md). Its card can be open for hours, and whoever approves it doesn't
    /// know that somebody has stopped the playbook since.
    /// </summary>
    [Theory]
    [InlineData("off", ActionStatus.Skipped)]
    [InlineData("deleted", ActionStatus.Skipped)]
    [InlineData("DryRun", ActionStatus.Skipped)]
    [InlineData("unchanged", ActionStatus.Succeeded)]
    [InlineData("unreadable", ActionStatus.Succeeded)]
    [InlineData("needs a newer release", ActionStatus.Succeeded)]
    public async Task A_playbook_that_is_stopped_while_its_card_is_open_does_nothing_more(string change, ActionStatus expected)
    {
        _kit.Use(Playbook(SignOutAndDisable));
        var ops = new Operations(_kit, Approved)
        {
            WhileWaiting = () =>
            {
                switch (change)
                {
                    case "off" or "deleted": _kit.Playbooks.Current = PlaybookSet.Empty; break;
                    case "DryRun": _kit.Playbooks.Current = PlaybookSet.Empty; _kit.Use(Playbook(SignOutAndDisable), SoarMode.DryRun); break;
                    case "unreadable": _kit.Playbooks.Current = null!; break;
                    case "needs a newer release": _kit.Playbooks.Current = PlaybookSet.Empty with { Rejected = ["travel: There's no action called \"x\"."] }; break;
                }
            },
        };
        var outcomes = await IncidentWorkflow.RunAsync(new WorkflowInput(Fixtures.Incident("identity-high"), "travel", "corr"), "inst", ops);

        Assert.Equal(expected, Assert.Single(outcomes, o => o.Step.ActionName == ActionNames.DisableUser).Result.Status);
        Assert.Equal(expected == ActionStatus.Succeeded, _kit.Identity.Calls.Contains($"enabled=False:{Kit.AliceId}"));
        // The approver said yes, so they hear that it didn't happen.
        Assert.Equal(expected == ActionStatus.Skipped, _kit.Notifications.Posted.Any(p => p.Card.ToJsonString().Contains("switched off", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Without_an_approval_nothing_disruptive_happens()
    {
        _kit.Use(Playbook(SignOutAndDisable));
        await Run("identity-high", "travel", new ApprovalDecision(true, Kit.OutsiderUpn));
        Assert.Equal([$"revoke:{Kit.AliceId}"], _kit.Identity.Calls);
    }

    [Theory]
    [InlineData(SoarMode.Enforce, SoarMode.DryRun, "DryRun")]
    [InlineData(SoarMode.DryRun, SoarMode.Enforce, "DryRun")]
    public async Task The_stricter_of_client_and_playbook_mode_wins(SoarMode client, SoarMode playbook, string audited)
    {
        _kit.Config.Mode = client;
        _kit.Use(Playbook(SignOutAndDisable), playbook);
        var (outcomes, ops) = await Run("identity-high", "travel", Approved);

        Assert.Equal(0, _kit.ResponseCalls);
        Assert.Empty(ops.Asked);
        Assert.All(outcomes, o => Assert.Equal(ActionStatus.DryRun, o.Result.Status));
        Assert.All(_kit.Audit.Records, r => Assert.Equal(audited, r.Mode));
        Assert.Contains("soar-dryrun", Assert.Single(_kit.Incidents.Labels).Labels);
    }

    [Fact]
    public async Task An_approval_only_playbook_asks_even_when_the_client_enforces()
    {
        _kit.Use(Playbook("""{ "do": "revoke-sessions" }"""), SoarMode.ApprovalOnly);
        var (_, ops) = await Run("identity-high", "travel", decision: null);
        Assert.Equal(ActionNames.RevokeSessions, Assert.Single(Assert.Single(ops.Asked).Steps).ActionName);
        Assert.Equal(0, _kit.ResponseCalls);
    }

    /// <summary>The action pipeline enforces the cap itself, not just the workflow.</summary>
    [Fact]
    public async Task The_action_honours_the_cap_on_its_own()
    {
        var request = Kit.Request(Kit.AliceId, Kit.ApproverUpn) with { ModeCap = SoarMode.DryRun };
        Assert.Equal(ActionStatus.DryRun, (await _kit.Actions.Find(ActionNames.DisableUser).ExecuteAsync(request, default)).Status);
        request = Kit.Request(Kit.AliceId) with { ModeCap = SoarMode.ApprovalOnly };
        Assert.Equal(GuardCodes.ApprovalRequired, (await _kit.Actions.Find(ActionNames.RevokeSessions).ExecuteAsync(request, default)).ErrorCode);
        Assert.Equal(0, _kit.ResponseCalls);
    }

    [Fact]
    public async Task Guards_still_protect_break_glass_accounts()
    {
        _kit.Use(Playbook("""{ "do": "revoke-sessions" }""", trigger: """{ "everyIncident": true }"""));
        var (outcomes, _) = await Run("breakglass", "travel");
        Assert.Equal(GuardCodes.Protected, Assert.Single(outcomes).Result.ErrorCode);
        Assert.Equal(0, _kit.ResponseCalls);
    }

    [Fact]
    public async Task A_playbook_that_runs_away_starts_asking()
    {
        _kit.Use(Playbook("""{ "do": "revoke-sessions" }""", """, "limits": { "maxRunsPerHour": 2 }"""));
        var modes = new List<ActionMode>();
        for (var i = 0; i < 3; i++)
        {
            modes.Add(Assert.Single((await _kit.Workflow.PlanAsync(new WorkflowInput(Fixtures.Incident("identity-high"), "travel", "c"), default)).Plan.Steps).Mode);
        }

        Assert.Equal([ActionMode.Auto, ActionMode.Auto, ActionMode.RequiresApproval], modes);
        _kit.Time.Advance(TimeSpan.FromHours(1));
        var later = await _kit.Workflow.PlanAsync(new WorkflowInput(Fixtures.Incident("identity-high"), "travel", "c"), default);
        Assert.Equal(ActionMode.Auto, Assert.Single(later.Plan.Steps).Mode);
    }

    private sealed class Broken : Soar.Core.State.IRunLimiter, Soar.Core.State.IActionHistory
    {
        public Task<int> CountAsync(string playbook, DateTimeOffset now, CancellationToken ct) => throw new InvalidOperationException("table down");
        public Task AddAsync(ActionRecord record, CancellationToken ct) => throw new InvalidOperationException("table down");
        public Task<IReadOnlyList<ActionRecord>> ListAsync(string incidentArmId, CancellationToken ct) => throw new InvalidOperationException("table down");
        public Task RemoveAsync(ActionRecord record, CancellationToken ct) => throw new InvalidOperationException("table down");
    }

    [Fact]
    public async Task If_runs_cant_be_counted_it_asks()
    {
        _kit.Use(Playbook("""{ "do": "revoke-sessions" }"""));
        var service = new JsonPlaybookService(_kit.Playbooks, _kit.Enrichment, new PlaybookLookupRunner(_kit.Hunting, _kit.SentinelLogs, Microsoft.Extensions.Logging.Abstractions.NullLogger<PlaybookLookupRunner>.Instance),
            _kit.Planner, new Broken(), _kit.Options, _kit.Time, Microsoft.Extensions.Logging.Abstractions.NullLogger<JsonPlaybookService>.Instance);
        var plan = await service.PlanAsync(new WorkflowInput(Fixtures.Incident("identity-high"), "travel", "c"), default);
        Assert.Equal(ActionMode.RequiresApproval, Assert.Single(plan.Plan.Steps).Mode);
    }

    [Fact]
    public async Task Failing_to_note_how_to_undo_doesnt_hide_that_the_action_happened()
    {
        var services = _kit.Services with { History = new Broken() };
        var action = new Soar.Core.Actions.Users.DisableUserAction(services, _kit.IdentityGuard, _kit.Identity, _kit.Directory);
        var done = await action.ExecuteAsync(Kit.Request(Kit.AliceId, Kit.ApproverUpn), default);
        Assert.Equal(ActionStatus.Succeeded, done.Status);
        // It won't be on the undo card, so somebody has to know.
        Assert.Contains("couldn't be noted for undo", done.Message, StringComparison.Ordinal);

        // Nor is it promised when nobody knows whether it was done.
        _kit.Identity.ThrowOnCall = new HttpRequestException("The connection was closed.");
        var unsure = await new Soar.Core.Actions.Users.ForcePasswordChangeAction(services, _kit.IdentityGuard, _kit.Identity).ExecuteAsync(Kit.Request(Kit.AliceId, Kit.ApproverUpn), default);
        Assert.StartsWith("It may have been done anyway. ", unsure.Message, StringComparison.Ordinal);
        _kit.Identity.ThrowOnCall = null;

        Assert.Equal(ActionStatus.Succeeded, (await action.RollbackAsync(new ActionRecord(Kit.IncidentArmId, ActionNames.DisableUser, Kit.AliceId, null, "c", Key: "k"), default)).Status);
    }

    [Fact]
    public async Task A_failed_lookup_leaves_its_facts_unknown()
    {
        _kit.Hunting.Throw = new HttpRequestException("429");
        _kit.Use(Playbook("""{ "do": "revoke-sessions", "when": { "fact": "lookup.x.rows", "atMost": 0 } }""",
            """, "lookups": [ { "name": "x", "source": "defender", "query": "DeviceEvents" } ]"""));
        var (outcomes, _) = await Run("identity-high", "travel");
        // "No rows" would have been a dangerous way to read a failure.
        Assert.Empty(outcomes);
        Assert.Contains("Lookup x failed", Assert.Single(_kit.Incidents.Comments).Message, StringComparison.Ordinal);
    }

    /// <summary>The count used to stop at 50, so "at most 100 rows" was true of any number of them.</summary>
    [Theory]
    [InlineData(100, 1)]
    [InlineData(101, 0)]
    [InlineData(5000, 0)]
    public async Task At_most_so_many_rows_is_false_when_there_are_more(int rows, int revoked)
    {
        _kit.Hunting.Respond = q => !q.Contains("DeviceEvents", StringComparison.Ordinal) ? []
            : [.. Enumerable.Range(0, Math.Min(rows, int.Parse(q[(q.LastIndexOf(' ') + 1)..], System.Globalization.CultureInfo.InvariantCulture))).Select(i => new JsonObject { ["n"] = i })];
        _kit.Use(Playbook("""{ "do": "revoke-sessions", "when": { "fact": "lookup.x.rows", "atMost": 100 } }""",
            """, "lookups": [ { "name": "x", "source": "defender", "query": "DeviceEvents" } ]"""));
        await Run("identity-high", "travel");
        Assert.Equal(revoked, _kit.Identity.Calls.Count);
    }

    [Fact]
    public async Task Facts_are_looked_up_even_with_the_enrichment_comment_off()
    {
        _kit.Config.QuickWins[QuickWins.EnrichmentComment] = false;
        _kit.Profiles.Risk[Kit.AliceId] = "high";
        _kit.Use(Playbook("""{ "do": "revoke-sessions", "when": { "fact": "user.riskLevel", "is": "high" } }"""));
        await Run("identity-high", "travel");
        Assert.Equal([$"revoke:{Kit.AliceId}"], _kit.Identity.Calls);
    }

    [Theory]
    [InlineData("skip", 0)]
    [InlineData("ask", 1)]
    public async Task When_a_lookup_fails_the_step_skips_or_asks_and_says_why(string ifUnknown, int asked)
    {
        _kit.Profiles.ThrowOnRisk = new HttpRequestException("down");
        _kit.Use(Playbook($$"""{ "do": "revoke-sessions", "when": { "fact": "user.riskLevel", "is": "high" }, "ifUnknown": "{{ifUnknown}}" }"""));
        var (_, ops) = await Run("identity-high", "travel");

        Assert.Equal(asked, ops.Asked.Count);
        Assert.Equal(0, _kit.ResponseCalls);
        Assert.Contains("user.riskLevel isn&#39;t known", ifUnknown == "skip" ? Assert.Single(_kit.Incidents.Comments).Message : System.Net.WebUtility.HtmlEncode(ops.Asked[0].Steps[0].Reason), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Custom_lookups_run_bound_to_the_incident_and_feed_later_steps()
    {
        _kit.SentinelLogs.Respond = q => q.Contains("SigninLogs", StringComparison.Ordinal) ? [new JsonObject { ["Prompts"] = 25, ["Note"] = "<b>x</b>" }] : [];
        _kit.Use(Playbook("""{ "do": "revoke-sessions", "when": { "fact": "lookup.mfa.Prompts", "atLeast": 10 }, "because": "{{lookup.mfa.Prompts}} prompts" }""",
            """, "lookups": [ { "name": "mfa", "source": "sentinel", "query": "SigninLogs | where tolower(UserPrincipalName) in (accounts)", "lookbackHours": 48 } ]"""));
        var (outcomes, _) = await Run("identity-high", "travel");

        Assert.Equal("25 prompts", Assert.Single(outcomes).Step.Reason);
        var (query, span) = Assert.Single(_kit.SentinelLogs.Queries, q => q.Query.Contains("SigninLogs", StringComparison.Ordinal));
        Assert.Equal(TimeSpan.FromHours(48), span);
        Assert.StartsWith("let accounts = ", query, StringComparison.Ordinal);
        var comment = Assert.Single(_kit.Incidents.Comments).Message;
        Assert.Contains("Lookup mfa: 1 row(s)", comment, StringComparison.Ordinal);
        Assert.DoesNotContain("<b>x</b>", comment, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_playbook_with_nothing_to_do_says_nothing()
    {
        _kit.Use(Playbook("""{ "do": "tag-incident", "when": { "fact": "user.isAdmin", "is": true }, "with": { "tags": ["admin"] } }"""));
        var (outcomes, _) = await Run("identity-high", "travel");
        Assert.Empty(outcomes);
        Assert.Empty(_kit.Incidents.Comments);
        Assert.Empty(_kit.Incidents.Labels);
    }

    [Fact]
    public async Task But_it_speaks_up_when_a_lookup_found_something()
    {
        _kit.SentinelLogs.Respond = q => q.Contains("SigninLogs", StringComparison.Ordinal) ? [new JsonObject { ["Prompts"] = 2 }] : [];
        _kit.Use(Playbook("""{ "do": "tag-incident", "when": { "fact": "lookup.mfa.Prompts", "atLeast": 10 }, "with": { "tags": ["mfa"] } }""",
            """, "lookups": [ { "name": "mfa", "source": "sentinel", "query": "SigninLogs" } ]"""));
        await Run("identity-high", "travel");
        Assert.Contains("Prompts=2", Assert.Single(_kit.Incidents.Comments).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_playbook_switched_off_after_the_trigger_does_nothing()
    {
        var (outcomes, _) = await Run("identity-high", "travel");
        Assert.Empty(outcomes);
        Assert.Contains("no longer switched on", Assert.Single(_kit.Incidents.Comments).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Incident_steps_change_only_the_incident()
    {
        _kit.Use(Playbook("""
            { "do": "add-incident-task", "with": { "title": "Call {{user.name}}", "description": "Now" } },
            { "do": "tag-incident", "with": { "tags": ["travel", "check"] } },
            { "do": "assign-incident", "with": { "owner": "approver@contoso.com" } },
            { "do": "set-incident-severity", "with": { "severity": "Low" } },
            { "do": "notify-teams", "with": { "message": "Look at {{user.name}}", "priority": true, "emailTo": ["oncall@contoso.com"] } }
            """));
        var (outcomes, _) = await Run("identity-high", "travel");

        Assert.All(outcomes, o => Assert.Equal(ActionStatus.Succeeded, o.Result.Status));
        Assert.Equal($"Call {Kit.AliceUpn}", Assert.Single(_kit.Incidents.Tasks).Title);
        Assert.Contains(_kit.Incidents.Labels, l => l.Labels.SequenceEqual(["travel", "check"]));
        Assert.Equal(Kit.ApproverId, _kit.Incidents.Owner!.Id);
        Assert.Equal(IncidentSeverity.Low, Assert.Single(_kit.Incidents.Severities).Severity);
        var (card, priority, email) = Assert.Single(_kit.Notifications.Posted);
        Assert.True(priority);
        Assert.Contains($"Look at {Kit.AliceUpn}", card.ToJsonString(), StringComparison.Ordinal);
        Assert.Equal(["oncall@contoso.com"], email!.To);
        // Paperwork isn't containment, so it doesn't mark the incident as actioned.
        Assert.DoesNotContain(_kit.Incidents.Labels, l => l.Labels.Contains("soar-actioned"));
        Assert.Equal(0, _kit.ResponseCalls);
    }

    [Fact]
    public async Task An_incident_with_an_owner_keeps_them()
    {
        _kit.Incidents.Owner = new("x", "someone@contoso.com", true);
        _kit.Use(Playbook("""{ "do": "assign-incident", "with": { "owner": "approver@contoso.com" } }"""));
        var (outcomes, _) = await Run("identity-high", "travel");
        Assert.Equal(GuardCodes.AlreadyOwned, Assert.Single(outcomes).Result.ErrorCode);
        Assert.Equal("someone@contoso.com", _kit.Incidents.Owner.UserPrincipalName);
    }

    [Fact]
    public async Task Undo_reverses_what_was_done_newest_first_once_approved()
    {
        _kit.Use(Playbook("""{ "do": "force-password-change" }, { "do": "disable-user" }"""));
        await Run("identity-high", "travel", Approved);
        _kit.Identity.Calls.Clear();

        var (outcomes, ops) = await Run("identity-high", PlaybookTypes.RespondUndo, Approved);

        Assert.Equal(["undo disable-user", "undo force-password-change"], Assert.Single(ops.Asked).Steps.Select(s => s.Describe()));
        Assert.Equal([$"enabled=True:{Kit.AliceId}", $"force-password=False:{Kit.AliceId}"], _kit.Identity.Calls);
        Assert.All(outcomes, o => Assert.Equal(ActionStatus.Succeeded, o.Result.Status));
        Assert.Contains(_kit.Audit.Records, r => r is { Action: "disable-user:rollback", ApprovedBy: Kit.ApproverUpn });
        Assert.Contains("soar-undone", _kit.Incidents.Labels[^1].Labels);
        Assert.DoesNotContain("soar-actioned", _kit.Incidents.Labels[^1].Labels);

        // Nothing left to undo, and the same action can run again.
        Assert.Empty((await Run("identity-high", PlaybookTypes.RespondUndo, Approved)).Outcomes);
        _kit.Identity.Calls.Clear();
        await Run("identity-high", "travel", Approved);
        Assert.Contains($"enabled=False:{Kit.AliceId}", _kit.Identity.Calls);
    }

    [Theory]
    [InlineData(SoarMode.Enforce, GuardCodes.TimedOut)]
    [InlineData(SoarMode.DryRun, null)]
    public async Task Undo_never_happens_without_an_approver(SoarMode mode, string? code)
    {
        _kit.Use(Playbook("""{ "do": "disable-user" }"""));
        await Run("identity-high", "travel", Approved);
        _kit.Identity.Calls.Clear();
        _kit.Config.Mode = mode;

        var (outcomes, _) = await Run("identity-high", PlaybookTypes.RespondUndo, decision: null);
        Assert.Equal(code, Assert.Single(outcomes).Result.ErrorCode);
        Assert.Empty(_kit.Identity.Calls);

        // And not by calling the step directly either.
        _kit.Config.Mode = SoarMode.Enforce;
        var direct = await _kit.Workflow.RunStepAsync(new RunStepInput(new WorkflowInput(Fixtures.Incident("identity-high"), PlaybookTypes.RespondUndo, "c"), outcomes[0].Step, null), default);
        Assert.Equal(GuardCodes.ApprovalRequired, direct.ErrorCode);
    }

    [Fact]
    public async Task Undo_covers_the_built_in_playbooks_too()
    {
        await Run("identity-high", PlaybookTypes.RespondUser, Approved);
        var (_, ops) = await Run("identity-high", PlaybookTypes.RespondUndo, decision: null);
        Assert.Equal(["undo confirm-compromised", "undo disable-user"], Assert.Single(ops.Asked).Steps.Select(s => s.Describe()).Order());
    }

    /// <summary>The first file being fine says nothing about the second.</summary>
    [Fact]
    public async Task Approvers_are_only_asked_about_the_files_the_kit_would_quarantine()
    {
        const string Real = "87662bc3d60e4200ceaf7aae249d1c343f4b83c9", Empty = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
        _kit.Use(Playbook("""{ "do": "quarantine-file" }""", trigger: """{ "everyIncident": true }"""));
        var ops = new Operations(_kit, null);
        var incident = Fixtures.Incident("device-malware") with { Indicators = [new(IndicatorType.FileSha1, Real), new(IndicatorType.FileSha1, Empty)] };

        var outcomes = await IncidentWorkflow.RunAsync(new WorkflowInput(incident, "travel", "corr"), "inst", ops);

        Assert.Equal(Real, Assert.Single(Assert.Single(ops.Asked).Steps).Parameters!["sha1"]);
        Assert.Contains(outcomes, o => o.Result.ErrorCode == GuardCodes.Allowlisted && o.Step.Parameters!["sha1"] == Empty);
    }

    [Fact]
    public async Task Undo_names_the_other_incidents_that_rely_on_it()
    {
        _kit.Use(Playbook("""{ "do": "force-password-change" }, { "do": "disable-user" }"""));
        await Run("identity-high", "travel", Approved);
        // The other incident knew the account by its sign-in name.
        _kit.SentinelLogs.Respond = q => q.Contains("let undoing", StringComparison.Ordinal)
            ? [new() { ["ActionName"] = "disable-user", ["Target"] = Kit.AliceUpn, ["IncidentName"] = "b", ["IncidentNumber"] = 12, ["Status"] = "Active" }]
            : [];

        var (_, ops) = await Run("identity-high", PlaybookTypes.RespondUndo, decision: null);

        var steps = Assert.Single(ops.Asked).Steps;
        Assert.Contains("incident 12 (Active) also relies on this", Assert.Single(steps, s => s.ActionName == ActionNames.DisableUser).Reason, StringComparison.Ordinal);
        Assert.DoesNotContain("relies", Assert.Single(steps, s => s.ActionName == ActionNames.ForcePasswordChange).Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Undo_says_when_nobody_could_look_for_other_incidents()
    {
        _kit.Use(Playbook("""{ "do": "disable-user" }"""));
        await Run("identity-high", "travel", Approved);
        _kit.SentinelLogs.Throw = new HttpRequestException("down");

        var (_, ops) = await Run("identity-high", PlaybookTypes.RespondUndo, decision: null);

        var asked = Assert.Single(ops.Asked);
        Assert.Single(asked.Steps);
        Assert.Contains(asked.Notes, n => n.StartsWith("Couldn't check whether other incidents rely on this", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_step_with_a_cap_and_an_undo_survives_durable_serialisation()
    {
        _kit.Use(Playbook("""{ "do": "disable-user" }"""), SoarMode.ApprovalOnly);
        // On its own kit: planning a step that asks reserves the question for that run.
        var other = new Kit();
        other.Use(Playbook("""{ "do": "disable-user" }"""), SoarMode.ApprovalOnly);
        var capped = await other.Workflow.PlanAsync(new WorkflowInput(Fixtures.Incident("identity-high"), "travel", "c"), default);
        Assert.Equal(SoarMode.ApprovalOnly, System.Text.Json.JsonSerializer.Deserialize<PlanResult>(System.Text.Json.JsonSerializer.Serialize(capped))!.Plan.Steps[0].ModeCap);

        await Run("identity-high", "travel", Approved);
        var plan = await _kit.Workflow.PlanAsync(new WorkflowInput(Fixtures.Incident("identity-high"), PlaybookTypes.RespondUndo, "c"), default);
        var back = System.Text.Json.JsonSerializer.Deserialize<PlanResult>(System.Text.Json.JsonSerializer.Serialize(plan))!;
        var (a, b) = (Assert.Single(plan.Plan.Steps), Assert.Single(back.Plan.Steps));
        Assert.Equal((a.Undo!.Key, a.Undo.At, a.Undo.ActionName), (b.Undo!.Key, b.Undo.At, b.Undo.ActionName));
    }
}
